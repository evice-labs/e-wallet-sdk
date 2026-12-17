use alloc::vec;
use alloc::vec::Vec;
use curve25519_dalek::{
    constants::RISTRETTO_BASEPOINT_POINT,
    ristretto::RistrettoPoint,
    scalar::Scalar,
    traits::{IsIdentity, VartimeMultiscalarMul},
};

use crate::{
    crypto::{
        compute_aggregation_scalars, compute_batch_challenge, compute_collection_set_root,
        compute_dleq_challenge, compute_gk_challenge, compute_transcript_base,
        decode_canonical_scalar, decode_non_identity_point, decode_point, derive_context_generator,
        derive_epoch_generator, derive_gk_blinding_generator, derive_gk_padding_point,
        ring_bit_length,
    },
    types::{
        MAX_REVOCATION_CHAIN, MAX_RING_SIZE, MAX_VALIDITY_WINDOW_BLOCKS, MembershipProof,
        PROTOCOL_VERSION, VerificationRequest, VerificationSnapshot, VerifiedMembership,
        VerifyError,
    },
};

/// Deterministically verifies a `MembershipProof` (`GK-MultiTag`) against a
/// `VerificationRequest` and `VerificationSnapshot` using a single batched
/// multiscalar multiplication.
///
/// Both the on-chain RISC0 zkVM gate verifier and the off-chain application verifier
/// execute this exact function, ensuring identical acceptance/rejection and error codes.
pub fn verify_membership_proof(
    proof: &MembershipProof,
    request: &VerificationRequest,
    snapshot: &VerificationSnapshot<'_>,
) -> Result<VerifiedMembership, VerifyError> {
    let pi = &proof.public_inputs;

    // 1. Structural & protocol version guards
    if pi.protocol_version != PROTOCOL_VERSION {
        return Err(VerifyError::MalformedProof);
    }

    // 2. Validity window invariant: non-empty interval bounded by MAX_VALIDITY_WINDOW_BLOCKS
    if pi.expires_at_block <= pi.anchor_block_id {
        return Err(VerifyError::InvalidValidityWindow);
    }
    if pi.expires_at_block - pi.anchor_block_id > MAX_VALIDITY_WINDOW_BLOCKS {
        return Err(VerifyError::InvalidValidityWindow);
    }

    // 3. Collection & context binding against the requesting gate/dApp
    if pi.nft_program_id != request.expected_nft_program_id
        || pi.collection_id != request.expected_collection_id
    {
        return Err(VerifyError::CollectionMismatch);
    }
    if pi.context_id != request.expected_context_id {
        return Err(VerifyError::ContextMismatch);
    }

    // 4. Anonymity ring structural validation & GK dimension check
    if snapshot.ring_keys.is_empty() {
        return Err(VerifyError::NotAMember);
    }
    if snapshot.ring_keys.len() > MAX_RING_SIZE {
        return Err(VerifyError::MalformedProof);
    }
    let m = ring_bit_length(snapshot.ring_keys.len());
    if proof.cl.len() != m
        || proof.ca.len() != m
        || proof.cb.len() != m
        || proof.cd.len() != m
        || proof.f.len() != m
        || proof.za.len() != m
        || proof.zb.len() != m
    {
        return Err(VerifyError::MalformedProof);
    }

    // 5. Monotonic epoch revocation chain invariant
    if pi.epoch == 0 {
        if !proof.prior_revocation_tags.is_empty() {
            return Err(VerifyError::MalformedProof);
        }
    } else {
        let max_allowed = usize::try_from(
            pi.epoch
                .min(u64::try_from(MAX_REVOCATION_CHAIN).unwrap_or(usize::MAX as u64)),
        )
        .unwrap_or(MAX_REVOCATION_CHAIN);
        if proof.prior_revocation_tags.is_empty() || proof.prior_revocation_tags.len() > max_allowed
        {
            return Err(VerifyError::MalformedProof);
        }
    }

    // Reject duplicate keys in the ring (sorted byte comparison avoids HashSet in no_std)
    let mut ring_points = Vec::with_capacity(snapshot.ring_keys.len());
    let mut sorted_keys: Vec<[u8; 32]> = snapshot.ring_keys.to_vec();
    sorted_keys.sort_unstable();
    for pair in sorted_keys.windows(2) {
        if let [a, b] = pair
            && a == b
        {
            return Err(VerifyError::MalformedProof);
        }
    }
    for raw_key in snapshot.ring_keys {
        ring_points.push(decode_non_identity_point(raw_key)?);
    }

    // 6. Anchor block, set root integrity, and current block floor
    if pi.anchor_block_id != snapshot.anchor_block_id
        || pi.set_root != snapshot.expected_set_root
        || snapshot.current_block < pi.anchor_block_id
    {
        return Err(VerifyError::AnchorUnavailable);
    }
    let computed_root = compute_collection_set_root(
        &pi.nft_program_id,
        &pi.collection_id,
        snapshot.anchor_block_id,
        snapshot.ring_keys,
    );
    if computed_root != snapshot.expected_set_root {
        return Err(VerifyError::AnchorUnavailable);
    }

    // 7. Time-bound expiry check (half-open interval `[anchor_block_id, expires_at_block)`)
    if snapshot.current_block >= pi.expires_at_block {
        return Err(VerifyError::ProofExpired);
    }

    // 8. Monotonic epoch supersession check: reject if `current_epoch_tag` was revoked
    if snapshot
        .revoked_epoch_tags
        .contains(&proof.current_epoch_tag)
    {
        return Err(VerifyError::ProofSuperseded);
    }

    // 9. Context-scoped nullifier replay protection
    if snapshot
        .used_context_nullifiers
        .iter()
        .any(|(ctx, nul)| *ctx == pi.context_id && *nul == proof.context_nullifier)
    {
        return Err(VerifyError::ReplayDetected);
    }

    // 10. Strict decoding of tags, GK commitments, and canonical scalars
    let context_nullifier_pt = decode_non_identity_point(&proof.context_nullifier)?;
    let current_epoch_tag_pt = decode_non_identity_point(&proof.current_epoch_tag)?;

    let mut prior_tag_pts = Vec::with_capacity(proof.prior_revocation_tags.len());
    for raw_tag in &proof.prior_revocation_tags {
        prior_tag_pts.push(decode_non_identity_point(raw_tag)?);
    }

    let mut cl_pts = Vec::with_capacity(m);
    let mut ca_pts = Vec::with_capacity(m);
    let mut cb_pts = Vec::with_capacity(m);
    let mut cd_pts = Vec::with_capacity(m);
    for j in 0..m {
        cl_pts.push(decode_point(&proof.cl[j])?);
        ca_pts.push(decode_point(&proof.ca[j])?);
        cb_pts.push(decode_point(&proof.cb[j])?);
        cd_pts.push(decode_point(&proof.cd[j])?);
    }

    let mut f_scalars = Vec::with_capacity(m);
    let mut za_scalars = Vec::with_capacity(m);
    let mut zb_scalars = Vec::with_capacity(m);
    for j in 0..m {
        f_scalars.push(decode_canonical_scalar(&proof.f[j])?);
        za_scalars.push(decode_canonical_scalar(&proof.za[j])?);
        zb_scalars.push(decode_canonical_scalar(&proof.zb[j])?);
    }
    let zd = decode_canonical_scalar(&proof.zd)?;

    // 11. Recompute Fiat-Shamir challenges (mu, gamma, e, w)
    let mu = compute_aggregation_scalars(
        pi,
        &proof.context_nullifier,
        &proof.current_epoch_tag,
        &proof.prior_revocation_tags,
    );
    let gamma = compute_dleq_challenge(
        pi,
        &proof.context_nullifier,
        &proof.current_epoch_tag,
        &proof.prior_revocation_tags,
        &mu,
    );
    let transcript_base = compute_transcript_base(
        pi,
        &proof.context_nullifier,
        &proof.current_epoch_tag,
        &proof.prior_revocation_tags,
        &gamma,
    );
    let e = compute_gk_challenge(&transcript_base, &proof.cl, &proof.ca, &proof.cb, &proof.cd);
    let w = compute_batch_challenge(
        &transcript_base,
        &e,
        &proof.f,
        &proof.za,
        &proof.zb,
        &proof.zd,
    );

    // 12. Expand polynomial evaluations p[0..2^m] from (f_j, e - f_j)
    let padded_len = 1usize << m;
    let mut p = Vec::with_capacity(padded_len);
    p.push(Scalar::ONE);
    for f_j in &f_scalars {
        let e_minus_f = e - f_j;
        let mut next = Vec::with_capacity(p.len() * 2);
        // Low half (bit j == 0) gets factor (e - f_j)
        for val in &p {
            next.push(*val * e_minus_f);
        }
        // High half (bit j == 1) gets factor f_j
        for val in &p {
            next.push(*val * f_j);
        }
        p = next;
    }

    let n = ring_points.len();
    let mut sum_p_real = Scalar::ZERO;
    for val in p.iter().take(n) {
        sum_p_real += val;
    }
    let mut sum_p_pad = Scalar::ZERO;
    for val in p.iter().skip(n) {
        sum_p_pad += val;
    }

    // 13. Build ONE single batched VartimeMultiscalarMul checking:
    //   - Ring + multi-tag DLEQ consistency
    //   - Bit commitment checks 1 and 2 for every bit j in 0..m
    let tag_count = mu.len();
    let total_terms = n + usize::from(n < padded_len) + (4 * m) + (2 * tag_count) + 2;
    let mut msm_scalars = Vec::with_capacity(total_terms);
    let mut msm_points = Vec::with_capacity(total_terms);

    // Ring member terms: sum_{i=0}^{N-1} p[i] * P_i
    for i in 0..n {
        msm_scalars.push(p[i]);
        msm_points.push(ring_points[i]);
    }
    if n < padded_len {
        msm_scalars.push(sum_p_pad);
        msm_points.push(derive_gk_padding_point());
    }

    // C_{d,k} terms: sum_{k=0}^{m-1} (-e^k) * C_{d,k}
    let mut e_pow = Scalar::ONE;
    for cd_k in &cd_pts {
        msm_scalars.push(-e_pow);
        msm_points.push(*cd_k);
        e_pow *= e;
    }

    // Aggregated base generators B_r and tags T_r
    let h_ctx = derive_context_generator(&pi.nft_program_id, &pi.collection_id, &pi.context_id);
    let h_cur = derive_epoch_generator(&pi.nft_program_id, &pi.collection_id, pi.epoch);
    let mut bases = vec![h_ctx, h_cur];
    let mut tags = vec![context_nullifier_pt, current_epoch_tag_pt];
    for (idx, tag_pt) in prior_tag_pts.iter().enumerate() {
        let offset = u64::try_from(idx + 1).map_err(|_| VerifyError::MalformedProof)?;
        let prev_epoch = pi
            .epoch
            .checked_sub(offset)
            .ok_or(VerifyError::MalformedProof)?;
        bases.push(derive_epoch_generator(
            &pi.nft_program_id,
            &pi.collection_id,
            prev_epoch,
        ));
        tags.push(*tag_pt);
    }

    let neg_zd_gamma = -(zd * gamma);
    let sum_real_gamma = sum_p_real * gamma;
    for r in 0..tag_count {
        msm_scalars.push(neg_zd_gamma * mu[r]);
        msm_points.push(bases[r]);
        msm_scalars.push(sum_real_gamma * mu[r]);
        msm_points.push(tags[r]);
    }

    // Accumulate G and U coefficients across ring equation + all 2m bit checks
    let mut g_scalar = -zd;
    let mut u_scalar = Scalar::ZERO;
    let mut w_pow = w;
    for j in 0..m {
        let w1 = w_pow;
        w_pow *= w;
        let w2 = w_pow;
        w_pow *= w;

        let e_minus_f = e - f_scalars[j];
        msm_scalars.push(w1 * e + w2 * e_minus_f);
        msm_points.push(cl_pts[j]);

        msm_scalars.push(w1);
        msm_points.push(ca_pts[j]);

        msm_scalars.push(w2);
        msm_points.push(cb_pts[j]);

        g_scalar -= w1 * f_scalars[j];
        u_scalar -= w1 * za_scalars[j] + w2 * zb_scalars[j];
    }

    msm_scalars.push(g_scalar);
    msm_points.push(RISTRETTO_BASEPOINT_POINT);
    msm_scalars.push(u_scalar);
    msm_points.push(derive_gk_blinding_generator());

    let check = RistrettoPoint::vartime_multiscalar_mul(msm_scalars.iter(), msm_points.iter());
    if !check.is_identity() {
        return Err(VerifyError::InvalidProof);
    }

    Ok(VerifiedMembership {
        nft_program_id: pi.nft_program_id,
        collection_id: pi.collection_id,
        anchor_block_id: pi.anchor_block_id,
        expires_at_block: pi.expires_at_block,
        context_id: pi.context_id,
        context_nullifier: proof.context_nullifier,
        epoch: pi.epoch,
        current_epoch_tag: proof.current_epoch_tag,
        prior_revocation_tags: proof.prior_revocation_tags.clone(),
        ring_size: snapshot.ring_keys.len(),
    })
}

/// Off-chain verification helper for third-party application code, requiring no transaction
/// or node/server intermediary beyond reading the anchored state snapshot.
pub fn verify_offchain(
    proof: &MembershipProof,
    expected_nft_program_id: [u8; 32],
    expected_collection_id: [u8; 32],
    expected_context_id: [u8; 32],
    snapshot: &VerificationSnapshot<'_>,
) -> Result<VerifiedMembership, VerifyError> {
    let request = VerificationRequest {
        expected_nft_program_id,
        expected_collection_id,
        expected_context_id,
    };
    verify_membership_proof(proof, &request, snapshot)
}

/// Decodes a Borsh-serialized `MembershipProof` and verifies it deterministically off-chain.
///
/// Malformed Borsh encodings return `Err(VerifyError::MalformedProof)` without panicking.
pub fn verify_offchain_borsh(
    proof_borsh: &[u8],
    expected_nft_program_id: [u8; 32],
    expected_collection_id: [u8; 32],
    expected_context_id: [u8; 32],
    snapshot: &VerificationSnapshot<'_>,
) -> Result<VerifiedMembership, VerifyError> {
    let proof: MembershipProof =
        borsh::from_slice(proof_borsh).map_err(|_| VerifyError::MalformedProof)?;
    verify_offchain(
        &proof,
        expected_nft_program_id,
        expected_collection_id,
        expected_context_id,
        snapshot,
    )
}
