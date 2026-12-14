//! Client-side prover for **Wallez-NFT-Membership** (`GK-MultiTag` over Ristretto255).

use std::collections::HashSet;

use curve25519_dalek::{
    constants::{RISTRETTO_BASEPOINT_POINT, RISTRETTO_BASEPOINT_TABLE},
    ristretto::RistrettoPoint,
    scalar::Scalar,
    traits::{IsIdentity, VartimeMultiscalarMul},
};
use nft_membership_verifier::{
    MAX_REVOCATION_CHAIN, MAX_RING_SIZE, MAX_VALIDITY_WINDOW_BLOCKS, MembershipProof,
    MembershipPublicInputs, PROTOCOL_VERSION, compute_aggregation_scalars,
    compute_collection_set_root, compute_dleq_challenge, compute_gk_challenge,
    compute_transcript_base, decode_non_identity_point, derive_context_generator,
    derive_epoch_generator, derive_gk_blinding_generator, derive_gk_padding_point, ring_bit_length,
    sha256_expand64,
};
use rand::{CryptoRng, RngCore};
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const MEMBER_SK_DOMAIN: &[u8] = b"LEZ_NFT_MEMBER_SK_V1";

/// Errors returned during client-side membership proof generation.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ProverError {
    #[error("member secret scalar cannot be zero or non-canonical")]
    InvalidSecretKey,
    #[error("ring cannot be empty")]
    EmptyRing,
    #[error("ring size {0} exceeds MAX_RING_SIZE ({MAX_RING_SIZE})")]
    RingTooLarge(usize),
    #[error("ring contains a duplicate member public key")]
    DuplicateRingKey,
    #[error("ring contains an invalid or identity Ristretto key")]
    InvalidRingKey,
    #[error("signer's membership public key is not present in the anchored ring")]
    SignerNotInRing,
    #[error(
        "validity window is empty or exceeds MAX_VALIDITY_WINDOW_BLOCKS ({MAX_VALIDITY_WINDOW_BLOCKS})"
    )]
    InvalidValidityWindow,
    #[error("revocation_depth {requested} is invalid for epoch {epoch}")]
    InvalidRevocationDepth { epoch: u64, requested: usize },
    #[error("derived protocol element was unexpectedly identity")]
    DegenerateGroupElement,
}

/// Canonical non-zero secret scalar `x` whose compressed public key `P = x * G`
/// represents an NFT holding inside collection anonymity rings without exposing
/// the underlying LEZ account or holding identifier.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct MemberSecretKey {
    scalar_bytes: [u8; 32],
}

impl MemberSecretKey {
    /// Derives a deterministic, collection-scoped membership key from a wallet
    /// root secret and per-holding salt via domain-separated SHA-256 expansion.
    pub fn derive(
        root_secret: &[u8; 32],
        nft_program_id: &[u8; 32],
        collection_id: &[u8; 32],
        holding_salt: &[u8; 32],
    ) -> Result<Self, ProverError> {
        for ctr in 0_u32..16 {
            let ctr_le = ctr.to_le_bytes();
            let mut wide = sha256_expand64(&[
                MEMBER_SK_DOMAIN,
                root_secret,
                nft_program_id,
                collection_id,
                holding_salt,
                &ctr_le,
            ]);
            let scalar = Scalar::from_bytes_mod_order_wide(&wide);
            wide.zeroize();
            if scalar != Scalar::ZERO {
                return Ok(Self {
                    scalar_bytes: scalar.to_bytes(),
                });
            }
        }
        Err(ProverError::InvalidSecretKey)
    }

    /// Constructs a `MemberSecretKey` from canonical scalar bytes, rejecting zero
    /// or non-canonical representations.
    pub fn from_scalar_bytes(bytes: [u8; 32]) -> Result<Self, ProverError> {
        let scalar = Option::<Scalar>::from(Scalar::from_canonical_bytes(bytes))
            .ok_or(ProverError::InvalidSecretKey)?;
        if scalar == Scalar::ZERO {
            return Err(ProverError::InvalidSecretKey);
        }
        Ok(Self {
            scalar_bytes: bytes,
        })
    }

    /// Compressed public membership key `P = x * G`.
    #[must_use]
    pub fn public_key_bytes(&self) -> [u8; 32] {
        let scalar = self.to_scalar();
        (&scalar * RISTRETTO_BASEPOINT_TABLE).compress().to_bytes()
    }

    fn to_scalar(&self) -> Scalar {
        Scalar::from_bytes_mod_order(self.scalar_bytes)
    }
}

/// Complete statement and witness parameters required to generate a proof.
#[derive(Clone)]
pub struct ProveInput<'a> {
    pub secret_key: &'a MemberSecretKey,
    pub nft_program_id: [u8; 32],
    pub collection_id: [u8; 32],
    pub anchor_block_id: u64,
    pub expires_at_block: u64,
    pub context_id: [u8; 32],
    pub epoch: u64,
    /// Number of prior epoch tags `[epoch - 1 .. epoch - d]` to publish for
    /// monotonic supersession. Must be `0` when `epoch == 0`, and in
    /// `1..=min(epoch, MAX_REVOCATION_CHAIN)` when `epoch > 0`.
    pub revocation_depth: usize,
    pub ring_keys: &'a [[u8; 32]],
}

fn random_scalar(rng: &mut (impl RngCore + CryptoRng)) -> Scalar {
    let mut wide = Zeroizing::new([0_u8; 64]);
    loop {
        rng.fill_bytes(&mut *wide);
        let s = Scalar::from_bytes_mod_order_wide(&wide);
        if s != Scalar::ZERO {
            return s;
        }
    }
}

fn poly_mul_linear(poly: &[Scalar], c1: Scalar, c0: Scalar) -> Vec<Scalar> {
    let mut out = vec![Scalar::ZERO; poly.len() + 1];
    for (k, &coeff) in poly.iter().enumerate() {
        out[k] += coeff * c0;
        out[k + 1] += coeff * c1;
    }
    out
}

/// Generates a zero-trusted-setup `Wallez-NFT-Membership-v1` proof (`GK-MultiTag`).
pub fn generate_membership_proof(
    input: &ProveInput<'_>,
    rng: &mut (impl RngCore + CryptoRng),
) -> Result<MembershipProof, ProverError> {
    if input.ring_keys.is_empty() {
        return Err(ProverError::EmptyRing);
    }
    if input.ring_keys.len() > MAX_RING_SIZE {
        return Err(ProverError::RingTooLarge(input.ring_keys.len()));
    }
    if input.expires_at_block <= input.anchor_block_id
        || input.expires_at_block - input.anchor_block_id > MAX_VALIDITY_WINDOW_BLOCKS
    {
        return Err(ProverError::InvalidValidityWindow);
    }

    if input.epoch == 0 {
        if input.revocation_depth != 0 {
            return Err(ProverError::InvalidRevocationDepth {
                epoch: input.epoch,
                requested: input.revocation_depth,
            });
        }
    } else {
        let max_depth = usize::try_from(
            input
                .epoch
                .min(u64::try_from(MAX_REVOCATION_CHAIN).unwrap_or(usize::MAX as u64)),
        )
        .unwrap_or(MAX_REVOCATION_CHAIN);
        if input.revocation_depth == 0 || input.revocation_depth > max_depth {
            return Err(ProverError::InvalidRevocationDepth {
                epoch: input.epoch,
                requested: input.revocation_depth,
            });
        }
    }

    let mut seen = HashSet::with_capacity(input.ring_keys.len());
    let mut ring_points = Vec::with_capacity(input.ring_keys.len());
    for raw_key in input.ring_keys {
        if !seen.insert(*raw_key) {
            return Err(ProverError::DuplicateRingKey);
        }
        let pt = decode_non_identity_point(raw_key).map_err(|_| ProverError::InvalidRingKey)?;
        ring_points.push(pt);
    }

    let signer_pk = input.secret_key.public_key_bytes();
    let pi = input
        .ring_keys
        .iter()
        .position(|k| *k == signer_pk)
        .ok_or(ProverError::SignerNotInRing)?;

    let set_root = compute_collection_set_root(
        &input.nft_program_id,
        &input.collection_id,
        input.anchor_block_id,
        input.ring_keys,
    );

    let public_inputs = MembershipPublicInputs {
        protocol_version: PROTOCOL_VERSION,
        nft_program_id: input.nft_program_id,
        collection_id: input.collection_id,
        anchor_block_id: input.anchor_block_id,
        expires_at_block: input.expires_at_block,
        context_id: input.context_id,
        epoch: input.epoch,
        set_root,
    };

    let x = Zeroizing::new(input.secret_key.to_scalar());

    // Step A: Context nullifier + monotonic epoch tags & DLEQ aggregation
    let h_ctx = derive_context_generator(
        &input.nft_program_id,
        &input.collection_id,
        &input.context_id,
    );
    let context_nullifier_pt = *x * h_ctx;
    if context_nullifier_pt.is_identity() {
        return Err(ProverError::DegenerateGroupElement);
    }
    let context_nullifier = context_nullifier_pt.compress().to_bytes();

    let h_cur = derive_epoch_generator(&input.nft_program_id, &input.collection_id, input.epoch);
    let current_epoch_tag_pt = *x * h_cur;
    if current_epoch_tag_pt.is_identity() {
        return Err(ProverError::DegenerateGroupElement);
    }
    let current_epoch_tag = current_epoch_tag_pt.compress().to_bytes();

    let mut base_points = vec![h_ctx, h_cur];
    let mut tag_points = vec![context_nullifier_pt, current_epoch_tag_pt];
    let mut prior_revocation_tags = Vec::with_capacity(input.revocation_depth);
    for idx in 1..=input.revocation_depth {
        let prev_epoch =
            input
                .epoch
                .checked_sub(idx as u64)
                .ok_or(ProverError::InvalidRevocationDepth {
                    epoch: input.epoch,
                    requested: input.revocation_depth,
                })?;
        let h_prev =
            derive_epoch_generator(&input.nft_program_id, &input.collection_id, prev_epoch);
        let tag_pt = *x * h_prev;
        if tag_pt.is_identity() {
            return Err(ProverError::DegenerateGroupElement);
        }
        base_points.push(h_prev);
        tag_points.push(tag_pt);
        prior_revocation_tags.push(tag_pt.compress().to_bytes());
    }

    let mu = compute_aggregation_scalars(
        &public_inputs,
        &context_nullifier,
        &current_epoch_tag,
        &prior_revocation_tags,
    );
    let gamma = compute_dleq_challenge(
        &public_inputs,
        &context_nullifier,
        &current_epoch_tag,
        &prior_revocation_tags,
        &mu,
    );
    let transcript_base = compute_transcript_base(
        &public_inputs,
        &context_nullifier,
        &current_epoch_tag,
        &prior_revocation_tags,
        &gamma,
    );

    let h_agg = RistrettoPoint::vartime_multiscalar_mul(mu.iter(), base_points.iter());
    let i_agg = RistrettoPoint::vartime_multiscalar_mul(mu.iter(), tag_points.iter());
    let b_comb = RISTRETTO_BASEPOINT_POINT + gamma * h_agg;

    // Step B: Groth-Kohlweiss One-Out-of-Many commitments
    let n = ring_points.len();
    let m = ring_bit_length(n);
    let padded_len = 1usize << m;
    let u_gen = derive_gk_blinding_generator();
    let d_pad = derive_gk_padding_point();

    let mut bits = Zeroizing::new(Vec::with_capacity(m));
    let mut r = Zeroizing::new(Vec::with_capacity(m));
    let mut a = Zeroizing::new(Vec::with_capacity(m));
    let mut s = Zeroizing::new(Vec::with_capacity(m));
    let mut t = Zeroizing::new(Vec::with_capacity(m));

    let mut cl_bytes = Vec::with_capacity(m);
    let mut ca_bytes = Vec::with_capacity(m);
    let mut cb_bytes = Vec::with_capacity(m);

    for j in 0..m {
        let bit = ((pi >> j) & 1) as u64;
        let l_j = Scalar::from(bit);
        let r_j = random_scalar(rng);
        let a_j = random_scalar(rng);
        let s_j = random_scalar(rng);
        let t_j = random_scalar(rng);

        let cl_j = (&l_j * RISTRETTO_BASEPOINT_TABLE) + (r_j * u_gen);
        let ca_j = (&a_j * RISTRETTO_BASEPOINT_TABLE) + (s_j * u_gen);
        let la_j = l_j * a_j;
        let cb_j = (&la_j * RISTRETTO_BASEPOINT_TABLE) + (t_j * u_gen);

        cl_bytes.push(cl_j.compress().to_bytes());
        ca_bytes.push(ca_j.compress().to_bytes());
        cb_bytes.push(cb_j.compress().to_bytes());

        bits.push(l_j);
        r.push(r_j);
        a.push(a_j);
        s.push(s_j);
        t.push(t_j);
    }

    // Build degree-m polynomials P_i(X) = prod_{j=0}^{m-1} f_{j, i_j}(X) incrementally
    let mut polys: Vec<Vec<Scalar>> = vec![vec![Scalar::ONE]];
    for j in 0..m {
        let l_j = bits[j];
        let a_j = a[j];
        let mut next_polys = Vec::with_capacity(polys.len() * 2);
        // Low half: bit j == 0 -> (1 - l_j) * X - a_j
        for poly in &polys {
            next_polys.push(poly_mul_linear(poly, Scalar::ONE - l_j, -a_j));
        }
        // High half: bit j == 1 -> l_j * X + a_j
        for poly in &polys {
            next_polys.push(poly_mul_linear(poly, l_j, a_j));
        }
        polys = next_polys;
    }

    let mut rho = Zeroizing::new(Vec::with_capacity(m));
    let mut cd_bytes = Vec::with_capacity(m);
    for k in 0..m {
        let rho_k = random_scalar(rng);
        let mut scalars = Vec::with_capacity(n + usize::from(n < padded_len) + 2);
        let mut points = Vec::with_capacity(n + usize::from(n < padded_len) + 2);

        let mut sum_real = Scalar::ZERO;
        for i in 0..n {
            let coeff = polys[i][k];
            sum_real += coeff;
            scalars.push(coeff);
            points.push(ring_points[i]);
        }
        scalars.push(sum_real * gamma);
        points.push(i_agg);

        if n < padded_len {
            let mut sum_pad = Scalar::ZERO;
            for poly in polys.iter().skip(n) {
                sum_pad += poly[k];
            }
            scalars.push(sum_pad);
            points.push(d_pad);
        }

        scalars.push(rho_k);
        points.push(b_comb);

        let cd_k = RistrettoPoint::vartime_multiscalar_mul(scalars.iter(), points.iter());
        cd_bytes.push(cd_k.compress().to_bytes());
        rho.push(rho_k);
    }

    // Step C: Fiat-Shamir challenge e and responses
    let e = compute_gk_challenge(&transcript_base, &cl_bytes, &ca_bytes, &cb_bytes, &cd_bytes);

    let mut f_bytes = Vec::with_capacity(m);
    let mut za_bytes = Vec::with_capacity(m);
    let mut zb_bytes = Vec::with_capacity(m);
    for j in 0..m {
        let f_j = bits[j] * e + a[j];
        let za_j = r[j] * e + s[j];
        let zb_j = r[j] * (e - f_j) + t[j];
        f_bytes.push(f_j.to_bytes());
        za_bytes.push(za_j.to_bytes());
        zb_bytes.push(zb_j.to_bytes());
    }

    let mut e_pow = Scalar::ONE;
    let mut rho_eval = Scalar::ZERO;
    for k in 0..m {
        rho_eval += rho[k] * e_pow;
        e_pow *= e;
    }
    // Now e_pow == e^m
    let zd = (*x * e_pow) - rho_eval;

    Ok(MembershipProof {
        public_inputs,
        context_nullifier,
        current_epoch_tag,
        prior_revocation_tags,
        cl: cl_bytes,
        ca: ca_bytes,
        cb: cb_bytes,
        cd: cd_bytes,
        f: f_bytes,
        za: za_bytes,
        zb: zb_bytes,
        zd: zd.to_bytes(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use nft_membership_verifier::{VerificationSnapshot, VerifyError, verify_offchain};
    use rand::{SeedableRng, rngs::StdRng};

    fn fixture_ring(
        rng: &mut StdRng,
        size: usize,
        signer_idx: usize,
    ) -> (MemberSecretKey, Vec<[u8; 32]>) {
        let nft_program_id = [0x11_u8; 32];
        let collection_id = [0x22_u8; 32];
        let mut keys = Vec::with_capacity(size);
        let mut signer_key = None;
        for i in 0..size {
            let mut root = [0_u8; 32];
            rng.fill_bytes(&mut root);
            let mut salt = [0_u8; 32];
            salt[..8].copy_from_slice(&(i as u64).to_le_bytes());
            let sk = MemberSecretKey::derive(&root, &nft_program_id, &collection_id, &salt)
                .expect("derive key");
            keys.push(sk.public_key_bytes());
            if i == signer_idx {
                signer_key = Some(sk);
            }
        }
        (signer_key.expect("signer index valid"), keys)
    }

    #[test]
    fn valid_proof_epochs_and_verification() {
        let mut rng = StdRng::seed_from_u64(42);
        let nft_program_id = [0x11_u8; 32];
        let collection_id = [0x22_u8; 32];
        let context_id = [0x33_u8; 32];
        let (sk, ring) = fixture_ring(&mut rng, 16, 7);
        let set_root = compute_collection_set_root(&nft_program_id, &collection_id, 100, &ring);

        for (epoch, rev_depth) in [(0, 0), (1, 1), (3, 3)] {
            let proof = generate_membership_proof(
                &ProveInput {
                    secret_key: &sk,
                    nft_program_id,
                    collection_id,
                    anchor_block_id: 100,
                    expires_at_block: 500,
                    context_id,
                    epoch,
                    revocation_depth: rev_depth,
                    ring_keys: &ring,
                },
                &mut rng,
            )
            .expect("generate proof");

            let snapshot = VerificationSnapshot {
                anchor_block_id: 100,
                current_block: 150,
                ring_keys: &ring,
                expected_set_root: set_root,
                used_context_nullifiers: &[],
                revoked_epoch_tags: &[],
            };

            let verified =
                verify_offchain(&proof, nft_program_id, collection_id, context_id, &snapshot)
                    .expect("verify proof");
            assert_eq!(verified.epoch, epoch);
            assert_eq!(verified.ring_size, 16);
        }
    }

    #[test]
    fn boundary_single_member_non_power_of_two_and_ends_of_ring() {
        let mut rng = StdRng::seed_from_u64(99);
        let nft_program_id = [0x44_u8; 32];
        let collection_id = [0x55_u8; 32];
        let context_id = [0x66_u8; 32];

        for (size, idx) in [(1, 0), (5, 3), (8, 0), (8, 7), (13, 12)] {
            let (sk, ring) = fixture_ring(&mut rng, size, idx);
            let set_root = compute_collection_set_root(&nft_program_id, &collection_id, 10, &ring);
            let proof = generate_membership_proof(
                &ProveInput {
                    secret_key: &sk,
                    nft_program_id,
                    collection_id,
                    anchor_block_id: 10,
                    expires_at_block: 200,
                    context_id,
                    epoch: 0,
                    revocation_depth: 0,
                    ring_keys: &ring,
                },
                &mut rng,
            )
            .expect("generate proof");

            let snapshot = VerificationSnapshot {
                anchor_block_id: 10,
                current_block: 10,
                ring_keys: &ring,
                expected_set_root: set_root,
                used_context_nullifiers: &[],
                revoked_epoch_tags: &[],
            };
            verify_offchain(&proof, nft_program_id, collection_id, context_id, &snapshot)
                .expect("boundary ring position verifies");
        }
    }

    #[test]
    fn negative_error_matrix_is_strict_and_deterministic() {
        let mut rng = StdRng::seed_from_u64(77);
        let nft_program_id = [0x11_u8; 32];
        let collection_id = [0x22_u8; 32];
        let context_a = [0xAA_u8; 32];
        let context_b = [0xBB_u8; 32];
        let (sk, ring) = fixture_ring(&mut rng, 8, 3);
        let set_root = compute_collection_set_root(&nft_program_id, &collection_id, 100, &ring);

        let proof_e0 = generate_membership_proof(
            &ProveInput {
                secret_key: &sk,
                nft_program_id,
                collection_id,
                anchor_block_id: 100,
                expires_at_block: 500,
                context_id: context_a,
                epoch: 0,
                revocation_depth: 0,
                ring_keys: &ring,
            },
            &mut rng,
        )
        .unwrap();

        let proof_e1 = generate_membership_proof(
            &ProveInput {
                secret_key: &sk,
                nft_program_id,
                collection_id,
                anchor_block_id: 100,
                expires_at_block: 500,
                context_id: context_b,
                epoch: 1,
                revocation_depth: 1,
                ring_keys: &ring,
            },
            &mut rng,
        )
        .unwrap();

        // Context A nullifier != Context B nullifier (unlinkable across contexts)
        assert_ne!(proof_e0.context_nullifier, proof_e1.context_nullifier);
        assert_eq!(
            proof_e1.prior_revocation_tags,
            vec![proof_e0.current_epoch_tag]
        );

        let base_snap = VerificationSnapshot {
            anchor_block_id: 100,
            current_block: 150,
            ring_keys: &ring,
            expected_set_root: set_root,
            used_context_nullifiers: &[],
            revoked_epoch_tags: &[],
        };

        // NotAMember (empty ring)
        let empty_snap = VerificationSnapshot {
            ring_keys: &[],
            ..base_snap
        };
        assert_eq!(
            verify_offchain(
                &proof_e0,
                nft_program_id,
                collection_id,
                context_a,
                &empty_snap
            ),
            Err(VerifyError::NotAMember)
        );

        // ContextMismatch
        assert_eq!(
            verify_offchain(
                &proof_e0,
                nft_program_id,
                collection_id,
                context_b,
                &base_snap
            ),
            Err(VerifyError::ContextMismatch)
        );

        // CollectionMismatch
        assert_eq!(
            verify_offchain(&proof_e0, nft_program_id, [0x99; 32], context_a, &base_snap),
            Err(VerifyError::CollectionMismatch)
        );

        // AnchorUnavailable
        let wrong_anchor = VerificationSnapshot {
            anchor_block_id: 101,
            ..base_snap
        };
        assert_eq!(
            verify_offchain(
                &proof_e0,
                nft_program_id,
                collection_id,
                context_a,
                &wrong_anchor
            ),
            Err(VerifyError::AnchorUnavailable)
        );

        // ProofExpired
        let expired_snap = VerificationSnapshot {
            current_block: 500,
            ..base_snap
        };
        assert_eq!(
            verify_offchain(
                &proof_e0,
                nft_program_id,
                collection_id,
                context_a,
                &expired_snap
            ),
            Err(VerifyError::ProofExpired)
        );

        // ProofSuperseded after epoch 1 revocation tags are applied
        let superseded_snap = VerificationSnapshot {
            revoked_epoch_tags: &proof_e1.prior_revocation_tags,
            ..base_snap
        };
        assert_eq!(
            verify_offchain(
                &proof_e0,
                nft_program_id,
                collection_id,
                context_a,
                &superseded_snap
            ),
            Err(VerifyError::ProofSuperseded)
        );

        // ReplayDetected
        let used = [(context_a, proof_e0.context_nullifier)];
        let replay_snap = VerificationSnapshot {
            used_context_nullifiers: &used,
            ..base_snap
        };
        assert_eq!(
            verify_offchain(
                &proof_e0,
                nft_program_id,
                collection_id,
                context_a,
                &replay_snap
            ),
            Err(VerifyError::ReplayDetected)
        );

        // InvalidValidityWindow
        let mut bad_window = proof_e0.clone();
        bad_window.public_inputs.expires_at_block = bad_window.public_inputs.anchor_block_id;
        assert_eq!(
            verify_offchain(
                &bad_window,
                nft_program_id,
                collection_id,
                context_a,
                &base_snap
            ),
            Err(VerifyError::InvalidValidityWindow)
        );

        // MalformedProof (non-canonical scalar)
        let mut bad_scalar = proof_e0.clone();
        bad_scalar.zd = [0xFF_u8; 32];
        assert_eq!(
            verify_offchain(
                &bad_scalar,
                nft_program_id,
                collection_id,
                context_a,
                &base_snap
            ),
            Err(VerifyError::MalformedProof)
        );

        // InvalidProof (flipped bit in zd while keeping canonical scalar)
        let mut forged = proof_e0.clone();
        forged.zd[0] ^= 0x01;
        assert_eq!(
            verify_offchain(
                &forged,
                nft_program_id,
                collection_id,
                context_a,
                &base_snap
            ),
            Err(VerifyError::InvalidProof)
        );
    }

    #[test]
    fn privacy_proof_bytes_do_not_leak_holder_key_or_secret() {
        let mut rng = StdRng::seed_from_u64(123);
        let nft_program_id = [0x11_u8; 32];
        let collection_id = [0x22_u8; 32];
        let (sk, ring) = fixture_ring(&mut rng, 16, 5);
        let signer_pk = sk.public_key_bytes();

        let p1 = generate_membership_proof(
            &ProveInput {
                secret_key: &sk,
                nft_program_id,
                collection_id,
                anchor_block_id: 100,
                expires_at_block: 500,
                context_id: [0x01_u8; 32],
                epoch: 0,
                revocation_depth: 0,
                ring_keys: &ring,
            },
            &mut rng,
        )
        .unwrap();

        let p2 = generate_membership_proof(
            &ProveInput {
                secret_key: &sk,
                nft_program_id,
                collection_id,
                anchor_block_id: 100,
                expires_at_block: 500,
                context_id: [0x02_u8; 32],
                epoch: 5,
                revocation_depth: 1,
                ring_keys: &ring,
            },
            &mut rng,
        )
        .unwrap();

        let p1_bytes = borsh::to_vec(&p1).unwrap();
        assert!(
            !p1_bytes.windows(32).any(|w| w == signer_pk),
            "proof serialized bytes must not contain member public key"
        );
        assert!(
            !p1_bytes.windows(32).any(|w| w == sk.scalar_bytes),
            "proof serialized bytes must not contain secret scalar"
        );
        assert_ne!(p1.context_nullifier, p2.context_nullifier);
        assert_ne!(p1.current_epoch_tag, p2.current_epoch_tag);
        assert_ne!(p1.zd, p2.zd);
    }
}
