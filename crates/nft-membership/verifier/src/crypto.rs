use alloc::vec::Vec;
use curve25519_dalek::{
    ristretto::{CompressedRistretto, RistrettoPoint},
    scalar::Scalar,
    traits::IsIdentity,
};

use crate::types::{MembershipPublicInputs, VerifyError};

const SET_DOMAIN: &[u8] = b"LEZ_NFT_SET_V1";
const GK_U_DOMAIN: &[u8] = b"LEZ_NFT_GK_U_V1";
const GK_PAD_DOMAIN: &[u8] = b"LEZ_NFT_GK_PAD_V1";
const CTX_GEN_DOMAIN: &[u8] = b"LEZ_NFT_CTX_GEN_V1";
const EPOCH_GEN_DOMAIN: &[u8] = b"LEZ_NFT_EPOCH_GEN_V1";
const AGG_SCALAR_DOMAIN: &[u8] = b"LEZ_NFT_AGG_V1";
const DLEQ_CHAL_DOMAIN: &[u8] = b"LEZ_NFT_DLEQ_CHAL_V1";
const TRANSCRIPT_DOMAIN: &[u8] = b"LEZ_NFT_GK_TRANSCRIPT_V1";
const GK_CHAL_DOMAIN: &[u8] = b"LEZ_NFT_GK_CHAL_V1";
const BATCH_CHAL_DOMAIN: &[u8] = b"LEZ_NFT_GK_BATCH_V1";
const CONTEXT_LABEL_DOMAIN: &[u8] = b"LEZ_NFT_CONTEXT_LABEL_V1";

/// Deterministically maps a human-readable UTF-8 gating context label into a 32-byte `context_id`.
#[must_use]
pub fn derive_context_id_from_label(label: &str) -> [u8; 32] {
    sha256_chunks(&[CONTEXT_LABEL_DOMAIN, label.as_bytes()])
}

/// Computes SHA-256 over arbitrary byte chunks, automatically dispatching to the
/// hardware-accelerated RISC0 zkVM SHA-256 precompile inside `target_os = "zkvm"`.
#[must_use]
pub fn sha256_chunks(chunks: &[&[u8]]) -> [u8; 32] {
    #[cfg(target_os = "zkvm")]
    {
        use risc0_zkvm::sha::rust_crypto::{Digest, Sha256};
        let mut hasher = Sha256::new();
        for chunk in chunks {
            hasher.update(chunk);
        }
        hasher.finalize().into()
    }
    #[cfg(not(target_os = "zkvm"))]
    {
        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        for chunk in chunks {
            hasher.update(chunk);
        }
        hasher.finalize().into()
    }
}

/// Expands SHA-256 over `chunks` into 64 uniform bytes (`SHA256(chunks||0) || SHA256(chunks||1)`)
/// so both Ristretto Elligator hash-to-group and wide scalar reduction benefit from
/// the RISC0 SHA-256 precompile without pulling software SHA-512 into the guest.
#[must_use]
pub fn sha256_expand64(chunks: &[&[u8]]) -> [u8; 64] {
    #[cfg(target_os = "zkvm")]
    use risc0_zkvm::sha::rust_crypto::{Digest, Sha256};
    #[cfg(not(target_os = "zkvm"))]
    use sha2::{Digest, Sha256};

    let mut h0 = Sha256::new();
    let mut h1 = Sha256::new();
    for chunk in chunks {
        h0.update(chunk);
        h1.update(chunk);
    }
    h0.update([0x00_u8]);
    h1.update([0x01_u8]);

    let mut out = [0_u8; 64];
    out[..32].copy_from_slice(&h0.finalize());
    out[32..].copy_from_slice(&h1.finalize());
    out
}

fn hash_to_point(chunks: &[&[u8]]) -> RistrettoPoint {
    let uniform = sha256_expand64(chunks);
    RistrettoPoint::from_uniform_bytes(&uniform)
}

fn hash_to_nonzero_scalar(chunks: &[&[u8]]) -> Scalar {
    let uniform = sha256_expand64(chunks);
    let s = Scalar::from_bytes_mod_order_wide(&uniform);
    if s == Scalar::ZERO { Scalar::ONE } else { s }
}

/// Feeds fixed-width fields of `MembershipPublicInputs` into a 153-byte stack buffer
/// so transcript hashes can call `sha256_chunks` with zero heap allocation.
fn encode_public_inputs(pi: &MembershipPublicInputs) -> [u8; 153] {
    let mut buf = [0_u8; 153];
    buf[0] = pi.protocol_version;
    buf[1..33].copy_from_slice(&pi.nft_program_id);
    buf[33..65].copy_from_slice(&pi.collection_id);
    buf[65..73].copy_from_slice(&pi.anchor_block_id.to_le_bytes());
    buf[73..81].copy_from_slice(&pi.expires_at_block.to_le_bytes());
    buf[81..113].copy_from_slice(&pi.context_id);
    buf[113..121].copy_from_slice(&pi.epoch.to_le_bytes());
    buf[121..153].copy_from_slice(&pi.set_root);
    buf
}

/// Bit-decomposition width `m = max(1, ceil(log2(ring_len)))` for `ring_len >= 1`.
#[must_use]
pub const fn ring_bit_length(ring_len: usize) -> usize {
    if ring_len <= 1 {
        1
    } else {
        ring_len.next_power_of_two().trailing_zeros() as usize
    }
}

/// Computes the canonical SHA-256 root committing to an anchored ordered ring of
/// member Ristretto keys for `(nft_program_id, collection_id, anchor_block_id)`.
#[must_use]
pub fn compute_collection_set_root(
    nft_program_id: &[u8; 32],
    collection_id: &[u8; 32],
    anchor_block_id: u64,
    ring_keys: &[[u8; 32]],
) -> [u8; 32] {
    let anchor_le = anchor_block_id.to_le_bytes();
    let len_le = (ring_keys.len() as u64).to_le_bytes();
    let mut chunks: Vec<&[u8]> = Vec::with_capacity(5usize.saturating_add(ring_keys.len()));
    chunks.push(SET_DOMAIN);
    chunks.push(nft_program_id);
    chunks.push(collection_id);
    chunks.push(&anchor_le);
    chunks.push(&len_le);
    for key in ring_keys {
        chunks.push(key);
    }
    sha256_chunks(&chunks)
}

/// Decodes a canonical compressed Ristretto point (accepting any valid point encoding).
pub fn decode_point(bytes: &[u8; 32]) -> Result<RistrettoPoint, VerifyError> {
    CompressedRistretto(*bytes)
        .decompress()
        .ok_or(VerifyError::MalformedProof)
}

/// Decodes a 32-byte compressed Ristretto point and rejects invalid encodings
/// as well as the group identity element.
pub fn decode_non_identity_point(bytes: &[u8; 32]) -> Result<RistrettoPoint, VerifyError> {
    let point = decode_point(bytes)?;
    if point.is_identity() {
        return Err(VerifyError::MalformedProof);
    }
    Ok(point)
}

/// Decodes a canonical scalar in `[0, ell)`, rejecting non-canonical encodings `>= ell`.
pub fn decode_canonical_scalar(bytes: &[u8; 32]) -> Result<Scalar, VerifyError> {
    Option::from(Scalar::from_canonical_bytes(*bytes)).ok_or(VerifyError::MalformedProof)
}

/// Nothing-up-my-sleeve Pedersen blinding generator `U` for Groth-Kohlweiss bit commitments.
#[must_use]
pub fn derive_gk_blinding_generator() -> RistrettoPoint {
    hash_to_point(&[GK_U_DOMAIN])
}

/// Nothing-up-my-sleeve padding member point `D_pad` for padded ring indices `N <= i < 2^m`.
#[must_use]
pub fn derive_gk_padding_point() -> RistrettoPoint {
    hash_to_point(&[GK_PAD_DOMAIN])
}

/// Derives the domain-separated context generator `H_ctx` used for `context_nullifier`.
#[must_use]
pub fn derive_context_generator(
    nft_program_id: &[u8; 32],
    collection_id: &[u8; 32],
    context_id: &[u8; 32],
) -> RistrettoPoint {
    hash_to_point(&[CTX_GEN_DOMAIN, nft_program_id, collection_id, context_id])
}

/// Derives the domain-separated epoch generator `H_ep(epoch)` used for
/// `current_epoch_tag` and `prior_revocation_tags`.
#[must_use]
pub fn derive_epoch_generator(
    nft_program_id: &[u8; 32],
    collection_id: &[u8; 32],
    epoch: u64,
) -> RistrettoPoint {
    let epoch_le = epoch.to_le_bytes();
    hash_to_point(&[EPOCH_GEN_DOMAIN, nft_program_id, collection_id, &epoch_le])
}

/// Derives multi-tag aggregation scalars `[mu_ctx, mu_cur, mu_prev_1, ...]` bound
/// to the statement and all compressed tags.
#[must_use]
pub fn compute_aggregation_scalars(
    public_inputs: &MembershipPublicInputs,
    context_nullifier: &[u8; 32],
    current_epoch_tag: &[u8; 32],
    prior_revocation_tags: &[[u8; 32]],
) -> Vec<Scalar> {
    let pi_bytes = encode_public_inputs(public_inputs);
    let prior_len_le = (prior_revocation_tags.len() as u64).to_le_bytes();
    let count = 2usize.saturating_add(prior_revocation_tags.len());
    let mut out = Vec::with_capacity(count);

    let mut base_chunks: Vec<&[u8]> =
        Vec::with_capacity(5usize.saturating_add(prior_revocation_tags.len()));
    base_chunks.push(AGG_SCALAR_DOMAIN);
    base_chunks.push(&pi_bytes);
    base_chunks.push(context_nullifier);
    base_chunks.push(current_epoch_tag);
    base_chunks.push(&prior_len_le);
    for tag in prior_revocation_tags {
        base_chunks.push(tag);
    }

    for idx in 0..count {
        let idx_le = (idx as u32).to_le_bytes();
        let mut iter_chunks: Vec<&[u8]> = Vec::with_capacity(base_chunks.len() + 1);
        iter_chunks.extend_from_slice(&base_chunks);
        iter_chunks.push(&idx_le);
        out.push(hash_to_nonzero_scalar(&iter_chunks));
    }

    out
}

/// Derives the DLEQ combination scalar `gamma` coupling `(G, P_i)` with `(H_agg, I_agg)`.
#[must_use]
pub fn compute_dleq_challenge(
    public_inputs: &MembershipPublicInputs,
    context_nullifier: &[u8; 32],
    current_epoch_tag: &[u8; 32],
    prior_revocation_tags: &[[u8; 32]],
    mu: &[Scalar],
) -> Scalar {
    let pi_bytes = encode_public_inputs(public_inputs);
    let prior_len_le = (prior_revocation_tags.len() as u64).to_le_bytes();
    let mu_bytes: Vec<[u8; 32]> = mu.iter().map(Scalar::to_bytes).collect();

    let mut chunks: Vec<&[u8]> = Vec::with_capacity(
        5usize
            .saturating_add(prior_revocation_tags.len())
            .saturating_add(mu_bytes.len()),
    );
    chunks.push(DLEQ_CHAL_DOMAIN);
    chunks.push(&pi_bytes);
    chunks.push(context_nullifier);
    chunks.push(current_epoch_tag);
    chunks.push(&prior_len_le);
    for tag in prior_revocation_tags {
        chunks.push(tag);
    }
    for m in &mu_bytes {
        chunks.push(m);
    }
    hash_to_nonzero_scalar(&chunks)
}

/// Computes the 32-byte Fiat-Shamir base digest committing to the statement, tags, `mu`, and `gamma`.
#[must_use]
pub fn compute_transcript_base(
    public_inputs: &MembershipPublicInputs,
    context_nullifier: &[u8; 32],
    current_epoch_tag: &[u8; 32],
    prior_revocation_tags: &[[u8; 32]],
    gamma: &Scalar,
) -> [u8; 32] {
    let pi_bytes = encode_public_inputs(public_inputs);
    let prior_len_le = (prior_revocation_tags.len() as u64).to_le_bytes();
    let gamma_bytes = gamma.to_bytes();
    let mut chunks: Vec<&[u8]> =
        Vec::with_capacity(6usize.saturating_add(prior_revocation_tags.len()));
    chunks.push(TRANSCRIPT_DOMAIN);
    chunks.push(&pi_bytes);
    chunks.push(context_nullifier);
    chunks.push(current_epoch_tag);
    chunks.push(&prior_len_le);
    for tag in prior_revocation_tags {
        chunks.push(tag);
    }
    chunks.push(&gamma_bytes);
    sha256_chunks(&chunks)
}

/// Computes the Groth-Kohlweiss evaluation challenge `e` over `(cl, ca, cb, cd)`.
#[must_use]
pub fn compute_gk_challenge(
    transcript_base: &[u8; 32],
    cl: &[[u8; 32]],
    ca: &[[u8; 32]],
    cb: &[[u8; 32]],
    cd: &[[u8; 32]],
) -> Scalar {
    let m_le = (cl.len() as u64).to_le_bytes();
    let mut chunks: Vec<&[u8]> = Vec::with_capacity(
        3usize
            .saturating_add(cl.len())
            .saturating_add(ca.len())
            .saturating_add(cb.len())
            .saturating_add(cd.len()),
    );
    chunks.push(GK_CHAL_DOMAIN);
    chunks.push(transcript_base);
    chunks.push(&m_le);
    for c in cl {
        chunks.push(c);
    }
    for c in ca {
        chunks.push(c);
    }
    for c in cb {
        chunks.push(c);
    }
    for c in cd {
        chunks.push(c);
    }
    hash_to_nonzero_scalar(&chunks)
}

/// Computes the deterministic random linear combination challenge `w` used to fold
/// all `(2m + 1)` verification equations into ONE batched multiscalar multiplication.
#[must_use]
pub fn compute_batch_challenge(
    transcript_base: &[u8; 32],
    e: &Scalar,
    f: &[[u8; 32]],
    za: &[[u8; 32]],
    zb: &[[u8; 32]],
    zd: &[u8; 32],
) -> Scalar {
    let e_bytes = e.to_bytes();
    let mut chunks: Vec<&[u8]> = Vec::with_capacity(
        4usize
            .saturating_add(f.len())
            .saturating_add(za.len())
            .saturating_add(zb.len()),
    );
    chunks.push(BATCH_CHAL_DOMAIN);
    chunks.push(transcript_base);
    chunks.push(&e_bytes);
    for v in f {
        chunks.push(v);
    }
    for v in za {
        chunks.push(v);
    }
    for v in zb {
        chunks.push(v);
    }
    chunks.push(zd);
    hash_to_nonzero_scalar(&chunks)
}
