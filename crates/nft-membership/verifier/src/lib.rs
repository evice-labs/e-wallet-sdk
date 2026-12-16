#![no_std]
//! Pure `#![no_std]` deterministic verifier for **Wallez-NFT-Membership-v1**, a
//! zero-trusted-setup Groth-Kohlweiss One-Out-of-Many + Multi-Tag DLEQ membership
//! proof (`GK-MultiTag`) over Ristretto255.
//!
//! Identical verification logic compiles into both:
//! - On-chain LEZ RISC0 zkVM guest programs (`programs/nft-gate-verifier`, using
//!   RISC0 SHA-256 and `sys_bigint2` curve precompiles)
//! - Off-chain application verification libraries (native host targets via
//!   [`verify_offchain`] and [`verify_offchain_borsh`])
//!
//! ## Off-Chain Verifier Inputs & Chain Snapshot Requirements
//!
//! Application verifiers supply:
//! - `proof` (or raw `proof_borsh` bytes): decoded [`MembershipProof`].
//! - `expected_nft_program_id`, `expected_collection_id`: pinned LEZ NFT program &
//!   collection definition IDs.
//! - `expected_context_id`: domain-specific 32-byte gating context (or derived via
//!   [`derive_context_id_from_label`]) to enforce replay resistance across contexts.
//! - `snapshot` ([`VerificationSnapshot`]): anchored gate/collection state read from
//!   chain or verifier store: `anchor_block_id`, `current_block`, `ring_keys`,
//!   `expected_set_root`, `used_context_nullifiers`, and `revoked_epoch_tags`.

extern crate alloc;

pub mod crypto;
pub mod types;
pub mod verify;

pub use crypto::{
    compute_aggregation_scalars, compute_batch_challenge, compute_collection_set_root,
    compute_dleq_challenge, compute_gk_challenge, compute_transcript_base, decode_canonical_scalar,
    decode_non_identity_point, decode_point, derive_context_generator,
    derive_context_id_from_label, derive_epoch_generator, derive_gk_blinding_generator,
    derive_gk_padding_point, ring_bit_length, sha256_chunks, sha256_expand64,
};
pub use types::{
    MAX_REVOCATION_CHAIN, MAX_RING_SIZE, MAX_VALIDITY_WINDOW_BLOCKS, MembershipProof,
    MembershipPublicInputs, PROTOCOL_VERSION, VerificationRequest, VerificationSnapshot,
    VerifiedMembership, VerifyError,
};
pub use verify::{verify_membership_proof, verify_offchain, verify_offchain_borsh};
