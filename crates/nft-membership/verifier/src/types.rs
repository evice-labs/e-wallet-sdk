use alloc::vec::Vec;
use borsh::{BorshDeserialize, BorshSerialize};
use core::fmt;
use serde::{Deserialize, Serialize};

/// Protocol version identifier embedded in every proof's public inputs.
pub const PROTOCOL_VERSION: u8 = 1;

/// Maximum validity span (in LEZ blocks) allowed from `anchor_block_id`.
pub const MAX_VALIDITY_WINDOW_BLOCKS: u64 = 7_200;

/// Maximum anonymity-set ring size accepted in a single proof.
/// Tuned via RISC0 zkVM cycle benchmarks (`N = 16` -> `7,243,349` cycles,
/// `72.43%` of LEZ Testnet 0.4 `MAX_GAS_EXEC = 10,000,000`).
pub const MAX_RING_SIZE: usize = 16;

/// Maximum number of contiguous prior-epoch revocation tags bundled in one proof.
pub const MAX_REVOCATION_CHAIN: usize = 8;

/// Public parameters committed into the membership proof transcript.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, BorshSerialize, BorshDeserialize)]
pub struct MembershipPublicInputs {
    pub protocol_version: u8,
    pub nft_program_id: [u8; 32],
    pub collection_id: [u8; 32],
    pub anchor_block_id: u64,
    pub expires_at_block: u64,
    pub context_id: [u8; 32],
    pub epoch: u64,
    pub set_root: [u8; 32],
}

/// Complete privacy-preserving collection membership proof (`GK-MultiTag` over Ristretto255).
/// Proof size scales logarithmically `O(log2 N)` with the anonymity ring size `N`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, BorshSerialize, BorshDeserialize)]
pub struct MembershipProof {
    pub public_inputs: MembershipPublicInputs,
    /// Compressed Ristretto point `x * H_ctx`: deterministic per `(member_sk, context_id)`.
    pub context_nullifier: [u8; 32],
    /// Compressed Ristretto point `x * H_ep(epoch)`: revocable epoch handle for `epoch`.
    pub current_epoch_tag: [u8; 32],
    /// Compressed Ristretto points `x * H_ep(epoch - 1), ..., x * H_ep(epoch - d)`.
    /// Empty iff `epoch == 0`.
    pub prior_revocation_tags: Vec<[u8; 32]>,
    /// Bit commitments `C_{l,0..m}` (length `m = max(1, ceil(log2(N)))`).
    pub cl: Vec<[u8; 32]>,
    /// Bit blinding commitments `C_{a,0..m}` (length `m`).
    pub ca: Vec<[u8; 32]>,
    /// Quadratic bit consistency commitments `C_{b,0..m}` (length `m`).
    pub cb: Vec<[u8; 32]>,
    /// Lower-degree ring-polynomial + DLEQ commitments `C_{d,0..m}` (length `m`).
    pub cd: Vec<[u8; 32]>,
    /// Bit responses `f_{0..m}` (length `m`).
    pub f: Vec<[u8; 32]>,
    /// Bit blinding responses `z_{a,0..m}` (length `m`).
    pub za: Vec<[u8; 32]>,
    /// Quadratic blinding responses `z_{b,0..m}` (length `m`).
    pub zb: Vec<[u8; 32]>,
    /// Aggregated key + polynomial evaluation opening scalar `z_d`.
    pub zd: [u8; 32],
}

/// Caller/dApp-supplied expectations bound to a gating request.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, BorshSerialize, BorshDeserialize,
)]
pub struct VerificationRequest {
    pub expected_nft_program_id: [u8; 32],
    pub expected_collection_id: [u8; 32],
    pub expected_context_id: [u8; 32],
}

/// Chain and gate state snapshot against which a proof is verified.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerificationSnapshot<'a> {
    pub anchor_block_id: u64,
    pub current_block: u64,
    pub ring_keys: &'a [[u8; 32]],
    pub expected_set_root: [u8; 32],
    pub used_context_nullifiers: &'a [([u8; 32], [u8; 32])],
    pub revoked_epoch_tags: &'a [[u8; 32]],
}

/// Verified membership output returned on success without leaking holder or token identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, BorshSerialize, BorshDeserialize)]
pub struct VerifiedMembership {
    pub nft_program_id: [u8; 32],
    pub collection_id: [u8; 32],
    pub anchor_block_id: u64,
    pub expires_at_block: u64,
    pub context_id: [u8; 32],
    pub context_nullifier: [u8; 32],
    pub epoch: u64,
    pub current_epoch_tag: [u8; 32],
    pub prior_revocation_tags: Vec<[u8; 32]>,
    pub ring_size: usize,
}

/// Deterministic verification failure codes shared between on-chain and off-chain verifiers.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, BorshSerialize, BorshDeserialize,
)]
pub enum VerifyError {
    NotAMember,
    MalformedProof,
    InvalidValidityWindow,
    CollectionMismatch,
    ContextMismatch,
    AnchorUnavailable,
    ProofExpired,
    ProofSuperseded,
    ReplayDetected,
    InvalidProof,
}

impl VerifyError {
    /// Stable machine-readable error code emitted identically on-chain and off-chain.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::NotAMember => "NOT_A_MEMBER",
            Self::MalformedProof => "MALFORMED_PROOF",
            Self::InvalidValidityWindow => "INVALID_VALIDITY_WINDOW",
            Self::CollectionMismatch => "COLLECTION_MISMATCH",
            Self::ContextMismatch => "CONTEXT_MISMATCH",
            Self::AnchorUnavailable => "ANCHOR_UNAVAILABLE",
            Self::ProofExpired => "PROOF_EXPIRED",
            Self::ProofSuperseded => "PROOF_SUPERSEDED",
            Self::ReplayDetected => "REPLAY_DETECTED",
            Self::InvalidProof => "INVALID_PROOF",
        }
    }
}

impl fmt::Display for VerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}
