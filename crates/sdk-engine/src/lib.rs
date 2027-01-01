//! # Evice Wallet SDK Engine.
//!
//! The core logic layer of the Evice Wallet SDK for the Logos Execution Zone (LEZ). This crate is **pure Rust, no Qt**
//! and exposes everything needed by the C-ABI FFI (`sdk-ffi`), the CLI, and Basecamp modules.

pub mod api;
pub mod approval;
pub mod client;
pub mod decode;
pub mod effects;
pub mod error;
pub mod identity;
pub mod media;
pub mod nft;
pub mod pow;
pub mod queue;
pub mod request;
pub mod resolve;
pub mod session;
pub mod store;
pub mod vault;
pub mod verifier;

// Re-export core types that consumers use constantly.
pub use api::{DAppApi, OwnerApi, SdkEngine};
pub use approval::{ApprovalDecision, ApprovalHandler};
pub use client::prover_daemon::{
    IpcRequest, IpcResponse, ProverDaemonClient, ProverJobStatus, ProverWorkerDaemon,
    ProvingJobPayload,
};
pub use error::SdkError;
pub use identity::{
    AttestationPayload, IdentityCommitment, IdentitySecret, RegistrationPayload, ScopedNullifier,
};
pub use media::{
    CENTRALIZED_MEDIA_DISCLOSURE, DEFAULT_LOGOS_STORAGE_API_URL, DecodedImagePreview,
    LOGOS_STORAGE_DEFAULT_CHUNK_SIZE, LogosStorageUploadResult, MAX_MEDIA_ASSET_BYTES,
    MAX_METADATA_JSON_BYTES, MAX_PREVIEW_EDGE_PX, MediaIngestResult, MediaKind, MediaPrivacyPolicy,
    NftAttribute, ParsedNftMetadataJson, ResolvedNftMetadataView,
};
pub use nft::{
    ClaimMintedNftResult, DEFAULT_NFT_PROGRAM_ID, DEFAULT_PROOF_VALIDITY_BLOCKS,
    GeneratedMembershipProof, MAX_MEMBERSHIP_RING_SIZE, MAX_PROOF_VALIDITY_BLOCKS,
    MembershipProofRequest, MembershipPublicKeyView, MembershipVerificationOutcome,
    MintCollectionView, MintedCopyInfoView, NftCollectionView, NftGateStateView, NftHoldingKind,
    NftItemView, NftMetadataStandard, NftMetadataStatus, NftMetadataView, PendingNftCreditView,
    SubmitNftGateProofRequest, VerifyMembershipProofRequest, default_mint_network,
    default_nft_program_id, encode_verify_and_gate_calldata, gate_state_to_view,
    parse_submission_id_bytes, verify_nft_proof_offchain,
};
pub use pow::{BridgeDepositStatusView, ChannelDepositResult, PowBridgeManager, PowStatusView};
pub use request::{
    NftTransferScope, PendingRequest, PubTxIdentity, PubTxMention, RequestId, RequestStatus,
};
pub use session::{GrantKind, SessionGrant, SessionId};

/// SDK version string, returned by `sdk_info()`.
pub const SDK_VERSION: &str = env!("CARGO_PKG_VERSION");

/// API version for capability negotiation.
/// Frozen at initial release; additive-only afterwards.
pub const API_VERSION: u32 = 1;
