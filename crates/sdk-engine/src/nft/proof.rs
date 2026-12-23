//! Privacy-preserving NFT collection membership proof generation and off-chain verification
//! built on `nft-membership-prover` and `nft-membership-verifier` (`Wallez-NFT-Membership-v1`).

use borsh::BorshDeserialize as _;
use lee::{AccountId, Actor};
use nft_gate_verifier::GateState;
use nft_membership_prover::{MemberSecretKey, ProveInput, ProverError, generate_membership_proof};
use nft_membership_verifier::{
    MAX_REVOCATION_CHAIN, MAX_RING_SIZE, MAX_VALIDITY_WINDOW_BLOCKS, MembershipProof,
    PROTOCOL_VERSION, VerificationRequest, VerificationSnapshot, VerifiedMembership, VerifyError,
    compute_collection_set_root, decode_non_identity_point, derive_context_id_from_label,
    verify_membership_proof,
};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::time::Instant;
use zeroize::Zeroizing;

use crate::error::{SdkError, SdkResult};
use crate::nft::NftItemView;
use crate::store::PersistentStore;

/// Default proof lifetime in LEZ blocks (`~1,200` blocks) when callers omit `validity_blocks`.
pub const DEFAULT_PROOF_VALIDITY_BLOCKS: u64 = 1_200;

/// Maximum `[anchor_block_id, expires_at_block)` span enforced by `nft-membership-verifier`.
pub const MAX_PROOF_VALIDITY_BLOCKS: u64 = MAX_VALIDITY_WINDOW_BLOCKS;

/// Maximum anonymity-set ring size supported by `nft-gate-verifier` (`MAX_RING_SIZE = 16`).
pub const MAX_MEMBERSHIP_RING_SIZE: usize = MAX_RING_SIZE;

/// Parameters for generating a zero-knowledge collection membership proof.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MembershipProofRequest {
    pub collection_id: AccountId,
    /// Human-readable gating context label or 32-byte hex `context_id` (optional `0x` prefix).
    pub context: String,
    #[serde(default)]
    pub nft_program_id: Option<AccountId>,
    #[serde(default)]
    pub validity_blocks: Option<u64>,
    #[serde(default)]
    pub gate_account_id: Option<AccountId>,
    #[serde(default)]
    pub gate_program_id: Option<AccountId>,
    /// Optional hex-encoded compressed Ristretto member keys (`[u8; 32]`).
    /// When omitted (and `gate_account_id` is omitted), uses `[signer_member_key]`.
    #[serde(default)]
    pub ring_keys_hex: Vec<String>,
    /// Explicit anchor block height override (for deterministic offline tests/simulations).
    #[serde(default)]
    pub anchor_block_id: Option<u64>,
}

/// Public blinded membership key view (`P = x * G`) without exposing owner or holding IDs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MembershipPublicKeyView {
    pub nft_program_id: AccountId,
    pub collection_id: AccountId,
    pub member_public_key_hex: String,
    pub current_epoch: u64,
}

/// Privacy-preserving collection membership proof bundle safe to share with verifiers and dApps.
///
/// Never includes wallet account IDs, holding account addresses, token IDs, private receive keys,
/// root secrets, or ring index witnesses.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GeneratedMembershipProof {
    pub protocol: String,
    pub scheme: String,
    pub nft_program_id: AccountId,
    pub collection_id: AccountId,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub context_label: Option<String>,
    pub context_id_hex: String,
    pub anchor_block_id: u64,
    pub expires_at_block: u64,
    pub epoch: u64,
    pub set_root_hex: String,
    pub context_nullifier_hex: String,
    pub current_epoch_tag_hex: String,
    pub prior_revocation_tags_hex: Vec<String>,
    pub ring_size: usize,
    pub ring_keys_hex: Vec<String>,
    pub proof_size_bytes: usize,
    pub proving_time_ms: f64,
    pub proof_borsh_hex: String,
    pub proof: MembershipProof,
}

/// Inputs for deterministic off-chain or gate-snapshot membership proof verification.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifyMembershipProofRequest {
    /// Serialized `GeneratedMembershipProof` JSON, raw `MembershipProof` JSON, or hex Borsh bytes.
    pub proof_payload: String,
    pub expected_collection_id: AccountId,
    pub expected_context: String,
    #[serde(default)]
    pub expected_nft_program_id: Option<AccountId>,
    #[serde(default)]
    pub gate_account_id: Option<AccountId>,
    #[serde(default)]
    pub gate_program_id: Option<AccountId>,
    #[serde(default)]
    pub anchor_block_id: Option<u64>,
    #[serde(default)]
    pub current_block: Option<u64>,
    #[serde(default)]
    pub ring_keys_hex: Option<Vec<String>>,
    #[serde(default)]
    pub expected_set_root_hex: Option<String>,
    /// Previously consumed `(context_id_hex, context_nullifier_hex)` pairs for replay rejection.
    #[serde(default)]
    pub used_context_nullifiers_hex: Vec<(String, String)>,
    /// Explicit revoked epoch tags (`32-byte hex`) for supersession rejection.
    #[serde(default)]
    pub revoked_epoch_tags_hex: Vec<String>,
    /// When `true`, merges epoch revocation tags recorded in `SdkPersistentState`.
    #[serde(default)]
    pub include_local_revocations: bool,
}

/// Deterministic verification verdict matching on-chain `nft-gate-verifier` error semantics 1:1.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MembershipVerificationOutcome {
    pub valid: bool,
    pub code: String,
    pub message: String,
    pub nft_program_id: AccountId,
    pub collection_id: AccountId,
    pub context_id_hex: String,
    pub anchor_block_id: Option<u64>,
    pub expires_at_block: Option<u64>,
    pub current_block: Option<u64>,
    pub epoch: Option<u64>,
    pub ring_size: Option<usize>,
    pub context_nullifier_hex: Option<String>,
    pub current_epoch_tag_hex: Option<String>,
    pub discloses: String,
    pub hides: String,
}

/// Public summary of an on-chain `nft-gate-verifier` actor account state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NftGateStateView {
    pub gate_program_id: AccountId,
    pub gate_account_id: AccountId,
    pub initialized: bool,
    pub nft_program_id: AccountId,
    pub collection_id: AccountId,
    pub anchor_block_id: u64,
    pub ring_size: usize,
    pub member_keys_hex: Vec<String>,
    pub set_root_hex: String,
    pub verified_action_count: u64,
    pub used_nullifier_count: usize,
    pub revoked_epoch_tag_count: usize,
}

/// Parameters for submitting a private membership proof to an on-chain gate program.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubmitNftGateProofRequest {
    pub gate_account_id: AccountId,
    #[serde(default)]
    pub gate_program_id: Option<AccountId>,
    pub expected_context: String,
    pub submission_id: String,
    pub proof_payload: String,
}

/// Parses a submission/attribution ID into 32 bytes (64-char hex or SHA-256 of UTF-8 label).
pub fn parse_submission_id_bytes(raw: &str) -> SdkResult<[u8; 32]> {
    use sha2::{Digest, Sha256};

    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(SdkError::InvalidArgument(
            "submission_id cannot be empty".into(),
        ));
    }
    let clean_hex = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    if clean_hex.len() == 64 && clean_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return decode_hex_32(clean_hex, "submission_id");
    }
    let mut hasher = Sha256::new();
    hasher.update(trimmed.as_bytes());
    Ok(hasher.finalize().into())
}

/// Serializes `nft_gate_verifier::GateMessage::VerifyAndGate` calldata via Borsh.
pub fn encode_verify_and_gate_calldata(
    expected_context_id: [u8; 32],
    current_block_hint: u64,
    submission_id: [u8; 32],
    proof: MembershipProof,
) -> SdkResult<Vec<u8>> {
    let msg = nft_gate_verifier::GateMessage::VerifyAndGate {
        expected_context_id,
        current_block_hint,
        submission_id,
        proof: Box::new(proof),
    };
    borsh::to_vec(&msg).map_err(|e| SdkError::Serialization(e.to_string()))
}

/// Projects an on-chain [`GateState`] into a JSON-friendly [`NftGateStateView`].
#[must_use]
pub fn gate_state_to_view(
    gate_program_id: AccountId,
    gate_account_id: AccountId,
    state: &GateState,
) -> NftGateStateView {
    NftGateStateView {
        gate_program_id,
        gate_account_id,
        initialized: state.initialized,
        nft_program_id: AccountId::new(state.nft_program_id),
        collection_id: AccountId::new(state.collection_id),
        anchor_block_id: state.anchor_block_id,
        ring_size: state.member_keys.len(),
        member_keys_hex: state.member_keys.iter().map(hex::encode).collect(),
        set_root_hex: hex::encode(state.set_root),
        verified_action_count: state.verified_action_count,
        used_nullifier_count: state.used_context_nullifiers.len(),
        revoked_epoch_tag_count: state.revoked_epoch_tags.len(),
    }
}

/// Parsed metadata extracted when `proof_payload` is a [`GeneratedMembershipProof`] JSON bundle.
#[derive(Debug, Clone, Default)]
pub struct ParsedBundleMeta {
    pub ring_keys: Option<Vec<[u8; 32]>>,
    pub anchor_block_id: Option<u64>,
    pub expected_set_root: Option<[u8; 32]>,
}

/// Parses either a 32-byte hex string (with optional `0x`) or hashes a UTF-8 label via
/// [`derive_context_id_from_label`].
pub fn parse_context_id(raw: &str) -> SdkResult<([u8; 32], Option<String>)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(SdkError::InvalidArgument(
            "Gating context cannot be empty".into(),
        ));
    }
    let hex_candidate = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"));
    let is_raw_hex_64 = trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit());
    if let Some(h) = hex_candidate {
        let bytes = decode_hex_32(h, "context_id")?;
        return Ok((bytes, None));
    }
    if is_raw_hex_64 {
        let bytes = decode_hex_32(trimmed, "context_id")?;
        return Ok((bytes, None));
    }
    Ok((derive_context_id_from_label(trimmed), Some(trimmed.into())))
}

/// Decodes a 32-byte hex string (accepting an optional `0x`/`0X` prefix).
pub fn decode_hex_32(raw: &str, field_name: &str) -> SdkResult<[u8; 32]> {
    let clean = raw
        .trim()
        .strip_prefix("0x")
        .or_else(|| raw.trim().strip_prefix("0X"))
        .unwrap_or_else(|| raw.trim());
    let decoded = hex::decode(clean).map_err(|e| {
        SdkError::InvalidArgument(format!("Invalid {} hex '{}': {}", field_name, raw, e))
    })?;
    decoded.try_into().map_err(|v: Vec<u8>| {
        SdkError::InvalidArgument(format!(
            "Invalid {} length: expected 32 bytes (64 hex chars), got {}",
            field_name,
            v.len()
        ))
    })
}

/// Canonical persistent storage key tracking the monotonic proof epoch per holding.
#[must_use]
pub fn proof_epoch_storage_key(
    nft_program_id: AccountId,
    collection_id: AccountId,
    holding_account_id: AccountId,
) -> String {
    format!(
        "{}:{}:{}",
        nft_program_id, collection_id, holding_account_id
    )
}

/// Derives a holding-scoped Ristretto [`MemberSecretKey`] without exposing any LEZ key material.
pub fn derive_holding_member_secret(
    root_secret: &[u8; 32],
    nft_program_id: AccountId,
    collection_id: AccountId,
    holding_account_id: AccountId,
) -> SdkResult<MemberSecretKey> {
    MemberSecretKey::derive(
        root_secret,
        nft_program_id.value(),
        collection_id.value(),
        holding_account_id.value(),
    )
    .map_err(|e| SdkError::ProofError {
        code: "KEY_DERIVATION_FAILED".into(),
        message: e.to_string(),
    })
}

/// Returns all owned holdings in `collection_id` (optionally filtered by `nft_program_id`),
/// sorted deterministically, or `NOT_A_MEMBER` if empty.
pub fn select_owned_collection_holdings(
    holdings: &[NftItemView],
    collection_id: AccountId,
    nft_program_id: Option<AccountId>,
) -> SdkResult<Vec<&NftItemView>> {
    let mut matches: Vec<&NftItemView> = holdings
        .iter()
        .filter(|item| {
            item.is_owned
                && item.definition_id == collection_id
                && nft_program_id.is_none_or(|p| item.nft_program_id == p)
        })
        .collect();

    if matches.is_empty() {
        return Err(SdkError::ProofError {
            code: VerifyError::NotAMember.code().into(),
            message: format!("Wallet holds no owned NFT in collection {}", collection_id),
        });
    }

    matches.sort_by(|a, b| {
        a.nft_program_id
            .to_string()
            .cmp(&b.nft_program_id.to_string())
            .then_with(|| {
                a.holding_account_id
                    .to_string()
                    .cmp(&b.holding_account_id.to_string())
            })
    });
    Ok(matches)
}

/// Selects the primary owned holding in `collection_id` (filtered by `nft_program_id` when given),
/// refusing cleanly with `NOT_A_MEMBER` when the wallet holds no qualifying NFT.
pub fn select_owned_collection_holding(
    holdings: &[NftItemView],
    collection_id: AccountId,
    nft_program_id: Option<AccountId>,
) -> SdkResult<&NftItemView> {
    let matches = select_owned_collection_holdings(holdings, collection_id, nft_program_id)?;
    Ok(matches[0])
}

/// Extracts `ParsedBundleMeta` and `MembershipProof` from JSON bundle, raw `MembershipProof` JSON,
/// or hex-encoded Borsh `MembershipProof`. Returns `Err(VerifyError::MalformedProof)` on parse errors.
pub fn parse_proof_payload(
    raw: &str,
) -> Result<(MembershipProof, Option<ParsedBundleMeta>), VerifyError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(VerifyError::MalformedProof);
    }

    if trimmed.starts_with('{') {
        if let Ok(bundle) = serde_json::from_str::<GeneratedMembershipProof>(trimmed) {
            let mut ring_keys = Vec::with_capacity(bundle.ring_keys_hex.len());
            for key_hex in &bundle.ring_keys_hex {
                let bytes =
                    decode_hex_32(key_hex, "ring_key").map_err(|_| VerifyError::MalformedProof)?;
                decode_non_identity_point(&bytes)?;
                ring_keys.push(bytes);
            }
            let expected_set_root = decode_hex_32(&bundle.set_root_hex, "set_root")
                .map_err(|_| VerifyError::MalformedProof)?;
            let meta = ParsedBundleMeta {
                ring_keys: (!ring_keys.is_empty()).then_some(ring_keys),
                anchor_block_id: Some(bundle.anchor_block_id),
                expected_set_root: Some(expected_set_root),
            };
            return Ok((bundle.proof, Some(meta)));
        }

        let raw_proof: MembershipProof =
            serde_json::from_str(trimmed).map_err(|_| VerifyError::MalformedProof)?;
        return Ok((raw_proof, None));
    }

    let clean_hex = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    let borsh_bytes = hex::decode(clean_hex).map_err(|_| VerifyError::MalformedProof)?;
    let proof =
        MembershipProof::try_from_slice(&borsh_bytes).map_err(|_| VerifyError::MalformedProof)?;
    Ok((proof, None))
}

fn map_prover_err(err: ProverError) -> SdkError {
    let code = match &err {
        ProverError::EmptyRing | ProverError::SignerNotInRing => VerifyError::NotAMember.code(),
        ProverError::InvalidValidityWindow => VerifyError::InvalidValidityWindow.code(),
        ProverError::RingTooLarge(_)
        | ProverError::DuplicateRingKey
        | ProverError::InvalidRingKey
        | ProverError::InvalidRevocationDepth { .. }
        | ProverError::InvalidSecretKey
        | ProverError::DegenerateGroupElement => VerifyError::MalformedProof.code(),
    };
    SdkError::ProofError {
        code: code.into(),
        message: err.to_string(),
    }
}

/// Validates `[anchor_block_id, expires_at_block)` against `chain_tip` and `validity_blocks`.
pub fn compute_proof_block_window(
    anchor_block_id: u64,
    chain_tip: u64,
    validity_blocks: u64,
) -> SdkResult<u64> {
    if validity_blocks == 0 || validity_blocks > MAX_PROOF_VALIDITY_BLOCKS {
        return Err(SdkError::ProofError {
            code: VerifyError::InvalidValidityWindow.code().into(),
            message: format!(
                "Validity window must be in 1..={} blocks (got {})",
                MAX_PROOF_VALIDITY_BLOCKS, validity_blocks
            ),
        });
    }

    let base_block = chain_tip.max(anchor_block_id);
    let expires_at_block =
        base_block
            .checked_add(validity_blocks)
            .ok_or_else(|| SdkError::ProofError {
                code: VerifyError::InvalidValidityWindow.code().into(),
                message: "Proof expiry block overflowed u64".into(),
            })?;

    let span = expires_at_block.saturating_sub(anchor_block_id);
    if span > MAX_PROOF_VALIDITY_BLOCKS {
        return Err(SdkError::ProofError {
            code: VerifyError::AnchorUnavailable.code().into(),
            message: format!(
                "Anchor block {} + MAX_VALIDITY_WINDOW_BLOCKS ({}) precedes target expiry {} (chain tip {}). Refresh gate anchor before proving.",
                anchor_block_id, MAX_PROOF_VALIDITY_BLOCKS, expires_at_block, chain_tip
            ),
        });
    }
    Ok(expires_at_block)
}

/// Decodes and validates unique non-identity Ristretto ring keys from hex strings.
pub fn decode_ring_keys_hex(keys_hex: &[String]) -> SdkResult<Vec<[u8; 32]>> {
    if keys_hex.len() > MAX_MEMBERSHIP_RING_SIZE {
        return Err(SdkError::ProofError {
            code: VerifyError::MalformedProof.code().into(),
            message: format!(
                "Anonymity ring size {} exceeds MAX_RING_SIZE ({})",
                keys_hex.len(),
                MAX_MEMBERSHIP_RING_SIZE
            ),
        });
    }
    let mut seen = HashSet::with_capacity(keys_hex.len());
    let mut out = Vec::with_capacity(keys_hex.len());
    for raw in keys_hex {
        let key = decode_hex_32(raw, "ring_key")?;
        decode_non_identity_point(&key).map_err(|_| {
            SdkError::InvalidArgument(format!(
                "Ring key '{}' is not a valid non-identity point",
                raw
            ))
        })?;
        if !seen.insert(key) {
            return Err(SdkError::InvalidArgument(format!(
                "Duplicate member key '{}' in anonymity ring",
                raw
            )));
        }
        out.push(key);
    }
    Ok(out)
}

/// Fetches anchored [`GateState`] from chain (`get_account_view`), returning `ANCHOR_UNAVAILABLE`
/// on missing/uninitialized/corrupt state.
pub async fn fetch_onchain_gate_state(
    client: &crate::client::TestnetSequencerClient,
    gate_account_id: AccountId,
    gate_program_id: AccountId,
) -> SdkResult<GateState> {
    let actor = Actor::new(gate_account_id, gate_program_id);
    let acc =
        <crate::client::TestnetSequencerClient as wallet::WalletSequencerClient>::get_account_view(
            client, actor,
        )
        .await
        .map_err(|e| SdkError::ProofError {
            code: VerifyError::AnchorUnavailable.code().into(),
            message: format!("Failed querying gate state from sequencer: {:?}", e),
        })?
        .ok_or_else(|| SdkError::ProofError {
            code: VerifyError::AnchorUnavailable.code().into(),
            message: format!(
                "Gate account {} (program {}) was not found on chain",
                gate_account_id, gate_program_id
            ),
        })?;

    let raw_bytes =
        acc.data
            .actor_states
            .get(&gate_program_id)
            .ok_or_else(|| SdkError::ProofError {
                code: VerifyError::AnchorUnavailable.code().into(),
                message: format!("Gate account {} has empty state", gate_account_id),
            })?;

    let state =
        GateState::try_from_slice(raw_bytes.as_ref()).map_err(|e| SdkError::ProofError {
            code: VerifyError::AnchorUnavailable.code().into(),
            message: format!("Invalid GateState Borsh data: {}", e),
        })?;

    if !state.initialized {
        return Err(SdkError::ProofError {
            code: VerifyError::AnchorUnavailable.code().into(),
            message: format!("Gate account {} is not initialized", gate_account_id),
        });
    }
    Ok(state)
}

/// Parameters supplied to atomic store-backed proof generation once chain anchor & ring are resolved.
pub struct ResolvedProofParams<'a> {
    pub root_secret: Zeroizing<[u8; 32]>,
    pub holding_account_id: AccountId,
    pub nft_program_id: AccountId,
    pub collection_id: AccountId,
    pub context_id: [u8; 32],
    pub context_label: Option<String>,
    pub anchor_block_id: u64,
    pub expires_at_block: u64,
    pub ring_keys: Vec<[u8; 32]>,
    pub store: &'a mut PersistentStore,
}

/// Generates a membership proof and atomically advances `nft_proof_epochs` and
/// `nft_revoked_epoch_tags` in [`PersistentStore`] so older epochs are deterministically superseded.
pub fn generate_proof_atomic_with_store(
    params: ResolvedProofParams<'_>,
) -> SdkResult<GeneratedMembershipProof> {
    let ResolvedProofParams {
        root_secret,
        holding_account_id,
        nft_program_id,
        collection_id,
        context_id,
        context_label,
        anchor_block_id,
        expires_at_block,
        ring_keys,
        store,
    } = params;

    let sk = derive_holding_member_secret(
        &root_secret,
        nft_program_id,
        collection_id,
        holding_account_id,
    )?;

    let epoch_key = proof_epoch_storage_key(nft_program_id, collection_id, holding_account_id);
    let epoch = *store.state().nft_proof_epochs.get(&epoch_key).unwrap_or(&0);
    let revocation_depth = if epoch == 0 {
        0
    } else {
        usize::try_from(epoch.min(MAX_REVOCATION_CHAIN as u64)).unwrap_or(MAX_REVOCATION_CHAIN)
    };

    let t0 = Instant::now();
    let proof = generate_membership_proof(
        &ProveInput {
            secret_key: &sk,
            nft_program_id: *nft_program_id.value(),
            collection_id: *collection_id.value(),
            anchor_block_id,
            expires_at_block,
            context_id,
            epoch,
            revocation_depth,
            ring_keys: &ring_keys,
        },
        &mut OsRng,
    )
    .map_err(map_prover_err)?;
    let proving_time_ms = t0.elapsed().as_secs_f64() * 1000.0;

    let proof_borsh = borsh::to_vec(&proof).map_err(|e| SdkError::Serialization(e.to_string()))?;

    // Persist epoch increment & prior revocation tags atomically upon successful proof creation.
    let next_epoch = epoch.checked_add(1).ok_or_else(|| SdkError::ProofError {
        code: VerifyError::MalformedProof.code().into(),
        message: "Membership proof epoch counter overflowed u64".into(),
    })?;
    {
        let st = store.state_mut();
        st.nft_proof_epochs.insert(epoch_key, next_epoch);
        for tag in &proof.prior_revocation_tags {
            let tag_hex = hex::encode(tag);
            if !st.nft_revoked_epoch_tags.contains(&tag_hex) {
                st.nft_revoked_epoch_tags.push(tag_hex);
            }
        }
    }
    store.save().map_err(SdkError::Internal)?;

    Ok(GeneratedMembershipProof {
        protocol: format!("Wallez-NFT-Membership-v{}", PROTOCOL_VERSION),
        scheme: "GK-MultiTag (Ristretto255 + SHA-256)".into(),
        nft_program_id,
        collection_id,
        context_label,
        context_id_hex: hex::encode(context_id),
        anchor_block_id,
        expires_at_block,
        epoch,
        set_root_hex: hex::encode(proof.public_inputs.set_root),
        context_nullifier_hex: hex::encode(proof.context_nullifier),
        current_epoch_tag_hex: hex::encode(proof.current_epoch_tag),
        prior_revocation_tags_hex: proof
            .prior_revocation_tags
            .iter()
            .map(hex::encode)
            .collect(),
        ring_size: ring_keys.len(),
        ring_keys_hex: ring_keys.iter().map(hex::encode).collect(),
        proof_size_bytes: proof_borsh.len(),
        proving_time_ms,
        proof_borsh_hex: hex::encode(&proof_borsh),
        proof,
    })
}

pub fn outcome_from_error(
    err: VerifyError,
    message: String,
    nft_program_id: AccountId,
    collection_id: AccountId,
    context_id: [u8; 32],
    current_block: Option<u64>,
    proof: Option<&MembershipProof>,
) -> MembershipVerificationOutcome {
    MembershipVerificationOutcome {
        valid: false,
        code: err.code().into(),
        message,
        nft_program_id,
        collection_id,
        context_id_hex: hex::encode(context_id),
        anchor_block_id: proof.map(|p| p.public_inputs.anchor_block_id),
        expires_at_block: proof.map(|p| p.public_inputs.expires_at_block),
        current_block,
        epoch: proof.map(|p| p.public_inputs.epoch),
        ring_size: None,
        context_nullifier_hex: proof.map(|p| hex::encode(p.context_nullifier)),
        current_epoch_tag_hex: proof.map(|p| hex::encode(p.current_epoch_tag)),
        discloses: "Nothing verified (proof rejected).".into(),
        hides: "Wallet account ID, specific NFT token/holding ID, balances, and ring witness remain private."
            .into(),
    }
}

/// Performs deterministic off-chain verification against explicit snapshot parameters, metadata
/// bundled in `GeneratedMembershipProof`, and any caller-supplied nullifiers / revoked epoch tags.
pub fn verify_proof_offchain_standalone(
    req: &VerifyMembershipProofRequest,
    extra_revoked_tags: &[[u8; 32]],
) -> SdkResult<MembershipVerificationOutcome> {
    let nft_program_id = req
        .expected_nft_program_id
        .unwrap_or_else(crate::nft::default_nft_program_id);
    let (context_id, _label) = parse_context_id(&req.expected_context)?;

    let (proof, bundle_meta) = match parse_proof_payload(&req.proof_payload) {
        Ok(parsed) => parsed,
        Err(err) => {
            return Ok(outcome_from_error(
                err,
                "Proof payload is malformed (invalid JSON or Borsh MembershipProof encoding)"
                    .into(),
                nft_program_id,
                req.expected_collection_id,
                context_id,
                req.current_block,
                None,
            ));
        }
    };

    let ring_keys = match &req.ring_keys_hex {
        Some(hexes) => match decode_ring_keys_hex(hexes) {
            Ok(keys) => keys,
            Err(e) => {
                return Ok(outcome_from_error(
                    VerifyError::MalformedProof,
                    e.to_string(),
                    nft_program_id,
                    req.expected_collection_id,
                    context_id,
                    req.current_block,
                    Some(&proof),
                ));
            }
        },
        None => bundle_meta
            .as_ref()
            .and_then(|m| m.ring_keys.clone())
            .unwrap_or_default(),
    };

    let Some(current_block) = req.current_block else {
        return Ok(outcome_from_error(
            VerifyError::AnchorUnavailable,
            "Current block height is required when verifying without a sequencer connection".into(),
            nft_program_id,
            req.expected_collection_id,
            context_id,
            None,
            Some(&proof),
        ));
    };

    let anchor_block_id = req
        .anchor_block_id
        .or_else(|| bundle_meta.as_ref().and_then(|m| m.anchor_block_id))
        .unwrap_or(proof.public_inputs.anchor_block_id);

    let expected_set_root = match &req.expected_set_root_hex {
        Some(hex_str) => match decode_hex_32(hex_str, "expected_set_root") {
            Ok(root) => root,
            Err(e) => {
                return Ok(outcome_from_error(
                    VerifyError::AnchorUnavailable,
                    e.to_string(),
                    nft_program_id,
                    req.expected_collection_id,
                    context_id,
                    Some(current_block),
                    Some(&proof),
                ));
            }
        },
        None => compute_collection_set_root(
            nft_program_id.value(),
            req.expected_collection_id.value(),
            anchor_block_id,
            &ring_keys,
        ),
    };

    let mut used_nullifiers = Vec::with_capacity(req.used_context_nullifiers_hex.len());
    for (ctx_raw, nul_raw) in &req.used_context_nullifiers_hex {
        let (ctx_bytes, _) = parse_context_id(ctx_raw)?;
        let nul_bytes = decode_hex_32(nul_raw, "used_context_nullifier")?;
        used_nullifiers.push((ctx_bytes, nul_bytes));
    }

    let mut revoked_tags =
        Vec::with_capacity(req.revoked_epoch_tags_hex.len() + extra_revoked_tags.len());
    for tag_hex in &req.revoked_epoch_tags_hex {
        revoked_tags.push(decode_hex_32(tag_hex, "revoked_epoch_tag")?);
    }
    revoked_tags.extend_from_slice(extra_revoked_tags);

    let request = VerificationRequest {
        expected_nft_program_id: *nft_program_id.value(),
        expected_collection_id: *req.expected_collection_id.value(),
        expected_context_id: context_id,
    };
    let snapshot = VerificationSnapshot {
        anchor_block_id,
        current_block,
        ring_keys: &ring_keys,
        expected_set_root,
        used_context_nullifiers: &used_nullifiers,
        revoked_epoch_tags: &revoked_tags,
    };

    match verify_membership_proof(&proof, &request, &snapshot) {
        Ok(verified) => Ok(outcome_from_verified(
            &verified,
            nft_program_id,
            req.expected_collection_id,
            current_block,
        )),
        Err(err) => Ok(outcome_from_error(
            err,
            describe_verify_error(err).into(),
            nft_program_id,
            req.expected_collection_id,
            context_id,
            Some(current_block),
            Some(&proof),
        )),
    }
}

/// Converts a verified membership struct into an application-facing outcome with privacy summary.
#[must_use]
pub fn outcome_from_verified(
    verified: &VerifiedMembership,
    nft_program_id: AccountId,
    collection_id: AccountId,
    current_block: u64,
) -> MembershipVerificationOutcome {
    MembershipVerificationOutcome {
        valid: true,
        code: "VALID".into(),
        message: format!(
            "Valid membership proof for collection {} (ring={}, epoch={})",
            collection_id, verified.ring_size, verified.epoch
        ),
        nft_program_id,
        collection_id,
        context_id_hex: hex::encode(verified.context_id),
        anchor_block_id: Some(verified.anchor_block_id),
        expires_at_block: Some(verified.expires_at_block),
        current_block: Some(current_block),
        epoch: Some(verified.epoch),
        ring_size: Some(verified.ring_size),
        context_nullifier_hex: Some(hex::encode(verified.context_nullifier)),
        current_epoch_tag_hex: Some(hex::encode(verified.current_epoch_tag)),
        discloses: format!(
            "Prover holds at least one NFT in collection {} (anonymity ring size {}, valid for blocks {}..{}, context-scoped nullifier only).",
            collection_id, verified.ring_size, verified.anchor_block_id, verified.expires_at_block
        ),
        hides: "Wallet address, holding account ID, specific NFT token/print balance, owner balances, and ring index position."
            .into(),
    }
}

/// Human-readable diagnostic corresponding 1:1 to `VerifyError::code()`.
#[must_use]
pub const fn describe_verify_error(err: VerifyError) -> &'static str {
    match err {
        VerifyError::NotAMember => "No qualifying member keys in the anchored collection ring",
        VerifyError::MalformedProof => "Membership proof or ring structure is malformed",
        VerifyError::InvalidValidityWindow => "Validity window exceeds protocol bounds or is empty",
        VerifyError::CollectionMismatch => "Proof collection or NFT program ID does not match",
        VerifyError::ContextMismatch => {
            "Proof context_id does not match the verifier's gating context"
        }
        VerifyError::AnchorUnavailable => "Anchor block or collection set_root snapshot mismatch",
        VerifyError::ProofExpired => {
            "Membership proof validity window has expired at current block"
        }
        VerifyError::ProofSuperseded => {
            "Membership proof epoch has been superseded by a newer proof"
        }
        VerifyError::ReplayDetected => {
            "Context nullifier has already been consumed for this context"
        }
        VerifyError::InvalidProof => "Cryptographic zero-knowledge membership check failed",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SdkEngine;
    use crate::api::{OwnerApi, SdkConfig, build_wallet_client};
    use crate::approval::ApprovalHandler;
    use lee::Account;
    use lee_core::program::ReceiveInput;
    use nft_core::{MetadataStandard, NftCopy, NftDefinition, NftMetadata, NftState};
    use nft_gate_verifier::{GateMessage, handle_message_checked};
    use std::collections::BTreeSet;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex as StdMutex};

    struct NoopApproval;

    #[async_trait::async_trait]
    impl ApprovalHandler for NoopApproval {
        async fn request_approval(
            &self,
            _prompt: crate::approval::ApprovalPrompt,
            _timeout: std::time::Duration,
        ) -> crate::approval::ApprovalDecision {
            crate::approval::ApprovalDecision::Reject
        }
    }

    struct ConfigurableApproval {
        decision: crate::approval::ApprovalDecision,
        captured: Arc<StdMutex<Vec<crate::approval::ApprovalPrompt>>>,
    }

    #[async_trait::async_trait]
    impl ApprovalHandler for ConfigurableApproval {
        async fn request_approval(
            &self,
            prompt: crate::approval::ApprovalPrompt,
            _timeout: std::time::Duration,
        ) -> crate::approval::ApprovalDecision {
            self.captured.lock().unwrap().push(prompt);
            self.decision.clone()
        }
    }

    #[derive(Clone, Default)]
    struct MockChainState {
        last_block: u64,
        accounts: std::collections::HashMap<AccountId, Account>,
        actor_views: std::collections::HashMap<(AccountId, AccountId), Account>,
    }

    fn spawn_mock_sequencer(state: Arc<StdMutex<MockChainState>>) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock sequencer");
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let mut reader = BufReader::new(stream);
                let mut req_line = String::new();
                if reader.read_line(&mut req_line).is_err() {
                    continue;
                }
                let mut content_len = 0usize;
                loop {
                    let mut h = String::new();
                    if reader.read_line(&mut h).is_err() || h == "\r\n" || h.is_empty() {
                        break;
                    }
                    if let Some((k, v)) = h.split_once(':')
                        && k.trim().eq_ignore_ascii_case("content-length")
                    {
                        content_len = v.trim().parse().unwrap_or(0);
                    }
                }
                let mut body_buf = vec![0u8; content_len];
                if content_len > 0 {
                    let _ = reader.read_exact(&mut body_buf);
                }
                let rpc_req: serde_json::Value =
                    serde_json::from_slice(&body_buf).unwrap_or_default();
                let rpc_id = rpc_req.get("id").cloned().unwrap_or(serde_json::json!(1));
                let method = rpc_req.get("method").and_then(|v| v.as_str()).unwrap_or("");
                let params = rpc_req.get("params");

                let result_val = {
                    let st = state.lock().unwrap();
                    match method {
                        "getLastBlockId" => serde_json::to_value(st.last_block).unwrap(),
                        "getAccountBalance" => serde_json::json!(0),
                        "getAccount" => {
                            let id_val = params.and_then(|p| p.get(0)).cloned().unwrap_or_default();
                            let acc = serde_json::from_value::<AccountId>(id_val)
                                .ok()
                                .and_then(|id| st.accounts.get(&id).cloned());
                            serde_json::to_value(acc).unwrap()
                        }
                        "getAccountView" => {
                            let actor_val =
                                params.and_then(|p| p.get(0)).cloned().unwrap_or_default();
                            let acc =
                                serde_json::from_value::<Actor>(actor_val)
                                    .ok()
                                    .and_then(|a| {
                                        st.actor_views
                                            .get(&(a.account_id, a.program_account_id))
                                            .cloned()
                                            .or_else(|| st.accounts.get(&a.account_id).cloned())
                                    });
                            serde_json::to_value(acc).unwrap()
                        }
                        _ => serde_json::Value::Null,
                    }
                };

                let resp_json = serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": rpc_id,
                    "result": result_val
                })
                .to_string();
                let http_resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    resp_json.len(),
                    resp_json
                );
                let mut stream = reader.into_inner();
                let _ = stream.write_all(http_resp.as_bytes());
                let _ = stream.flush();
            }
        });
        format!("http://{}", addr)
    }

    fn setup_engine_with_rpc_and_approval(
        dir: &std::path::Path,
        rpc_url: &str,
        approval: Arc<dyn ApprovalHandler>,
    ) -> SdkEngine {
        let mut config = SdkConfig::new(dir.to_path_buf());
        config.program_verification_enabled = false;
        let wallet_cfg = serde_json::json!({
            "sequencer": { "sequencer_addr": rpc_url },
            "seq_poll_timeout": "2s",
            "seq_tx_poll_max_blocks": 5,
            "seq_poll_max_retries": 2,
            "seq_block_poll_max_amount": 10
        });
        std::fs::write(
            &config.wallet_config_path,
            serde_json::to_string_pretty(&wallet_cfg).unwrap(),
        )
        .unwrap();

        let client = build_wallet_client(&config.wallet_config_path, &Default::default()).unwrap();
        SdkEngine::new(None, client, approval, config).unwrap()
    }

    fn setup_engine_with_rpc(dir: &std::path::Path, rpc_url: &str) -> SdkEngine {
        setup_engine_with_rpc_and_approval(dir, rpc_url, Arc::new(NoopApproval))
    }

    #[test]
    fn context_id_parses_hex_or_hashes_utf8_label() {
        let (derived_a, lbl_a) = parse_context_id("dao-vote-proposal-42").unwrap();
        assert_eq!(lbl_a.as_deref(), Some("dao-vote-proposal-42"));
        assert_eq!(
            derived_a,
            derive_context_id_from_label("dao-vote-proposal-42")
        );

        let raw_hex = format!("0x{}", "ab".repeat(32));
        let (parsed, lbl_hex) = parse_context_id(&raw_hex).unwrap();
        assert!(lbl_hex.is_none());
        assert_eq!(parsed, [0xAB_u8; 32]);

        let raw_no_prefix = "cd".repeat(32);
        let (parsed2, lbl2) = parse_context_id(&raw_no_prefix).unwrap();
        assert!(lbl2.is_none());
        assert_eq!(parsed2, [0xCD_u8; 32]);

        assert!(parse_context_id("   ").is_err());
    }

    #[tokio::test]
    async fn sdk_engine_generates_supersedes_verifies_and_matches_onchain_gate() {
        let chain = Arc::new(StdMutex::new(MockChainState {
            last_block: 100,
            ..Default::default()
        }));
        let rpc_url = spawn_mock_sequencer(chain.clone());

        let dir = tempfile::tempdir().unwrap();
        let engine = setup_engine_with_rpc(dir.path(), &rpc_url);
        let _mnemonic = engine.create_wallet("proof-pass-123").await.unwrap();

        let holder_pub = engine
            .create_account_public(Some("NFT Holder".into()))
            .await
            .unwrap();
        let holder_priv = engine
            .create_account_private(Some("Hidden Vault".into()))
            .await
            .unwrap();

        let nft_prog = crate::nft::default_nft_program_id();
        let collection_id = AccountId::new([0x22_u8; 32]);
        let other_collection_id = AccountId::new([0x99_u8; 32]);

        // Populate mock on-chain definition & public NFT copy holding
        {
            let mut st = chain.lock().unwrap();
            let mut def_acc = Account::default();
            def_acc.data.actor_states.insert(
                nft_prog,
                NftState::Definition(NftDefinition {
                    name: "Logos Pioneers".into(),
                    printable_supply: 50,
                    metadata: NftMetadata {
                        standard: MetadataStandard::Simple,
                        uri: "logos://bafypioneers".into(),
                        creators: "Evice Labs".into(),
                    },
                })
                .encode()
                .into(),
            );
            st.accounts.insert(collection_id, def_acc);

            let mut holder_acc = Account::default();
            holder_acc.data.actor_states.insert(
                nft_prog,
                NftState::Copy(NftCopy {
                    definition_id: collection_id,
                    owned: true,
                })
                .encode()
                .into(),
            );
            st.accounts.insert(holder_pub, holder_acc);
        }

        // Unheld collection must be rejected with NOT_A_MEMBER
        let not_member_err = engine
            .generate_collection_membership_proof(MembershipProofRequest {
                collection_id: other_collection_id,
                context: "forum-channel-1".into(),
                nft_program_id: None,
                validity_blocks: Some(400),
                gate_account_id: None,
                gate_program_id: None,
                ring_keys_hex: Vec::new(),
                anchor_block_id: None,
            })
            .await
            .unwrap_err();
        assert!(matches!(
            not_member_err,
            SdkError::ProofError { ref code, .. } if code == "NOT_A_MEMBER"
        ));

        // Invalid validity window must fail before proving
        let bad_win = engine
            .generate_collection_membership_proof(MembershipProofRequest {
                collection_id,
                context: "forum-channel-1".into(),
                nft_program_id: None,
                validity_blocks: Some(MAX_PROOF_VALIDITY_BLOCKS + 1),
                gate_account_id: None,
                gate_program_id: None,
                ring_keys_hex: Vec::new(),
                anchor_block_id: None,
            })
            .await
            .unwrap_err();
        assert!(matches!(
            bad_win,
            SdkError::ProofError { ref code, .. } if code == "INVALID_VALIDITY_WINDOW"
        ));

        // Derive public member key & initialize an on-chain GateState
        let mk_view = engine
            .derive_nft_membership_public_key(collection_id, None)
            .await
            .unwrap();
        assert_eq!(mk_view.current_epoch, 0);
        let signer_pk = decode_hex_32(&mk_view.member_public_key_hex, "member_pk").unwrap();
        let peer_sk = MemberSecretKey::derive(
            &[0x44_u8; 32],
            nft_prog.value(),
            collection_id.value(),
            &[0x55_u8; 32],
        )
        .unwrap();
        let peer_pk = peer_sk.public_key_bytes();

        let gate_prog = AccountId::new([0x77_u8; 32]);
        let gate_acc = AccountId::new([0x88_u8; 32]);
        let ring = vec![peer_pk, signer_pk];

        let actor = Actor::new(gate_acc, gate_prog);
        let mut grants = BTreeSet::new();
        grants.insert(actor);
        let gate_init_resp = handle_message_checked(&ReceiveInput {
            receiver: actor,
            from: None,
            grants,
            pre_state: Default::default(),
            message: borsh::to_vec(&GateMessage::InitializeGate {
                nft_program_id: *nft_prog.value(),
                collection_id: *collection_id.value(),
                anchor_block_id: 100,
                initial_members: ring.clone(),
            })
            .unwrap(),
        })
        .unwrap();

        {
            let mut st = chain.lock().unwrap();
            let mut acc = Account::default();
            acc.data
                .actor_states
                .insert(gate_prog, gate_init_resp.post_state.clone().unwrap());
            st.actor_views.insert((gate_acc, gate_prog), acc);
        }

        // Generate Epoch 0 proof anchored to the on-chain gate
        let proof_e0 = engine
            .generate_collection_membership_proof(MembershipProofRequest {
                collection_id,
                context: "forum-channel-1".into(),
                nft_program_id: None,
                validity_blocks: Some(400),
                gate_account_id: Some(gate_acc),
                gate_program_id: Some(gate_prog),
                ring_keys_hex: Vec::new(),
                anchor_block_id: None,
            })
            .await
            .unwrap();
        assert_eq!(proof_e0.epoch, 0);
        assert_eq!(proof_e0.ring_size, 2);
        assert!(proof_e0.prior_revocation_tags_hex.is_empty());

        // Advance block and verify privacy guarantees (no owner, holding, or secret bytes)
        {
            let mut st = chain.lock().unwrap();
            st.last_block = 120;
        }
        let proof_json = serde_json::to_string(&proof_e0).unwrap();
        let raw_proof_json = serde_json::to_string(&proof_e0.proof).unwrap();
        let raw_proof_borsh = borsh::to_vec(&proof_e0.proof).unwrap();
        let accounts = engine.list_all_accounts().await.unwrap();
        let priv_keys = accounts
            .iter()
            .find(|a| a.account_id == holder_priv)
            .and_then(|a| a.private_receive_keys.as_deref())
            .unwrap_or("");

        for serialized in [&proof_json, &raw_proof_json] {
            assert!(!serialized.contains(&holder_pub.to_string()));
            assert!(!serialized.contains(&holder_priv.to_string()));
            if !priv_keys.is_empty() {
                for part in priv_keys.split(':') {
                    assert!(!serialized.contains(part));
                }
            }
        }
        assert!(!raw_proof_borsh.windows(32).any(|w| w == holder_pub.value()));
        assert!(
            !raw_proof_borsh
                .windows(32)
                .any(|w| w == holder_priv.value())
        );
        assert!(!raw_proof_borsh.windows(32).any(|w| w == signer_pk));

        // Verify Epoch 0 via off-chain gate lookup
        let verified_e0 = engine
            .verify_nft_membership_proof(VerifyMembershipProofRequest {
                proof_payload: proof_json.clone(),
                expected_collection_id: collection_id,
                expected_context: "forum-channel-1".into(),
                expected_nft_program_id: Some(nft_prog),
                gate_account_id: Some(gate_acc),
                gate_program_id: Some(gate_prog),
                anchor_block_id: None,
                current_block: None,
                ring_keys_hex: None,
                expected_set_root_hex: None,
                used_context_nullifiers_hex: Vec::new(),
                revoked_epoch_tags_hex: Vec::new(),
                include_local_revocations: true,
            })
            .await
            .unwrap();
        assert!(verified_e0.valid);
        assert_eq!(verified_e0.code, "VALID");

        // Context mismatch check
        let wrong_ctx = engine
            .verify_nft_membership_proof(VerifyMembershipProofRequest {
                proof_payload: proof_e0.proof_borsh_hex.clone(),
                expected_collection_id: collection_id,
                expected_context: "different-context".into(),
                expected_nft_program_id: Some(nft_prog),
                gate_account_id: Some(gate_acc),
                gate_program_id: Some(gate_prog),
                anchor_block_id: None,
                current_block: None,
                ring_keys_hex: None,
                expected_set_root_hex: None,
                used_context_nullifiers_hex: Vec::new(),
                revoked_epoch_tags_hex: Vec::new(),
                include_local_revocations: false,
            })
            .await
            .unwrap();
        assert!(!wrong_ctx.valid);
        assert_eq!(wrong_ctx.code, "CONTEXT_MISMATCH");

        // Generate Epoch 1 proof for a second context -> supersedes Epoch 0 locally and via revocation tags
        let proof_e1 = engine
            .generate_collection_membership_proof(MembershipProofRequest {
                collection_id,
                context: "forum-channel-2".into(),
                nft_program_id: None,
                validity_blocks: Some(400),
                gate_account_id: Some(gate_acc),
                gate_program_id: Some(gate_prog),
                ring_keys_hex: Vec::new(),
                anchor_block_id: None,
            })
            .await
            .unwrap();
        assert_eq!(proof_e1.epoch, 1);
        assert_eq!(
            proof_e1.prior_revocation_tags_hex,
            vec![proof_e0.current_epoch_tag_hex.clone()]
        );
        // Unlinkable nullifiers across distinct contexts
        assert_ne!(
            proof_e0.context_nullifier_hex,
            proof_e1.context_nullifier_hex
        );

        // Local revocation tracking immediately marks proof_e0 as PROOF_SUPERSEDED
        let superseded_local = engine
            .verify_nft_membership_proof(VerifyMembershipProofRequest {
                proof_payload: proof_json.clone(),
                expected_collection_id: collection_id,
                expected_context: "forum-channel-1".into(),
                expected_nft_program_id: Some(nft_prog),
                gate_account_id: Some(gate_acc),
                gate_program_id: Some(gate_prog),
                anchor_block_id: None,
                current_block: None,
                ring_keys_hex: None,
                expected_set_root_hex: None,
                used_context_nullifiers_hex: Vec::new(),
                revoked_epoch_tags_hex: Vec::new(),
                include_local_revocations: true,
            })
            .await
            .unwrap();
        assert!(!superseded_local.valid);
        assert_eq!(superseded_local.code, "PROOF_SUPERSEDED");

        // Execute Epoch 1 on-chain via nft-gate-verifier -> both on-chain gate and off-chain verifier agree
        let (ctx2_bytes, _) = parse_context_id("forum-channel-2").unwrap();
        let onchain_e1 = handle_message_checked(&ReceiveInput {
            receiver: actor,
            from: None,
            grants: BTreeSet::new(),
            pre_state: gate_init_resp.post_state.clone().unwrap(),
            message: borsh::to_vec(&GateMessage::VerifyAndGate {
                expected_context_id: ctx2_bytes,
                current_block_hint: 120,
                submission_id: [0x55_u8; 32],
                proof: Box::new(proof_e1.proof.clone()),
            })
            .unwrap(),
        })
        .unwrap();

        // Update mock gate state with Epoch 1's post_state (adds nullifier + revoked e0 tag)
        let post_e1_bytes = onchain_e1.post_state.clone().unwrap();
        {
            let mut st = chain.lock().unwrap();
            let mut acc = Account::default();
            acc.data
                .actor_states
                .insert(gate_prog, post_e1_bytes.clone());
            st.actor_views.insert((gate_acc, gate_prog), acc);
        }

        // Replaying proof_e1 fails identically with REPLAY_DETECTED on both off-chain and on-chain
        let replay_offchain = engine
            .verify_nft_membership_proof(VerifyMembershipProofRequest {
                proof_payload: serde_json::to_string(&proof_e1).unwrap(),
                expected_collection_id: collection_id,
                expected_context: "forum-channel-2".into(),
                expected_nft_program_id: Some(nft_prog),
                gate_account_id: Some(gate_acc),
                gate_program_id: Some(gate_prog),
                anchor_block_id: None,
                current_block: None,
                ring_keys_hex: None,
                expected_set_root_hex: None,
                used_context_nullifiers_hex: Vec::new(),
                revoked_epoch_tags_hex: Vec::new(),
                include_local_revocations: false,
            })
            .await
            .unwrap();
        assert_eq!(replay_offchain.code, "REPLAY_DETECTED");

        let (ctx1_bytes, _) = parse_context_id("forum-channel-1").unwrap();
        let superseded_onchain = handle_message_checked(&ReceiveInput {
            receiver: actor,
            from: None,
            grants: BTreeSet::new(),
            pre_state: post_e1_bytes,
            message: borsh::to_vec(&GateMessage::VerifyAndGate {
                expected_context_id: ctx1_bytes,
                current_block_hint: 120,
                submission_id: [0x55_u8; 32],
                proof: Box::new(proof_e0.proof.clone()),
            })
            .unwrap(),
        })
        .unwrap_err();
        assert_eq!(superseded_onchain.code(), "PROOF_SUPERSEDED");

        // Monotonic epoch survives PersistentStore reload
        drop(engine);
        let engine_reloaded = setup_engine_with_rpc(dir.path(), &rpc_url);
        engine_reloaded.unlock("proof-pass-123").await.unwrap();
        let mk_reloaded = engine_reloaded
            .derive_nft_membership_public_key(collection_id, None)
            .await
            .unwrap();
        assert_eq!(mk_reloaded.current_epoch, 2);

        // Expired block test
        let expired = verify_proof_offchain_standalone(
            &VerifyMembershipProofRequest {
                proof_payload: proof_json,
                expected_collection_id: collection_id,
                expected_context: "forum-channel-1".into(),
                expected_nft_program_id: Some(nft_prog),
                gate_account_id: None,
                gate_program_id: None,
                anchor_block_id: None,
                current_block: Some(proof_e0.expires_at_block),
                ring_keys_hex: None,
                expected_set_root_hex: None,
                used_context_nullifiers_hex: Vec::new(),
                revoked_epoch_tags_hex: Vec::new(),
                include_local_revocations: false,
            },
            &[],
        )
        .unwrap();
        assert!(!expired.valid);
        assert_eq!(expired.code, "PROOF_EXPIRED");
    }

    #[tokio::test]
    async fn proof_only_session_cannot_access_accounts_balances_nfts_or_propose() {
        use crate::api::DAppApi;
        use crate::request::{PubTxIdentity, PubTxMention};
        use crate::session::GrantKind;

        let chain = Arc::new(StdMutex::new(MockChainState {
            last_block: 100,
            ..Default::default()
        }));
        let rpc_url = spawn_mock_sequencer(chain);
        let dir = tempfile::tempdir().unwrap();
        let engine = setup_engine_with_rpc(dir.path(), &rpc_url);
        let _mnemonic = engine.create_wallet("proof-only-sec").await.unwrap();

        let pub_acc = engine
            .create_account_public(Some("Public".into()))
            .await
            .unwrap();
        let priv_acc = engine
            .create_account_private(Some("Private".into()))
            .await
            .unwrap();
        let sid = engine
            .connect("token-gate-proof-only".into(), 1)
            .await
            .unwrap();

        engine
            .grant_session_capability(&sid, None, GrantKind::NftMembershipProof)
            .await
            .unwrap();

        assert!(matches!(
            engine.list_accounts(&sid).await.unwrap_err(),
            SdkError::InsufficientGrant
        ));
        assert!(matches!(
            engine.get_balance(&sid, &pub_acc).await.unwrap_err(),
            SdkError::InsufficientGrant
        ));
        assert!(matches!(
            engine.get_balance(&sid, &priv_acc).await.unwrap_err(),
            SdkError::InsufficientGrant
        ));
        assert!(matches!(
            engine.list_token_holdings(&sid).await.unwrap_err(),
            SdkError::InsufficientGrant
        ));
        assert!(matches!(
            engine
                .dapp_list_nfts(&sid, pub_acc, false)
                .await
                .unwrap_err(),
            SdkError::InsufficientGrant
        ));
        assert!(matches!(
            engine
                .dapp_list_nft_collections(&sid, priv_acc)
                .await
                .unwrap_err(),
            SdkError::InsufficientGrant
        ));
        assert!(matches!(
            engine
                .propose_native_transfer(&sid, pub_acc, priv_acc.to_string(), 10, None)
                .await
                .unwrap_err(),
            SdkError::InsufficientGrant
        ));
        assert!(matches!(
            engine
                .propose_token_transfer(&sid, pub_acc, priv_acc, AccountId::new([1u8; 32]), 5)
                .await
                .unwrap_err(),
            SdkError::InsufficientGrant
        ));
        assert!(matches!(
            engine
                .propose_transaction(&sid, vec![pub_acc], vec![1, 2, 3], None)
                .await
                .unwrap_err(),
            SdkError::InsufficientGrant
        ));
        assert!(matches!(
            engine
                .propose_contract_call(
                    &sid,
                    AccountId::new([2u8; 32]),
                    pub_acc,
                    vec![pub_acc],
                    vec![1, 2],
                    None,
                )
                .await
                .unwrap_err(),
            SdkError::InsufficientGrant
        ));
        assert!(matches!(
            engine
                .propose_pub_tx(
                    &sid,
                    vec![PubTxMention {
                        identity: PubTxIdentity::Public {
                            account_id: pub_acc,
                        },
                        program_id: AccountId::new([2u8; 32]),
                        authorizes: true,
                    }],
                    0,
                    Some(pub_acc),
                    vec![1],
                    None,
                )
                .await
                .unwrap_err(),
            SdkError::InsufficientGrant
        ));
        assert!(matches!(
            engine
                .propose_nft_transfer(&sid, pub_acc, priv_acc.to_string(), None, None, None)
                .await
                .unwrap_err(),
            SdkError::InsufficientGrant
        ));
        assert!(matches!(
            engine
                .propose_nft_initialize_holding(
                    &sid,
                    pub_acc,
                    AccountId::new([3u8; 32]),
                    None,
                    None,
                )
                .await
                .unwrap_err(),
            SdkError::InsufficientGrant
        ));
    }

    #[tokio::test]
    async fn private_account_nft_enumeration_requires_explicit_nft_read_and_revokes_cleanly() {
        use crate::api::DAppApi;
        use crate::session::GrantKind;

        let chain = Arc::new(StdMutex::new(MockChainState {
            last_block: 100,
            ..Default::default()
        }));
        let rpc_url = spawn_mock_sequencer(chain);
        let dir = tempfile::tempdir().unwrap();
        let engine = setup_engine_with_rpc(dir.path(), &rpc_url);
        let _mnemonic = engine.create_wallet("priv-nft-sec").await.unwrap();

        let priv_acc = engine
            .create_account_private(Some("Shielded NFT".into()))
            .await
            .unwrap();
        let sid = engine.connect("nft-gallery-dapp".into(), 1).await.unwrap();

        // Read + Propose fungible grants must NOT permit NFT enumeration on a private account.
        engine
            .grant_account(&sid, priv_acc, GrantKind::Propose)
            .await
            .unwrap();
        assert!(matches!(
            engine
                .dapp_list_nfts(&sid, priv_acc, false)
                .await
                .unwrap_err(),
            SdkError::InsufficientGrant
        ));
        assert!(matches!(
            engine
                .dapp_list_nft_collections(&sid, priv_acc)
                .await
                .unwrap_err(),
            SdkError::InsufficientGrant
        ));

        // Grant explicit NftRead -> enumeration succeeds.
        engine
            .grant_account(&sid, priv_acc, GrantKind::NftRead)
            .await
            .unwrap();
        assert!(
            engine
                .dapp_list_nfts(&sid, priv_acc, false)
                .await
                .unwrap()
                .is_empty()
        );
        assert!(
            engine
                .dapp_list_nft_collections(&sid, priv_acc)
                .await
                .unwrap()
                .is_empty()
        );

        // Revoke ONLY NftRead -> NFT calls fail while fungible Read remains active.
        assert!(
            engine
                .revoke_session_grant(&sid, Some(priv_acc), GrantKind::NftRead)
                .await
                .unwrap()
        );
        assert!(matches!(
            engine
                .dapp_list_nfts(&sid, priv_acc, false)
                .await
                .unwrap_err(),
            SdkError::InsufficientGrant
        ));
        assert!(engine.get_balance(&sid, &priv_acc).await.is_ok());
    }

    #[tokio::test]
    async fn dapp_request_membership_proof_requires_explicit_approval_and_leaks_zero_identity() {
        use crate::api::DAppApi;
        use crate::approval::ApprovalDecision;
        use crate::request::RequestStatus;
        use crate::session::GrantKind;

        let chain = Arc::new(StdMutex::new(MockChainState {
            last_block: 100,
            ..Default::default()
        }));
        let rpc_url = spawn_mock_sequencer(chain.clone());

        let nft_prog = crate::nft::default_nft_program_id();
        let collection_id = AccountId::new([0x33_u8; 32]);

        // 1. Rejection path
        let reject_dir = tempfile::tempdir().unwrap();
        let reject_captured = Arc::new(StdMutex::new(Vec::new()));
        let reject_engine = setup_engine_with_rpc_and_approval(
            reject_dir.path(),
            &rpc_url,
            Arc::new(ConfigurableApproval {
                decision: ApprovalDecision::Reject,
                captured: reject_captured.clone(),
            }),
        );
        reject_engine
            .create_wallet("reject-pass-123")
            .await
            .unwrap();
        let sid_rej = reject_engine
            .connect("gating-reject-dapp".into(), 1)
            .await
            .unwrap();
        reject_engine
            .grant_session_capability(&sid_rej, None, GrantKind::NftMembershipProof)
            .await
            .unwrap();
        let req_rej = reject_engine
            .dapp_request_membership_proof(
                &sid_rej,
                MembershipProofRequest {
                    collection_id,
                    context: "gate-reject-check".into(),
                    nft_program_id: None,
                    validity_blocks: Some(200),
                    gate_account_id: None,
                    gate_program_id: None,
                    ring_keys_hex: Vec::new(),
                    anchor_block_id: None,
                },
            )
            .await
            .unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(80)).await;
        assert_eq!(
            reject_engine.get_request_status(&req_rej).await.unwrap(),
            RequestStatus::Rejected
        );
        {
            let prompts = reject_captured.lock().unwrap();
            assert_eq!(prompts.len(), 1);
            assert!(!prompts[0].grants_account_access);
            assert!(!prompts[0].discloses.is_empty());
            assert!(!prompts[0].does_not_disclose.is_empty());
        }

        // 2. Approval path -> ProofReady without account access & zero identity leakage
        let approve_dir = tempfile::tempdir().unwrap();
        let approve_captured = Arc::new(StdMutex::new(Vec::new()));
        let approve_engine = setup_engine_with_rpc_and_approval(
            approve_dir.path(),
            &rpc_url,
            Arc::new(ConfigurableApproval {
                decision: ApprovalDecision::Approve,
                captured: approve_captured.clone(),
            }),
        );
        approve_engine
            .create_wallet("approve-pass-123")
            .await
            .unwrap();
        let holder_pub = approve_engine
            .create_account_public(Some("NFT Owner".into()))
            .await
            .unwrap();
        {
            let mut st = chain.lock().unwrap();
            let mut def_acc = Account::default();
            def_acc.data.actor_states.insert(
                nft_prog,
                NftState::Definition(NftDefinition {
                    name: "Gate Club".into(),
                    printable_supply: 25,
                    metadata: NftMetadata {
                        standard: MetadataStandard::Simple,
                        uri: "logos://bafygateclub".into(),
                        creators: "Evice Labs".into(),
                    },
                })
                .encode()
                .into(),
            );
            st.accounts.insert(collection_id, def_acc);

            let mut holder_acc = Account::default();
            holder_acc.data.actor_states.insert(
                nft_prog,
                NftState::Copy(NftCopy {
                    definition_id: collection_id,
                    owned: true,
                })
                .encode()
                .into(),
            );
            st.accounts.insert(holder_pub, holder_acc);
        }

        let sid_app = approve_engine
            .connect("gating-approve-dapp".into(), 1)
            .await
            .unwrap();
        approve_engine
            .grant_session_capability(&sid_app, None, GrantKind::NftMembershipProof)
            .await
            .unwrap();
        // ProofOnly still cannot list accounts!
        assert!(matches!(
            approve_engine.list_accounts(&sid_app).await.unwrap_err(),
            SdkError::InsufficientGrant
        ));

        let req_ok = approve_engine
            .dapp_request_membership_proof(
                &sid_app,
                MembershipProofRequest {
                    collection_id,
                    context: "gate-vip-channel".into(),
                    nft_program_id: None,
                    validity_blocks: Some(300),
                    gate_account_id: None,
                    gate_program_id: None,
                    ring_keys_hex: Vec::new(),
                    anchor_block_id: None,
                },
            )
            .await
            .unwrap();

        let mut proof_json_opt = None;
        for _ in 0..40 {
            if let RequestStatus::ProofReady { proof_json } =
                approve_engine.get_request_status(&req_ok).await.unwrap()
            {
                proof_json_opt = Some(proof_json);
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
        let proof_json = proof_json_opt.expect("expected ProofReady status after approval");
        assert!(!proof_json.contains(&holder_pub.to_string()));

        let outcome = approve_engine
            .verify_nft_membership_proof(VerifyMembershipProofRequest {
                proof_payload: proof_json,
                expected_collection_id: collection_id,
                expected_context: "gate-vip-channel".into(),
                expected_nft_program_id: Some(nft_prog),
                gate_account_id: None,
                gate_program_id: None,
                anchor_block_id: None,
                current_block: Some(110),
                ring_keys_hex: None,
                expected_set_root_hex: None,
                used_context_nullifiers_hex: Vec::new(),
                revoked_epoch_tags_hex: Vec::new(),
                include_local_revocations: false,
            })
            .await
            .unwrap();
        assert!(outcome.valid);
        assert_eq!(outcome.code, "VALID");

        // Revoke ProofOnly capability -> subsequent proof request must fail with InsufficientGrant.
        assert!(
            approve_engine
                .revoke_session_grant(&sid_app, None, GrantKind::NftMembershipProof)
                .await
                .unwrap()
        );
        assert!(matches!(
            approve_engine
                .dapp_request_membership_proof(
                    &sid_app,
                    MembershipProofRequest {
                        collection_id,
                        context: "gate-vip-channel".into(),
                        nft_program_id: None,
                        validity_blocks: Some(300),
                        gate_account_id: None,
                        gate_program_id: None,
                        ring_keys_hex: Vec::new(),
                        anchor_block_id: None,
                    },
                )
                .await
                .unwrap_err(),
            SdkError::InsufficientGrant
        ));
    }

    #[tokio::test]
    async fn dapp_submit_nft_gate_proof_enforces_proof_only_preflight_and_isolation() {
        use crate::api::DAppApi;
        use crate::approval::ApprovalDecision;
        use crate::request::{RequestKind, RequestStatus};
        use crate::session::GrantKind;

        let nft_prog = crate::nft::default_nft_program_id();
        let gate_prog = AccountId::new([0x51; 32]);
        let gate_acc = AccountId::new([0x52; 32]);
        let collection_id = AccountId::new([0x63; 32]);
        let context_label = "evice-nft-gate:test-room:v1";
        let context_id = derive_context_id_from_label(context_label);
        let submission_id_raw = "c8e4d91a-7b32-4f68-9e14-2a5d8c3f7b01";

        let chain = Arc::new(StdMutex::new(MockChainState {
            last_block: 100,
            accounts: std::collections::HashMap::new(),
            actor_views: std::collections::HashMap::new(),
        }));
        let rpc_url = spawn_mock_sequencer(chain.clone());

        let tmp_dir = tempfile::tempdir().unwrap();
        let captured = Arc::new(StdMutex::new(Vec::new()));
        let engine = setup_engine_with_rpc_and_approval(
            tmp_dir.path(),
            &rpc_url,
            Arc::new(ConfigurableApproval {
                decision: ApprovalDecision::Reject,
                captured: captured.clone(),
            }),
        );
        engine.create_wallet("gate-submit-pass-123").await.unwrap();
        let holder_pub = engine
            .create_account_public(Some("Gate Holder".into()))
            .await
            .unwrap();

        {
            let mut st = chain.lock().unwrap();
            let mut def_acc = Account::default();
            def_acc.data.actor_states.insert(
                nft_prog,
                NftState::Definition(NftDefinition {
                    name: "Gate Test Collection".into(),
                    printable_supply: 10,
                    metadata: NftMetadata {
                        standard: MetadataStandard::Simple,
                        uri: "logos://bafygatetest".into(),
                        creators: "Evice Labs".into(),
                    },
                })
                .encode()
                .into(),
            );
            st.accounts.insert(collection_id, def_acc);

            let mut holder_acc = Account::default();
            holder_acc.data.actor_states.insert(
                nft_prog,
                NftState::Copy(NftCopy {
                    definition_id: collection_id,
                    owned: true,
                })
                .encode()
                .into(),
            );
            st.accounts.insert(holder_pub, holder_acc);
        }

        let member_key = engine
            .derive_nft_membership_public_key(collection_id, Some(nft_prog))
            .await
            .unwrap();
        let member_bytes = decode_hex_32(&member_key.member_public_key_hex, "member_key").unwrap();
        let init_resp = handle_message_checked(&ReceiveInput {
            receiver: Actor::new(gate_acc, gate_prog),
            from: None,
            grants: BTreeSet::from([Actor::new(gate_acc, gate_prog)]),
            pre_state: Default::default(),
            message: borsh::to_vec(&GateMessage::InitializeGate {
                nft_program_id: *nft_prog.value(),
                collection_id: *collection_id.value(),
                anchor_block_id: 100,
                initial_members: vec![member_bytes],
            })
            .unwrap(),
        })
        .expect("init gate state");
        let gate_state_bytes = init_resp.post_state.unwrap();
        {
            let mut st = chain.lock().unwrap();
            let mut acc = Account::default();
            acc.data
                .actor_states
                .insert(gate_prog, gate_state_bytes.clone());
            st.actor_views.insert((gate_acc, gate_prog), acc);
        }

        // 1. Inspect gate state without requiring any session grants.
        let view = engine
            .dapp_get_nft_gate_state(gate_acc, Some(gate_prog))
            .await
            .unwrap();
        assert!(view.initialized);
        assert_eq!(view.collection_id, collection_id);
        assert_eq!(view.ring_size, 1);
        assert_eq!(view.verified_action_count, 0);

        // Generate valid proof anchored to the initialized gate.
        let proof_bundle = engine
            .generate_collection_membership_proof(MembershipProofRequest {
                collection_id,
                context: context_label.into(),
                nft_program_id: Some(nft_prog),
                validity_blocks: Some(250),
                gate_account_id: Some(gate_acc),
                gate_program_id: Some(gate_prog),
                ring_keys_hex: Vec::new(),
                anchor_block_id: None,
            })
            .await
            .unwrap();
        let proof_json = serde_json::to_string(&proof_bundle).unwrap();

        // 2. Session WITHOUT NftMembershipProof is rejected.
        let sid_no_grant = engine.connect("no-grant-gate".into(), 1).await.unwrap();
        assert!(matches!(
            engine
                .dapp_submit_nft_gate_proof(
                    &sid_no_grant,
                    SubmitNftGateProofRequest {
                        gate_account_id: gate_acc,
                        gate_program_id: Some(gate_prog),
                        expected_context: context_label.into(),
                        submission_id: submission_id_raw.into(),
                        proof_payload: proof_json.clone(),
                    },
                )
                .await
                .unwrap_err(),
            SdkError::InsufficientGrant
        ));

        // 3. ProofOnly session passes capability check and runs deterministic pre-flight validation.
        let sid_proof = engine.connect("e-nft-gate-test".into(), 1).await.unwrap();
        engine
            .grant_session_capability(&sid_proof, None, GrantKind::NftMembershipProof)
            .await
            .unwrap();

        // Malformed payload -> MALFORMED_PROOF
        let bad_malformed = engine
            .dapp_submit_nft_gate_proof(
                &sid_proof,
                SubmitNftGateProofRequest {
                    gate_account_id: gate_acc,
                    gate_program_id: Some(gate_prog),
                    expected_context: context_label.into(),
                    submission_id: submission_id_raw.into(),
                    proof_payload: "not-valid-proof".into(),
                },
            )
            .await
            .unwrap_err();
        assert!(matches!(
            bad_malformed,
            SdkError::ProofError { ref code, .. } if code == "MALFORMED_PROOF"
        ));

        // Wrong context -> CONTEXT_MISMATCH
        let bad_ctx = engine
            .dapp_submit_nft_gate_proof(
                &sid_proof,
                SubmitNftGateProofRequest {
                    gate_account_id: gate_acc,
                    gate_program_id: Some(gate_prog),
                    expected_context: "other-gating-context".into(),
                    submission_id: submission_id_raw.into(),
                    proof_payload: proof_json.clone(),
                },
            )
            .await
            .unwrap_err();
        assert!(matches!(
            bad_ctx,
            SdkError::ProofError { ref code, .. } if code == "CONTEXT_MISMATCH"
        ));

        // Valid proof -> creates NftGateAction approval prompt with grants_account_access=false.
        let req_id = engine
            .dapp_submit_nft_gate_proof(
                &sid_proof,
                SubmitNftGateProofRequest {
                    gate_account_id: gate_acc,
                    gate_program_id: Some(gate_prog),
                    expected_context: context_label.into(),
                    submission_id: submission_id_raw.into(),
                    proof_payload: proof_json.clone(),
                },
            )
            .await
            .unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(80)).await;
        assert_eq!(
            engine.get_request_status(&req_id).await.unwrap(),
            RequestStatus::Rejected
        );
        {
            let prompts = captured.lock().unwrap();
            assert_eq!(prompts.len(), 1);
            assert!(!prompts[0].grants_account_access);
            assert!(!prompts[0].discloses.is_empty());
            assert!(!prompts[0].does_not_disclose.is_empty());
            match &prompts[0].request.kind {
                RequestKind::NftGateAction {
                    gate_program_id,
                    gate_account_id,
                    collection_id: cid,
                    submission_id_hex,
                    context_nullifier_hex,
                    ..
                } => {
                    assert_eq!(*gate_program_id, gate_prog);
                    assert_eq!(*gate_account_id, gate_acc);
                    assert_eq!(*cid, collection_id);
                    assert_eq!(
                        *submission_id_hex,
                        hex::encode(parse_submission_id_bytes(submission_id_raw).unwrap())
                    );
                    assert_eq!(*context_nullifier_hex, proof_bundle.context_nullifier_hex);
                }
                other => panic!("expected RequestKind::NftGateAction, got {:?}", other),
            }
        }

        // ProofOnly isolation remains intact: account listing and contract calls stay blocked.
        assert!(matches!(
            engine.list_accounts(&sid_proof).await.unwrap_err(),
            SdkError::InsufficientGrant
        ));
        assert!(matches!(
            engine
                .propose_contract_call(&sid_proof, gate_prog, holder_pub, vec![], vec![], None)
                .await
                .unwrap_err(),
            SdkError::InsufficientGrant
        ));

        // 4. Mark nullifier as used on-chain -> pre-flight rejects with REPLAY_DETECTED.
        let mut replayed_state: GateState = borsh::from_slice(&gate_state_bytes).unwrap();
        let nul_bytes = decode_hex_32(&proof_bundle.context_nullifier_hex, "nullifier").unwrap();
        replayed_state
            .used_context_nullifiers
            .push((context_id, nul_bytes));
        {
            let mut st = chain.lock().unwrap();
            let mut acc = Account::default();
            acc.data
                .actor_states
                .insert(gate_prog, borsh::to_vec(&replayed_state).unwrap().into());
            st.actor_views.insert((gate_acc, gate_prog), acc);
        }
        let replay_err = engine
            .dapp_submit_nft_gate_proof(
                &sid_proof,
                SubmitNftGateProofRequest {
                    gate_account_id: gate_acc,
                    gate_program_id: Some(gate_prog),
                    expected_context: context_label.into(),
                    submission_id: submission_id_raw.into(),
                    proof_payload: proof_json,
                },
            )
            .await
            .unwrap_err();
        assert!(matches!(
            replay_err,
            SdkError::ProofError { ref code, .. } if code == "REPLAY_DETECTED"
        ));
    }
}
