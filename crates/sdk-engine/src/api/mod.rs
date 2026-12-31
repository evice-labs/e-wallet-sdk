//! SDK API surface.
//!
//! [`SdkEngine`] is the central orchestrator. It owns `WalletCore`,
//! session store, request store, tx queue, decoder registry, verifier, and
//! resolver. Two API surfaces:
//!
//! - **[`DAppApi`]** callable by third-party dApps via sessions.
//! - **[`OwnerApi`]** callable only by the wallet UI (privileged).

use bip39::Mnemonic;
use lee::AccountId;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Mutex;
use wallet::account::{AccountIdWithPrivacy, Label};
use wallet::config::{WalletConfig, WalletConfigOverrides};
use wallet::{WalletCore, WalletSequencerClient};

use crate::api::engine::TransferRoute;
use crate::approval::{ApprovalDecision, ApprovalHandler, ApprovalPrompt};
use crate::client::TestnetSequencerClient;
use crate::decode::DecoderRegistry;
use crate::effects::EffectSimulator;
use crate::error::{SdkError, SdkResult};
use crate::media::{
    LogosStorageUploadResult, MediaIngestResult, MediaKind, MediaPrivacyPolicy,
    ResolvedNftMetadataView,
};
use crate::nft::{
    DEFAULT_PROOF_VALIDITY_BLOCKS, DefinitionLookup, GeneratedMembershipProof,
    MembershipProofRequest, MembershipPublicKeyView, MembershipVerificationOutcome,
    NftCollectionView, NftGateStateView, NftItemView, PendingNftCreditView,
    SubmitNftGateProofRequest, VerifyMembershipProofRequest, build_nft_item_from_states,
    decode_nft_state, default_nft_program_id, discover_pending_nft_credits,
    execute_nft_initialize_holding, execute_nft_transfer, group_nfts_by_collection,
    validate_transferable_holding,
};
use crate::queue::TxQueue;
use crate::request::{
    NftTransferScope, PendingRequest, RequestId, RequestKind, RequestStatus, RequestStore,
};
use crate::resolve::NameResolver;
use crate::resolve::lns::{LnsConfig, LnsResolver};
use crate::session::{GrantKind, SessionId, SessionStore};
use crate::store::PersistentStore;
use crate::verifier::{LezRegVerifier, ProgramVerifier};

const DEFAULT_SESSION_TTL: Duration = Duration::from_secs(24 * 3600);
const DEFAULT_APPROVAL_TIMEOUT: Duration = Duration::from_secs(300);

/// Canonical default execution gas limit aligned with LEZ v0.4.0 (`fee_core::market::MAX_GAS_EXEC`).
/// Public transactions are dry-run measured by `WalletCore` and refunded for excess gas.
pub const DEFAULT_WALLET_GAS_LIMIT: u64 = wallet::DEFAULT_GAS_LIMIT;

#[derive(Debug, Clone)]
pub struct SdkConfig {
    pub wallet_config_path: PathBuf,
    pub wallet_storage_path: PathBuf,
    pub sdk_state_path: PathBuf,
    pub seed_vault_path: PathBuf,
    pub session_ttl: Duration,
    pub approval_timeout: Duration,
    pub lns_config: LnsConfig,
    pub sequencer_url: Option<String>,
    pub program_registry_id: Option<String>,
    pub program_verification_enabled: bool,
}

impl SdkConfig {
    pub fn new(data_dir: PathBuf) -> Self {
        Self {
            wallet_config_path: data_dir.join("wallet_config.json"),
            wallet_storage_path: data_dir.join("wallet_storage.json"),
            sdk_state_path: data_dir.join("sdk_state.json"),
            seed_vault_path: data_dir.join("seed_vault.json"),
            session_ttl: DEFAULT_SESSION_TTL,
            approval_timeout: DEFAULT_APPROVAL_TIMEOUT,
            lns_config: LnsConfig::default(),
            sequencer_url: None,
            program_registry_id: None,
            program_verification_enabled: true,
        }
    }
}

#[derive(Debug, Clone)]
pub struct SdkInfo {
    pub sdk_version: String,
    pub api_version: u32,
    pub network: String,
    pub wallet_initialized: bool,
    pub wallet_locked: bool,
    pub has_seed_vault: bool,
    pub seed_backed_up: bool,
}

#[derive(Debug, Clone)]
pub struct AccountView {
    pub account_id: AccountId,
    pub privacy: AccountPrivacy,
    pub label: Option<String>,
    pub balance: Option<u128>,
    pub public_key: Option<String>,
    pub private_receive_keys: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum AccountPrivacy {
    #[serde(rename = "public")]
    Public,
    #[serde(rename = "private")]
    Private,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ResolvedAccountInfo {
    pub account_id: AccountId,
    pub privacy: AccountPrivacy,
    pub canonical_address: String,
    pub label: Option<String>,
    pub is_local: bool,
    pub recipient_kind: Option<String>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct TransactionStatusView {
    pub tx_hash: String,
    pub status: String,
    pub block_id: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fee_paid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gas_exec: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gas_stor: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct TokenHoldingView {
    pub holding_id: AccountId,
    pub definition_id: AccountId,
    pub symbol: String,
    pub name: String,
    pub is_shielded: bool,
    pub balance: Option<u128>,
}

/// The central SDK engine.
pub struct SdkEngine {
    pub(super) wallet: Arc<Mutex<Option<WalletCore<TestnetSequencerClient>>>>,
    pub(super) client: TestnetSequencerClient,
    pub(super) sessions: SessionStore,
    pub(super) requests: RequestStore,
    pub(super) tx_queue: TxQueue,
    pub(super) decoders: DecoderRegistry,
    pub(super) verifier: Box<dyn ProgramVerifier>,
    pub(super) resolver: Box<dyn NameResolver>,
    pub(super) store: Arc<Mutex<PersistentStore>>,
    pub(super) approval_handler: Arc<dyn ApprovalHandler>,
    pub(super) identity_secret: Arc<Mutex<Option<crate::identity::IdentitySecret>>>,
    pub(super) pow_manager: Arc<crate::pow::PowBridgeManager>,
    pub(super) submitted_tx_nonces:
        Arc<dashmap::DashMap<String, (AccountId, lee_core::account::Nonce)>>,
    pub(super) config: SdkConfig,
}

/// dApp-facing API .
pub trait DAppApi {
    fn sdk_info(&self) -> impl std::future::Future<Output = SdkResult<SdkInfo>> + Send;

    fn connect(
        &self,
        caller_identity: String,
        api_version: u32,
    ) -> impl std::future::Future<Output = SdkResult<SessionId>> + Send;

    fn disconnect(
        &self,
        session_id: &SessionId,
    ) -> impl std::future::Future<Output = SdkResult<()>> + Send;

    fn request_accounts(
        &self,
        session_id: &SessionId,
    ) -> impl std::future::Future<Output = SdkResult<Vec<AccountView>>> + Send;

    fn list_accounts(
        &self,
        session_id: &SessionId,
    ) -> impl std::future::Future<Output = SdkResult<Vec<AccountView>>> + Send;

    fn get_balance(
        &self,
        session_id: &SessionId,
        account: &AccountId,
    ) -> impl std::future::Future<Output = SdkResult<u128>> + Send;

    fn propose_native_transfer(
        &self,
        session_id: &SessionId,
        from: AccountId,
        to: String,
        amount: u128,
        from_privacy: Option<AccountPrivacy>,
    ) -> impl std::future::Future<Output = SdkResult<RequestId>> + Send;

    fn propose_token_transfer(
        &self,
        session_id: &SessionId,
        from_holding: AccountId,
        to_holding: AccountId,
        definition: AccountId,
        amount: u128,
    ) -> impl std::future::Future<Output = SdkResult<RequestId>> + Send;

    fn propose_transaction(
        &self,
        session_id: &SessionId,
        mentions: Vec<AccountId>,
        calldata: Vec<u8>,
        description: Option<String>,
    ) -> impl std::future::Future<Output = SdkResult<RequestId>> + Send;

    fn propose_contract_call(
        &self,
        session_id: &SessionId,
        program_id: AccountId,
        payer_id: AccountId,
        mentions: Vec<AccountId>,
        calldata: Vec<u8>,
        description: Option<String>,
    ) -> impl std::future::Future<Output = SdkResult<RequestId>> + Send;

    /// Propose an arbitrary multi-actor public transaction (`send_pub_tx_paid_by`).
    ///
    /// Supports per-actor `program_id` selection (e.g. dual signer grants for both a dApp
    /// program and `NATIVE_TOKEN_PROGRAM_ID` in a single tx), `PublicPda` admission seeds,
    /// per-actor `authorizes` control, custom `root_index`, and optional explicit `payer_id`.
    fn propose_pub_tx(
        &self,
        session_id: &SessionId,
        mentions: Vec<crate::request::PubTxMention>,
        root_index: usize,
        payer_id: Option<AccountId>,
        calldata: Vec<u8>,
        description: Option<String>,
    ) -> impl std::future::Future<Output = SdkResult<RequestId>> + Send;

    /// Propose an NFT transfer (`nft_core::Message::Transfer`) from `from_account` to `to`.
    ///
    /// Accepts Base58 account IDs, `Public/...`, `Private/...`, `PublicKey/...`, `npk:vpk`
    /// private receive keys, or `.lez` names. Validates live/shielded ownership before creating
    /// the approval prompt.
    fn propose_nft_transfer(
        &self,
        session_id: &SessionId,
        from_account: AccountId,
        to: String,
        nft_program_id: Option<AccountId>,
        definition_id: Option<AccountId>,
        from_privacy: Option<AccountPrivacy>,
    ) -> impl std::future::Future<Output = SdkResult<RequestId>> + Send;

    /// Propose initializing an NFT holding account (`nft_core::Message::InitializeHolding`)
    /// so it can receive NFTs of `definition_id`.
    fn propose_nft_initialize_holding(
        &self,
        session_id: &SessionId,
        account: AccountId,
        definition_id: AccountId,
        nft_program_id: Option<AccountId>,
        account_privacy: Option<AccountPrivacy>,
    ) -> impl std::future::Future<Output = SdkResult<RequestId>> + Send;

    /// List NFT holdings owned by `account_id` for a session holding `GrantKind::NftRead`.
    fn dapp_list_nfts(
        &self,
        session_id: &SessionId,
        account_id: AccountId,
        include_empty: bool,
    ) -> impl std::future::Future<Output = SdkResult<Vec<NftItemView>>> + Send;

    /// List NFT collections held by `account_id` for a session holding `GrantKind::NftRead`.
    fn dapp_list_nft_collections(
        &self,
        session_id: &SessionId,
        account_id: AccountId,
    ) -> impl std::future::Future<Output = SdkResult<Vec<NftCollectionView>>> + Send;

    /// Request a private collection membership proof (`GrantKind::NftMembershipProof`, ProofOnly).
    ///
    /// Does not grant or require account access; opens a distinct user approval prompt before
    /// generating and returning the proof via `RequestStatus::ProofReady`.
    fn dapp_request_membership_proof(
        &self,
        session_id: &SessionId,
        req: MembershipProofRequest,
    ) -> impl std::future::Future<Output = SdkResult<RequestId>> + Send;

    /// Inspect an initialized on-chain `nft-gate-verifier` state without requiring account grants.
    fn dapp_get_nft_gate_state(
        &self,
        gate_account_id: AccountId,
        gate_program_id: Option<AccountId>,
    ) -> impl std::future::Future<Output = SdkResult<NftGateStateView>> + Send;

    /// Submit a verified private membership proof to an on-chain gate program (`ProofOnly`).
    ///
    /// Requires only `GrantKind::NftMembershipProof`. Runs deterministic pre-flight verification
    /// against live on-chain `GateState` before creating an explicit approval prompt, then pays
    /// the network fee internally without exposing any wallet account address to the dApp.
    fn dapp_submit_nft_gate_proof(
        &self,
        session_id: &SessionId,
        req: SubmitNftGateProofRequest,
    ) -> impl std::future::Future<Output = SdkResult<RequestId>> + Send;

    fn list_token_holdings(
        &self,
        session_id: &SessionId,
    ) -> impl std::future::Future<Output = SdkResult<Vec<TokenHoldingView>>> + Send;

    fn get_request_status(
        &self,
        request_id: &RequestId,
    ) -> impl std::future::Future<Output = SdkResult<RequestStatus>> + Send;

    fn cancel_request(
        &self,
        request_id: &RequestId,
    ) -> impl std::future::Future<Output = SdkResult<()>> + Send;

    fn resolve_name(
        &self,
        session_id: &SessionId,
        name: &str,
    ) -> impl std::future::Future<Output = SdkResult<crate::resolve::ResolvedDestination>> + Send;

    /// Resolve a `.lez` name directly from on-chain state, bypassing the cache.
    fn resolve_name_fresh(
        &self,
        session_id: &SessionId,
        name: &str,
    ) -> impl std::future::Future<Output = SdkResult<crate::resolve::ResolvedDestination>> + Send;

    /// Request identity permission grants (`IdentityRead` or `IdentityPropose`) for this session.
    fn request_identity_access(
        &self,
        session_id: &SessionId,
        kind: GrantKind,
    ) -> impl std::future::Future<Output = SdkResult<()>> + Send;

    /// Retrieve the user's public identity commitment derived from the root seed.
    ///
    /// Requires `IdentityRead` grant.
    fn get_identity_commitment(
        &self,
        session_id: &SessionId,
    ) -> impl std::future::Future<Output = SdkResult<crate::identity::IdentityCommitment>> + Send;

    /// Derive a scope-specific pseudonymous nullifier for unlinkable actions across dApps.
    ///
    /// Requires `IdentityRead` grant.
    fn derive_scoped_nullifier(
        &self,
        session_id: &SessionId,
        scope_id: &str,
    ) -> impl std::future::Future<Output = SdkResult<crate::identity::ScopedNullifier>> + Send;

    /// Sign an arbitrary message (e.g. voting ballot or membership claim) using the scoped credential.
    ///
    /// Requires `IdentityPropose` grant.
    fn sign_identity_attestation(
        &self,
        session_id: &SessionId,
        scope_id: &str,
        message: &[u8],
    ) -> impl std::future::Future<Output = SdkResult<crate::identity::AttestationPayload>> + Send;

    /// Prepare an on-chain registration payload with SSS threshold shares encrypted to designated accountability trustees.
    ///
    /// Requires `IdentityPropose` grant.
    fn prepare_identity_registration(
        &self,
        session_id: &SessionId,
        scope_id: &str,
        node_pubkeys: &[[u8; 32]],
        threshold_k: u8,
    ) -> impl std::future::Future<Output = SdkResult<crate::identity::RegistrationPayload>> + Send;
}

/// Owner API  — privileged.
pub trait OwnerApi {
    fn create_wallet(
        &self,
        password: &str,
    ) -> impl std::future::Future<Output = SdkResult<Mnemonic>> + Send;

    fn restore_wallet(
        &self,
        mnemonic: &Mnemonic,
        password: &str,
    ) -> impl std::future::Future<Output = SdkResult<()>> + Send;

    fn lock(&self) -> impl std::future::Future<Output = SdkResult<()>> + Send;

    fn unlock(&self, password: &str) -> impl std::future::Future<Output = SdkResult<()>> + Send;

    fn change_password(
        &self,
        old_password: &str,
        new_password: &str,
    ) -> impl std::future::Future<Output = SdkResult<()>> + Send;

    /// Decrypt and return the stored BIP-39 recovery phrase after verifying `password`.
    fn export_mnemonic(
        &self,
        password: &str,
    ) -> impl std::future::Future<Output = SdkResult<zeroize::Zeroizing<String>>> + Send;

    /// Persist whether the user has confirmed backing up their recovery phrase.
    fn set_seed_backed_up(
        &self,
        backed_up: bool,
    ) -> impl std::future::Future<Output = SdkResult<()>> + Send;

    fn create_account_public(
        &self,
        label: Option<String>,
    ) -> impl std::future::Future<Output = SdkResult<AccountId>> + Send;

    fn create_account_private(
        &self,
        label: Option<String>,
    ) -> impl std::future::Future<Output = SdkResult<AccountId>> + Send;

    fn list_all_accounts(
        &self,
    ) -> impl std::future::Future<Output = SdkResult<Vec<AccountView>>> + Send;

    fn list_sessions(
        &self,
    ) -> impl std::future::Future<Output = SdkResult<Vec<crate::session::Session>>> + Send;

    fn revoke_session(
        &self,
        session_id: &SessionId,
    ) -> impl std::future::Future<Output = SdkResult<()>> + Send;

    fn revoke_session_grant(
        &self,
        session_id: &SessionId,
        account: Option<AccountId>,
        kind: GrantKind,
    ) -> impl std::future::Future<Output = SdkResult<bool>> + Send;

    fn register_token_holding(
        &self,
        holding_id: AccountId,
        definition_id: AccountId,
        symbol: String,
        name: String,
        is_shielded: bool,
    ) -> impl std::future::Future<Output = SdkResult<()>> + Send;

    fn list_all_token_holdings(
        &self,
    ) -> impl std::future::Future<Output = SdkResult<Vec<TokenHoldingView>>> + Send;

    fn pow_start_mining(
        &self,
        threads: u32,
    ) -> impl std::future::Future<Output = SdkResult<crate::pow::PowStatusView>> + Send;

    fn pow_stop_mining(
        &self,
    ) -> impl std::future::Future<Output = SdkResult<crate::pow::PowStatusView>> + Send;

    fn pow_status(
        &self,
    ) -> impl std::future::Future<Output = SdkResult<crate::pow::PowStatusView>> + Send;

    fn channel_deposit(
        &self,
        recipient_account: &str,
        amount_str: &str,
    ) -> impl std::future::Future<Output = SdkResult<crate::pow::ChannelDepositResult>> + Send;

    fn get_bridge_deposit_status(
        &self,
        tx_hash: &str,
        deposit_op_id: Option<&str>,
    ) -> impl std::future::Future<Output = SdkResult<crate::pow::BridgeDepositStatusView>> + Send;

    fn get_transaction_status(
        &self,
        tx_hash: &str,
    ) -> impl std::future::Future<Output = SdkResult<TransactionStatusView>> + Send;

    fn register_nft_program(
        &self,
        program_id: AccountId,
    ) -> impl std::future::Future<Output = SdkResult<()>> + Send;

    fn list_nft_programs(
        &self,
    ) -> impl std::future::Future<Output = SdkResult<Vec<AccountId>>> + Send;

    fn list_all_nfts(
        &self,
        account_filter: Option<AccountId>,
        include_empty: bool,
    ) -> impl std::future::Future<Output = SdkResult<Vec<NftItemView>>> + Send;

    fn list_all_nft_collections(
        &self,
        account_filter: Option<AccountId>,
    ) -> impl std::future::Future<Output = SdkResult<Vec<NftCollectionView>>> + Send;

    fn get_nft_detail(
        &self,
        account_id: AccountId,
        nft_program_id: Option<AccountId>,
    ) -> impl std::future::Future<Output = SdkResult<NftItemView>> + Send;

    fn list_pending_nft_credits(
        &self,
    ) -> impl std::future::Future<Output = SdkResult<Vec<PendingNftCreditView>>> + Send;

    fn claim_pending_nft_credits(
        &self,
    ) -> impl std::future::Future<Output = SdkResult<Vec<String>>> + Send;

    fn get_media_privacy_policy(
        &self,
    ) -> impl std::future::Future<Output = SdkResult<MediaPrivacyPolicy>> + Send;

    fn set_media_privacy_policy(
        &self,
        centralized_enabled: bool,
        allow_for_private: bool,
        logos_storage_api_url: Option<String>,
    ) -> impl std::future::Future<Output = SdkResult<MediaPrivacyPolicy>> + Send;

    fn resolve_nft_metadata(
        &self,
        uri: &str,
        standard: crate::nft::NftMetadataStandard,
        is_private_account: bool,
    ) -> impl std::future::Future<Output = SdkResult<ResolvedNftMetadataView>> + Send;

    fn upload_nft_media(
        &self,
        file_path: &std::path::Path,
        mime_type: Option<&str>,
        advertise: bool,
    ) -> impl std::future::Future<Output = SdkResult<LogosStorageUploadResult>> + Send;

    fn prepare_media_staging_path(
        &self,
        uri: &str,
        media_kind: MediaKind,
    ) -> impl std::future::Future<Output = SdkResult<std::path::PathBuf>> + Send;

    fn ingest_nft_media_file(
        &self,
        uri: &str,
        media_kind: MediaKind,
        staged_file_path: &std::path::Path,
        mime_type: Option<&str>,
        standard: crate::nft::NftMetadataStandard,
        is_private_account: bool,
    ) -> impl std::future::Future<Output = SdkResult<MediaIngestResult>> + Send;

    fn derive_nft_membership_public_key(
        &self,
        collection_id: AccountId,
        nft_program_id: Option<AccountId>,
    ) -> impl std::future::Future<Output = SdkResult<MembershipPublicKeyView>> + Send;

    fn generate_collection_membership_proof(
        &self,
        req: MembershipProofRequest,
    ) -> impl std::future::Future<Output = SdkResult<GeneratedMembershipProof>> + Send;

    fn verify_nft_membership_proof(
        &self,
        req: VerifyMembershipProofRequest,
    ) -> impl std::future::Future<Output = SdkResult<MembershipVerificationOutcome>> + Send;

    fn list_known_mint_collections(
        &self,
    ) -> impl std::future::Future<Output = SdkResult<Vec<crate::nft::MintCollectionView>>> + Send;

    fn inspect_mint_collection(
        &self,
        config_or_def_id: AccountId,
    ) -> impl std::future::Future<Output = SdkResult<crate::nft::MintCollectionView>> + Send;

    fn get_minted_copy_info(
        &self,
        holding_account_id: AccountId,
        definition_id: AccountId,
        config_id_opt: Option<AccountId>,
    ) -> impl std::future::Future<Output = SdkResult<Option<crate::nft::MintedCopyInfoView>>> + Send;

    fn propose_claim_minted_nft(
        &self,
        session_id: &SessionId,
        config_id: AccountId,
        payer_account_id: AccountId,
        holding_account_id_opt: Option<AccountId>,
        prompt_opt: Option<String>,
    ) -> impl std::future::Future<Output = SdkResult<crate::nft::ClaimMintedNftResult>> + Send;
}

mod dapp;
mod engine;
mod owner;

pub(super) async fn finish_and_sync_transaction(
    w: &mut WalletCore<TestnetSequencerClient>,
    tx_hash: common::HashType,
) -> anyhow::Result<()> {
    let (tx, block_id) = w.poller().poll_tx(tx_hash).await?;
    if let common::transaction::LeeTransaction::PrivacyPreserving(pp_tx) = tx {
        let block = w
            .get_block(block_id)
            .await?
            .ok_or_else(|| anyhow::anyhow!("Block {} including {} not found", block_id, tx_hash))?;
        let reverted = block
            .body
            .transactions
            .iter()
            .position(|included| included.hash() == tx_hash)
            .is_some_and(|position| block.body.is_reverted(position));
        let key_chain = w.storage_mut().key_chain_mut();
        let mut index = key_chain.build_latest_nullifier_index();
        key_chain.follow_transaction(&pp_tx.message, reverted, false, &mut index);
    }
    w.store_persistent_data()?;
    Ok(())
}

/// Decodes a token program actor state byte slice into a raw `u128` token balance.
/// Supports canonical 16-byte little-endian `u128` (`wrapped_token` / `native_token` layout),
/// 48-byte `TokenHolding` (`definition_id: [u8; 32]` + `balance: u128`), and 8-byte `u64`.
pub(super) fn decode_token_actor_balance(data: &[u8]) -> u128 {
    if data.is_empty() {
        return 0;
    }
    if data.len() == 16 {
        return u128::from_le_bytes(data.try_into().unwrap());
    }
    if data.len() == 48 {
        return u128::from_le_bytes(data[32..48].try_into().unwrap());
    }
    if data.len() == 8 {
        return u64::from_le_bytes(data.try_into().unwrap()) as u128;
    }
    0
}

pub(crate) fn is_private_account_local(
    kc: &wallet::storage::key_chain::UserKeyChain,
    account_id: AccountId,
) -> bool {
    kc.private_account(account_id).is_some()
        || kc.managed_private_account(account_id).is_some()
        || kc.shared_private_account(account_id).is_some()
}

pub(super) fn build_wallet_client_with_url(
    config_path: &std::path::Path,
    overrides: &WalletConfigOverrides,
) -> SdkResult<(TestnetSequencerClient, String)> {
    let mut wallet_config =
        WalletConfig::from_path_or_initialize_default(config_path).map_err(SdkError::Internal)?;
    wallet_config.apply_overrides(overrides.clone());
    let sequencer_url = wallet_config.sequencer.sequencer_addr.to_string();
    let inner_client =
        WalletCore::client_from_config(&wallet_config).map_err(SdkError::Internal)?;
    Ok((TestnetSequencerClient::new(inner_client), sequencer_url))
}

pub(super) fn build_wallet_client(
    config_path: &std::path::Path,
    overrides: &WalletConfigOverrides,
) -> SdkResult<TestnetSequencerClient> {
    let (client, _) = build_wallet_client_with_url(config_path, overrides)?;
    Ok(client)
}

pub(super) const MAX_AUTO_SYNC_BLOCK_GAP: u64 = 64;

pub(super) fn should_auto_sync_gap(tip: u64, last_synced: u64) -> bool {
    tip > last_synced && tip.saturating_sub(last_synced) <= MAX_AUTO_SYNC_BLOCK_GAP
}

/// Syncs the private-account nullifier cache only when the wallet trails chain tip by at most
/// `MAX_AUTO_SYNC_BLOCK_GAP` blocks, preventing unintentional thousand-block scans.
pub(super) async fn sync_if_within_gap(wallet: &mut WalletCore<TestnetSequencerClient>) {
    if let Ok(tip) = wallet.get_last_block_id().await {
        let last_synced = wallet.storage().last_synced_block();
        if should_auto_sync_gap(tip, last_synced) {
            let _ = wallet.sync_to_latest_block().await;
        } else if tip > last_synced {
            log::warn!(
                "Skipping automatic block sync: gap of {} blocks exceeds limit {}",
                tip.saturating_sub(last_synced),
                MAX_AUTO_SYNC_BLOCK_GAP
            );
        }
    }
}

pub(super) async fn ensure_private_sync_tip(wallet: &mut WalletCore<TestnetSequencerClient>) {
    if wallet.storage().last_synced_block() == 0 {
        let any_initialized = wallet
            .storage()
            .key_chain()
            .private_accounts()
            .any(|found| *found.account != lee::Account::default());
        if !any_initialized && wallet.start_at_chain_tip().await.is_ok() {
            let _ = wallet.store_persistent_data();
        }
    }
}

pub(super) fn resolve_account_label(
    wallet: &WalletCore<TestnetSequencerClient>,
    custom_labels: &HashMap<String, String>,
    account_id: AccountId,
    privacy: &AccountPrivacy,
) -> Option<String> {
    custom_labels
        .get(&account_id.to_string())
        .cloned()
        .or_else(|| {
            let target_privacy = match privacy {
                AccountPrivacy::Public => AccountIdWithPrivacy::Public(account_id),
                AccountPrivacy::Private => AccountIdWithPrivacy::Private(account_id),
            };
            wallet
                .storage()
                .labels_for_account(target_privacy)
                .next()
                .map(|l| l.as_ref().to_string())
        })
}

pub(super) fn parse_account_id(input: &str) -> SdkResult<AccountId> {
    let trimmed = input.trim();
    let clean = trimmed
        .strip_prefix("Public/")
        .or_else(|| trimmed.strip_prefix("public/"))
        .or_else(|| trimmed.strip_prefix("Private/"))
        .or_else(|| trimmed.strip_prefix("private/"))
        .unwrap_or(trimmed);
    clean
        .parse::<AccountId>()
        .map_err(|e| SdkError::InvalidArgument(format!("invalid account id '{}': {}", input, e)))
}

#[derive(Debug, Clone)]
pub(super) enum ParsedForeignRecipient {
    PublicForeign {
        account_id: AccountId,
        initial_key: lee_core::signing_key::SigningKeyState,
    },
    PrivateForeign {
        account_id: AccountId,
        npk: lee_core::NullifierPublicKey,
        vpk: lee_core::encryption::ViewingPublicKey,
    },
}

impl ParsedForeignRecipient {
    pub(super) fn account_id(&self) -> AccountId {
        match self {
            Self::PublicForeign { account_id, .. } | Self::PrivateForeign { account_id, .. } => {
                *account_id
            }
        }
    }

    pub(super) fn is_private(&self) -> bool {
        matches!(self, Self::PrivateForeign { .. })
    }
}

pub(super) fn export_public_key_hex(
    wallet: &WalletCore<TestnetSequencerClient>,
    account_id: AccountId,
) -> Option<String> {
    wallet
        .storage()
        .key_chain()
        .pub_account_secret(account_id)
        .map(|secret| lee::signature::initial_key(secret).to_string())
}

pub(super) fn export_private_receive_keys(
    wallet: &WalletCore<TestnetSequencerClient>,
    account_id: AccountId,
) -> Option<String> {
    wallet
        .storage()
        .key_chain()
        .managed_private_account(account_id)
        .map(|managed| {
            format!(
                "{}:{}",
                hex::encode(managed.keys.generate_nullifier_public_key().0),
                hex::encode(managed.vpk.to_bytes())
            )
        })
}

fn strip_case_insensitive_prefix<'a>(input: &'a str, prefixes: &[&str]) -> Option<&'a str> {
    let lower = input.to_ascii_lowercase();
    for prefix in prefixes {
        if lower.starts_with(prefix) {
            return Some(input[prefix.len()..].trim());
        }
    }
    None
}

pub(super) fn resolve_recipient_identity(
    kc: &wallet::storage::key_chain::UserKeyChain,
    to_account: AccountId,
    is_to_private: bool,
    foreign_recipient: Option<ParsedForeignRecipient>,
) -> wallet::AccountIdentity {
    match foreign_recipient {
        Some(ParsedForeignRecipient::PublicForeign {
            account_id,
            initial_key,
        }) => wallet::AccountIdentity::PublicForeign {
            account_id,
            initial_key,
        },
        Some(ParsedForeignRecipient::PrivateForeign {
            account_id,
            npk,
            vpk,
        }) => {
            if is_private_account_local(kc, account_id) {
                wallet::AccountIdentity::PrivateOwned(account_id)
            } else {
                wallet::AccountIdentity::PrivateForeign {
                    npk,
                    vpk,
                    kind: lee_core::PrivateAccountKind::Regular,
                }
            }
        }
        None => {
            if is_to_private {
                wallet::AccountIdentity::PrivateOwned(to_account)
            } else {
                wallet::AccountIdentity::PublicNoSign(to_account)
            }
        }
    }
}

pub(super) fn strip_hex_prefix(s: &str) -> &str {
    s.strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .unwrap_or(s)
        .trim()
}

fn decode_private_keys_pair(npk_hex: &str, vpk_hex: &str) -> SdkResult<ParsedForeignRecipient> {
    let npk_raw = hex::decode(strip_hex_prefix(npk_hex))
        .map_err(|e| SdkError::InvalidArgument(format!("Invalid private npk hex: {}", e)))?;
    let npk_bytes: [u8; 32] = npk_raw.try_into().map_err(|v: Vec<u8>| {
        SdkError::InvalidArgument(format!(
            "Invalid private npk length: expected 32 bytes, got {}",
            v.len()
        ))
    })?;

    let vpk_raw = hex::decode(strip_hex_prefix(vpk_hex))
        .map_err(|e| SdkError::InvalidArgument(format!("Invalid private vpk hex: {}", e)))?;
    let vpk = lee_core::encryption::ViewingPublicKey::from_bytes(vpk_raw)
        .map_err(|e| SdkError::InvalidArgument(format!("Invalid private vpk: {}", e)))?;

    let npk = lee_core::NullifierPublicKey(npk_bytes);
    let identity = wallet::AccountIdentity::PrivateForeign {
        npk,
        vpk: vpk.clone(),
        kind: lee_core::PrivateAccountKind::Regular,
    };
    let account_id = identity.account_id();

    Ok(ParsedForeignRecipient::PrivateForeign {
        account_id,
        npk,
        vpk,
    })
}

/// Parses native LEZ external recipient material when provided instead of an address:
/// - Initial public key (66-char hex `SigningKeyState`, optionally prefixed with `PublicKey/`).
/// - Private receive keys (`<npk_hex>:<vpk_hex>`, `<npk_hex>\n<vpk_hex>`, or `<npk_hex> <vpk_hex>`,
///   optionally prefixed with `PrivateKeys/`).
///
/// Returns `Ok(None)` for standard Base58 addresses, `Public/...`, `Private/...`, or `.lez` names.
pub(super) fn parse_foreign_recipient(input: &str) -> SdkResult<Option<ParsedForeignRecipient>> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }

    let explicit_priv_keys =
        strip_case_insensitive_prefix(trimmed, &["privatekeys/", "private-keys:", "privatekeys:"]);
    let priv_candidate = explicit_priv_keys.unwrap_or(trimmed);

    if let Some((left, right)) = priv_candidate
        .split_once(':')
        .or_else(|| priv_candidate.split_once('\n'))
        .or_else(|| priv_candidate.split_once(char::is_whitespace))
    {
        let left_clean = strip_hex_prefix(left);
        let right_clean = strip_hex_prefix(right);
        let looks_like_hex_pair = (left_clean.len() == 64 && !right_clean.is_empty())
            && left_clean.chars().all(|c| c.is_ascii_hexdigit())
            && right_clean.chars().all(|c| c.is_ascii_hexdigit());
        if explicit_priv_keys.is_some() || looks_like_hex_pair {
            return decode_private_keys_pair(left_clean, right_clean).map(Some);
        }
    } else if explicit_priv_keys.is_some() {
        return Err(SdkError::InvalidArgument(
            "Private receive keys must be formatted as '<npk_hex>:<vpk_hex>'".into(),
        ));
    }

    let explicit_pub_key =
        strip_case_insensitive_prefix(trimmed, &["publickey/", "public-key:", "publickey:"]);
    let pub_candidate = strip_hex_prefix(explicit_pub_key.unwrap_or(trimmed));
    let looks_like_initial_key_hex =
        pub_candidate.len() == 66 && pub_candidate.chars().all(|c| c.is_ascii_hexdigit());

    if explicit_pub_key.is_some() || looks_like_initial_key_hex {
        let initial_key = pub_candidate
            .parse::<lee_core::signing_key::SigningKeyState>()
            .map_err(|e| SdkError::InvalidArgument(format!("Invalid initial public key: {}", e)))?;
        let identity = wallet::AccountIdentity::public_foreign(initial_key).ok_or_else(|| {
            SdkError::InvalidArgument(
                "Provided key cannot be used as an account initial public key".into(),
            )
        })?;
        return Ok(Some(ParsedForeignRecipient::PublicForeign {
            account_id: identity.account_id(),
            initial_key,
        }));
    }

    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_public_foreign_initial_key_roundtrip() {
        let secret = lee::signature::PublicAccountSecret::new([7u8; 32]);
        let initial = lee::signature::initial_key(&secret);
        let expected_id = AccountId::for_initial_key(&initial).expect("valid initial key");

        for input in [
            initial.to_string(),
            format!("PublicKey/{}", initial),
            format!("0x{}", initial),
        ] {
            match parse_foreign_recipient(&input).expect("parse should succeed") {
                Some(ParsedForeignRecipient::PublicForeign {
                    account_id,
                    initial_key,
                }) => {
                    assert_eq!(account_id, expected_id);
                    assert_eq!(initial_key, initial);
                }
                other => panic!("unexpected parsed variant: {:?}", other),
            }
        }
    }

    #[test]
    fn parse_private_foreign_keys_roundtrip() {
        let npk = lee_core::NullifierPublicKey([0x11; 32]);
        let vpk = lee_core::encryption::ViewingPublicKey::from_seed(&[0x22; 32], &[0x33; 32]);
        let npk_hex = hex::encode(npk.0);
        let vpk_hex = hex::encode(vpk.to_bytes());
        let expected_id =
            AccountId::for_private_account(&npk, &vpk, &lee_core::PrivateAccountKind::Regular);

        for input in [
            format!("{}:{}", npk_hex, vpk_hex),
            format!("{}\n{}", npk_hex, vpk_hex),
            format!("{} {}", npk_hex, vpk_hex),
            format!("PrivateKeys/{}:{}", npk_hex, vpk_hex),
        ] {
            match parse_foreign_recipient(&input).expect("parse should succeed") {
                Some(ParsedForeignRecipient::PrivateForeign {
                    account_id,
                    npk: parsed_npk,
                    vpk: parsed_vpk,
                }) => {
                    assert_eq!(account_id, expected_id);
                    assert_eq!(parsed_npk, npk);
                    assert_eq!(parsed_vpk.to_bytes(), vpk.to_bytes());
                }
                other => panic!("unexpected parsed variant: {:?}", other),
            }
        }
    }

    #[test]
    fn standard_addresses_and_invalid_explicit_keys() {
        let secret = lee::signature::PublicAccountSecret::new([9u8; 32]);
        let id = AccountId::for_initial_key(&lee::signature::initial_key(&secret)).unwrap();
        assert!(parse_foreign_recipient(&id.to_string()).unwrap().is_none());
        assert!(
            parse_foreign_recipient(&format!("Public/{}", id))
                .unwrap()
                .is_none()
        );
        assert!(parse_foreign_recipient("alice.lez").unwrap().is_none());

        assert!(parse_foreign_recipient("PublicKey/badhex").is_err());
        assert!(parse_foreign_recipient("PrivateKeys/deadbeef").is_err());
        assert!(parse_foreign_recipient("PrivateKeys/deadbeef:cafe").is_err());
    }

    #[test]
    fn auto_sync_gap_guard_bounds_scans() {
        assert!(!should_auto_sync_gap(100, 100));
        assert!(!should_auto_sync_gap(90, 100));
        assert!(should_auto_sync_gap(101, 100));
        assert!(should_auto_sync_gap(100 + MAX_AUTO_SYNC_BLOCK_GAP, 100));
        assert!(!should_auto_sync_gap(
            100 + MAX_AUTO_SYNC_BLOCK_GAP + 1,
            100
        ));
        assert!(!should_auto_sync_gap(23_066, 13_197));
    }
}
