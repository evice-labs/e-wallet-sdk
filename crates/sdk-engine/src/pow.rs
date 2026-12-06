//! EmPoWer Proof-of-Work (PoW) Mining & L1 ➝ LEZ Channel Bridge Engine.
//!
//! Communicates directly with:
//! 1. The local `logos-blockchain` L1 node HTTP API (`LOGOS_L1_NODE_URL`, default
//!    `http://127.0.0.1:8080`) using the canonical `nodes/api-common/src/paths.rs` endpoints
//!    (`PUT /pow/mining/start`, `PUT /pow/mining/stop`, `PUT /pow/auto-claim/start`,
//!    `GET /pow/status`, `GET /pow/rewards/claimable`, `POST /pow/claim`,
//!    `GET /wallet/{public_key}/balance`, `POST /wallet/transactions/transfer-funds`, and
//!    `POST /channel/deposit`).
//! 2. The configured LEZ v0.4 sequencer JSON-RPC (`getChannelId`) to resolve the authoritative
//!    L1 bridge `channel_id` and encode Borsh `bridge_core::DepositMetadata`.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;

use blake2::digest::Digest as _;
use bridge_core::{DepositMetadata, DepositRecipient};
use lee::{AccountId, PublicAccountEvidence};
use lee_core::signing_key::SigningKeyState;
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;
use url::Url;
use wallet::WalletCore;

use crate::client::TestnetSequencerClient;
use crate::error::{SdkError, SdkResult};
use crate::store::PersistentStore;

/// Default L1 Bedrock Node HTTP endpoint (`logos-blockchain-node`).
pub const DEFAULT_L1_NODE_URL: &str = "http://127.0.0.1:8080";

/// Canonical `logos-blockchain` HTTP API paths (`nodes/api-common/src/paths.rs`).
pub const PATH_POW_START_MINING: &str = "/pow/mining/start";
pub const PATH_POW_STOP_MINING: &str = "/pow/mining/stop";
pub const PATH_POW_START_AUTO_CLAIM: &str = "/pow/auto-claim/start";
pub const PATH_POW_CLAIM: &str = "/pow/claim";
pub const PATH_POW_CLAIMABLE_REWARDS: &str = "/pow/rewards/claimable";
pub const PATH_POW_STATUS: &str = "/pow/status";
pub const PATH_CHANNEL_DEPOSIT: &str = "/channel/deposit";
pub const PATH_WALLET_TRANSFER_FUNDS: &str = "/wallet/transactions/transfer-funds";
pub const PATH_CRYPTARCHIA_TRANSACTION_PREFIX: &str = "/cryptarchia/transaction/";

const UTXO_SPLIT_POLL_ATTEMPTS: usize = 6;
const UTXO_SPLIT_POLL_INTERVAL: Duration = Duration::from_secs(1);

/// Minimum L1 atomic units reserved for transaction fees when splitting a single UTXO note.
pub const MIN_L1_FEE_RESERVE_UNITS: u64 = 100_000;

fn wallet_balance_path(public_key: &str) -> String {
    format!("/wallet/{public_key}/balance")
}

/// Live EmPoWer PoW mining and L1 bridge state returned to the caller.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PowStatusView {
    pub is_mining: bool,
    pub claimable_tickets: u64,
    pub unbridged_balance: String,
    pub formatted_unbridged_balance: String,
    pub are_rewards_enabled: bool,
    pub auto_claim_armed: bool,
    pub funding_public_key: Option<String>,
    pub node_online: bool,
    pub l1_node_url: String,
    pub status_detail: String,
}

/// Result of an authentic L1 ➝ LEZ `channelDeposit` submission.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChannelDepositResult {
    pub tx_hash: String,
    pub amount_deposited: String,
    pub recipient_account_id: String,
    pub channel_id: String,
    pub deposit_op_id: String,
    pub receipt_account_id: String,
}

/// Deterministic settlement status of an L1 ➝ LEZ `channelDeposit` transaction.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BridgeDepositStatusView {
    pub tx_hash: String,
    /// `"l1_submitted"` | `"l1_included"` | `"finalized"` | `"l1_offline"`
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deposit_op_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub receipt_account_id: Option<String>,
    pub l1_included: bool,
    pub lez_minted: bool,
}

#[derive(Debug, Clone, Deserialize)]
struct L1ClaimTargetStatus {
    pub public_key: String,
    #[serde(default)]
    #[allow(dead_code)]
    pub threshold: u64,
    #[serde(default)]
    pub balance: Option<u64>,
}

#[derive(Debug, Clone, Deserialize)]
struct L1AutoClaimStatus {
    #[serde(default)]
    pub is_armed: bool,
    #[serde(default)]
    pub targets: Vec<L1ClaimTargetStatus>,
}

/// Deserializes `PoWStatus` from `GET /pow/status` on `logos-blockchain-node`.
#[derive(Debug, Clone, Deserialize)]
struct L1PowStatusResponse {
    #[serde(default)]
    pub is_mining: bool,
    #[serde(default)]
    pub are_rewards_enabled: bool,
    #[serde(default)]
    pub auto_claim: Option<L1AutoClaimStatus>,
}

/// Deserializes `ClaimableRewardsInfo` from `GET /pow/rewards/claimable`.
#[derive(Debug, Clone, Deserialize)]
struct L1ClaimableRewardsResponse {
    #[serde(default)]
    pub claimable_tickets: usize,
}

/// Deserializes `WalletBalanceResponseBody` from `GET /wallet/{public_key}/balance`.
#[derive(Debug, Clone, Deserialize)]
struct L1WalletBalanceResponse {
    #[serde(default)]
    pub balance: u64,
    #[serde(default)]
    pub notes: BTreeMap<String, u64>,
}

/// Deserializes `ChannelDepositResponseBody` from `POST /channel/deposit`.
#[derive(Debug, Clone, Deserialize)]
struct L1ChannelDepositResponse {
    pub hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NoteSelection {
    Exact(Vec<String>),
    NeedsSplit,
    Insufficient { available: u64 },
}

/// Orchestrator for authentic `logos-blockchain` L1 PoW mining and L1 ➝ LEZ channel bridging.
pub struct PowBridgeManager {
    l1_node_url: String,
}

impl Default for PowBridgeManager {
    fn default() -> Self {
        Self::new()
    }
}

impl PowBridgeManager {
    pub fn new() -> Self {
        let l1_node_url = std::env::var("LOGOS_L1_NODE_URL")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| DEFAULT_L1_NODE_URL.to_string());

        Self::with_url(l1_node_url)
    }

    pub fn with_url(l1_node_url: String) -> Self {
        Self {
            l1_node_url: l1_node_url.trim().trim_end_matches('/').to_string(),
        }
    }

    pub fn l1_node_url(&self) -> &str {
        &self.l1_node_url
    }

    /// Starts EmPoWer PoW mining on the connected L1 node (`PUT /pow/mining/start`) and arms
    /// auto-claim (`PUT /pow/auto-claim/start`).
    pub async fn start_mining(&self) -> SdkResult<PowStatusView> {
        let url = self.l1_node_url.clone();
        tokio::task::spawn_blocking(move || {
            http_request(&url, "PUT", PATH_POW_START_MINING, None)?;
            let _ = http_request(&url, "PUT", PATH_POW_START_AUTO_CLAIM, None);
            Ok::<(), String>(())
        })
        .await
        .map_err(|e| SdkError::Internal(anyhow::anyhow!("L1 worker join error: {e}")))?
        .map_err(|e| SdkError::Internal(anyhow::anyhow!("{e}")))?;

        Ok(self.status().await)
    }

    /// Stops EmPoWer PoW mining on the connected L1 node (`PUT /pow/mining/stop`).
    pub async fn stop_mining(&self) -> SdkResult<PowStatusView> {
        let url = self.l1_node_url.clone();
        tokio::task::spawn_blocking(move || http_request(&url, "PUT", PATH_POW_STOP_MINING, None))
            .await
            .map_err(|e| SdkError::Internal(anyhow::anyhow!("L1 worker join error: {e}")))?
            .map_err(|e| SdkError::Internal(anyhow::anyhow!("{e}")))?;

        Ok(self.status().await)
    }

    /// Queries authentic L1 node PoW status, claimable tickets, and spendable L1 wallet balance.
    pub async fn status(&self) -> PowStatusView {
        let url = self.l1_node_url.clone();
        match tokio::task::spawn_blocking(move || fetch_l1_snapshot(&url)).await {
            Ok(Ok(snapshot)) => {
                let detail = if snapshot.is_mining {
                    format!("L1 node online ({}) — mining active", snapshot.l1_node_url)
                } else if snapshot.funding_public_key.is_none() {
                    format!(
                        "L1 node online ({}), no pow.auto_claim targets configured",
                        snapshot.l1_node_url
                    )
                } else {
                    format!("L1 node online ({})", snapshot.l1_node_url)
                };
                PowStatusView {
                    is_mining: snapshot.is_mining,
                    claimable_tickets: snapshot.claimable_tickets,
                    unbridged_balance: snapshot.balance.to_string(),
                    formatted_unbridged_balance: format_units_with_commas(u128::from(
                        snapshot.balance,
                    )),
                    are_rewards_enabled: snapshot.are_rewards_enabled,
                    auto_claim_armed: snapshot.auto_claim_armed,
                    funding_public_key: snapshot.funding_public_key,
                    node_online: true,
                    l1_node_url: snapshot.l1_node_url,
                    status_detail: detail,
                }
            }
            Ok(Err(err)) => self.offline_view(err),
            Err(err) => self.offline_view(format!("L1 telemetry task error: {err}")),
        }
    }

    fn offline_view(&self, detail: String) -> PowStatusView {
        PowStatusView {
            is_mining: false,
            claimable_tickets: 0,
            unbridged_balance: "0".to_string(),
            formatted_unbridged_balance: "0.00".to_string(),
            are_rewards_enabled: false,
            auto_claim_armed: false,
            funding_public_key: None,
            node_online: false,
            l1_node_url: self.l1_node_url.clone(),
            status_detail: detail,
        }
    }
}

struct L1Snapshot {
    is_mining: bool,
    are_rewards_enabled: bool,
    auto_claim_armed: bool,
    claimable_tickets: u64,
    funding_public_key: Option<String>,
    balance: u64,
    l1_node_url: String,
}

fn pick_funding_target(targets: &[L1ClaimTargetStatus]) -> Option<&L1ClaimTargetStatus> {
    targets
        .iter()
        .filter(|t| !t.public_key.trim().is_empty())
        .max_by_key(|t| t.balance.unwrap_or(0))
}

fn fetch_l1_snapshot(base_url: &str) -> Result<L1Snapshot, String> {
    let status_body = http_request(base_url, "GET", PATH_POW_STATUS, None)?;
    let pow_status: L1PowStatusResponse = serde_json::from_str(&status_body)
        .map_err(|e| format!("Invalid /pow/status JSON from L1 node: {e}"))?;

    let claimable_tickets = match http_request(base_url, "GET", PATH_POW_CLAIMABLE_REWARDS, None) {
        Ok(body) => serde_json::from_str::<L1ClaimableRewardsResponse>(&body)
            .map(|r| u64::try_from(r.claimable_tickets).unwrap_or(u64::MAX))
            .unwrap_or(0),
        Err(_) => 0,
    };

    let auto_claim = pow_status.auto_claim.as_ref();
    let auto_claim_armed = auto_claim.is_some_and(|ac| ac.is_armed);
    let selected_target = auto_claim.and_then(|ac| pick_funding_target(&ac.targets));
    let funding_public_key = selected_target.map(|t| t.public_key.clone());

    let balance = if let Some(pk) = funding_public_key.as_deref() {
        match http_request(base_url, "GET", &wallet_balance_path(pk), None) {
            Ok(bal_body) => serde_json::from_str::<L1WalletBalanceResponse>(&bal_body)
                .map(|w| w.balance)
                .unwrap_or_else(|_| selected_target.and_then(|t| t.balance).unwrap_or(0)),
            Err(_) => selected_target.and_then(|t| t.balance).unwrap_or(0),
        }
    } else {
        0
    };

    Ok(L1Snapshot {
        is_mining: pow_status.is_mining,
        are_rewards_enabled: pow_status.are_rewards_enabled,
        auto_claim_armed,
        claimable_tickets,
        funding_public_key,
        balance,
        l1_node_url: base_url.to_string(),
    })
}

/// Encodes the canonical LEZ Bridge `DepositMetadata` for a transparent `Public` account
/// (`DepositRecipient::Identified(PublicAccountEvidence::Key(initial_key))`).
pub fn encode_public_channel_deposit_metadata(initial_key: SigningKeyState) -> Vec<u8> {
    let metadata = DepositMetadata {
        recipient: DepositRecipient::Identified(PublicAccountEvidence::Key(initial_key)),
    };
    borsh::to_vec(&metadata).expect("DepositMetadata should serialize")
}

/// Parses a deposit amount string (e.g., `"10000000"`, `"10,000,000.00"`, `"10000000 LOGOS"`)
/// into raw atomic units.
pub fn parse_deposit_amount(amount_str: &str, fallback_unbridged: u128) -> SdkResult<u128> {
    let cleaned = amount_str
        .trim()
        .trim_end_matches("LOGOS")
        .trim_end_matches("LEZ")
        .replace(',', "")
        .trim()
        .to_string();

    if cleaned.is_empty() {
        if fallback_unbridged > 0 {
            return Ok(fallback_unbridged);
        }
        return Err(SdkError::InvalidArgument(
            "Deposit amount cannot be empty".into(),
        ));
    }

    let integer_part = cleaned.split('.').next().unwrap_or(&cleaned).trim();
    let parsed = integer_part.parse::<u128>().map_err(|e| {
        SdkError::InvalidArgument(format!("Invalid deposit amount '{}': {}", amount_str, e))
    })?;

    if parsed == 0 {
        if fallback_unbridged > 0 {
            return Ok(fallback_unbridged);
        }
        return Err(SdkError::InvalidArgument(
            "Deposit amount must be greater than zero".into(),
        ));
    }

    Ok(parsed)
}

/// Selects exact L1 UTXO `NoteId` inputs covering `target` without overspending, while
/// guaranteeing at least one positive L1 UTXO note remains unspent outside `deposit.inputs` to
/// pay the L1 transaction fee.
pub fn select_utxo_notes(notes: &BTreeMap<String, u64>, target: u64) -> NoteSelection {
    let mut positive_notes: Vec<(&str, u64)> = notes
        .iter()
        .filter_map(|(id, &val)| (val > 0).then_some((id.as_str(), val)))
        .collect();

    let total: u64 = positive_notes
        .iter()
        .map(|(_, val)| *val)
        .fold(0u64, u64::saturating_add);
    if target == 0 || total <= target {
        return NoteSelection::Insufficient { available: total };
    }
    if positive_notes.len() < 2 {
        return NoteSelection::NeedsSplit;
    }
    if let Some((exact_id, _)) = positive_notes.iter().find(|(_, val)| *val == target) {
        return NoteSelection::Exact(vec![(*exact_id).to_string()]);
    }

    // Sort descending and truncate to keep subset search fast while covering largest notes first.
    positive_notes.sort_by_key(|a| std::cmp::Reverse(a.1));
    positive_notes.truncate(64);

    let mut suffix_sums = vec![0u64; positive_notes.len() + 1];
    for i in (0..positive_notes.len()).rev() {
        suffix_sums[i] = suffix_sums[i + 1].saturating_add(positive_notes[i].1);
    }

    let mut chosen = Vec::new();
    if find_exact_subset(&positive_notes, &suffix_sums, 0, target, &mut chosen) {
        NoteSelection::Exact(chosen.into_iter().map(str::to_string).collect())
    } else {
        NoteSelection::NeedsSplit
    }
}

/// Computes the maximum depositable L1 amount from spendable UTXO notes while reserving
/// sufficient balance for the L1 `MantleTx` fee.
pub fn resolve_max_deposit_amount(notes: &BTreeMap<String, u64>) -> SdkResult<u64> {
    let positive_notes: Vec<(&str, u64)> = notes
        .iter()
        .filter_map(|(id, &val)| (val > 0).then_some((id.as_str(), val)))
        .collect();

    if positive_notes.is_empty() {
        return Err(SdkError::InsufficientBalance {
            available: 0,
            required: 1,
        });
    }

    let total: u64 = positive_notes
        .iter()
        .map(|(_, val)| *val)
        .fold(0u64, u64::saturating_add);

    if positive_notes.len() >= 2 {
        let min_val = positive_notes
            .iter()
            .map(|(_, val)| *val)
            .min()
            .unwrap_or(0);
        return Ok(total.saturating_sub(min_val));
    }

    let only_val = positive_notes[0].1;
    if only_val > MIN_L1_FEE_RESERVE_UNITS {
        Ok(only_val - MIN_L1_FEE_RESERVE_UNITS)
    } else {
        Err(SdkError::InvalidArgument(
            "Remaining L1 UTXO balance is reserved for L1 transaction fees. Mine additional rewards before bridging."
                .into(),
        ))
    }
}

fn find_exact_subset<'a>(
    notes: &[(&'a str, u64)],
    suffix_sums: &[u64],
    idx: usize,
    remaining: u64,
    chosen: &mut Vec<&'a str>,
) -> bool {
    if remaining == 0 {
        return true;
    }
    if idx >= notes.len() || suffix_sums[idx] < remaining {
        return false;
    }
    let (id, val) = notes[idx];
    if val <= remaining {
        chosen.push(id);
        if find_exact_subset(notes, suffix_sums, idx + 1, remaining - val, chosen) {
            return true;
        }
        chosen.pop();
    }
    find_exact_subset(notes, suffix_sums, idx + 1, remaining, chosen)
}

/// Executes an authentic L1 ➝ LEZ `channelDeposit` for `recipient_account_id`:
/// 1. Verifies wallet unlock state and that `recipient_account_id` is a `Public` account.
/// 2. Resolves the authoritative LEZ `channel_id` from the connected LEZ v0.4 sequencer.
/// 3. Claims any pending L1 PoW reward tickets (`POST /pow/claim`) and queries L1 UTXOs.
/// 4. Selects exact L1 `NoteId`s (splitting a UTXO via `/wallet/transactions/transfer-funds` if needed).
/// 5. Submits `POST /channel/deposit` with canonical Borsh `DepositMetadata` and returns the L1 tx hash.
pub async fn execute_channel_deposit(
    pow_mgr: &Arc<PowBridgeManager>,
    wallet_mutex: &Arc<Mutex<Option<WalletCore<TestnetSequencerClient>>>>,
    store_mutex: &Arc<Mutex<PersistentStore>>,
    recipient_account_id: AccountId,
    amount_str: &str,
) -> SdkResult<ChannelDepositResult> {
    {
        let store = store_mutex.lock().await;
        if store.state().locked {
            return Err(SdkError::WalletLocked);
        }
    }

    // Guardrail: Reject private accounts (Asymmetric Deposit Trap) & extract real SigningKeyState.
    let (client, recipient_initial_key) = {
        let guard = wallet_mutex.lock().await;
        let wallet = guard.as_ref().ok_or(SdkError::WalletLocked)?;
        let kc = wallet.storage().key_chain();
        if crate::api::is_private_account_local(kc, recipient_account_id) {
            return Err(SdkError::InvalidArgument(
                "Private accounts cannot receive transparent L1 channel deposits (Asymmetric Deposit Trap). Please select a Public account.".into(),
            ));
        }

        let initial_key = wallet
            .get_account_initial_key(recipient_account_id)
            .ok_or_else(|| {
                SdkError::InvalidArgument(format!(
                    "Recipient public account '{}' is missing its initial SigningKeyState in keystore",
                    recipient_account_id
                ))
            })?;

        (wallet.client().clone(), initial_key)
    };

    // Resolve the authoritative LEZ v0.4 L1 bridge channel_id from the connected sequencer.
    let channel_id = client
        .get_channel_id()
        .await
        .map_err(|e| SdkError::Internal(anyhow::anyhow!("Failed to query LEZ channel_id: {e}")))?;
    if channel_id.len() != 64 || !channel_id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(SdkError::Internal(anyhow::anyhow!(
            "Sequencer returned malformed channel_id '{}'",
            channel_id
        )));
    }

    let metadata_bytes = encode_public_channel_deposit_metadata(recipient_initial_key);
    let l1_url = pow_mgr.l1_node_url().to_string();
    let amount_input = amount_str.to_string();

    tokio::task::spawn_blocking(move || {
        submit_l1_channel_deposit(
            &l1_url,
            &channel_id,
            metadata_bytes,
            &amount_input,
            recipient_account_id,
        )
    })
    .await
    .map_err(|e| SdkError::Internal(anyhow::anyhow!("L1 deposit task failed: {e}")))?
}

fn submit_l1_channel_deposit(
    l1_url: &str,
    channel_id: &str,
    metadata_bytes: Vec<u8>,
    amount_str: &str,
    recipient_account_id: AccountId,
) -> SdkResult<ChannelDepositResult> {
    // 1. Check L1 PoW status & claim ready reward tickets if any exist.
    let status_body = http_request(l1_url, "GET", PATH_POW_STATUS, None)
        .map_err(|e| SdkError::Internal(anyhow::anyhow!("L1 node offline: {e}")))?;
    let pow_status: L1PowStatusResponse = serde_json::from_str(&status_body).map_err(|e| {
        SdkError::Internal(anyhow::anyhow!(
            "Invalid /pow/status JSON from L1 node: {e}"
        ))
    })?;

    if let Ok(claim_str) = http_request(l1_url, "GET", PATH_POW_CLAIMABLE_REWARDS, None)
        && let Ok(claim_info) = serde_json::from_str::<L1ClaimableRewardsResponse>(&claim_str)
        && claim_info.claimable_tickets > 0
    {
        http_request(
            l1_url,
            "POST",
            PATH_POW_CLAIM,
            Some("{\"claim_address\":null}"),
        )
        .map_err(|e| SdkError::Internal(anyhow::anyhow!("L1 POST /pow/claim failed: {e}")))?;
    }

    // 2. Identify the active L1 funding key configured under pow.auto_claim.targets.
    let funding_pk = pow_status
        .auto_claim
        .as_ref()
        .and_then(|ac| pick_funding_target(&ac.targets))
        .map(|t| t.public_key.clone())
        .ok_or_else(|| {
            SdkError::Internal(anyhow::anyhow!(
                "L1 node has no pow.auto_claim funding public key configured for channel deposits"
            ))
        })?;

    // 3. Query spendable L1 UTXO balance & notes.
    let wallet_body = http_request(l1_url, "GET", &wallet_balance_path(&funding_pk), None)
        .map_err(|e| SdkError::Internal(anyhow::anyhow!("Failed to query L1 balance: {e}")))?;
    let wallet_bal: L1WalletBalanceResponse = serde_json::from_str(&wallet_body)
        .map_err(|e| SdkError::Internal(anyhow::anyhow!("Invalid L1 wallet balance JSON: {e}")))?;

    let amount_u64 = if amount_str.trim().is_empty() {
        resolve_max_deposit_amount(&wallet_bal.notes)?
    } else {
        let requested_u128 = parse_deposit_amount(amount_str, 0)?;
        let parsed = u64::try_from(requested_u128).map_err(|_| {
            SdkError::InvalidArgument(format!(
                "Deposit amount {} exceeds L1 u64 maximum",
                requested_u128
            ))
        })?;
        if parsed > wallet_bal.balance {
            return Err(SdkError::InsufficientBalance {
                available: u128::from(wallet_bal.balance),
                required: requested_u128,
            });
        }
        if parsed == wallet_bal.balance {
            return Err(SdkError::InvalidArgument(
                "Deposit amount cannot consume 100% of L1 UTXO balance; at least one L1 UTXO note must remain unspent to pay L1 transaction fees."
                    .into(),
            ));
        }
        parsed
    };

    // 4. Select exact L1 NoteId(s), splitting a note if no exact combination matches.
    let input_notes = match select_utxo_notes(&wallet_bal.notes, amount_u64) {
        NoteSelection::Exact(notes) => notes,
        NoteSelection::Insufficient { available } => {
            return Err(SdkError::InsufficientBalance {
                available: u128::from(available),
                required: u128::from(amount_u64),
            });
        }
        NoteSelection::NeedsSplit => {
            let split_body = serde_json::json!({
                "tip": null,
                "change_public_key": funding_pk,
                "funding_public_keys": [funding_pk],
                "recipient_public_key": funding_pk,
                "amount": amount_u64
            });
            http_request(
                l1_url,
                "POST",
                PATH_WALLET_TRANSFER_FUNDS,
                Some(&split_body.to_string()),
            )
            .map_err(|e| {
                SdkError::Internal(anyhow::anyhow!(
                    "Failed to split L1 UTXO note for deposit: {e}"
                ))
            })?;

            let mut matched_notes = None;
            for _ in 0..UTXO_SPLIT_POLL_ATTEMPTS {
                std::thread::sleep(UTXO_SPLIT_POLL_INTERVAL);
                if let Ok(polled_body) =
                    http_request(l1_url, "GET", &wallet_balance_path(&funding_pk), None)
                    && let Ok(polled) =
                        serde_json::from_str::<L1WalletBalanceResponse>(&polled_body)
                    && let NoteSelection::Exact(notes) =
                        select_utxo_notes(&polled.notes, amount_u64)
                {
                    matched_notes = Some(notes);
                    break;
                }
            }
            matched_notes.ok_or_else(|| {
                SdkError::Internal(anyhow::anyhow!(
                    "Submitted L1 UTXO split transaction for {} units; please retry Bridge Tokens after L1 block inclusion",
                    amount_u64
                ))
            })?
        }
    };

    // 5. Submit canonical ChannelDepositRequestBody to POST /channel/deposit.
    let deposit_payload = serde_json::json!({
        "tip": null,
        "deposit": {
            "channel_id": channel_id,
            "inputs": input_notes,
            "metadata": metadata_bytes,
        },
        "change_public_key": funding_pk,
        "funding_public_keys": [funding_pk],
        "max_tx_fee": u64::MAX
    });

    let dep_resp_body = http_request(
        l1_url,
        "POST",
        PATH_CHANNEL_DEPOSIT,
        Some(&deposit_payload.to_string()),
    )
    .map_err(|e| SdkError::Internal(anyhow::anyhow!("L1 POST /channel/deposit failed: {e}")))?;

    let dep_resp: L1ChannelDepositResponse = serde_json::from_str(&dep_resp_body).map_err(|e| {
        SdkError::Internal(anyhow::anyhow!(
            "Invalid POST /channel/deposit JSON response: {e}"
        ))
    })?;

    let channel_bytes = decode_hex_32(channel_id).map_err(|e| {
        SdkError::InvalidArgument(format!("Invalid channel_id hex '{channel_id}': {e}"))
    })?;
    let input_bytes = input_notes
        .iter()
        .map(|s| decode_hex_32(s))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| SdkError::Internal(anyhow::anyhow!("Invalid L1 input note hex: {e}")))?;
    let op_id = compute_deposit_op_id(channel_bytes, &input_bytes, &metadata_bytes)
        .map_err(|e| SdkError::Internal(anyhow::anyhow!("Failed to compute deposit_op_id: {e}")))?;
    let receipt_pda =
        bridge_core::deposit_receipt_account_id(bridge_core::bridge_account_id(), op_id);

    Ok(ChannelDepositResult {
        tx_hash: dep_resp.hash,
        amount_deposited: amount_u64.to_string(),
        recipient_account_id: recipient_account_id.to_string(),
        channel_id: channel_id.to_string(),
        deposit_op_id: hex::encode(op_id),
        receipt_account_id: receipt_pda.to_string(),
    })
}

const CHANNEL_DEPOSIT_OPCODE: u64 = 0x12;

fn decode_hex_32(s: &str) -> Result<[u8; 32], String> {
    let clean = s.trim().trim_start_matches("0x");
    let bytes = hex::decode(clean).map_err(|e| format!("Invalid 32-byte hex: {e}"))?;
    bytes
        .try_into()
        .map_err(|_| "Expected 32 bytes in hex field".to_string())
}

fn decode_fixed_32(val: &serde_json::Value) -> Result<[u8; 32], String> {
    if let Some(s) = val.as_str() {
        return decode_hex_32(s);
    }
    if let Some(arr) = val.as_array() {
        if arr.len() != 32 {
            return Err(format!("Expected 32-byte array, got {}", arr.len()));
        }
        let mut out = [0u8; 32];
        for (i, v) in arr.iter().enumerate() {
            let b = v
                .as_u64()
                .and_then(|n| u8::try_from(n).ok())
                .ok_or_else(|| "Invalid byte in 32-byte array".to_string())?;
            out[i] = b;
        }
        return Ok(out);
    }
    Err("Expected hex string or 32-byte array".to_string())
}

fn decode_bytes(val: &serde_json::Value) -> Result<Vec<u8>, String> {
    if let Some(arr) = val.as_array() {
        let mut out = Vec::with_capacity(arr.len());
        for v in arr {
            let b = v
                .as_u64()
                .and_then(|n| u8::try_from(n).ok())
                .ok_or_else(|| "Invalid byte in metadata array".to_string())?;
            out.push(b);
        }
        return Ok(out);
    }
    if let Some(s) = val.as_str() {
        let clean = s.trim().trim_start_matches("0x");
        return hex::decode(clean).map_err(|e| format!("Invalid metadata hex: {e}"));
    }
    Err("Expected byte array or hex string for metadata".to_string())
}

/// Computes the canonical Logos L1 `DepositOp::op_id()` (`[u8; 32]`):
/// `Blake2b256(b"OPERATION_ID_V1" || channel_id[32] || inputs.len() as u8 || inputs || (metadata.len() as u32).to_le_bytes() || metadata)`.
pub fn compute_deposit_op_id(
    channel_id: [u8; 32],
    inputs: &[[u8; 32]],
    metadata: &[u8],
) -> Result<[u8; 32], String> {
    let inputs_len = u8::try_from(inputs.len())
        .map_err(|_| format!("Too many deposit inputs: {}", inputs.len()))?;
    let meta_len = u32::try_from(metadata.len())
        .map_err(|_| format!("Deposit metadata too large: {}", metadata.len()))?;

    let mut hasher = blake2::Blake2b::<blake2::digest::typenum::U32>::new();
    hasher.update(b"OPERATION_ID_V1");
    hasher.update(channel_id);
    hasher.update([inputs_len]);
    for input in inputs {
        hasher.update(input);
    }
    hasher.update(meta_len.to_le_bytes());
    hasher.update(metadata);
    Ok(hasher.finalize().into())
}

/// Extracts and computes the canonical `deposit_op_id` from an L1 `GET /cryptarchia/transaction/:id`
/// `ApiSignedTransaction` JSON response (`opcode == 0x12` / `18`).
pub fn parse_l1_deposit_op_id(body: &str) -> Result<Option<[u8; 32]>, String> {
    let root: serde_json::Value =
        serde_json::from_str(body).map_err(|e| format!("Invalid L1 transaction JSON: {e}"))?;
    let Some(ops) = root.pointer("/mantle_tx/ops").and_then(|v| v.as_array()) else {
        return Err("Missing mantle_tx.ops in L1 transaction response".to_string());
    };

    for op in ops {
        let opcode = op.get("opcode").and_then(|v| v.as_u64());
        if opcode != Some(CHANNEL_DEPOSIT_OPCODE) {
            continue;
        }
        let payload = op
            .get("payload")
            .ok_or_else(|| "Missing payload on L1 ChannelDeposit op".to_string())?;
        let channel_val = payload
            .get("channel_id")
            .ok_or_else(|| "Missing payload.channel_id on L1 ChannelDeposit op".to_string())?;
        let channel_id = decode_fixed_32(channel_val)?;

        let inputs_arr = payload
            .get("inputs")
            .and_then(|v| v.as_array())
            .ok_or_else(|| "Missing payload.inputs on L1 ChannelDeposit op".to_string())?;
        let mut inputs = Vec::with_capacity(inputs_arr.len());
        for inp in inputs_arr {
            inputs.push(decode_fixed_32(inp)?);
        }

        let meta_val = payload
            .get("metadata")
            .ok_or_else(|| "Missing payload.metadata on L1 ChannelDeposit op".to_string())?;
        let metadata = decode_bytes(meta_val)?;

        return compute_deposit_op_id(channel_id, &inputs, &metadata).map(Some);
    }

    Ok(None)
}

async fn check_lez_deposit_receipt(
    client: &TestnetSequencerClient,
    op_id: [u8; 32],
) -> Result<(bool, AccountId), SdkError> {
    let bridge_program_id = bridge_core::bridge_account_id();
    let receipt_pda = bridge_core::deposit_receipt_account_id(bridge_program_id, op_id);
    let account =
        <TestnetSequencerClient as wallet::WalletSequencerClient>::get_account(client, receipt_pda)
            .await
            .map_err(|e| SdkError::Internal(anyhow::anyhow!("LEZ receipt query failed: {e:?}")))?;

    let minted = account
        .map(|acc| !acc.data.actor_state(bridge_program_id).is_empty())
        .unwrap_or(false);
    Ok((minted, receipt_pda))
}

/// Queries deterministic L1 ➝ LEZ bridge deposit settlement status:
/// 1. If `cached_deposit_op_id` is provided, checks the LEZ bridge deposit receipt PDA first
///    so already-finalized deposits resolve deterministically even if L1 is offline or pruned.
/// 2. Otherwise (or when not yet minted), checks L1 `GET /cryptarchia/transaction/:id`, resolves
///    `deposit_op_id` if missing, and checks the LEZ receipt PDA.
pub async fn query_bridge_deposit_status(
    pow_mgr: &PowBridgeManager,
    client: &TestnetSequencerClient,
    tx_hash: &str,
    cached_deposit_op_id: Option<&str>,
) -> SdkResult<BridgeDepositStatusView> {
    let hash_bytes = decode_hex_32(tx_hash).map_err(SdkError::InvalidArgument)?;
    let clean_hash = hex::encode(hash_bytes);

    let cached_op_id: Option<[u8; 32]> = cached_deposit_op_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(|s| decode_hex_32(s).ok());

    let bridge_program_id = bridge_core::bridge_account_id();
    let op_metadata = |op: Option<[u8; 32]>| -> (Option<String>, Option<String>) {
        match op {
            Some(id) => (
                Some(hex::encode(id)),
                Some(bridge_core::deposit_receipt_account_id(bridge_program_id, id).to_string()),
            ),
            None => (None, None),
        }
    };

    if let Some(op_id) = cached_op_id {
        let (minted, receipt_pda) = check_lez_deposit_receipt(client, op_id).await?;
        if minted {
            return Ok(BridgeDepositStatusView {
                tx_hash: clean_hash,
                status: "finalized".to_string(),
                deposit_op_id: Some(hex::encode(op_id)),
                receipt_account_id: Some(receipt_pda.to_string()),
                l1_included: true,
                lez_minted: true,
            });
        }
    }

    let l1_url = pow_mgr.l1_node_url().to_string();
    let l1_path = format!("{PATH_CRYPTARCHIA_TRANSACTION_PREFIX}{clean_hash}");
    let l1_resp = tokio::task::spawn_blocking(move || http_request(&l1_url, "GET", &l1_path, None))
        .await
        .map_err(|e| SdkError::Internal(anyhow::anyhow!("L1 status task panicked: {e}")))?;

    match l1_resp {
        Ok(body) => {
            let resolved_op = cached_op_id.or_else(|| parse_l1_deposit_op_id(&body).ok().flatten());
            if cached_op_id.is_none()
                && let Some(op_id) = resolved_op
            {
                let (minted, receipt_pda) = check_lez_deposit_receipt(client, op_id).await?;
                if minted {
                    return Ok(BridgeDepositStatusView {
                        tx_hash: clean_hash,
                        status: "finalized".to_string(),
                        deposit_op_id: Some(hex::encode(op_id)),
                        receipt_account_id: Some(receipt_pda.to_string()),
                        l1_included: true,
                        lez_minted: true,
                    });
                }
            }
            let (deposit_op_id, receipt_account_id) = op_metadata(resolved_op);
            Ok(BridgeDepositStatusView {
                tx_hash: clean_hash,
                status: "l1_included".to_string(),
                deposit_op_id,
                receipt_account_id,
                l1_included: true,
                lez_minted: false,
            })
        }
        Err(err) if err.starts_with("L1 HTTP 404") => {
            let (deposit_op_id, receipt_account_id) = op_metadata(cached_op_id);
            Ok(BridgeDepositStatusView {
                tx_hash: clean_hash,
                status: "l1_submitted".to_string(),
                deposit_op_id,
                receipt_account_id,
                l1_included: false,
                lez_minted: false,
            })
        }
        Err(_) => {
            let (deposit_op_id, receipt_account_id) = op_metadata(cached_op_id);
            Ok(BridgeDepositStatusView {
                tx_hash: clean_hash,
                status: "l1_offline".to_string(),
                deposit_op_id,
                receipt_account_id,
                l1_included: false,
                lez_minted: false,
            })
        }
    }
}

fn format_units_with_commas(amount: u128) -> String {
    let s = amount.to_string();
    let mut result = String::new();
    let chars: Vec<char> = s.chars().collect();
    let len = chars.len();
    for (i, c) in chars.into_iter().enumerate() {
        if i > 0 && (len - i).is_multiple_of(3) {
            result.push(',');
        }
        result.push(c);
    }
    format!("{result}.00")
}

/// Decodes an HTTP/1.1 `Transfer-Encoding: chunked` body.
fn decode_chunked_body(raw: &str) -> Result<String, String> {
    let mut out = String::new();
    let mut rest = raw;

    loop {
        let trimmed = rest.trim_start_matches("\r\n");
        let (size_line, after_size) = trimmed
            .split_once("\r\n")
            .ok_or_else(|| "Malformed HTTP chunked encoding".to_string())?;
        let hex_len = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(hex_len, 16)
            .map_err(|e| format!("Invalid HTTP chunk size '{hex_len}': {e}"))?;
        if chunk_len == 0 {
            break;
        }
        if after_size.len() < chunk_len {
            return Err("Truncated HTTP chunked response".to_string());
        }
        out.push_str(&after_size[..chunk_len]);
        rest = &after_size[chunk_len..];
    }

    Ok(out)
}

/// Minimal HTTP/1.1 client with strict validation, timeouts, and chunked response decoding
/// for communicating with local `logos-blockchain` L1 nodes.
fn http_request(
    base_url: &str,
    method: &str,
    path: &str,
    body: Option<&str>,
) -> Result<String, String> {
    let base = base_url.trim_end_matches('/');
    let full_url = format!("{base}{path}");
    let parsed = Url::parse(&full_url).map_err(|e| format!("Invalid L1 URL: {e}"))?;
    match parsed.scheme() {
        "http" => {}
        "https" => {
            return Err(
                "HTTPS is not supported for the local L1 node client; use plain HTTP (e.g. http://127.0.0.1:8080)".to_string(),
            );
        }
        other => return Err(format!("Unsupported L1 node URL scheme: '{other}'")),
    }

    let host = parsed.host_str().ok_or("Missing host in L1 URL")?;
    let port = parsed.port_or_known_default().unwrap_or(8080);
    let addr_str = format!("{host}:{port}");
    let request_target = match parsed.query() {
        Some(q) => format!("{}?{q}", parsed.path()),
        None => parsed.path().to_string(),
    };

    let addr: SocketAddr = addr_str
        .to_socket_addrs()
        .map_err(|e| format!("Failed to resolve {addr_str}: {e}"))?
        .next()
        .ok_or_else(|| format!("No socket address resolved for {addr_str}"))?;

    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_millis(1500))
        .map_err(|e| format!("L1 node connect failed ({addr_str}): {e}"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_millis(5000)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(5000)));

    let payload = body.unwrap_or("");
    let request = if payload.is_empty() {
        format!(
            "{method} {request_target} HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
        )
    } else {
        format!(
            "{method} {request_target} HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{payload}",
            payload.len()
        )
    };

    stream
        .write_all(request.as_bytes())
        .map_err(|e| format!("L1 write failed: {e}"))?;

    let mut response = String::new();
    stream
        .read_to_string(&mut response)
        .map_err(|e| format!("L1 read failed: {e}"))?;

    let (headers, resp_body) = response
        .split_once("\r\n\r\n")
        .ok_or_else(|| "Malformed HTTP response from L1 node".to_string())?;

    let status_line = headers.lines().next().unwrap_or("");
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(500);

    let is_chunked = headers.lines().any(|line| {
        line.split_once(':').is_some_and(|(k, v)| {
            k.trim().eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
        })
    });
    let decoded_body = if is_chunked {
        decode_chunked_body(resp_body)?
    } else {
        resp_body.to_string()
    };

    if (200..300).contains(&status_code) {
        Ok(decoded_body.trim().to_string())
    } else {
        Err(format!("L1 HTTP {status_code}: {}", decoded_body.trim()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lee_core::signing_key::KeyType;
    use std::io::{BufRead, BufReader};
    use std::net::TcpListener;
    use std::sync::Mutex as StdMutex;

    #[test]
    fn test_encode_public_channel_deposit_metadata() {
        use borsh::BorshDeserialize as _;

        let initial_key = SigningKeyState {
            key_type: KeyType::Schnorr,
            key_commitment: [0x42u8; 32],
        };
        let encoded = encode_public_channel_deposit_metadata(initial_key);
        assert_eq!(encoded.len(), 35);
        assert_eq!(encoded[0], 1);
        assert_eq!(encoded[1], 0);
        assert_eq!(encoded[2], 0);
        assert_eq!(&encoded[3..], &[0x42u8; 32]);
        let decoded = DepositMetadata::try_from_slice(&encoded).expect("valid DepositMetadata");
        assert_eq!(
            decoded.recipient,
            DepositRecipient::Identified(PublicAccountEvidence::Key(initial_key))
        );
    }

    #[test]
    fn test_parse_deposit_amount_formats() {
        assert_eq!(parse_deposit_amount("10000000", 0).unwrap(), 10_000_000);
        assert_eq!(
            parse_deposit_amount("10,000,000.00 LOGOS", 0).unwrap(),
            10_000_000
        );
        assert_eq!(
            parse_deposit_amount("0.00", 25_000_000).unwrap(),
            25_000_000
        );
        assert!(parse_deposit_amount("0", 0).is_err());
        assert!(parse_deposit_amount("", 0).is_err());
        assert!(parse_deposit_amount("abc", 0).is_err());
    }

    #[test]
    fn test_select_utxo_notes_variants() {
        let mut notes = BTreeMap::new();
        notes.insert("n1".to_string(), 600);
        notes.insert("n2".to_string(), 400);
        notes.insert("n3".to_string(), 250);

        assert_eq!(
            select_utxo_notes(&notes, 400),
            NoteSelection::Exact(vec!["n2".to_string()])
        );
        assert_eq!(
            select_utxo_notes(&notes, 850),
            NoteSelection::Exact(vec!["n1".to_string(), "n3".to_string()])
        );
        assert_eq!(select_utxo_notes(&notes, 500), NoteSelection::NeedsSplit);
        assert_eq!(
            select_utxo_notes(&notes, 1250),
            NoteSelection::Insufficient { available: 1250 }
        );
        assert_eq!(
            select_utxo_notes(&notes, 1500),
            NoteSelection::Insufficient { available: 1250 }
        );

        let mut single_note = BTreeMap::new();
        single_note.insert("only".to_string(), 1000);
        assert_eq!(
            select_utxo_notes(&single_note, 600),
            NoteSelection::NeedsSplit
        );
    }

    #[test]
    fn test_resolve_max_deposit_amount() {
        let mut twenty_notes = BTreeMap::new();
        for i in 0..20 {
            twenty_notes.insert(format!("n{i:02}"), 1_638_124);
        }
        let max_20 = resolve_max_deposit_amount(&twenty_notes).unwrap();
        assert_eq!(max_20, 19 * 1_638_124);
        match select_utxo_notes(&twenty_notes, max_20) {
            NoteSelection::Exact(selected) => assert_eq!(selected.len(), 19),
            other => panic!("expected Exact(19 notes), got {other:?}"),
        }

        let mut two_unequal = BTreeMap::new();
        two_unequal.insert("big".to_string(), 1000);
        two_unequal.insert("small".to_string(), 500);
        assert_eq!(resolve_max_deposit_amount(&two_unequal).unwrap(), 1000);

        let mut one_large = BTreeMap::new();
        one_large.insert("single".to_string(), 1_638_124);
        let max_single = resolve_max_deposit_amount(&one_large).unwrap();
        assert_eq!(max_single, 1_638_124 - MIN_L1_FEE_RESERVE_UNITS);
        assert_eq!(
            select_utxo_notes(&one_large, max_single),
            NoteSelection::NeedsSplit
        );

        let mut one_small = BTreeMap::new();
        one_small.insert("tiny".to_string(), MIN_L1_FEE_RESERVE_UNITS);
        assert!(resolve_max_deposit_amount(&one_small).is_err());
    }

    #[test]
    fn test_decode_chunked_body() {
        let chunked = "5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
        assert_eq!(decode_chunked_body(chunked).unwrap(), "hello world");
    }

    #[tokio::test]
    async fn test_offline_l1_node_fails_explicitly() {
        let mgr = PowBridgeManager::with_url("http://127.0.0.1:9".to_string());
        let st = mgr.status().await;
        assert!(!st.node_online);
        assert!(!st.is_mining);
        assert_eq!(st.unbridged_balance, "0");
        assert!(mgr.start_mining().await.is_err());
        assert!(mgr.stop_mining().await.is_err());
    }

    #[tokio::test]
    async fn test_l1_pow_and_channel_deposit_over_mock_http() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
        let addr = listener.local_addr().unwrap();
        let recorded = Arc::new(StdMutex::new(Vec::<(String, String, String)>::new()));
        let recorded_srv = Arc::clone(&recorded);

        std::thread::spawn(move || {
            let pk = "aa".repeat(32);
            let note_1 = "11".repeat(32);
            let note_2 = "22".repeat(32);
            for stream in listener.incoming().flatten() {
                let mut reader = BufReader::new(stream);
                let mut req_line = String::new();
                if reader.read_line(&mut req_line).is_err() {
                    continue;
                }
                let mut parts = req_line.split_whitespace();
                let method = parts.next().unwrap_or("").to_string();
                let path = parts.next().unwrap_or("").to_string();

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
                let body_str = String::from_utf8_lossy(&body_buf).to_string();
                recorded_srv
                    .lock()
                    .unwrap()
                    .push((method.clone(), path.clone(), body_str));

                let (status, resp_json) = match (method.as_str(), path.as_str()) {
                    ("PUT", "/pow/mining/start")
                    | ("PUT", "/pow/auto-claim/start")
                    | ("PUT", "/pow/mining/stop") => ("200 OK", String::new()),
                    ("GET", "/pow/status") => (
                        "200 OK",
                        serde_json::json!({
                            "is_mining": true,
                            "are_rewards_enabled": true,
                            "auto_claim": {
                                "is_armed": true,
                                "tick": { "unit": "seconds", "value": 10 },
                                "targets": [{ "public_key": pk, "threshold": 1000, "balance": 1500 }]
                            }
                        })
                        .to_string(),
                    ),
                    ("GET", "/pow/rewards/claimable") => (
                        "200 OK",
                        serde_json::json!({ "claimable_tickets": 2, "slots_until_expiry": [10, 12] })
                            .to_string(),
                    ),
                    ("POST", "/pow/claim") => ("200 OK", "{}".to_string()),
                    ("GET", p) if p == wallet_balance_path(&pk) => (
                        "200 OK",
                        serde_json::json!({
                            "tip": "00".repeat(32),
                            "balance": 1500,
                            "notes": { &note_1: 1000, &note_2: 500 },
                            "address": pk
                        })
                        .to_string(),
                    ),
                    ("POST", "/channel/deposit") => (
                        "200 OK",
                        serde_json::json!({ "hash": "ab".repeat(32) }).to_string(),
                    ),
                    _ => ("404 Not Found", "{\"error\":\"not found\"}".to_string()),
                };

                let mut stream = reader.into_inner();
                let raw_resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_json}",
                    resp_json.len()
                );
                let _ = stream.write_all(raw_resp.as_bytes());
                let _ = stream.flush();
            }
        });

        let base_url = format!("http://{addr}");
        let mgr = PowBridgeManager::with_url(base_url.clone());

        let started = mgr.start_mining().await.expect("start_mining");
        assert!(started.node_online);
        assert!(started.is_mining);
        assert!(started.auto_claim_armed);
        assert_eq!(started.claimable_tickets, 2);
        assert_eq!(started.unbridged_balance, "1500");

        let meta = encode_public_channel_deposit_metadata(SigningKeyState {
            key_type: KeyType::Schnorr,
            key_commitment: [0x55u8; 32],
        });
        let channel_id = "cc".repeat(32);
        let recipient = AccountId::new([0x77u8; 32]);
        let res =
            submit_l1_channel_deposit(&base_url, &channel_id, meta.clone(), "1000", recipient)
                .expect("submit_l1_channel_deposit");

        let expected_op = compute_deposit_op_id([0xcc_u8; 32], &[[0x11_u8; 32]], &meta).unwrap();
        let expected_receipt =
            bridge_core::deposit_receipt_account_id(bridge_core::bridge_account_id(), expected_op);
        assert_eq!(res.tx_hash, "ab".repeat(32));
        assert_eq!(res.amount_deposited, "1000");
        assert_eq!(res.channel_id, channel_id);
        assert_eq!(res.deposit_op_id, hex::encode(expected_op));
        assert_eq!(res.receipt_account_id, expected_receipt.to_string());

        {
            let log = recorded.lock().unwrap();
            let deposit_req = log
                .iter()
                .find(|(m, p, _)| m == "POST" && p == "/channel/deposit")
                .expect("POST /channel/deposit recorded");
            let parsed: serde_json::Value = serde_json::from_str(&deposit_req.2).unwrap();
            assert_eq!(parsed["deposit"]["channel_id"], channel_id);
            assert_eq!(
                parsed["deposit"]["inputs"],
                serde_json::json!(["11".repeat(32)])
            );
            assert_eq!(parsed["deposit"]["metadata"].as_array().unwrap().len(), 35);
        }

        let meta2 = encode_public_channel_deposit_metadata(SigningKeyState {
            key_type: KeyType::Schnorr,
            key_commitment: [0x66u8; 32],
        });
        let res_auto = submit_l1_channel_deposit(&base_url, &channel_id, meta2, "", recipient)
            .expect("auto max deposit reserves fee note");
        assert_eq!(res_auto.amount_deposited, "1000");

        let log2 = recorded.lock().unwrap();
        let last_deposit = log2
            .iter()
            .rev()
            .find(|(m, p, _)| m == "POST" && p == "/channel/deposit")
            .expect("second POST /channel/deposit recorded");
        let parsed2: serde_json::Value = serde_json::from_str(&last_deposit.2).unwrap();
        assert_eq!(
            parsed2["deposit"]["inputs"],
            serde_json::json!(["11".repeat(32)])
        );
    }

    #[test]
    fn test_compute_deposit_op_id_canonical_encoding() {
        let channel_id = [0xaa_u8; 32];
        let input_1 = [0x11_u8; 32];
        let metadata = [0x01_u8, 0x02, 0x03];

        let mut expected_bytes = Vec::new();
        expected_bytes.extend_from_slice(b"OPERATION_ID_V1");
        expected_bytes.extend_from_slice(&channel_id);
        expected_bytes.push(1_u8);
        expected_bytes.extend_from_slice(&input_1);
        expected_bytes.extend_from_slice(&(metadata.len() as u32).to_le_bytes());
        expected_bytes.extend_from_slice(&metadata);

        let expected: [u8; 32] =
            blake2::Blake2b::<blake2::digest::typenum::U32>::digest(&expected_bytes).into();
        let actual = compute_deposit_op_id(channel_id, &[input_1], &metadata).unwrap();
        assert_eq!(actual, expected);
    }

    #[test]
    fn test_parse_l1_deposit_op_id_from_api_signed_tx() {
        let channel_id = [0xcc_u8; 32];
        let input_1 = [0x22_u8; 32];
        let metadata = vec![0x00_u8, 0x01, 0x7f, 0x80];
        let expected = compute_deposit_op_id(channel_id, &[input_1], &metadata).unwrap();

        let body_arr = serde_json::json!({
            "mantle_tx": {
                "hash": "ff".repeat(32),
                "ops": [
                    { "opcode": 0, "payload": {} },
                    {
                        "opcode": 18,
                        "payload": {
                            "channel_id": hex::encode(channel_id),
                            "inputs": [hex::encode(input_1)],
                            "metadata": metadata,
                        }
                    }
                ]
            },
            "ops_proofs": []
        })
        .to_string();
        assert_eq!(parse_l1_deposit_op_id(&body_arr).unwrap(), Some(expected));

        let body_hex_meta = serde_json::json!({
            "mantle_tx": {
                "hash": "ff".repeat(32),
                "ops": [
                    {
                        "opcode": 18,
                        "payload": {
                            "channel_id": channel_id.to_vec(),
                            "inputs": [input_1.to_vec()],
                            "metadata": hex::encode(&metadata),
                        }
                    }
                ]
            }
        })
        .to_string();
        assert_eq!(
            parse_l1_deposit_op_id(&body_hex_meta).unwrap(),
            Some(expected)
        );
    }

    #[tokio::test]
    async fn test_query_bridge_deposit_status_l1_404_and_offline() {
        let inner = sequencer_service_rpc::SequencerClientBuilder::default()
            .build("http://127.0.0.1:9")
            .expect("client build");
        let client = TestnetSequencerClient::new(inner);
        let tx_hash = "ab".repeat(32);

        // Offline L1 node -> "l1_offline"
        let offline_mgr = PowBridgeManager::with_url("http://127.0.0.1:9".to_string());
        let offline = query_bridge_deposit_status(&offline_mgr, &client, &tx_hash, None)
            .await
            .unwrap();
        assert_eq!(offline.status, "l1_offline");
        assert!(!offline.l1_included);
        assert!(!offline.lez_minted);

        // L1 node returns 404 -> "l1_submitted"
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            if let Some(mut stream) = listener.incoming().flatten().next() {
                let mut buf = [0u8; 512];
                let _ = stream.read(&mut buf);
                let body = "{\"error\":\"not found\"}";
                let resp = format!(
                    "HTTP/1.1 404 Not Found\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
            }
        });
        let mgr_404 = PowBridgeManager::with_url(format!("http://{addr}"));
        let submitted = query_bridge_deposit_status(&mgr_404, &client, &tx_hash, None)
            .await
            .unwrap();
        assert_eq!(submitted.status, "l1_submitted");
        assert!(!submitted.l1_included);
        assert!(!submitted.lez_minted);
    }
}
