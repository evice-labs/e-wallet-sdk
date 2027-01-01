//! Native LEZ v0.4.x NFT (`programs/nft` / `nft_core`) domain logic, safe Borsh decoding,
//! collection grouping, validation, and public/private execution helpers.

use borsh::BorshDeserialize;
use common::HashType;
use lee::AccountId;
use lee::privacy_preserving_transaction::circuit::ProgramCatalog;
use lee_core::SharedSecretKey;
use nft_core::{Internal, Message, MetadataStandard, NftDefinition, NftState, NftValue};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use wallet::program_facades::program_loader::ProgramLoader;
use wallet::{
    AccountIdentity, AccountMention, AsyncDelivery, ExecutionFailureKind, PendingMessage,
    SelectedActorState, WalletCore,
};

use crate::api::AccountPrivacy;
use crate::client::TestnetSequencerClient;
use crate::error::{SdkError, SdkResult};

pub mod minted;
pub mod proof;
pub use minted::{
    ClaimMintedNftResult, MintCollectionView, MintedCopyInfoView, default_mint_network,
    has_per_copy_picture, load_cached_minted_copy_info, load_minted_copy_info,
    load_verified_collection, load_verified_known_collections, mint_collection_to_view,
    resolve_drawn_picture, resolve_onchain_chunk_picture, store_cached_minted_copy_info,
};
pub use proof::{
    DEFAULT_PROOF_VALIDITY_BLOCKS, GeneratedMembershipProof, MAX_MEMBERSHIP_RING_SIZE,
    MAX_PROOF_VALIDITY_BLOCKS, MembershipProofRequest, MembershipPublicKeyView,
    MembershipVerificationOutcome, NftGateStateView, SubmitNftGateProofRequest,
    VerifyMembershipProofRequest, encode_verify_and_gate_calldata, gate_state_to_view,
    parse_submission_id_bytes, verify_proof_offchain_standalone as verify_nft_proof_offchain,
};

/// Canonical deployed NFT program ID on LEZ Testnet v0.4.1 (`logos-blockchain/lez-programs`).
pub const DEFAULT_NFT_PROGRAM_ID: &str = "DCRRy1brERFcJyHeUXHi84MLrwBB2gxM53kuT9Wxmw6w";

/// Returns the parsed [`AccountId`] of the canonical LEZ v0.4.1 NFT program.
#[must_use]
pub fn default_nft_program_id() -> AccountId {
    DEFAULT_NFT_PROGRAM_ID
        .parse()
        .expect("DEFAULT_NFT_PROGRAM_ID must parse as valid AccountId")
}

/// Safely decode an [`nft_core::NftState`] from raw actor state bytes without panicking.
///
/// Unlike [`nft_core::NftState::decode`], this never calls `.expect(...)` on untrusted bytes:
/// empty slices return `Ok(None)` and malformed/corrupt bytes return `Err(SdkError::DecodeError)`.
pub fn decode_nft_state(bytes: &[u8]) -> SdkResult<Option<NftState>> {
    if bytes.is_empty() {
        return Ok(None);
    }
    NftState::try_from_slice(bytes)
        .map(Some)
        .map_err(|e| SdkError::DecodeError(format!("Invalid nft_core::NftState Borsh data: {}", e)))
}

/// Safely decode an [`nft_core::NftDefinition`] from raw definition actor state bytes.
pub fn decode_nft_definition(bytes: &[u8]) -> Result<NftDefinition, String> {
    if bytes.is_empty() {
        return Err("Definition account has empty NFT actor state".to_string());
    }
    match decode_nft_state(bytes) {
        Ok(Some(NftState::Definition(def))) => Ok(def),
        Ok(Some(_)) => Err("Definition account state is not NftState::Definition".to_string()),
        Ok(None) => Err("Definition account has empty NFT actor state".to_string()),
        Err(e) => Err(e.to_string()),
    }
}

/// Safely decode an [`nft_core::Message`] from Borsh calldata bytes.
pub fn decode_nft_message(bytes: &[u8]) -> SdkResult<Message> {
    Message::try_from_slice(bytes)
        .map_err(|e| SdkError::DecodeError(format!("Invalid nft_core::Message Borsh data: {}", e)))
}

/// Safely decode an [`nft_core::Internal`] message from Borsh mailbox/async bytes.
pub fn decode_nft_internal(bytes: &[u8]) -> SdkResult<Internal> {
    Internal::try_from_slice(bytes)
        .map_err(|e| SdkError::DecodeError(format!("Invalid nft_core::Internal Borsh data: {}", e)))
}

/// Holding kind for an NFT actor account under `nft_core`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum NftHoldingKind {
    Master { print_balance: u128 },
    Copy { owned: bool },
}

/// Off-chain metadata JSON standard declared in `nft_core::NftMetadata`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NftMetadataStandard {
    Simple,
    Expanded,
}

impl From<MetadataStandard> for NftMetadataStandard {
    fn from(value: MetadataStandard) -> Self {
        match value {
            MetadataStandard::Simple => Self::Simple,
            MetadataStandard::Expanded => Self::Expanded,
        }
    }
}

/// On-chain metadata header exposed by `nft_core::NftDefinition`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NftMetadataView {
    pub standard: NftMetadataStandard,
    pub uri: String,
    pub creators: String,
}

/// Explicit resolution status for an NFT collection's definition/metadata.
///
/// Assets with missing or corrupt metadata always remain visible in wallet views with this
/// status attached rather than being hidden or silently treated as valid.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum NftMetadataStatus {
    Resolved,
    MissingUri,
    DefinitionMissing,
    CorruptDefinition { reason: String },
    Unresolvable { reason: String },
}

/// Detailed view of a single NFT holding on a public or private account.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NftItemView {
    pub token_id: String,
    pub holding_account_id: AccountId,
    pub nft_program_id: AccountId,
    pub definition_id: AccountId,
    pub privacy: AccountPrivacy,
    pub account_label: Option<String>,
    pub holding_kind: NftHoldingKind,
    pub is_owned: bool,
    pub collection_name: Option<String>,
    pub printable_supply: Option<u128>,
    pub metadata: Option<NftMetadataView>,
    pub metadata_status: NftMetadataStatus,
    #[serde(default)]
    pub has_per_copy_picture: bool,
}

/// Collection-grouped summary of NFTs held by the wallet or filtered account.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NftCollectionView {
    pub definition_id: AccountId,
    pub nft_program_id: AccountId,
    pub name: String,
    pub has_resolved_name: bool,
    pub owned_count: usize,
    pub master_count: usize,
    pub copy_count: usize,
    pub printable_supply: Option<u128>,
    pub metadata: Option<NftMetadataView>,
    pub metadata_status: NftMetadataStatus,
    pub items: Vec<NftItemView>,
}

/// Pending private NFT credit waiting in the sequencer publication mailbox.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingNftCreditView {
    pub position: u64,
    pub recipient_account_id: AccountId,
    pub nft_program_id: AccountId,
    pub definition_id: AccountId,
    pub kind: String,
    pub print_balance: Option<u128>,
}

/// Outcome of inspecting a collection definition actor on-chain.
#[derive(Debug, Clone)]
pub enum DefinitionLookup {
    Loaded(Box<NftDefinition>),
    Missing,
    Corrupt(String),
    RpcError(String),
}

impl DefinitionLookup {
    /// Parses a definition lookup from an RPC actor result without panicking.
    pub fn from_actor_result(res: Result<Option<&[u8]>, String>) -> Self {
        match res {
            Ok(Some(bytes)) if !bytes.is_empty() => match decode_nft_definition(bytes) {
                Ok(def) => Self::Loaded(Box::new(def)),
                Err(reason) => Self::Corrupt(reason),
            },
            Ok(Some(_)) | Ok(None) => Self::Missing,
            Err(reason) => Self::RpcError(reason),
        }
    }
}

/// Validates that `state` is an owned transferable NFT holding matching `expected_definition` (if any).
pub fn validate_transferable_holding(
    state: Option<&NftState>,
    expected_definition: Option<AccountId>,
) -> SdkResult<(AccountId, NftHoldingKind)> {
    let state = state.ok_or_else(|| {
        SdkError::InvalidArgument("Account does not hold an NFT under this program".into())
    })?;

    let (definition_id, kind) = match state {
        NftState::Definition(_) => {
            return Err(SdkError::InvalidArgument(
                "Cannot transfer an NFT definition account".into(),
            ));
        }
        NftState::Copy(copy) => {
            if !copy.owned {
                return Err(SdkError::InvalidArgument(
                    "Sender does not own this NFT copy".into(),
                ));
            }
            (copy.definition_id, NftHoldingKind::Copy { owned: true })
        }
        NftState::Master(master) => {
            if master.print_balance == 0 {
                return Err(SdkError::InvalidArgument(
                    "Sender NFT master has zero print balance".into(),
                ));
            }
            (
                master.definition_id,
                NftHoldingKind::Master {
                    print_balance: master.print_balance,
                },
            )
        }
    };

    if let Some(expected) = expected_definition
        && definition_id != expected
    {
        return Err(SdkError::InvalidArgument(format!(
            "Account holds NFT collection {}, expected {}",
            definition_id, expected
        )));
    }

    Ok((definition_id, kind))
}

fn holding_meta_from_state(state: &NftState) -> Option<(AccountId, NftHoldingKind, bool)> {
    match state {
        NftState::Master(master) => Some((
            master.definition_id,
            NftHoldingKind::Master {
                print_balance: master.print_balance,
            },
            master.print_balance > 0,
        )),
        NftState::Copy(copy) => Some((
            copy.definition_id,
            NftHoldingKind::Copy { owned: copy.owned },
            copy.owned,
        )),
        NftState::Definition(_) => None,
    }
}

fn fallback_collection_name(definition_id: &AccountId) -> String {
    let raw = definition_id.to_string();
    if raw.len() > 14 {
        format!("Collection {}...{}", &raw[..6], &raw[raw.len() - 4..])
    } else {
        format!("Collection {}", raw)
    }
}

/// Builds an [`NftItemView`] from a holding [`NftState`] and its collection's [`DefinitionLookup`].
///
/// Returns `None` only when `holding_state` is a collection [`NftState::Definition`] rather than
/// a user holding. Missing/corrupt metadata always yields a populated [`NftItemView`] with an
/// explicit [`NftMetadataStatus`].
pub fn build_nft_item_from_states(
    holding_account_id: AccountId,
    nft_program_id: AccountId,
    privacy: AccountPrivacy,
    account_label: Option<String>,
    holding_state: &NftState,
    definition_lookup: &DefinitionLookup,
) -> Option<NftItemView> {
    let (definition_id, holding_kind, is_owned) = holding_meta_from_state(holding_state)?;

    let (collection_name, printable_supply, metadata, metadata_status) = match definition_lookup {
        DefinitionLookup::Loaded(def) => {
            let trimmed_name = def.name.trim();
            let name_opt = if trimmed_name.is_empty() {
                None
            } else {
                Some(def.name.clone())
            };
            let trimmed_uri = def.metadata.uri.trim();
            let status = if trimmed_uri.is_empty() {
                NftMetadataStatus::MissingUri
            } else {
                NftMetadataStatus::Resolved
            };
            let view = NftMetadataView {
                standard: NftMetadataStandard::from(def.metadata.standard),
                uri: def.metadata.uri.clone(),
                creators: def.metadata.creators.clone(),
            };
            (name_opt, Some(def.printable_supply), Some(view), status)
        }
        DefinitionLookup::Missing => (None, None, None, NftMetadataStatus::DefinitionMissing),
        DefinitionLookup::Corrupt(reason) => (
            None,
            None,
            None,
            NftMetadataStatus::CorruptDefinition {
                reason: reason.clone(),
            },
        ),
        DefinitionLookup::RpcError(reason) => (
            None,
            None,
            None,
            NftMetadataStatus::Unresolvable {
                reason: reason.clone(),
            },
        ),
    };

    Some(NftItemView {
        token_id: format!("{}:{}", definition_id, holding_account_id),
        holding_account_id,
        nft_program_id,
        definition_id,
        privacy,
        account_label,
        holding_kind,
        is_owned,
        collection_name,
        printable_supply,
        metadata,
        metadata_status,
        has_per_copy_picture: has_per_copy_picture(&default_mint_network(), &definition_id),
    })
}

/// Groups NFT items deterministically by `(nft_program_id, definition_id)`.
pub fn group_nfts_by_collection(items: Vec<NftItemView>) -> Vec<NftCollectionView> {
    let mut grouped: BTreeMap<(String, String), NftCollectionView> = BTreeMap::new();

    for item in items {
        let key = (
            item.nft_program_id.to_string(),
            item.definition_id.to_string(),
        );
        let entry = grouped.entry(key).or_insert_with(|| {
            let resolved_name = item
                .collection_name
                .as_ref()
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .map(ToString::to_string);
            let (name, has_resolved_name) = match resolved_name {
                Some(n) => (n, true),
                None => (fallback_collection_name(&item.definition_id), false),
            };
            NftCollectionView {
                definition_id: item.definition_id,
                nft_program_id: item.nft_program_id,
                name,
                has_resolved_name,
                owned_count: 0,
                master_count: 0,
                copy_count: 0,
                printable_supply: item.printable_supply,
                metadata: item.metadata.clone(),
                metadata_status: item.metadata_status.clone(),
                items: Vec::new(),
            }
        });

        if item.is_owned {
            entry.owned_count += 1;
        }
        match item.holding_kind {
            NftHoldingKind::Master { .. } => entry.master_count += 1,
            NftHoldingKind::Copy { .. } => entry.copy_count += 1,
        }
        entry.items.push(item);
    }

    let mut collections: Vec<NftCollectionView> = grouped.into_values().collect();
    collections.sort_by(|a, b| {
        a.name
            .to_lowercase()
            .cmp(&b.name.to_lowercase())
            .then_with(|| {
                a.definition_id
                    .to_string()
                    .cmp(&b.definition_id.to_string())
            })
    });
    collections
}

/// Computes the LEZ async credit delivery routing for an NFT `Transfer` or `PrintNft`,
/// mirroring `wallet::program_facades::credit_destination`:
/// - `PrivateForeign` or `deferred_private` deliveries publish an async mailbox note via
///   `seal_destination` (when sender is private — unlinkable on-chain) or `async_destination`
///   (recovery-bound clear note when sender is public).
/// - Otherwise both participants are included synchronously when distinct.
pub fn build_nft_credit_destination(
    wallet: &WalletCore<TestnetSequencerClient>,
    sender: &AccountIdentity,
    recipient: AccountIdentity,
    nft_program_id: AccountId,
    deferred_private: bool,
) -> Result<(Option<AccountMention>, AsyncDelivery), ExecutionFailureKind> {
    let pending = recipient.is_private()
        && (deferred_private || matches!(recipient, AccountIdentity::PrivateForeign { .. }));
    let mention = recipient.select_program_actor_state(nft_program_id);
    if !pending {
        let joins = mention.identity.account_id() != sender.account_id();
        return Ok((
            joins.then(|| mention.without_authorization()),
            AsyncDelivery::default(),
        ));
    }
    let (_, mut async_delivery) = if sender.is_private() {
        wallet.seal_destination(mention)?
    } else {
        wallet.async_destination(mention)?
    };
    async_delivery.promotions.listed_only = true;
    Ok((None, async_delivery))
}

fn requires_proven_program_catalog(
    accounts: &[AccountMention],
    async_delivery: &AsyncDelivery,
) -> bool {
    !async_delivery.recoveries.is_empty()
        || !async_delivery.seals.is_empty()
        || !async_delivery.promotions.public.is_empty()
        || !async_delivery.promotions.private.is_empty()
        || accounts.iter().any(|mention| mention.identity.is_private())
}

/// Loads the deployed on-chain NFT program bytecode into a [`ProgramCatalog`] for
/// privacy-preserving transactions (`send_proven`).
///
/// LEZ `send_public` and `receive_pending_message_with` resolve deployed programs
/// automatically via [`ProgramLoader`], whereas `send_tx` / `send_tx_with_pre_check` on the
/// privacy-preserving path require the caller to declare every non-native program dependency.
pub async fn load_nft_program_catalog(
    wallet: &WalletCore<TestnetSequencerClient>,
    nft_program_id: AccountId,
) -> Result<ProgramCatalog, ExecutionFailureKind> {
    let deployed = ProgramLoader(wallet)
        .program(nft_program_id)
        .await
        .map_err(ExecutionFailureKind::SequencerError)?
        .ok_or_else(|| {
            ExecutionFailureKind::TransactionBuildError(lee::error::LeeError::InvalidInput(
                format!("Program {nft_program_id} is not deployed"),
            ))
        })?;
    Ok(ProgramCatalog::from([(nft_program_id, deployed)]))
}

/// Executes an `nft_core::Message::Transfer { to }` transaction through `WalletCore::send_tx_with_pre_check`.
///
/// Validates sender ownership (`NftState::Copy { owned: true }` or `NftState::Master { print_balance > 0 }`)
/// and optional `expected_definition_id` inside `tx_pre_check` against live/shielded actor state before
/// signing or generating a ZK proof.
pub async fn execute_nft_transfer(
    wallet: &WalletCore<TestnetSequencerClient>,
    sender: AccountIdentity,
    recipient: AccountIdentity,
    nft_program_id: AccountId,
    expected_definition_id: Option<AccountId>,
    deferred_private: bool,
) -> Result<(HashType, Vec<SharedSecretKey>), ExecutionFailureKind> {
    let to = recipient.account_id();
    let (declared, async_delivery) =
        build_nft_credit_destination(wallet, &sender, recipient, nft_program_id, deferred_private)?;

    let mut accounts = vec![sender.select_program_actor_state(nft_program_id)];
    accounts.extend(declared);

    let calldata = borsh::to_vec(&Message::Transfer { to }).map_err(|err| {
        ExecutionFailureKind::TransactionBuildError(lee::error::LeeError::InvalidInput(format!(
            "Failed to serialize nft_core::Message::Transfer: {}",
            err
        )))
    })?;

    let programs = if requires_proven_program_catalog(&accounts, &async_delivery) {
        load_nft_program_catalog(wallet, nft_program_id).await?
    } else {
        ProgramCatalog::default()
    };

    let tx_pre_check = move |selected: &[SelectedActorState]| {
        let from = &selected[0];
        let raw_bytes: &[u8] = from.actor_state_of(nft_program_id).as_ref();
        let parsed = decode_nft_state(raw_bytes)
            .map_err(|_| ExecutionFailureKind::AccountDataError(from.selector.account_id))?;
        validate_transferable_holding(parsed.as_ref(), expected_definition_id)
            .map(|_| ())
            .map_err(|_| ExecutionFailureKind::AccountDataError(from.selector.account_id))
    };

    wallet
        .send_tx_with_pre_check(
            accounts,
            0,
            calldata,
            &programs,
            None,
            async_delivery,
            None,
            tx_pre_check,
        )
        .await
}

/// Executes `nft_core::Message::InitializeHolding { definition }` so an account can hold NFTs
/// of `definition_id` (supports both Public and Private local accounts).
pub async fn execute_nft_initialize_holding(
    wallet: &WalletCore<TestnetSequencerClient>,
    holder: AccountIdentity,
    definition_id: AccountId,
    nft_program_id: AccountId,
) -> Result<(HashType, Vec<SharedSecretKey>), ExecutionFailureKind> {
    let accounts = vec![
        holder.select_program_actor_state(nft_program_id),
        AccountIdentity::PublicNoSign(definition_id)
            .select_program_actor_state(nft_program_id)
            .without_authorization(),
    ];

    let calldata = borsh::to_vec(&Message::InitializeHolding {
        definition: definition_id,
    })
    .map_err(|err| {
        ExecutionFailureKind::TransactionBuildError(lee::error::LeeError::InvalidInput(format!(
            "Failed to serialize nft_core::Message::InitializeHolding: {}",
            err
        )))
    })?;

    let async_delivery = AsyncDelivery::default();
    let programs = if requires_proven_program_catalog(&accounts, &async_delivery) {
        load_nft_program_catalog(wallet, nft_program_id).await?
    } else {
        ProgramCatalog::default()
    };

    wallet
        .send_tx(accounts, 0, calldata, &programs, None, async_delivery)
        .await
}

/// Discovers unclaimed private NFT transfers or prints waiting in `wallet.owned_pending_messages()`.
pub async fn discover_pending_nft_credits(
    wallet: &mut WalletCore<TestnetSequencerClient>,
    nft_program_ids: &[AccountId],
) -> SdkResult<Vec<(PendingMessage, PendingNftCreditView)>> {
    // Avoid triggering upstream `sync_to_latest_block()` inside `owned_pending_messages()`
    // when the wallet holds no private accounts that could open sealed messages.
    if wallet
        .storage()
        .key_chain()
        .private_accounts()
        .next()
        .is_none()
    {
        return Ok(Vec::new());
    }
    let pending = wallet
        .owned_pending_messages()
        .await
        .map_err(SdkError::Internal)?;

    let mut matches = Vec::new();
    for msg in pending {
        let prog_id = msg.body.to.program_account_id;
        if !nft_program_ids.contains(&prog_id) {
            continue;
        }
        let Ok(internal) = decode_nft_internal(&msg.body.message) else {
            continue;
        };
        let (definition_id, kind, print_balance) = match internal {
            Internal::Receive { definition, value } => match value {
                NftValue::Master(bal) => (definition, "master".to_string(), Some(bal)),
                NftValue::Copy => (definition, "copy".to_string(), None),
            },
            Internal::ReceivePrint { definition } => (definition, "copy".to_string(), None),
            _ => continue,
        };
        let view = PendingNftCreditView {
            position: msg.position,
            recipient_account_id: msg.recipient.account_id(),
            nft_program_id: prog_id,
            definition_id,
            kind,
            print_balance,
        };
        matches.push((msg, view));
    }
    Ok(matches)
}

#[cfg(test)]
mod tests {
    use super::*;
    use nft_core::{NftCopy, NftMaster, NftMetadata};

    fn def_id() -> AccountId {
        AccountId::new([1u8; 32])
    }

    fn holder_id() -> AccountId {
        AccountId::new([2u8; 32])
    }

    #[test]
    fn default_nft_program_id_parses() {
        let id = default_nft_program_id();
        assert_eq!(id.to_string(), DEFAULT_NFT_PROGRAM_ID);
    }

    #[test]
    fn safe_borsh_decode_roundtrip_and_corrupt_bytes() {
        assert_eq!(decode_nft_state(&[]).unwrap(), None);

        let def_state = NftState::Definition(NftDefinition {
            name: "Logos Genesis".into(),
            printable_supply: 42,
            metadata: NftMetadata {
                standard: MetadataStandard::Simple,
                uri: "logos://cid-abc".into(),
                creators: "Evice Labs".into(),
            },
        });
        assert_eq!(
            decode_nft_state(&def_state.encode()).unwrap(),
            Some(def_state)
        );

        let master_state = NftState::Master(NftMaster {
            definition_id: def_id(),
            print_balance: 10,
        });
        assert_eq!(
            decode_nft_state(&master_state.encode()).unwrap(),
            Some(master_state)
        );

        let copy_owned = NftState::Copy(NftCopy {
            definition_id: def_id(),
            owned: true,
        });
        assert_eq!(
            decode_nft_state(&copy_owned.encode()).unwrap(),
            Some(copy_owned)
        );

        let copy_empty = NftState::Copy(NftCopy {
            definition_id: def_id(),
            owned: false,
        });
        assert_eq!(
            decode_nft_state(&copy_empty.encode()).unwrap(),
            Some(copy_empty)
        );

        // Corrupt / truncated bytes return DecodeError cleanly without panicking.
        let corrupt = vec![0x01, 0xff, 0x99];
        assert!(matches!(
            decode_nft_state(&corrupt),
            Err(SdkError::DecodeError(_))
        ));
    }

    #[test]
    fn validate_transferable_holding_enforces_ownership_and_collection() {
        // Rejects empty/none
        assert!(validate_transferable_holding(None, None).is_err());

        // Rejects Definition account
        let def_state = NftState::Definition(NftDefinition {
            name: "Art".into(),
            printable_supply: 5,
            metadata: NftMetadata {
                standard: MetadataStandard::Expanded,
                uri: "https://example.org/meta.json".into(),
                creators: "Alice".into(),
            },
        });
        assert!(validate_transferable_holding(Some(&def_state), None).is_err());

        // Rejects unowned copy
        let unowned_copy = NftState::Copy(NftCopy {
            definition_id: def_id(),
            owned: false,
        });
        assert!(validate_transferable_holding(Some(&unowned_copy), None).is_err());

        // Rejects empty master
        let empty_master = NftState::Master(NftMaster {
            definition_id: def_id(),
            print_balance: 0,
        });
        assert!(validate_transferable_holding(Some(&empty_master), None).is_err());

        // Rejects collection mismatch
        let owned_copy = NftState::Copy(NftCopy {
            definition_id: def_id(),
            owned: true,
        });
        let other_def = AccountId::new([9u8; 32]);
        assert!(validate_transferable_holding(Some(&owned_copy), Some(other_def)).is_err());

        // Accepts owned copy and funded master
        let (parsed_def, kind) =
            validate_transferable_holding(Some(&owned_copy), Some(def_id())).unwrap();
        assert_eq!(parsed_def, def_id());
        assert_eq!(kind, NftHoldingKind::Copy { owned: true });

        let funded_master = NftState::Master(NftMaster {
            definition_id: def_id(),
            print_balance: 7,
        });
        let (_, m_kind) =
            validate_transferable_holding(Some(&funded_master), Some(def_id())).unwrap();
        assert_eq!(m_kind, NftHoldingKind::Master { print_balance: 7 });
    }

    #[test]
    fn missing_and_corrupt_metadata_never_hides_assets() {
        let prog = default_nft_program_id();
        let holding = NftState::Copy(NftCopy {
            definition_id: def_id(),
            owned: true,
        });

        let cases = vec![
            (
                DefinitionLookup::Missing,
                NftMetadataStatus::DefinitionMissing,
            ),
            (
                DefinitionLookup::Corrupt("truncated borsh".into()),
                NftMetadataStatus::CorruptDefinition {
                    reason: "truncated borsh".into(),
                },
            ),
            (
                DefinitionLookup::RpcError("timeout".into()),
                NftMetadataStatus::Unresolvable {
                    reason: "timeout".into(),
                },
            ),
            (
                DefinitionLookup::Loaded(Box::new(NftDefinition {
                    name: "Empty URI Set".into(),
                    printable_supply: 3,
                    metadata: NftMetadata {
                        standard: MetadataStandard::Simple,
                        uri: "   ".into(),
                        creators: "Anon".into(),
                    },
                })),
                NftMetadataStatus::MissingUri,
            ),
            (
                DefinitionLookup::Loaded(Box::new(NftDefinition {
                    name: "Valid Set".into(),
                    printable_supply: 10,
                    metadata: NftMetadata {
                        standard: MetadataStandard::Expanded,
                        uri: "logos://bafy123".into(),
                        creators: "Logos".into(),
                    },
                })),
                NftMetadataStatus::Resolved,
            ),
        ];

        for (lookup, expected_status) in cases {
            let item = build_nft_item_from_states(
                holder_id(),
                prog,
                AccountPrivacy::Private,
                Some("Vault".into()),
                &holding,
                &lookup,
            )
            .expect("holding must remain visible regardless of metadata status");

            assert_eq!(item.definition_id, def_id());
            assert_eq!(item.holding_account_id, holder_id());
            assert_eq!(item.metadata_status, expected_status);
        }
    }

    #[test]
    fn group_nfts_by_collection_aggregates_counts_across_accounts() {
        let prog = default_nft_program_id();
        let def_a = AccountId::new([10u8; 32]);
        let def_b = AccountId::new([20u8; 32]);

        let lookup_a = DefinitionLookup::Loaded(Box::new(NftDefinition {
            name: "Alpha Collection".into(),
            printable_supply: 100,
            metadata: NftMetadata {
                standard: MetadataStandard::Simple,
                uri: "logos://alpha".into(),
                creators: "Alice".into(),
            },
        }));

        let item1 = build_nft_item_from_states(
            AccountId::new([1u8; 32]),
            prog,
            AccountPrivacy::Public,
            Some("Pub 1".into()),
            &NftState::Master(NftMaster {
                definition_id: def_a,
                print_balance: 5,
            }),
            &lookup_a,
        )
        .unwrap();

        let item2 = build_nft_item_from_states(
            AccountId::new([2u8; 32]),
            prog,
            AccountPrivacy::Private,
            Some("Shielded 1".into()),
            &NftState::Copy(NftCopy {
                definition_id: def_a,
                owned: true,
            }),
            &lookup_a,
        )
        .unwrap();

        let item3 = build_nft_item_from_states(
            AccountId::new([3u8; 32]),
            prog,
            AccountPrivacy::Public,
            None,
            &NftState::Copy(NftCopy {
                definition_id: def_b,
                owned: true,
            }),
            &DefinitionLookup::Missing,
        )
        .unwrap();

        let collections = group_nfts_by_collection(vec![item3, item1, item2]);
        assert_eq!(collections.len(), 2);

        let alpha = collections
            .iter()
            .find(|c| c.definition_id == def_a)
            .unwrap();
        assert_eq!(alpha.name, "Alpha Collection");
        assert!(alpha.has_resolved_name);
        assert_eq!(alpha.owned_count, 2);
        assert_eq!(alpha.master_count, 1);
        assert_eq!(alpha.copy_count, 1);
        assert_eq!(alpha.items.len(), 2);

        let missing = collections
            .iter()
            .find(|c| c.definition_id == def_b)
            .unwrap();
        assert!(!missing.has_resolved_name);
        assert_eq!(
            missing.metadata_status,
            NftMetadataStatus::DefinitionMissing
        );
        assert_eq!(missing.owned_count, 1);
    }

    #[test]
    fn proven_program_catalog_required_only_for_private_or_async_routes() {
        let prog = default_nft_program_id();
        let pub_accounts = vec![
            AccountIdentity::Public(holder_id()).select_program_actor_state(prog),
            AccountIdentity::PublicNoSign(def_id())
                .select_program_actor_state(prog)
                .without_authorization(),
        ];
        assert!(!requires_proven_program_catalog(
            &pub_accounts,
            &AsyncDelivery::default()
        ));

        let priv_accounts = vec![
            AccountIdentity::PrivateOwned(holder_id()).select_program_actor_state(prog),
            AccountIdentity::PublicNoSign(def_id())
                .select_program_actor_state(prog)
                .without_authorization(),
        ];
        assert!(requires_proven_program_catalog(
            &priv_accounts,
            &AsyncDelivery::default()
        ));

        let mut promoted = AsyncDelivery::default();
        promoted.promotions.public.insert(0);
        assert!(requires_proven_program_catalog(&pub_accounts, &promoted));
    }
}
