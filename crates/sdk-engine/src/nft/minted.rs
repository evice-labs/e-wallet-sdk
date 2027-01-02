//! Integration layer for the LNS Jef NFT SDK mint programs (`crates/lez-nft-sdk`):
//! verified collection discovery, on-chain ChunkTech media resolution,
//! copy metadata decoding, and claim plan conversion to Wallez mentions.

use base64::Engine as _;
use common::HashType;
use lee::{AccountId, Actor};
use lez_nft_sdk::{
    Access, ClaimPlan, Collection, CopyInfo, FileError, FileFetch, MintVersion, Network, Note,
    Picture, PictureList, PictureSource, Read, clean_text, image_mime,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use std::time::Duration;
use tokio::task::JoinSet;
use wallet::WalletSequencerClient;

use crate::client::TestnetSequencerClient;
use crate::error::{SdkError, SdkResult};
use crate::media::{
    DecodedImagePreview, MEDIA_FETCH_TIMEOUT_SECS, MediaError, MediaPrivacyPolicy,
    ResolvedNftMetadataView, decode_image_preview, decode_image_preview_from_path,
    load_cached_asset, store_onchain_image_in_cache, write_atomic,
};
use crate::request::{PubTxIdentity, PubTxMention};

/// Safety ceiling on the number of LEZ transactions fetched when reconstructing a ChunkTech file.
const MAX_CHUNK_TX_FETCHES: usize = 256;
/// Maximum number of ChunkTech transaction reads issued concurrently.
const PARALLEL_CHUNK_READS: usize = 8;

/// Returns the default LEZ testnet LNS Jef NFT SDK mint-program network configuration.
#[must_use]
pub fn default_mint_network() -> Network {
    Network::testnet()
}

/// Verified view of a collection deployed through the LNS Jef NFT SDK mint programs (v1–v5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MintCollectionView {
    pub version: String,
    pub mint_program_id: AccountId,
    pub nft_program_id: AccountId,
    pub config_id: AccountId,
    pub definition_id: AccountId,
    pub name: String,
    pub description: String,
    pub uri: String,
    pub price: String,
    pub treasury: AccountId,
    pub copies: String,
    pub minted: u64,
    pub remaining: String,
    pub is_sold_out: bool,
    pub is_minter_only: bool,
    pub requires_prompt: bool,
    pub is_known: bool,
}

/// Decoded on-chain copy record (edition number, prompt, or game metadata).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MintedCopyInfoView {
    pub collection_config_id: AccountId,
    pub definition_id: AccountId,
    pub holding_account_id: AccountId,
    pub copy_number: u64,
    pub note_kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prompt: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub game_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub game_picture_uri: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub preferred_picture_uri: Option<String>,
    pub is_drawn_from_prompt: bool,
    pub rows: Vec<(String, String)>,
}

/// Result returned after proposing a mint claim transaction via the standard approval flow.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClaimMintedNftResult {
    pub request_id: String,
    pub config_id: AccountId,
    pub definition_id: AccountId,
    pub holding_account_id: AccountId,
    pub payer_account_id: AccountId,
    pub price: String,
    pub auto_created_holding: bool,
}

/// Converts a verified [`Collection`] into a sanitized [`MintCollectionView`].
#[must_use]
pub fn mint_collection_to_view(c: &Collection, is_known: bool) -> MintCollectionView {
    let version = match c.version {
        MintVersion::V1 => "v1",
        MintVersion::V2 => "v2",
        MintVersion::V3 => "v3",
        MintVersion::V4 => "v4",
        MintVersion::V5 => "v5",
    }
    .to_string();
    let remaining = c.copies.saturating_sub(u128::from(c.minted));
    MintCollectionView {
        version,
        mint_program_id: c.mint_program,
        nft_program_id: c.nft_program,
        config_id: c.config,
        definition_id: c.definition,
        name: clean_text(&c.name),
        description: clean_text(&c.description),
        uri: clean_text(&c.uri),
        price: c.price.to_string(),
        treasury: c.treasury,
        copies: c.copies.to_string(),
        minted: c.minted,
        remaining: remaining.to_string(),
        is_sold_out: c.sold_out(),
        is_minter_only: c.minter.is_some(),
        requires_prompt: c.version == MintVersion::V5,
        is_known,
    }
}

/// Converts a [`ClaimPlan`] into Wallez [`PubTxMention`] entries for `propose_pub_tx` (root index 0).
pub fn claim_mentions(plan: &ClaimPlan) -> Vec<PubTxMention> {
    plan.accounts
        .iter()
        .map(|a| {
            let (identity, authorizes) = match a.access {
                Access::Signs => (
                    PubTxIdentity::Public {
                        account_id: a.account,
                    },
                    true,
                ),
                Access::Declared => (
                    PubTxIdentity::PublicNoSign {
                        account_id: a.account,
                    },
                    false,
                ),
                Access::Program(seed) => (
                    PubTxIdentity::PublicPda {
                        pda_program: plan.program,
                        seed,
                    },
                    false,
                ),
            };
            PubTxMention {
                identity,
                program_id: a
                    .program
                    .unwrap_or(lee_core::native_token::NATIVE_TOKEN_PROGRAM_ID),
                authorizes,
            }
        })
        .collect()
}

/// Reads raw actor state bytes for `(read.account, read.program)` from the sequencer.
pub async fn read_actor_bytes(client: &TestnetSequencerClient, read: Read) -> SdkResult<Vec<u8>> {
    let actor = Actor::new(read.account, read.program);
    let view = <TestnetSequencerClient as WalletSequencerClient>::get_account_view(client, actor)
        .await
        .map_err(|e| SdkError::Internal(anyhow::anyhow!("Failed reading account state: {}", e)))?;
    Ok(view
        .and_then(|acc| acc.data.actor_states.get(&read.program).cloned())
        .map(|bytes| bytes.as_ref().to_vec())
        .unwrap_or_default())
}

/// Resolves and cryptographically checks a mint collection by its config ID or known definition ID.
pub async fn load_verified_collection(
    client: &TestnetSequencerClient,
    net: &Network,
    config_or_def: AccountId,
) -> SdkResult<Collection> {
    let config = net.config_of(&config_or_def).unwrap_or(config_or_def);
    let mut found: Option<(Read, Vec<u8>)> = None;
    for read in net.config_reads(config) {
        let bytes = read_actor_bytes(client, read).await?;
        if !bytes.is_empty() {
            found = Some((read, bytes));
            break;
        }
    }
    let Some((read, config_raw)) = found else {
        return Err(SdkError::InvalidArgument(format!(
            "No LNS Jef NFT SDK mint collection found at {}",
            config
        )));
    };
    let def_read = Collection::definition_read(net, &config_raw)
        .map_err(|e| SdkError::DecodeError(e.to_string()))?;
    let def_raw = read_actor_bytes(client, def_read).await?;
    Collection::check(net, read.program, config, &config_raw, &def_raw)
        .map_err(|e| SdkError::DecodeError(e.to_string()))
}

/// Loads all built-in known collections from `net` that verify cleanly on-chain.
pub async fn load_verified_known_collections(
    client: &TestnetSequencerClient,
    net: &Network,
) -> SdkResult<Vec<MintCollectionView>> {
    let mut out = Vec::new();
    for known in &net.known {
        if let Ok(col) = load_verified_collection(client, net, known.config).await {
            out.push(mint_collection_to_view(&col, true));
        }
    }
    Ok(out)
}

fn file_error(e: FileError) -> MediaError {
    match e {
        FileError::NotOnChain => MediaError::InvalidUri(e.to_string()),
        _ => MediaError::FetchFailed(e.to_string()),
    }
}

/// Fetches and hash-verifies a ChunkTech file using bounded parallel transaction reads and a timeout.
async fn fetch_onchain_chunk_bytes_with<R, F>(
    net: &Network,
    uri: &str,
    timeout: Duration,
    read: &R,
) -> Result<Vec<u8>, MediaError>
where
    R: Fn([u8; 32]) -> F,
    F: Future<Output = Result<Vec<u8>, MediaError>> + Send + 'static,
{
    tokio::time::timeout(timeout, async {
        let mut fetch = FileFetch::new(net, uri).map_err(file_error)?;
        let mut fetched_count: usize = 0;

        loop {
            let mut needs = fetch.needs().into_iter();
            let mut reads = JoinSet::new();
            for hash in needs.by_ref().take(PARALLEL_CHUNK_READS) {
                fetched_count = fetched_count.saturating_add(1);
                if fetched_count > MAX_CHUNK_TX_FETCHES {
                    return Err(MediaError::PayloadTooLarge {
                        actual_bytes: fetched_count as u64,
                        limit_bytes: MAX_CHUNK_TX_FETCHES,
                    });
                }
                let fut = read(hash);
                reads.spawn(async move { (hash, fut.await) });
            }
            if reads.is_empty() {
                return fetch.finish().map_err(file_error);
            }
            while let Some(done) = reads.join_next().await {
                let (hash, tx_bytes) = done.map_err(|e| {
                    MediaError::FetchFailed(format!("Failed reading LEZ tx for media: {}", e))
                })?;
                fetch.add(hash, &tx_bytes?).map_err(file_error)?;
                if let Some(next_hash) = needs.next() {
                    fetched_count = fetched_count.saturating_add(1);
                    if fetched_count > MAX_CHUNK_TX_FETCHES {
                        return Err(MediaError::PayloadTooLarge {
                            actual_bytes: fetched_count as u64,
                            limit_bytes: MAX_CHUNK_TX_FETCHES,
                        });
                    }
                    let fut = read(next_hash);
                    reads.spawn(async move { (next_hash, fut.await) });
                }
            }
        }
    })
    .await
    .map_err(|_| MediaError::FetchFailed("Reading on-chain media from LEZ timed out".into()))?
}

type BoxedTxReadFuture =
    std::pin::Pin<Box<dyn Future<Output = Result<Vec<u8>, MediaError>> + Send>>;

fn sequencer_tx_reader(client: &TestnetSequencerClient) -> impl Fn([u8; 32]) -> BoxedTxReadFuture {
    let client = client.clone();
    move |hash: [u8; 32]| {
        let client = client.clone();
        Box::pin(async move {
            let tx_res = <TestnetSequencerClient as WalletSequencerClient>::get_transaction(
                &client,
                HashType(hash),
            )
            .await
            .map_err(|e| {
                MediaError::FetchFailed(format!("Failed reading LEZ tx for media: {}", e))
            })?;
            let Some((tx, _block_id)) = tx_res else {
                return Err(MediaError::FetchFailed(format!(
                    "On-chain media transaction {} not found",
                    hex::encode(hash)
                )));
            };
            borsh::to_vec(&tx).map_err(|e| {
                MediaError::FetchFailed(format!("Failed encoding LEZ transaction: {}", e))
            })
        })
    }
}

/// Fetches and hash-verifies a ChunkTech file stored in LEZ public transactions.
pub async fn fetch_onchain_chunk_bytes(
    client: &TestnetSequencerClient,
    net: &Network,
    uri: &str,
) -> Result<Vec<u8>, MediaError> {
    let read = sequencer_tx_reader(client);
    fetch_onchain_chunk_bytes_with(
        net,
        uri,
        Duration::from_secs(MEDIA_FETCH_TIMEOUT_SECS),
        &read,
    )
    .await
}

/// Builds a canonical cache key for an on-chain ChunkTech image URI (with optional copy selector).
fn onchain_cache_key(cid: &str, copy_number: Option<u64>) -> String {
    match copy_number {
        Some(n) if n > 0 => format!("cid://{}#copy={}", cid, n),
        _ => format!("cid://{}", cid),
    }
}

fn empty_onchain_view(
    uri: &str,
    is_private_account: bool,
    policy: &MediaPrivacyPolicy,
    status: &str,
    error: Option<String>,
) -> ResolvedNftMetadataView {
    ResolvedNftMetadataView {
        status: status.to_string(),
        uri: uri.to_string(),
        is_private_account,
        source_kind: "onchain_chunk".to_string(),
        from_cache: false,
        metadata_cached_path: None,
        parsed_metadata: None,
        image_uri: Some(uri.to_string()),
        image_status: Some(status.to_string()),
        image_local_path: None,
        image_preview: None,
        image_mime_type: None,
        image_size_bytes: None,
        image_cid: None,
        image_staging_path: None,
        back_image_uri: None,
        back_image_status: None,
        back_image_local_path: None,
        back_image_preview: None,
        back_image_mime_type: None,
        back_image_size_bytes: None,
        back_image_cid: None,
        back_image_staging_path: None,
        cid: None,
        staging_path: None,
        use_mix_transport: is_private_account,
        advertise: !is_private_account,
        error,
        disclosure: policy.disclosure.clone(),
    }
}

/// The Zombies collection's config: the only one whose pictures this SDK can draw.
const ZOMBIES_CONFIG: &str = "8BarYWtk4qp7bnenJspmy6vKbXTeNaf5PFpRuFQArvx8";
/// A picture that is stored nowhere and drawn from the words after this.
const ZOMBIE_URI: &str = "lez-drawn:zombies/";
/// Each drawn square becomes this many pixels a side: 80 squares give 480 pixels.
const DRAWN_SCALE: usize = 6;

static DEFAULT_MINT_NETWORK: LazyLock<Network> = LazyLock::new(Network::testnet);

/// Returns `true` when `definition_id` refers to a known collection whose individual copies
/// render their own per-copy picture rather than the shared collection cover.
#[must_use]
pub fn has_per_copy_picture(net: &Network, definition_id: &AccountId) -> bool {
    net.config_of(definition_id)
        .is_some_and(|cfg| cfg.to_string() == ZOMBIES_CONFIG)
}

/// Checks [`has_per_copy_picture`] against the cached default testnet configuration.
#[must_use]
pub(crate) fn has_default_per_copy_picture(definition_id: &AccountId) -> bool {
    has_per_copy_picture(&DEFAULT_MINT_NETWORK, definition_id)
}

/// Maximum serialized byte size allowed for a cached [`MintedCopyInfoView`] JSON entry (16 KiB).
const MAX_COPY_INFO_CACHE_BYTES: usize = 16 * 1024;

fn is_safe_cached_picture_uri(uri: &str) -> bool {
    uri.starts_with(ZOMBIE_URI) || uri.starts_with("cid://")
}

fn copy_info_cache_path(
    data_dir: &Path,
    holding_account_id: AccountId,
    definition_id: AccountId,
) -> PathBuf {
    let mut hasher = Sha256::new();
    hasher.update(holding_account_id.to_string().as_bytes());
    hasher.update(b"::");
    hasher.update(definition_id.to_string().as_bytes());
    let key = hex::encode(hasher.finalize());
    data_dir
        .join("media_cache")
        .join("copy_info")
        .join(format!("{key}.json"))
}

/// Loads a previously cached immutable [`MintedCopyInfoView`] for a public holding.
/// Returns `None` if missing, oversized, corrupt, mismatched, or containing an unexpected URI scheme.
#[must_use]
pub fn load_cached_minted_copy_info(
    data_dir: &Path,
    holding_account_id: AccountId,
    definition_id: AccountId,
    config_id_opt: Option<AccountId>,
) -> Option<MintedCopyInfoView> {
    let path = copy_info_cache_path(data_dir, holding_account_id, definition_id);
    let meta = fs::metadata(&path).ok()?;
    if !meta.is_file() || meta.len() == 0 || meta.len() > MAX_COPY_INFO_CACHE_BYTES as u64 {
        return None;
    }
    let raw = fs::read(&path).ok()?;
    let info: MintedCopyInfoView = serde_json::from_slice(&raw).ok()?;
    if info.holding_account_id != holding_account_id || info.definition_id != definition_id {
        return None;
    }
    if let Some(expected_cfg) = config_id_opt
        && info.collection_config_id != expected_cfg
    {
        return None;
    }
    if let Some(ref uri) = info.preferred_picture_uri
        && !is_safe_cached_picture_uri(uri)
    {
        return None;
    }
    Some(info)
}

/// Atomically caches an immutable [`MintedCopyInfoView`] for a public holding when it carries
/// a per-copy picture URI (so future wallet opens render immediately without waiting on RPC).
pub fn store_cached_minted_copy_info(
    data_dir: &Path,
    info: &MintedCopyInfoView,
) -> Result<(), MediaError> {
    if info.preferred_picture_uri.is_none() {
        return Ok(());
    }
    if let Some(ref uri) = info.preferred_picture_uri
        && !is_safe_cached_picture_uri(uri)
    {
        return Err(MediaError::UnsupportedScheme(uri.clone()));
    }
    let bytes = serde_json::to_vec(info)
        .map_err(|e| MediaError::InvalidMetadata(format!("Copy info encode failed: {}", e)))?;
    if bytes.len() > MAX_COPY_INFO_CACHE_BYTES {
        return Err(MediaError::PayloadTooLarge {
            actual_bytes: bytes.len() as u64,
            limit_bytes: MAX_COPY_INFO_CACHE_BYTES,
        });
    }
    let final_path = copy_info_cache_path(data_dir, info.holding_account_id, info.definition_id);
    if let Some(parent) = final_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp_path = final_path.with_extension("tmp");
    write_atomic(&tmp_path, &final_path, &bytes)
}

/// The address [`resolve_drawn_picture`] takes for a copy made from a prompt. `None` when this SDK
/// can't draw that collection; the collection's picture stands for it then.
fn drawn_picture_uri(config: &AccountId, prompt: &str) -> Option<String> {
    (config.to_string() == ZOMBIES_CONFIG)
        .then(|| format!("{ZOMBIE_URI}{}", zombie_art::tidy(prompt).replace(' ', "+")))
}

/// Draws a [`MintedCopyInfoView::preferred_picture_uri`] of a copy made from a prompt. `None` when
/// `uri` is no such address. Needs no network and writes no file.
pub fn resolve_drawn_picture(
    uri: &str,
    is_private_account: bool,
    policy: &MediaPrivacyPolicy,
) -> Option<ResolvedNftMetadataView> {
    let words = uri.strip_prefix(ZOMBIE_URI)?.replace('+', " ");
    let rgb = zombie_art::draw(&words);
    let side = zombie_art::SIDE * DRAWN_SCALE;
    let mut rgba = Vec::with_capacity(side * side * 4);
    for row in rgb.as_chunks::<{ zombie_art::SIDE * 3 }>().0 {
        let line: Vec<u8> = row
            .as_chunks::<3>()
            .0
            .iter()
            .flat_map(|c| [c[0], c[1], c[2], 255].repeat(DRAWN_SCALE))
            .collect();
        for _ in 0..DRAWN_SCALE {
            rgba.extend_from_slice(&line);
        }
    }
    let mut view = empty_onchain_view(uri, is_private_account, policy, "resolved", None);
    view.source_kind = "drawn".to_string();
    view.image_preview = Some(DecodedImagePreview {
        width: side as u32,
        height: side as u32,
        rgba_base64: base64::engine::general_purpose::STANDARD.encode(&rgba),
    });
    Some(view)
}

struct OnchainPictureContext<'a> {
    data_dir: &'a Path,
    net: &'a Network,
    cid: &'a str,
    copy_number: Option<u64>,
    is_private_account: bool,
    policy: &'a MediaPrivacyPolicy,
    timeout: Duration,
}

/// Resolves an on-chain ChunkTech `cid://` image URI (handling `PictureList` manifests) using a caller-supplied transaction reader.
async fn resolve_onchain_chunk_picture_with<R, F>(
    ctx: OnchainPictureContext<'_>,
    read: &R,
) -> ResolvedNftMetadataView
where
    R: Fn([u8; 32]) -> F,
    F: Future<Output = Result<Vec<u8>, MediaError>> + Send + 'static,
{
    let OnchainPictureContext {
        data_dir,
        net,
        cid,
        copy_number,
        is_private_account,
        policy,
        timeout,
    } = ctx;
    let canonical_uri = format!("cid://{}", cid);
    let cache_key = onchain_cache_key(cid, copy_number);

    if let Some((path, sidecar)) = load_cached_asset(data_dir, &cache_key) {
        let image_preview = decode_image_preview_from_path(&path, &sidecar.mime_type);
        return ResolvedNftMetadataView {
            status: "cached".to_string(),
            uri: canonical_uri.clone(),
            is_private_account,
            source_kind: "onchain_chunk".to_string(),
            from_cache: true,
            metadata_cached_path: None,
            parsed_metadata: None,
            image_uri: Some(canonical_uri),
            image_status: Some("cached".to_string()),
            image_local_path: Some(path.to_string_lossy().to_string()),
            image_preview,
            image_mime_type: Some(sidecar.mime_type),
            image_size_bytes: Some(sidecar.size_bytes),
            image_cid: None,
            image_staging_path: None,
            back_image_uri: None,
            back_image_status: None,
            back_image_local_path: None,
            back_image_preview: None,
            back_image_mime_type: None,
            back_image_size_bytes: None,
            back_image_cid: None,
            back_image_staging_path: None,
            cid: None,
            staging_path: None,
            use_mix_transport: is_private_account,
            advertise: !is_private_account,
            error: None,
            disclosure: policy.disclosure.clone(),
        };
    }

    let bytes = match fetch_onchain_chunk_bytes_with(net, &canonical_uri, timeout, read).await {
        Ok(b) => b,
        Err(err) => {
            return empty_onchain_view(
                &canonical_uri,
                is_private_account,
                policy,
                err.status_code(),
                Some(err.to_string()),
            );
        }
    };

    let (resolved_uri, img_bytes) = if let Some(list) = PictureList::read(&bytes) {
        let Some(selected_uri) = copy_number
            .map_or_else(|| Some(list.cover()), |n| list.for_copy(n))
            .map(ToString::to_string)
        else {
            return empty_onchain_view(
                &canonical_uri,
                is_private_account,
                policy,
                "invalid_metadata",
                Some("No image entry found for this copy number in PictureList".to_string()),
            );
        };
        match fetch_onchain_chunk_bytes_with(net, &selected_uri, timeout, read).await {
            Ok(b) => (selected_uri, b),
            Err(err) => {
                return empty_onchain_view(
                    &selected_uri,
                    is_private_account,
                    policy,
                    err.status_code(),
                    Some(err.to_string()),
                );
            }
        }
    } else {
        (canonical_uri.clone(), bytes)
    };

    let Some(mime) = image_mime(&img_bytes) else {
        return empty_onchain_view(
            &resolved_uri,
            is_private_account,
            policy,
            "invalid_metadata",
            Some(
                "On-chain media bytes are not a supported image format (PNG/JPEG/GIF/WEBP)".into(),
            ),
        );
    };

    let image_preview = decode_image_preview(&img_bytes, mime);
    match store_onchain_image_in_cache(data_dir, &cache_key, &img_bytes, mime) {
        Ok((path, sidecar)) => ResolvedNftMetadataView {
            status: "resolved".to_string(),
            uri: canonical_uri,
            is_private_account,
            source_kind: "onchain_chunk".to_string(),
            from_cache: false,
            metadata_cached_path: None,
            parsed_metadata: None,
            image_uri: Some(resolved_uri),
            image_status: Some("resolved".to_string()),
            image_local_path: Some(path.to_string_lossy().to_string()),
            image_preview,
            image_mime_type: Some(sidecar.mime_type),
            image_size_bytes: Some(sidecar.size_bytes),
            image_cid: None,
            image_staging_path: None,
            back_image_uri: None,
            back_image_status: None,
            back_image_local_path: None,
            back_image_preview: None,
            back_image_mime_type: None,
            back_image_size_bytes: None,
            back_image_cid: None,
            back_image_staging_path: None,
            cid: None,
            staging_path: None,
            use_mix_transport: is_private_account,
            advertise: !is_private_account,
            error: None,
            disclosure: policy.disclosure.clone(),
        },
        Err(err) => empty_onchain_view(
            &resolved_uri,
            is_private_account,
            policy,
            err.status_code(),
            Some(err.to_string()),
        ),
    }
}

/// Resolves an on-chain ChunkTech `cid://` image URI (handling `PictureList` manifests) into
/// the isolated wallet asset cache, validating image magic bytes before persisting.
pub async fn resolve_onchain_chunk_picture(
    data_dir: &Path,
    client: &TestnetSequencerClient,
    net: &Network,
    cid: &str,
    copy_number: Option<u64>,
    is_private_account: bool,
    policy: &MediaPrivacyPolicy,
) -> ResolvedNftMetadataView {
    let read = sequencer_tx_reader(client);
    resolve_onchain_chunk_picture_with(
        OnchainPictureContext {
            data_dir,
            net,
            cid,
            copy_number,
            is_private_account,
            policy,
            timeout: Duration::from_secs(MEDIA_FETCH_TIMEOUT_SECS),
        },
        &read,
    )
    .await
}

/// Reads and sanitizes the mint copy record for `(holding_account_id, definition_id)`.
/// Returns `Ok(None)` when the collection is not a mint-program collection or the holding has no copy record.
pub async fn load_minted_copy_info(
    client: &TestnetSequencerClient,
    net: &Network,
    holding_account_id: AccountId,
    definition_id: AccountId,
    config_id_opt: Option<AccountId>,
) -> SdkResult<Option<MintedCopyInfoView>> {
    let target = match config_id_opt.or_else(|| net.config_of(&definition_id)) {
        Some(cfg) => cfg,
        None => return Ok(None),
    };
    let collection = match load_verified_collection(client, net, target).await {
        Ok(c) if c.definition == definition_id => c,
        _ => return Ok(None),
    };
    let Some(copy_read) = collection.copy_read(&holding_account_id) else {
        return Ok(None);
    };
    let copy_raw = read_actor_bytes(client, copy_read).await?;
    let Some(copy_info) = CopyInfo::read(&collection, &holding_account_id, &copy_raw) else {
        return Ok(None);
    };

    let (note_kind, prompt, game_name, game_picture_uri, rows) = match &copy_info.note {
        Note::None => ("none".to_string(), None, None, None, Vec::new()),
        Note::Prompt(p) => (
            "prompt".to_string(),
            Some(clean_text(p)),
            None,
            None,
            Vec::new(),
        ),
        Note::Game(g) => (
            "game".to_string(),
            None,
            g.game.as_deref().map(clean_text),
            g.picture.clone(),
            g.rows
                .iter()
                .map(|(k, v)| (clean_text(k), clean_text(v)))
                .collect(),
        ),
        Note::Other(_) => ("other".to_string(), None, None, None, Vec::new()),
    };

    let mut is_drawn_from_prompt = false;
    let preferred_picture_uri = match Picture::of(&collection, Some(&copy_info)) {
        Picture::Own(PictureSource::OnChain(cid)) => Some(format!("cid://{}", cid)),
        Picture::Collection(PictureSource::OnChain(cid)) => {
            // Best-effort resolve exact per-copy entry when collection points at a PictureList.
            let col_uri = format!("cid://{}", cid);
            match fetch_onchain_chunk_bytes(client, net, &col_uri).await {
                Ok(bytes) => PictureList::read(&bytes)
                    .and_then(|list| list.for_copy(copy_info.number).map(ToString::to_string)),
                Err(_) => None,
            }
        }
        Picture::Drawn { prompt, .. } => {
            is_drawn_from_prompt = true;
            drawn_picture_uri(&collection.config, &prompt)
        }
        _ => None,
    };

    Ok(Some(MintedCopyInfoView {
        collection_config_id: collection.config,
        definition_id: collection.definition,
        holding_account_id,
        copy_number: copy_info.number,
        note_kind,
        prompt,
        game_name,
        game_picture_uri,
        preferred_picture_uri,
        is_drawn_from_prompt,
        rows,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use lez_nft_sdk::ClaimAccount;

    #[test]
    fn only_the_wallets_own_accounts_sign() {
        let id = |n: u8| AccountId::new([n; 32]);
        let account = |n, program, access| ClaimAccount {
            account: id(n),
            program,
            access,
        };
        let plan = ClaimPlan {
            program: id(1),
            payer: id(2),
            holding: id(3),
            accounts: vec![
                account(4, Some(id(1)), Access::Program([9; 32])),
                account(5, Some(id(6)), Access::Declared),
                account(3, Some(id(6)), Access::Signs),
                account(2, None, Access::Signs),
            ],
            message: vec![],
            price: 0,
            gas_limit: None,
        };
        let m = claim_mentions(&plan);
        assert_eq!(
            m.iter().map(|m| m.authorizes).collect::<Vec<_>>(),
            [false, false, true, true]
        );
        assert_eq!(
            m[0].identity,
            PubTxIdentity::PublicPda {
                pda_program: id(1),
                seed: [9; 32]
            }
        );
        assert_eq!(m[2].identity, PubTxIdentity::Public { account_id: id(3) });
        assert_eq!(
            m[3].program_id,
            lee_core::native_token::NATIVE_TOKEN_PROGRAM_ID
        );
    }

    #[test]
    fn mint_collection_view_sanitizes_control_and_bidi_chars() {
        let net = default_mint_network();
        let config = AccountId::new([1; 32]);
        let def = AccountId::new([2; 32]);
        let treasury = AccountId::new([3; 32]);
        // Build via serde roundtrip sanity check of view conversion fields.
        let view = MintCollectionView {
            version: "v5".into(),
            mint_program_id: net.mint_programs[4].1,
            nft_program_id: net.nft_program,
            config_id: config,
            definition_id: def,
            name: clean_text("Zombies\u{202e}\n"),
            description: clean_text("Prompt\u{0000} art"),
            uri: "cid://abc".into(),
            price: "0".into(),
            treasury,
            copies: "100".into(),
            minted: 12,
            remaining: "88".into(),
            is_sold_out: false,
            is_minter_only: false,
            requires_prompt: true,
            is_known: true,
        };
        assert_eq!(view.name, "Zombies");
        assert_eq!(view.description, "Prompt art");
        assert!(view.requires_prompt);
        assert_eq!(view.remaining, "88");
    }

    #[test]
    fn draws_each_zombie_from_its_own_prompt() {
        let policy = MediaPrivacyPolicy::default();
        let net = default_mint_network();
        let zombies = net
            .known
            .iter()
            .find(|k| k.config.to_string() == ZOMBIES_CONFIG)
            .expect("Zombies collection present in known list")
            .config;
        assert_eq!(zombies.to_string(), ZOMBIES_CONFIG);
        let view = |prompt: &str| {
            let uri = drawn_picture_uri(&zombies, prompt).unwrap();
            resolve_drawn_picture(&uri, false, &policy).unwrap()
        };
        let a = view("Pink Mohawk, 2 horns!");
        assert_eq!(a.uri, "lez-drawn:zombies/pink+mohawk+two+horns");
        assert_eq!(
            (a.status.as_str(), a.source_kind.as_str()),
            ("resolved", "drawn")
        );
        let preview = a.image_preview.unwrap();
        assert_eq!((preview.width, preview.height), (480, 480));
        let rgba = base64::engine::general_purpose::STANDARD
            .decode(&preview.rgba_base64)
            .unwrap();
        assert_eq!(rgba.len(), 480 * 480 * 4);
        // Every square, where it belongs.
        let rgb = zombie_art::draw("pink mohawk two horns");
        for (x, y) in [(0, 0), (79, 0), (40, 41), (0, 79), (79, 79)] {
            let (at, from) = (((y * 6 + 3) * 480 + x * 6 + 3) * 4, (y * 80 + x) * 3);
            assert_eq!(rgba[at..at + 3], rgb[from..from + 3]);
            assert_eq!(rgba[at + 3], 255);
        }
        assert_ne!(
            view("magic skeleton king").image_preview.unwrap(),
            view("bloody king").image_preview.unwrap()
        );
    }

    #[test]
    fn draws_no_other_collection_and_no_other_link() {
        let net = default_mint_network();
        for known in net
            .known
            .iter()
            .filter(|k| k.config.to_string() != ZOMBIES_CONFIG)
        {
            assert_eq!(drawn_picture_uri(&known.config, "pink mohawk"), None);
        }
        assert_eq!(
            drawn_picture_uri(&AccountId::new([7; 32]), "pink mohawk"),
            None
        );
        let policy = MediaPrivacyPolicy::default();
        for uri in [
            "",
            "zombies/king",
            "lez-drawn:other/king",
            "cid://zz1",
            "https://x.y/z",
        ] {
            assert!(resolve_drawn_picture(uri, false, &policy).is_none());
        }
        // An address made up by someone else can't make it fail.
        for words in ["", "+++", "\u{1f9df}", "%00&x=1", &"a".repeat(100_000)] {
            assert!(
                resolve_drawn_picture(&format!("{ZOMBIE_URI}{words}"), true, &policy).is_some()
            );
        }
    }

    #[test]
    fn onchain_cache_key_separates_cover_and_copy_entries() {
        assert_eq!(onchain_cache_key("zz123", None), "cid://zz123");
        assert_eq!(onchain_cache_key("zz123", Some(0)), "cid://zz123");
        assert_eq!(onchain_cache_key("zz123", Some(7)), "cid://zz123#copy=7");
    }

    #[test]
    fn picture_source_distinguishes_onchain_chunk_from_logos_storage() {
        match PictureSource::of("cid://zz3MgqSM4z6K4Zy4bhjTiBm2LRTYtN77KeSBaZQrayhEprfS29we1") {
            PictureSource::OnChain(cid) => {
                assert!(cid.starts_with("zz"));
            }
            other => panic!("expected OnChain, got {:?}", other),
        }
        match PictureSource::of("logos://zDvZRwzm2FqEYhzHgH9ymnLGySaNU4VVYbyqpZHsX3jLMy1WaXDJ") {
            PictureSource::Other(s) => assert!(s.starts_with("logos://")),
            other => panic!("expected Other, got {:?}", other),
        }
    }

    #[derive(Clone, Default)]
    struct MockChunkChain {
        transactions: std::collections::HashMap<[u8; 32], Vec<u8>>,
        asked: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    }

    impl MockChunkChain {
        fn send(&mut self, instruction: &lez_chunk_core::Instruction) -> [u8; 32] {
            use sha2::{Digest, Sha256};
            let message = borsh::to_vec(instruction).unwrap();
            let mut body = vec![0u8; 16 + 32];
            body.extend(Network::testnet().chunk_programs[0].value());
            body.extend((message.len() as u32).to_le_bytes());
            body.extend(message);
            let hash: [u8; 32] = Sha256::digest(&body).into();
            self.transactions.insert(hash, [&[0u8], &body[..]].concat());
            hash
        }

        fn store(&mut self, bytes: &[u8], piece_size: u32) -> String {
            use lez_chunk_core::{ENCODING_NONE, FORMAT_VERSION, Instruction, encode_cid, prepare};
            let ready = prepare(bytes, piece_size, ENCODING_NONE).unwrap();
            let hashes = ready
                .bundle
                .pieces
                .iter()
                .zip(0..)
                .map(|(data, index)| {
                    self.send(&Instruction::Piece {
                        root: ready.bundle.root,
                        index,
                        total: ready.bundle.total,
                        data: data.clone(),
                    })
                })
                .collect();
            let manifest = ready
                .manifest(FORMAT_VERSION, "a.png".into(), "image/png".into(), hashes)
                .unwrap();
            encode_cid(&self.send(&Instruction::Manifest(manifest)))
        }

        async fn resolve(
            &self,
            dir: &Path,
            cid: &str,
            copy_number: Option<u64>,
        ) -> ResolvedNftMetadataView {
            use std::sync::atomic::Ordering;
            let asked = self.asked.clone();
            let txs = self.transactions.clone();
            let read = move |hash: [u8; 32]| {
                asked.fetch_add(1, Ordering::SeqCst);
                let tx = txs.get(&hash).cloned();
                async move { tx.ok_or_else(|| MediaError::FetchFailed("missing tx".into())) }
            };
            let net = Network::testnet();
            let policy = MediaPrivacyPolicy::default();
            resolve_onchain_chunk_picture_with(
                OnchainPictureContext {
                    data_dir: dir,
                    net: &net,
                    cid,
                    copy_number,
                    is_private_account: false,
                    policy: &policy,
                    timeout: Duration::from_secs(5),
                },
                &read,
            )
            .await
        }
    }

    fn test_png(width: u32, height: u32, color: [u8; 4]) -> Vec<u8> {
        let img = image::RgbaImage::from_pixel(width, height, image::Rgba(color));
        let mut out = Vec::new();
        image::DynamicImage::ImageRgba8(img)
            .write_to(&mut std::io::Cursor::new(&mut out), image::ImageFormat::Png)
            .unwrap();
        out
    }

    #[tokio::test]
    async fn fetches_multi_piece_onchain_png_in_parallel_and_serves_from_cache() {
        use std::sync::atomic::Ordering;
        let dir = tempfile::tempdir().unwrap();
        let mut chain = MockChunkChain::default();
        // Force multiple pieces across a valid PNG.
        let png_bytes = test_png(64, 64, [24, 160, 255, 255]);
        let cid = chain.store(&png_bytes, 64);

        let first = chain.resolve(dir.path(), &cid, None).await;
        assert_eq!(first.status, "resolved");
        assert_eq!(first.image_status.as_deref(), Some("resolved"));
        assert!(!first.from_cache);
        let preview = first.image_preview.expect("RGBA8 preview should decode");
        assert_eq!((preview.width, preview.height), (64, 64));
        let local_path = first.image_local_path.expect("local path should be set");
        assert_eq!(std::fs::read(local_path).unwrap(), png_bytes);
        let fetches_first = chain.asked.load(Ordering::SeqCst);
        assert!(fetches_first > 3, "expected manifest + multiple pieces");

        let second = chain.resolve(dir.path(), &cid, None).await;
        assert_eq!(second.status, "cached");
        assert!(second.from_cache);
        assert_eq!(chain.asked.load(Ordering::SeqCst), fetches_first);
    }

    #[tokio::test]
    async fn resolves_picture_list_cover_and_per_copy_entries() {
        let dir = tempfile::tempdir().unwrap();
        let mut chain = MockChunkChain::default();
        let png_one = test_png(8, 8, [255, 0, 0, 255]);
        let png_two = test_png(12, 12, [0, 255, 0, 255]);
        let one = chain.store(&png_one, 128);
        let two = chain.store(&png_two, 128);
        let list = format!("pioneers-art-list/v1\ncid://{one}\ncid://{two}\n");
        let list_cid = chain.store(list.as_bytes(), 1_000);

        let cover = chain.resolve(dir.path(), &list_cid, None).await;
        assert_eq!(cover.status, "resolved");
        assert_eq!(
            std::fs::read(cover.image_local_path.unwrap()).unwrap(),
            png_one
        );

        let copy_two = chain.resolve(dir.path(), &list_cid, Some(2)).await;
        assert_eq!(copy_two.status, "resolved");
        assert_eq!(
            std::fs::read(copy_two.image_local_path.unwrap()).unwrap(),
            png_two
        );
    }

    #[tokio::test]
    async fn refuses_non_image_tampered_and_missing_onchain_chunks() {
        let dir = tempfile::tempdir().unwrap();
        let mut chain = MockChunkChain::default();
        let html_cid = chain.store(b"<html><script>", 100);
        let html_res = chain.resolve(dir.path(), &html_cid, None).await;
        assert_eq!(html_res.status, "invalid_metadata");
        assert!(html_res.image_local_path.is_none());

        let png_bytes = test_png(16, 16, [255, 200, 0, 255]);
        let cid = chain.store(&png_bytes, 100);
        let intact = chain.transactions.clone();
        for (hash, tx) in &intact {
            let mut tampered = tx.clone();
            *tampered.last_mut().unwrap() ^= 1;
            chain.transactions.insert(*hash, tampered);
        }
        let tampered_res = chain.resolve(dir.path(), &cid, None).await;
        assert_eq!(tampered_res.status, "fetch_failed");
        assert!(tampered_res.image_local_path.is_none());

        chain.transactions.clear();
        let missing_res = chain.resolve(dir.path(), &cid, None).await;
        assert_eq!(missing_res.status, "fetch_failed");

        chain.transactions = intact;
        let recovered = chain.resolve(dir.path(), &cid, None).await;
        assert_eq!(recovered.status, "resolved");
    }

    #[test]
    fn detects_per_copy_picture_collections() {
        let net = Network::testnet();
        let zombies_def: AccountId = "DtnjynQJF1bWBmHztbKET5oKUxkBGGcpYoKDmJRSbVnb"
            .parse()
            .unwrap();
        let pioneer_def: AccountId = "BJYkfhU5ECH3myGBSP1nR3S3GcXeiC5ZMnmYgBZ8hoNK"
            .parse()
            .unwrap();
        assert!(has_per_copy_picture(&net, &zombies_def));
        assert!(!has_per_copy_picture(&net, &pioneer_def));
    }

    #[test]
    fn caches_and_validates_minted_copy_info() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = AccountId::new([1; 32]);
        let def = AccountId::new([2; 32]);
        let holding = AccountId::new([3; 32]);
        let info = MintedCopyInfoView {
            collection_config_id: cfg,
            definition_id: def,
            holding_account_id: holding,
            copy_number: 42,
            note_kind: "prompt".to_string(),
            prompt: Some("pink mohawk".to_string()),
            game_name: None,
            game_picture_uri: None,
            preferred_picture_uri: Some("lez-drawn:zombies/pink+mohawk".to_string()),
            is_drawn_from_prompt: true,
            rows: Vec::new(),
        };
        store_cached_minted_copy_info(dir.path(), &info).unwrap();

        let loaded = load_cached_minted_copy_info(dir.path(), holding, def, None).unwrap();
        assert_eq!(loaded, info);
        assert!(load_cached_minted_copy_info(dir.path(), holding, def, Some(cfg)).is_some());
        assert!(
            load_cached_minted_copy_info(dir.path(), holding, def, Some(AccountId::new([9; 32])))
                .is_none()
        );

        // Entries without a per-copy picture URI (even if prompt-based) are not persisted.
        let plain_holding = AccountId::new([4; 32]);
        let plain = MintedCopyInfoView {
            holding_account_id: plain_holding,
            preferred_picture_uri: None,
            is_drawn_from_prompt: false,
            ..info.clone()
        };
        store_cached_minted_copy_info(dir.path(), &plain).unwrap();
        assert!(load_cached_minted_copy_info(dir.path(), plain_holding, def, None).is_none());

        let prompt_no_uri_holding = AccountId::new([5; 32]);
        let prompt_no_uri = MintedCopyInfoView {
            holding_account_id: prompt_no_uri_holding,
            preferred_picture_uri: None,
            is_drawn_from_prompt: true,
            ..info.clone()
        };
        store_cached_minted_copy_info(dir.path(), &prompt_no_uri).unwrap();
        assert!(
            load_cached_minted_copy_info(dir.path(), prompt_no_uri_holding, def, None).is_none()
        );

        // Unexpected URI schemes are rejected on store and load.
        let mut unsafe_info = info.clone();
        unsafe_info.preferred_picture_uri = Some("https://evil.example/a.png".to_string());
        assert!(store_cached_minted_copy_info(dir.path(), &unsafe_info).is_err());

        let path = copy_info_cache_path(dir.path(), holding, def);
        fs::write(&path, serde_json::to_vec(&unsafe_info).unwrap()).unwrap();
        assert!(load_cached_minted_copy_info(dir.path(), holding, def, None).is_none());

        // Oversized cache files are ignored.
        fs::write(&path, vec![b'x'; MAX_COPY_INFO_CACHE_BYTES + 1]).unwrap();
        assert!(load_cached_minted_copy_info(dir.path(), holding, def, None).is_none());
    }

    #[tokio::test]
    async fn enforces_chunk_fetch_timeout() {
        let dir = tempfile::tempdir().unwrap();
        let mut chain = MockChunkChain::default();
        let png_bytes = test_png(8, 8, [0, 0, 255, 255]);
        let cid = chain.store(&png_bytes, 128);
        let hanging_read =
            |_hash: [u8; 32]| async { std::future::pending::<Result<Vec<u8>, MediaError>>().await };
        let net = Network::testnet();
        let policy = MediaPrivacyPolicy::default();
        let res = resolve_onchain_chunk_picture_with(
            OnchainPictureContext {
                data_dir: dir.path(),
                net: &net,
                cid: &cid,
                copy_number: None,
                is_private_account: false,
                policy: &policy,
                timeout: Duration::from_millis(50),
            },
            &hanging_read,
        )
        .await;
        assert_eq!(res.status, "fetch_failed");
        assert!(
            res.error
                .as_deref()
                .is_some_and(|msg| msg.to_lowercase().contains("timed out")),
            "expected timeout error, got {:?}",
            res.error
        );
    }
}
