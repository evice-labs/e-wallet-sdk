//! Privacy-first NFT metadata & media resolver with native Logos Storage support.
//!
//! Enforces strict client-side privacy guarantees:
//! - Centralized HTTP/HTTPS media fetching is explicitly disclosed, user-toggleable,
//!   and **never performed for Private accounts** unless explicitly opted in.
//! - Decentralized URIs (`logos://<cid>` and `cid:<cid>`) resolve via native Logos Storage
//!   (either the local `logos-storage-nim` REST API or the Basecamp `storage_module`
//!   IPC staging pipeline), routing private-account fetches over Mix (`transport=mix`)
//!   with DHT advertising disabled (`advertise=false`).
//! - Hard streaming payload limits protect disk/memory and return deterministic errors
//!   when metadata or media assets exceed documented bounds.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use reqwest::header::{CONTENT_DISPOSITION, CONTENT_TYPE};
use reqwest::redirect::Policy;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use url::Url;

use crate::nft::NftMetadataStandard;

/// Maximum JSON metadata payload size accepted from Logos Storage or HTTP (1 MiB).
pub const MAX_METADATA_JSON_BYTES: usize = 1024 * 1024;

/// Maximum binary media asset size accepted from Logos Storage or HTTP (16 MiB).
pub const MAX_MEDIA_ASSET_BYTES: usize = 16 * 1024 * 1024;

/// Default local `logos-storage-nim` REST API endpoint (`storage/conf.nim` `DefaultApiPort`).
pub const DEFAULT_LOGOS_STORAGE_API_URL: &str = "http://127.0.0.1:8080";

/// Default chunk size used when streaming via Logos Storage `storage_module` IPC.
pub const LOGOS_STORAGE_DEFAULT_CHUNK_SIZE: usize = 65_536;

/// HTTP request timeout for metadata and media downloads.
pub const MEDIA_FETCH_TIMEOUT_SECS: u64 = 15;

/// Maximum HTTP redirects followed when fetching centralized media.
pub const MAX_HTTP_REDIRECTS: usize = 3;

/// Plain-language privacy disclosure shown to users before enabling/using centralized media fetching.
pub const CENTRALIZED_MEDIA_DISCLOSURE: &str = "Fetching NFT metadata or media from centralized HTTP/HTTPS hosts reveals your IP address, fetch timing, and requested asset URLs to the host operator. Decentralized Logos Storage (logos:// / cid:) fetches use peer-to-peer transport (and Mix routing for private accounts). Centralized fetching can be disabled anytime and is never performed automatically for private accounts.";

const STATUS_CACHED: &str = "cached";
const STATUS_RESOLVED: &str = "resolved";
const STATUS_REQUIRES_STORAGE_MODULE: &str = "requires_storage_module";
const STATUS_CENTRALIZED_DISABLED: &str = "centralized_disabled";
const STATUS_CENTRALIZED_BLOCKED_PRIVATE: &str = "centralized_blocked_private";
const STATUS_PAYLOAD_TOO_LARGE: &str = "payload_too_large";
const STATUS_INVALID_METADATA: &str = "invalid_metadata";
const STATUS_MISSING_URI: &str = "missing_uri";
const STATUS_UNSUPPORTED_SCHEME: &str = "unsupported_scheme";
const STATUS_FETCH_FAILED: &str = "fetch_failed";

/// Classification of media payload for isolated caching and size enforcement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MediaKind {
    Metadata,
    Asset,
}

impl MediaKind {
    pub fn parse(raw: &str) -> Result<Self, MediaError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "metadata" | "meta" | "json" => Ok(Self::Metadata),
            "asset" | "image" | "media" => Ok(Self::Asset),
            other => Err(MediaError::InvalidArgument(format!(
                "Unsupported media_kind '{}': expected 'metadata' or 'asset'",
                other
            ))),
        }
    }

    pub fn max_bytes(self) -> usize {
        match self {
            Self::Metadata => MAX_METADATA_JSON_BYTES,
            Self::Asset => MAX_MEDIA_ASSET_BYTES,
        }
    }
}

/// Errors produced by media URI parsing, policy evaluation, caching, or Logos Storage transfers.
#[derive(Debug, Error)]
pub enum MediaError {
    #[error("media URI is missing")]
    MissingUri,
    #[error("unsupported URI scheme '{0}'")]
    UnsupportedScheme(String),
    #[error("invalid media URI: {0}")]
    InvalidUri(String),
    #[error("invalid argument: {0}")]
    InvalidArgument(String),
    #[error("centralized media fetching is disabled by user policy")]
    CentralizedDisabled,
    #[error("centralized media fetching is blocked for Private accounts without explicit opt-in")]
    CentralizedBlockedForPrivate,
    #[error("payload exceeds documented {limit_bytes}-byte limit (got {actual_bytes} bytes)")]
    PayloadTooLarge {
        actual_bytes: u64,
        limit_bytes: usize,
    },
    #[error("invalid NFT metadata JSON: {0}")]
    InvalidMetadata(String),
    #[error("Logos Storage daemon unavailable at {url}: {reason}")]
    StorageUnavailable { url: String, reason: String },
    #[error("Logos Storage API error: {0}")]
    StorageApiError(String),
    #[error("media fetch error: {0}")]
    FetchFailed(String),
    #[error("media cache I/O error: {0}")]
    Io(#[from] std::io::Error),
}

impl MediaError {
    pub fn status_code(&self) -> &'static str {
        match self {
            Self::MissingUri => STATUS_MISSING_URI,
            Self::UnsupportedScheme(_) => STATUS_UNSUPPORTED_SCHEME,
            Self::InvalidUri(_) | Self::InvalidArgument(_) => STATUS_INVALID_METADATA,
            Self::CentralizedDisabled => STATUS_CENTRALIZED_DISABLED,
            Self::CentralizedBlockedForPrivate => STATUS_CENTRALIZED_BLOCKED_PRIVATE,
            Self::PayloadTooLarge { .. } => STATUS_PAYLOAD_TOO_LARGE,
            Self::InvalidMetadata(_) => STATUS_INVALID_METADATA,
            Self::StorageUnavailable { .. } => STATUS_REQUIRES_STORAGE_MODULE,
            Self::StorageApiError(_) | Self::FetchFailed(_) | Self::Io(_) => STATUS_FETCH_FAILED,
        }
    }
}

/// Parsed and validated media URI classification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParsedMediaUri {
    LogosStorage {
        cid: String,
        subpath: Option<String>,
    },
    CentralizedHttp {
        url: Url,
    },
    Empty,
    UnsupportedScheme {
        scheme: String,
    },
    Invalid {
        reason: String,
    },
}

impl ParsedMediaUri {
    pub fn canonical_string(&self, raw: &str) -> String {
        match self {
            Self::LogosStorage { cid, subpath } => match subpath {
                Some(sub) => format!("logos://{}/{}", cid, sub),
                None => format!("logos://{}", cid),
            },
            Self::CentralizedHttp { url } => url.as_str().to_string(),
            _ => raw.trim().to_string(),
        }
    }

    pub fn source_kind(&self) -> &'static str {
        match self {
            Self::LogosStorage { .. } => "logos_storage",
            Self::CentralizedHttp { .. } => "centralized_http",
            _ => "none",
        }
    }
}

/// Persisted user privacy configuration governing NFT metadata and media fetching.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaPrivacyPolicy {
    pub centralized_media_fetch_enabled: bool,
    pub allow_centralized_media_for_private_accounts: bool,
    pub logos_storage_api_url: String,
    pub max_metadata_bytes: usize,
    pub max_media_bytes: usize,
    pub disclosure: String,
}

impl Default for MediaPrivacyPolicy {
    fn default() -> Self {
        Self {
            centralized_media_fetch_enabled: true,
            allow_centralized_media_for_private_accounts: false,
            logos_storage_api_url: DEFAULT_LOGOS_STORAGE_API_URL.to_string(),
            max_metadata_bytes: MAX_METADATA_JSON_BYTES,
            max_media_bytes: MAX_MEDIA_ASSET_BYTES,
            disclosure: CENTRALIZED_MEDIA_DISCLOSURE.to_string(),
        }
    }
}

impl MediaPrivacyPolicy {
    pub fn from_store_fields(
        centralized_enabled: bool,
        allow_for_private: bool,
        logos_storage_api_url: Option<&str>,
    ) -> Self {
        let storage_url = logos_storage_api_url
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(DEFAULT_LOGOS_STORAGE_API_URL)
            .trim_end_matches('/')
            .to_string();
        Self {
            centralized_media_fetch_enabled: centralized_enabled,
            allow_centralized_media_for_private_accounts: allow_for_private,
            logos_storage_api_url: storage_url,
            max_metadata_bytes: MAX_METADATA_JSON_BYTES,
            max_media_bytes: MAX_MEDIA_ASSET_BYTES,
            disclosure: CENTRALIZED_MEDIA_DISCLOSURE.to_string(),
        }
    }
}

/// Validates and normalizes an optional Logos Storage REST API URL override.
pub fn normalize_storage_api_url(raw: Option<&str>) -> Result<Option<String>, MediaError> {
    let Some(trimmed) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let parsed = Url::parse(trimmed).map_err(|e| {
        MediaError::InvalidArgument(format!("Invalid Logos Storage URL '{}': {}", trimmed, e))
    })?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(MediaError::InvalidArgument(format!(
            "Logos Storage API URL must use http:// or https://, got '{}'",
            parsed.scheme()
        )));
    }
    if parsed.host_str().is_none() || !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(MediaError::InvalidArgument(
            "Logos Storage API URL must include a valid host without embedded credentials".into(),
        ));
    }
    Ok(Some(parsed.as_str().trim_end_matches('/').to_string()))
}

/// Deterministic decision returned by [`evaluate_fetch_policy`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MediaFetchPolicyDecision {
    AllowedDecentralized {
        cid: String,
        subpath: Option<String>,
        use_mix_transport: bool,
        advertise: bool,
    },
    AllowedCentralized {
        url: Url,
    },
    BlockedCentralizedForPrivate,
    BlockedCentralizedDisabled,
    Rejected {
        status: &'static str,
        reason: String,
    },
}

/// Parses and validates an NFT metadata or asset URI without performing I/O.
pub fn parse_media_uri(raw: &str) -> ParsedMediaUri {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return ParsedMediaUri::Empty;
    }

    if let Some(rest) = strip_prefix_ignore_ascii_case(trimmed, "logos://") {
        return parse_logos_cid_remainder(rest);
    }
    if let Some(rest) = strip_prefix_ignore_ascii_case(trimmed, "cid:") {
        let cleaned = rest.strip_prefix("//").unwrap_or(rest);
        return parse_logos_cid_remainder(cleaned);
    }

    if strip_prefix_ignore_ascii_case(trimmed, "http://").is_some()
        || strip_prefix_ignore_ascii_case(trimmed, "https://").is_some()
    {
        match Url::parse(trimmed) {
            Ok(url) => {
                if !url.username().is_empty() || url.password().is_some() {
                    return ParsedMediaUri::Invalid {
                        reason: "HTTP/HTTPS media URI must not contain embedded credentials".into(),
                    };
                }
                if url.host_str().is_none() {
                    return ParsedMediaUri::Invalid {
                        reason: "HTTP/HTTPS media URI is missing a host".into(),
                    };
                }
                return ParsedMediaUri::CentralizedHttp { url };
            }
            Err(e) => {
                return ParsedMediaUri::Invalid {
                    reason: format!("Malformed HTTP/HTTPS media URI: {}", e),
                };
            }
        }
    }

    if let Some(colon_idx) = trimmed.find(':') {
        let scheme = &trimmed[..colon_idx];
        if !scheme.is_empty()
            && scheme
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
        {
            return ParsedMediaUri::UnsupportedScheme {
                scheme: scheme.to_ascii_lowercase(),
            };
        }
    }

    ParsedMediaUri::Invalid {
        reason: "Media URI must use logos://, cid:, https://, or http://".into(),
    }
}

fn strip_prefix_ignore_ascii_case<'a>(input: &'a str, prefix: &str) -> Option<&'a str> {
    input
        .get(..prefix.len())
        .filter(|head| head.eq_ignore_ascii_case(prefix))
        .map(|_| &input[prefix.len()..])
}

fn parse_logos_cid_remainder(rest: &str) -> ParsedMediaUri {
    let trimmed = rest.trim_start_matches('/');
    if trimmed.is_empty() {
        return ParsedMediaUri::Invalid {
            reason: "Logos Storage URI is missing a CID".into(),
        };
    }

    let (cid, subpath) = match trimmed.split_once('/') {
        Some((head, tail)) => (head, Some(tail.trim_end_matches('/'))),
        None => (trimmed, None),
    };

    if let Err(reason) = validate_cid(cid) {
        return ParsedMediaUri::Invalid { reason };
    }

    let clean_subpath = match subpath {
        Some(sub) if !sub.is_empty() => {
            if sub.contains('\\') || sub.contains('\0') {
                return ParsedMediaUri::Invalid {
                    reason: "Logos Storage subpath contains invalid characters".into(),
                };
            }
            for segment in sub.split('/') {
                if segment.is_empty() || segment == "." || segment == ".." {
                    return ParsedMediaUri::Invalid {
                        reason: "Logos Storage subpath contains invalid path traversal segment"
                            .into(),
                    };
                }
            }
            Some(sub.to_string())
        }
        _ => None,
    };

    ParsedMediaUri::LogosStorage {
        cid: cid.to_string(),
        subpath: clean_subpath,
    }
}

/// Validates a Logos Storage / Codex CID format strictly to prevent URL injection or traversal.
pub fn validate_cid(cid: &str) -> Result<(), String> {
    let cid = cid.trim();
    if cid.len() < 8 || cid.len() > 128 {
        return Err(format!(
            "CID length must be between 8 and 128 characters (got {})",
            cid.len()
        ));
    }
    if !cid
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err("CID contains disallowed characters".into());
    }
    Ok(())
}

/// Evaluates whether a URI may be resolved for `is_private_account` under `policy`.
///
/// This gate MUST run before any cache lookup or network operation so Private accounts
/// never contact centralized HTTP/HTTPS hosts unless explicitly opted in.
pub fn evaluate_fetch_policy(
    raw_uri: &str,
    is_private_account: bool,
    policy: &MediaPrivacyPolicy,
) -> MediaFetchPolicyDecision {
    match parse_media_uri(raw_uri) {
        ParsedMediaUri::LogosStorage { cid, subpath } => {
            MediaFetchPolicyDecision::AllowedDecentralized {
                cid,
                subpath,
                use_mix_transport: is_private_account,
                advertise: !is_private_account,
            }
        }
        ParsedMediaUri::CentralizedHttp { url } => {
            if is_private_account {
                if policy.centralized_media_fetch_enabled
                    && policy.allow_centralized_media_for_private_accounts
                {
                    MediaFetchPolicyDecision::AllowedCentralized { url }
                } else {
                    MediaFetchPolicyDecision::BlockedCentralizedForPrivate
                }
            } else if policy.centralized_media_fetch_enabled {
                MediaFetchPolicyDecision::AllowedCentralized { url }
            } else {
                MediaFetchPolicyDecision::BlockedCentralizedDisabled
            }
        }
        ParsedMediaUri::Empty => MediaFetchPolicyDecision::Rejected {
            status: STATUS_MISSING_URI,
            reason: "Metadata URI is empty".into(),
        },
        ParsedMediaUri::UnsupportedScheme { scheme } => MediaFetchPolicyDecision::Rejected {
            status: STATUS_UNSUPPORTED_SCHEME,
            reason: format!("Unsupported media URI scheme '{}://'", scheme),
        },
        ParsedMediaUri::Invalid { reason } => MediaFetchPolicyDecision::Rejected {
            status: STATUS_INVALID_METADATA,
            reason,
        },
    }
}

/// Trait/attribute entry inside parsed NFT JSON metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NftAttribute {
    pub trait_type: String,
    pub value: serde_json::Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display_type: Option<String>,
}

/// Parsed off-chain NFT metadata document supporting `Simple` and `Expanded` standards.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedNftMetadataJson {
    pub standard: NftMetadataStandard,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub image: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub back_image: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub animation_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub external_url: Option<String>,
    #[serde(default)]
    pub attributes: Vec<NftAttribute>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub properties: Option<serde_json::Value>,
}

/// Parses raw JSON metadata bytes adhering to [`MAX_METADATA_JSON_BYTES`].
pub fn parse_nft_metadata_json(
    bytes: &[u8],
    standard: NftMetadataStandard,
) -> Result<ParsedNftMetadataJson, MediaError> {
    if bytes.is_empty() {
        return Err(MediaError::InvalidMetadata(
            "Metadata payload is empty".into(),
        ));
    }
    if bytes.len() > MAX_METADATA_JSON_BYTES {
        return Err(MediaError::PayloadTooLarge {
            actual_bytes: bytes.len() as u64,
            limit_bytes: MAX_METADATA_JSON_BYTES,
        });
    }

    let val: serde_json::Value = serde_json::from_slice(bytes)
        .map_err(|e| MediaError::InvalidMetadata(format!("Malformed JSON metadata: {}", e)))?;
    let obj = val.as_object().ok_or_else(|| {
        MediaError::InvalidMetadata("Metadata JSON root must be an object".into())
    })?;

    let opt_str = |key: &str| -> Option<String> {
        obj.get(key)
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
    };

    let properties = obj.get("properties").cloned();
    let mut image = opt_str("image").or_else(|| opt_str("image_url"));
    if image.is_none()
        && standard == NftMetadataStandard::Expanded
        && let Some(files) = properties
            .as_ref()
            .and_then(|p| p.get("files"))
            .and_then(|f| f.as_array())
    {
        for entry in files {
            if let Some(uri) = entry
                .get("uri")
                .and_then(|u| u.as_str())
                .map(str::trim)
                .filter(|u| !u.is_empty())
            {
                let mime_hint = entry
                    .get("type")
                    .and_then(|t| t.as_str())
                    .unwrap_or("")
                    .to_ascii_lowercase();
                if mime_hint.is_empty() || mime_hint.starts_with("image/") {
                    image = Some(uri.to_string());
                    break;
                }
            }
        }
    }

    let mut back_image = opt_str("back_image").or_else(|| opt_str("back_image_url"));
    if back_image.is_none()
        && let Some(files) = properties
            .as_ref()
            .and_then(|p| p.get("files"))
            .and_then(|f| f.as_array())
    {
        for entry in files {
            let role = entry
                .get("role")
                .or_else(|| entry.get("side"))
                .or_else(|| entry.get("label"))
                .and_then(|r| r.as_str())
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            if role != "back" && role != "reverse" {
                continue;
            }
            if let Some(uri) = entry
                .get("uri")
                .and_then(|u| u.as_str())
                .map(str::trim)
                .filter(|u| !u.is_empty())
            {
                let mime_hint = entry
                    .get("type")
                    .and_then(|t| t.as_str())
                    .unwrap_or("")
                    .to_ascii_lowercase();
                if mime_hint.is_empty() || mime_hint.starts_with("image/") {
                    back_image = Some(uri.to_string());
                    break;
                }
            }
        }
    }
    if back_image.is_some() && back_image == image {
        back_image = None;
    }

    let attributes = obj
        .get("attributes")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|item| {
                    let item_obj = item.as_object()?;
                    let trait_type = item_obj
                        .get("trait_type")
                        .or_else(|| item_obj.get("name"))
                        .and_then(|t| t.as_str())
                        .map(str::trim)
                        .filter(|s| !s.is_empty())?
                        .to_string();
                    let value = item_obj.get("value")?.clone();
                    let display_type = item_obj
                        .get("display_type")
                        .and_then(|d| d.as_str())
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(ToString::to_string);
                    Some(NftAttribute {
                        trait_type,
                        value,
                        display_type,
                    })
                })
                .collect()
        })
        .unwrap_or_default();

    Ok(ParsedNftMetadataJson {
        standard,
        name: opt_str("name"),
        description: opt_str("description"),
        image,
        back_image,
        animation_url: opt_str("animation_url"),
        external_url: opt_str("external_url"),
        attributes,
        properties,
    })
}

/// Metadata sidecar stored alongside cached media bytes inside `<data_dir>/media_cache`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CachedMediaSidecar {
    pub uri: String,
    pub media_kind: MediaKind,
    pub mime_type: String,
    pub size_bytes: u64,
    pub file_name: String,
    pub source_kind: String,
    pub cached_at_unix: u64,
}

/// Isolated local disk cache for fetched NFT metadata and media assets.
#[derive(Debug, Clone)]
pub struct MediaCache {
    root: PathBuf,
}

impl MediaCache {
    pub fn for_data_dir(data_dir: &Path) -> Self {
        Self {
            root: data_dir.join("media_cache"),
        }
    }

    fn key_for_uri(canonical_uri: &str) -> String {
        let mut hasher = Sha256::new();
        hasher.update(canonical_uri.as_bytes());
        hex::encode(hasher.finalize())
    }

    fn metadata_dir(&self) -> PathBuf {
        self.root.join("metadata")
    }

    fn assets_dir(&self) -> PathBuf {
        self.root.join("assets")
    }

    fn staging_dir(&self) -> PathBuf {
        self.root.join("staging")
    }

    fn ensure_dirs(&self) -> Result<(), MediaError> {
        fs::create_dir_all(self.metadata_dir())?;
        fs::create_dir_all(self.assets_dir())?;
        fs::create_dir_all(self.staging_dir())?;
        Ok(())
    }

    pub fn prepare_staging_path(
        &self,
        canonical_uri: &str,
        kind: MediaKind,
    ) -> Result<PathBuf, MediaError> {
        self.ensure_dirs()?;
        let key = Self::key_for_uri(canonical_uri);
        let suffix = match kind {
            MediaKind::Metadata => "metadata",
            MediaKind::Asset => "asset",
        };
        Ok(self.staging_dir().join(format!("{}_{}.part", key, suffix)))
    }

    fn sidecar_path(&self, canonical_uri: &str, kind: MediaKind) -> PathBuf {
        let key = Self::key_for_uri(canonical_uri);
        let dir = match kind {
            MediaKind::Metadata => self.metadata_dir(),
            MediaKind::Asset => self.assets_dir(),
        };
        dir.join(format!("{}.meta.json", key))
    }

    fn load_cached(
        &self,
        canonical_uri: &str,
        kind: MediaKind,
    ) -> Option<(PathBuf, CachedMediaSidecar)> {
        let sidecar_path = self.sidecar_path(canonical_uri, kind);
        let raw_meta = fs::read(&sidecar_path).ok()?;
        let sidecar: CachedMediaSidecar = serde_json::from_slice(&raw_meta).ok()?;
        if sidecar.file_name.contains('/')
            || sidecar.file_name.contains('\\')
            || sidecar.file_name.contains("..")
        {
            return None;
        }
        let payload_dir = match kind {
            MediaKind::Metadata => self.metadata_dir(),
            MediaKind::Asset => self.assets_dir(),
        };
        let payload_path = payload_dir.join(&sidecar.file_name);
        let meta = fs::metadata(&payload_path).ok()?;
        if !meta.is_file() || meta.len() == 0 || meta.len() > kind.max_bytes() as u64 {
            return None;
        }
        Some((payload_path, sidecar))
    }

    fn store(
        &self,
        canonical_uri: &str,
        kind: MediaKind,
        bytes: &[u8],
        mime_opt: Option<&str>,
        source_kind: &str,
    ) -> Result<(PathBuf, CachedMediaSidecar), MediaError> {
        let limit = kind.max_bytes();
        if bytes.is_empty() {
            return Err(MediaError::FetchFailed("Empty media payload".into()));
        }
        if bytes.len() > limit {
            return Err(MediaError::PayloadTooLarge {
                actual_bytes: bytes.len() as u64,
                limit_bytes: limit,
            });
        }
        self.ensure_dirs()?;

        let (mime_type, ext) = detect_safe_mime_and_ext(kind, bytes, mime_opt);
        let key = Self::key_for_uri(canonical_uri);
        let file_name = format!("{}.{}", key, ext);
        let payload_dir = match kind {
            MediaKind::Metadata => self.metadata_dir(),
            MediaKind::Asset => self.assets_dir(),
        };
        let payload_path = payload_dir.join(&file_name);
        let payload_tmp = payload_dir.join(format!("{}.{}.tmp", key, ext));

        write_atomic(&payload_tmp, &payload_path, bytes)?;

        let sidecar = CachedMediaSidecar {
            uri: canonical_uri.to_string(),
            media_kind: kind,
            mime_type,
            size_bytes: bytes.len() as u64,
            file_name,
            source_kind: source_kind.to_string(),
            cached_at_unix: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0),
        };
        let sidecar_path = self.sidecar_path(canonical_uri, kind);
        let sidecar_tmp = payload_dir.join(format!("{}.meta.tmp", key));
        let sidecar_bytes = serde_json::to_vec_pretty(&sidecar)
            .map_err(|e| MediaError::InvalidMetadata(format!("Sidecar encode failed: {}", e)))?;
        write_atomic(&sidecar_tmp, &sidecar_path, &sidecar_bytes)?;

        Ok((payload_path, sidecar))
    }
}

fn write_atomic(tmp_path: &Path, final_path: &Path, data: &[u8]) -> Result<(), MediaError> {
    {
        let mut f = fs::File::create(tmp_path)?;
        f.write_all(data)?;
        f.sync_all()?;
    }
    fs::rename(tmp_path, final_path)?;
    Ok(())
}

/// Determines a safe MIME type and allowlisted extension using magic bytes first, then HTTP/header hints.
fn detect_safe_mime_and_ext(
    kind: MediaKind,
    bytes: &[u8],
    mime_opt: Option<&str>,
) -> (String, &'static str) {
    if kind == MediaKind::Metadata {
        return ("application/json".to_string(), "json");
    }

    if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        return ("image/png".to_string(), "png");
    }
    if bytes.len() >= 3 && bytes[0] == 0xFF && bytes[1] == 0xD8 && bytes[2] == 0xFF {
        return ("image/jpeg".to_string(), "jpg");
    }
    if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        return ("image/gif".to_string(), "gif");
    }
    if bytes.len() >= 12 && &bytes[..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        return ("image/webp".to_string(), "webp");
    }

    let trimmed_text = std::str::from_utf8(&bytes[..bytes.len().min(512)])
        .ok()
        .map(str::trim_start);
    if let Some(head) = trimmed_text
        && (head.starts_with("<svg") || head.starts_with("<?xml"))
        && head.contains("<svg")
    {
        return ("image/svg+xml".to_string(), "svg");
    }

    let mime_clean = mime_opt
        .and_then(|m| m.split(';').next())
        .map(|m| m.trim().to_ascii_lowercase())
        .unwrap_or_default();

    match mime_clean.as_str() {
        "image/png" => ("image/png".to_string(), "png"),
        "image/jpeg" | "image/jpg" => ("image/jpeg".to_string(), "jpg"),
        "image/gif" => ("image/gif".to_string(), "gif"),
        "image/webp" => ("image/webp".to_string(), "webp"),
        "image/svg+xml" => ("image/svg+xml".to_string(), "svg"),
        "video/mp4" => ("video/mp4".to_string(), "mp4"),
        "video/webm" => ("video/webm".to_string(), "webm"),
        "audio/mpeg" => ("audio/mpeg".to_string(), "mp3"),
        _ => ("application/octet-stream".to_string(), "bin"),
    }
}

fn infer_upload_mime(file_path: &Path, explicit_mime: Option<&str>) -> String {
    if let Some(m) = explicit_mime
        .and_then(|s| s.split(';').next())
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.contains('/') && !s.contains('\r') && !s.contains('\n'))
    {
        return m.to_string();
    }

    match file_path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .as_deref()
    {
        Some("json") => "application/json",
        Some("png") => "image/png",
        Some("jpg") | Some("jpeg") => "image/jpeg",
        Some("gif") => "image/gif",
        Some("webp") => "image/webp",
        Some("svg") => "image/svg+xml",
        Some("mp4") => "video/mp4",
        Some("webm") => "video/webm",
        Some("mp3") => "audio/mpeg",
        Some("txt") => "text/plain",
        _ => "application/octet-stream",
    }
    .to_string()
}

fn sanitize_header_filename(path: &Path) -> String {
    let raw = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("asset.bin");
    let cleaned: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .take(96)
        .collect();
    if cleaned.is_empty() {
        "asset.bin".to_string()
    } else {
        cleaned
    }
}

/// Result returned after uploading NFT metadata or artwork to Logos Storage.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogosStorageUploadResult {
    pub cid: String,
    pub uri: String,
    pub size_bytes: u64,
    pub mime_type: String,
    pub advertised: bool,
}

/// Dataset manifest summary returned by Logos Storage REST endpoints.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LogosStorageManifest {
    pub cid: String,
    pub tree_cid: Option<String>,
    pub dataset_size: Option<u64>,
    pub block_size: Option<u64>,
    pub filename: Option<String>,
    pub mimetype: Option<String>,
}

/// Resolved NFT metadata + nested primary image outcome returned to callers and UI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedNftMetadataView {
    pub status: String,
    pub uri: String,
    pub is_private_account: bool,
    pub source_kind: String,
    pub from_cache: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metadata_cached_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parsed_metadata: Option<ParsedNftMetadataJson>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub image_uri: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub image_status: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub image_local_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub image_preview: Option<DecodedImagePreview>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub image_mime_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub image_size_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub image_cid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub image_staging_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub back_image_uri: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub back_image_status: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub back_image_local_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub back_image_preview: Option<DecodedImagePreview>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub back_image_mime_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub back_image_size_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub back_image_cid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub back_image_staging_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub staging_path: Option<String>,
    pub use_mix_transport: bool,
    pub advertise: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub disclosure: String,
}

/// Outcome returned when ingesting a `storage_module`-downloaded file into the isolated wallet cache.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaIngestResult {
    pub uri: String,
    pub media_kind: MediaKind,
    pub local_path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub preview: Option<DecodedImagePreview>,
    pub mime_type: String,
    pub size_bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parsed_metadata: Option<ParsedNftMetadataJson>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub image_uri: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub image_status: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub image_cid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub image_staging_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub image_local_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub image_preview: Option<DecodedImagePreview>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub back_image_uri: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub back_image_status: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub back_image_cid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub back_image_staging_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub back_image_local_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub back_image_preview: Option<DecodedImagePreview>,
}

/// Bounded RGBA8 raster preview suitable for painting on a sandboxed Basecamp `ui_qml` `Canvas`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecodedImagePreview {
    pub width: u32,
    pub height: u32,
    pub rgba_base64: String,
}

/// Maximum edge dimension (pixels) for decoded inline RGBA8 previews sent over core IPC.
pub const MAX_PREVIEW_EDGE_PX: u32 = 512;
/// Maximum raw source image byte length accepted for preview decoding.
pub const MAX_PREVIEW_SOURCE_BYTES: usize = 16 * 1024 * 1024;
const MAX_PREVIEW_SOURCE_DIM: u32 = 8192;

/// Decodes a bounded raster image (`png`, `jpeg`, `gif`, `webp`) into an RGBA8 pixel buffer
/// scaled down to at most [`MAX_PREVIEW_EDGE_PX`] on its longest side for sandbox-safe `Canvas` rendering.
#[must_use]
pub fn decode_image_preview(bytes: &[u8], mime_type: &str) -> Option<DecodedImagePreview> {
    if bytes.is_empty() || bytes.len() > MAX_PREVIEW_SOURCE_BYTES {
        return None;
    }
    let normalized_mime = mime_type.split(';').next()?.trim().to_ascii_lowercase();
    let format = match normalized_mime.as_str() {
        "image/png" => image::ImageFormat::Png,
        "image/jpeg" => image::ImageFormat::Jpeg,
        "image/gif" => image::ImageFormat::Gif,
        "image/webp" => image::ImageFormat::WebP,
        _ => return None,
    };
    let cursor = std::io::Cursor::new(bytes);
    let reader = image::ImageReader::with_format(cursor, format);
    let (src_w, src_h) = reader.into_dimensions().ok()?;
    if src_w == 0 || src_h == 0 || src_w > MAX_PREVIEW_SOURCE_DIM || src_h > MAX_PREVIEW_SOURCE_DIM
    {
        return None;
    }
    let decoded = image::load_from_memory_with_format(bytes, format).ok()?;
    let resized = if src_w.max(src_h) > MAX_PREVIEW_EDGE_PX {
        decoded.resize(
            MAX_PREVIEW_EDGE_PX,
            MAX_PREVIEW_EDGE_PX,
            image::imageops::FilterType::Triangle,
        )
    } else {
        decoded
    };
    let rgba = resized.to_rgba8();
    let (width, height) = rgba.dimensions();
    if width == 0 || height == 0 {
        return None;
    }
    use base64::Engine as _;
    let rgba_base64 = base64::engine::general_purpose::STANDARD.encode(rgba.as_raw());
    Some(DecodedImagePreview {
        width,
        height,
        rgba_base64,
    })
}

/// Reads a cached raster image file from disk and decodes it into a bounded [`DecodedImagePreview`].
#[must_use]
pub fn decode_image_preview_from_path(path: &Path, mime_type: &str) -> Option<DecodedImagePreview> {
    let meta = fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() == 0 || meta.len() > MAX_PREVIEW_SOURCE_BYTES as u64 {
        return None;
    }
    let bytes = fs::read(path).ok()?;
    decode_image_preview(&bytes, mime_type)
}

/// Checks whether a canonical image asset URI is already stored in the isolated wallet cache.
pub fn load_cached_asset(
    data_dir: &Path,
    canonical_uri: &str,
) -> Option<(PathBuf, CachedMediaSidecar)> {
    MediaCache::for_data_dir(data_dir).load_cached(canonical_uri, MediaKind::Asset)
}

/// Stores verified on-chain image bytes (e.g. ChunkTech) in the isolated wallet asset cache.
pub fn store_onchain_image_in_cache(
    data_dir: &Path,
    canonical_uri: &str,
    bytes: &[u8],
    mime_type: &str,
) -> Result<(PathBuf, CachedMediaSidecar), MediaError> {
    MediaCache::for_data_dir(data_dir).store(
        canonical_uri,
        MediaKind::Asset,
        bytes,
        Some(mime_type),
        "onchain_chunk",
    )
}

fn build_http_client() -> Result<reqwest::Client, MediaError> {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(MEDIA_FETCH_TIMEOUT_SECS))
        .redirect(Policy::limited(MAX_HTTP_REDIRECTS))
        .user_agent("Wallez-Media/1")
        .build()
        .map_err(|e| MediaError::FetchFailed(format!("Failed to construct HTTP client: {}", e)))
}

async fn read_response_capped(
    mut resp: reqwest::Response,
    max_bytes: usize,
) -> Result<(Vec<u8>, Option<String>), MediaError> {
    if !resp.status().is_success() {
        let status = resp.status();
        let snippet = resp.text().await.unwrap_or_default();
        return Err(MediaError::FetchFailed(format!(
            "HTTP {} {}",
            status.as_u16(),
            snippet.trim()
        )));
    }

    if let Some(len) = resp.content_length()
        && len > max_bytes as u64
    {
        return Err(MediaError::PayloadTooLarge {
            actual_bytes: len,
            limit_bytes: max_bytes,
        });
    }

    let content_type = resp
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(ToString::to_string);

    let mut buf = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| MediaError::FetchFailed(format!("Stream read error: {}", e)))?
    {
        let next_len = buf.len().saturating_add(chunk.len());
        if next_len > max_bytes {
            return Err(MediaError::PayloadTooLarge {
                actual_bytes: next_len as u64,
                limit_bytes: max_bytes,
            });
        }
        buf.extend_from_slice(&chunk);
    }

    if buf.is_empty() {
        return Err(MediaError::FetchFailed(
            "Server returned empty payload".into(),
        ));
    }

    Ok((buf, content_type))
}

/// Uploads a local file to a running Logos Storage node (`POST /api/storage/v1/data`).
pub async fn upload_file_to_logos_storage(
    storage_api_url: &str,
    file_path: &Path,
    mime_type_opt: Option<&str>,
    advertise: bool,
) -> Result<LogosStorageUploadResult, MediaError> {
    let meta = fs::metadata(file_path)?;
    if !meta.is_file() {
        return Err(MediaError::InvalidArgument(format!(
            "'{}' is not a regular file",
            file_path.display()
        )));
    }
    if meta.len() == 0 {
        return Err(MediaError::InvalidArgument(
            "Cannot upload an empty file to Logos Storage".into(),
        ));
    }
    if meta.len() > MAX_MEDIA_ASSET_BYTES as u64 {
        return Err(MediaError::PayloadTooLarge {
            actual_bytes: meta.len(),
            limit_bytes: MAX_MEDIA_ASSET_BYTES,
        });
    }

    let bytes = fs::read(file_path)?;
    if bytes.len() > MAX_MEDIA_ASSET_BYTES {
        return Err(MediaError::PayloadTooLarge {
            actual_bytes: bytes.len() as u64,
            limit_bytes: MAX_MEDIA_ASSET_BYTES,
        });
    }

    let mime_type = infer_upload_mime(file_path, mime_type_opt);
    let filename = sanitize_header_filename(file_path);
    let base = normalize_storage_api_url(Some(storage_api_url))?
        .unwrap_or_else(|| DEFAULT_LOGOS_STORAGE_API_URL.to_string());
    let endpoint = format!("{}/api/storage/v1/data?advertise={}", base, advertise);

    let client = build_http_client()?;
    let resp = client
        .post(&endpoint)
        .header(CONTENT_TYPE, &mime_type)
        .header(
            CONTENT_DISPOSITION,
            format!("attachment; filename=\"{}\"", filename),
        )
        .body(bytes.clone())
        .send()
        .await
        .map_err(|e| {
            if e.is_connect() {
                MediaError::StorageUnavailable {
                    url: base.clone(),
                    reason: e.to_string(),
                }
            } else {
                MediaError::StorageApiError(format!("Logos Storage upload request failed: {}", e))
            }
        })?;

    if !resp.status().is_success() {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        return Err(MediaError::StorageApiError(format!(
            "Logos Storage upload rejected with HTTP {}: {}",
            status.as_u16(),
            body.trim()
        )));
    }

    let raw_cid = resp
        .text()
        .await
        .map_err(|e| MediaError::StorageApiError(format!("Failed reading CID response: {}", e)))?;
    let cid = raw_cid.trim().trim_matches('"').to_string();
    validate_cid(&cid).map_err(|e| {
        MediaError::StorageApiError(format!(
            "Logos Storage returned invalid CID '{}': {}",
            cid, e
        ))
    })?;

    Ok(LogosStorageUploadResult {
        uri: format!("logos://{}", cid),
        cid,
        size_bytes: bytes.len() as u64,
        mime_type,
        advertised: advertise,
    })
}

/// Fetches a Logos Storage dataset manifest and optionally verifies its size against `max_bytes`.
pub async fn fetch_logos_storage_manifest(
    storage_api_url: &str,
    cid: &str,
    is_private_account: bool,
    advertise: bool,
) -> Result<LogosStorageManifest, MediaError> {
    validate_cid(cid).map_err(MediaError::InvalidUri)?;
    let base = normalize_storage_api_url(Some(storage_api_url))?
        .unwrap_or_else(|| DEFAULT_LOGOS_STORAGE_API_URL.to_string());
    let transport = if is_private_account { "mix" } else { "direct" };
    let url = format!(
        "{}/api/storage/v1/data/{}/network/manifest?transport={}&advertise={}",
        base, cid, transport, advertise
    );

    let client = build_http_client()?;
    let resp = client.get(&url).send().await.map_err(|e| {
        if e.is_connect() {
            MediaError::StorageUnavailable {
                url: base.clone(),
                reason: e.to_string(),
            }
        } else {
            MediaError::StorageApiError(format!("Manifest request failed: {}", e))
        }
    })?;

    let (bytes, _) = read_response_capped(resp, MAX_METADATA_JSON_BYTES).await?;
    serde_json::from_slice(&bytes)
        .map_err(|e| MediaError::StorageApiError(format!("Malformed manifest JSON: {}", e)))
}

/// Downloads a CID stream from a Logos Storage node respecting privacy transport and hard byte caps.
pub async fn download_cid_from_logos_storage(
    storage_api_url: &str,
    cid: &str,
    max_bytes: usize,
    is_private_account: bool,
    advertise: bool,
) -> Result<(Vec<u8>, Option<String>), MediaError> {
    validate_cid(cid).map_err(MediaError::InvalidUri)?;
    let base = normalize_storage_api_url(Some(storage_api_url))?
        .unwrap_or_else(|| DEFAULT_LOGOS_STORAGE_API_URL.to_string());

    let manifest_mime =
        match fetch_logos_storage_manifest(&base, cid, is_private_account, advertise).await {
            Ok(manifest) => {
                if let Some(ds_size) = manifest.dataset_size
                    && ds_size > max_bytes as u64
                {
                    return Err(MediaError::PayloadTooLarge {
                        actual_bytes: ds_size,
                        limit_bytes: max_bytes,
                    });
                }
                manifest.mimetype
            }
            Err(MediaError::StorageUnavailable { url, reason }) => {
                return Err(MediaError::StorageUnavailable { url, reason });
            }
            Err(_) => None,
        };

    let transport = if is_private_account { "mix" } else { "direct" };
    let stream_url = format!(
        "{}/api/storage/v1/data/{}/network/stream?transport={}&advertise={}",
        base, cid, transport, advertise
    );
    let client = build_http_client()?;
    let resp = client.get(&stream_url).send().await.map_err(|e| {
        if e.is_connect() {
            MediaError::StorageUnavailable {
                url: base.clone(),
                reason: e.to_string(),
            }
        } else {
            MediaError::StorageApiError(format!("Stream download failed: {}", e))
        }
    })?;

    let (bytes, header_mime) = read_response_capped(resp, max_bytes).await?;
    Ok((bytes, header_mime.or(manifest_mime)))
}

async fn fetch_url_capped(
    url: &Url,
    max_bytes: usize,
) -> Result<(Vec<u8>, Option<String>), MediaError> {
    let client = build_http_client()?;
    let resp = client
        .get(url.clone())
        .send()
        .await
        .map_err(|e| MediaError::FetchFailed(format!("HTTP request failed: {}", e)))?;
    read_response_capped(resp, max_bytes).await
}

async fn resolve_target_bytes(
    cache: &MediaCache,
    raw_uri: &str,
    kind: MediaKind,
    is_private_account: bool,
    policy: &MediaPrivacyPolicy,
) -> Result<(PathBuf, CachedMediaSidecar, bool), (MediaError, Option<(String, PathBuf, bool, bool)>)>
{
    let decision = evaluate_fetch_policy(raw_uri, is_private_account, policy);
    let canonical_uri = parse_media_uri(raw_uri).canonical_string(raw_uri);

    match decision {
        MediaFetchPolicyDecision::BlockedCentralizedForPrivate => {
            Err((MediaError::CentralizedBlockedForPrivate, None))
        }
        MediaFetchPolicyDecision::BlockedCentralizedDisabled => {
            Err((MediaError::CentralizedDisabled, None))
        }
        MediaFetchPolicyDecision::Rejected { status, reason } => {
            let err = match status {
                STATUS_MISSING_URI => MediaError::MissingUri,
                STATUS_UNSUPPORTED_SCHEME => MediaError::UnsupportedScheme(reason),
                _ => MediaError::InvalidUri(reason),
            };
            Err((err, None))
        }
        MediaFetchPolicyDecision::AllowedDecentralized {
            cid,
            use_mix_transport,
            advertise,
            ..
        } => {
            if let Some((path, sidecar)) = cache.load_cached(&canonical_uri, kind) {
                return Ok((path, sidecar, true));
            }
            match download_cid_from_logos_storage(
                &policy.logos_storage_api_url,
                &cid,
                kind.max_bytes(),
                use_mix_transport,
                advertise,
            )
            .await
            {
                Ok((bytes, mime_opt)) => {
                    let (path, sidecar) = cache
                        .store(
                            &canonical_uri,
                            kind,
                            &bytes,
                            mime_opt.as_deref(),
                            "logos_storage",
                        )
                        .map_err(|e| (e, None))?;
                    Ok((path, sidecar, false))
                }
                Err(err @ MediaError::StorageUnavailable { .. }) => {
                    let staging = cache
                        .prepare_staging_path(&canonical_uri, kind)
                        .map_err(|e| (e, None))?;
                    Err((err, Some((cid, staging, use_mix_transport, advertise))))
                }
                Err(err) => Err((err, None)),
            }
        }
        MediaFetchPolicyDecision::AllowedCentralized { url } => {
            if let Some((path, sidecar)) = cache.load_cached(&canonical_uri, kind) {
                return Ok((path, sidecar, true));
            }
            let (bytes, mime_opt) = fetch_url_capped(&url, kind.max_bytes())
                .await
                .map_err(|e| (e, None))?;
            let (path, sidecar) = cache
                .store(
                    &canonical_uri,
                    kind,
                    &bytes,
                    mime_opt.as_deref(),
                    "centralized_http",
                )
                .map_err(|e| (e, None))?;
            Ok((path, sidecar, false))
        }
    }
}

struct NestedImageResolution {
    image_uri: String,
    image_status: Option<String>,
    image_local_path: Option<String>,
    image_preview: Option<DecodedImagePreview>,
    image_mime_type: Option<String>,
    image_size_bytes: Option<u64>,
    image_cid: Option<String>,
    image_staging_path: Option<String>,
}

async fn resolve_nested_image(
    cache: &MediaCache,
    raw_image_uri: &str,
    is_private_account: bool,
    policy: &MediaPrivacyPolicy,
) -> NestedImageResolution {
    let trimmed = raw_image_uri.trim().to_string();
    match resolve_target_bytes(
        cache,
        &trimmed,
        MediaKind::Asset,
        is_private_account,
        policy,
    )
    .await
    {
        Ok((path, sidecar, from_cache)) => {
            let image_preview = decode_image_preview_from_path(&path, &sidecar.mime_type);
            NestedImageResolution {
                image_uri: trimmed,
                image_status: Some(
                    if from_cache {
                        STATUS_CACHED
                    } else {
                        STATUS_RESOLVED
                    }
                    .to_string(),
                ),
                image_local_path: Some(path.to_string_lossy().to_string()),
                image_preview,
                image_mime_type: Some(sidecar.mime_type),
                image_size_bytes: Some(sidecar.size_bytes),
                image_cid: None,
                image_staging_path: None,
            }
        }
        Err((MediaError::StorageUnavailable { .. }, Some((cid, staging, _, _)))) => {
            NestedImageResolution {
                image_uri: trimmed,
                image_status: Some(STATUS_REQUIRES_STORAGE_MODULE.to_string()),
                image_local_path: None,
                image_preview: None,
                image_mime_type: None,
                image_size_bytes: None,
                image_cid: Some(cid),
                image_staging_path: Some(staging.to_string_lossy().to_string()),
            }
        }
        Err((err, _)) => NestedImageResolution {
            image_uri: trimmed,
            image_status: Some(err.status_code().to_string()),
            image_local_path: None,
            image_preview: None,
            image_mime_type: None,
            image_size_bytes: None,
            image_cid: None,
            image_staging_path: None,
        },
    }
}

/// Resolves an NFT's metadata JSON URI (and primary artwork if present) under privacy policy.
pub async fn resolve_nft_metadata(
    data_dir: &Path,
    raw_uri: &str,
    standard: NftMetadataStandard,
    is_private_account: bool,
    policy: &MediaPrivacyPolicy,
) -> ResolvedNftMetadataView {
    let cache = MediaCache::for_data_dir(data_dir);
    let parsed_uri = parse_media_uri(raw_uri);
    let source_kind = parsed_uri.source_kind().to_string();

    match resolve_target_bytes(
        &cache,
        raw_uri,
        MediaKind::Metadata,
        is_private_account,
        policy,
    )
    .await
    {
        Ok((meta_path, _sidecar, from_cache)) => {
            let bytes = match fs::read(&meta_path) {
                Ok(b) => b,
                Err(e) => {
                    return ResolvedNftMetadataView {
                        status: STATUS_FETCH_FAILED.to_string(),
                        uri: raw_uri.trim().to_string(),
                        is_private_account,
                        source_kind,
                        from_cache,
                        metadata_cached_path: None,
                        parsed_metadata: None,
                        image_uri: None,
                        image_status: None,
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
                        error: Some(format!("Failed reading cached metadata: {}", e)),
                        disclosure: policy.disclosure.clone(),
                    };
                }
            };

            let parsed_meta = match parse_nft_metadata_json(&bytes, standard) {
                Ok(m) => m,
                Err(err) => {
                    return ResolvedNftMetadataView {
                        status: err.status_code().to_string(),
                        uri: raw_uri.trim().to_string(),
                        is_private_account,
                        source_kind,
                        from_cache,
                        metadata_cached_path: Some(meta_path.to_string_lossy().to_string()),
                        parsed_metadata: None,
                        image_uri: None,
                        image_status: None,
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
                        error: Some(err.to_string()),
                        disclosure: policy.disclosure.clone(),
                    };
                }
            };

            let nested = if let Some(ref img_uri) = parsed_meta.image {
                Some(resolve_nested_image(&cache, img_uri, is_private_account, policy).await)
            } else {
                None
            };
            let nested_back = if let Some(ref back_uri) = parsed_meta.back_image {
                Some(resolve_nested_image(&cache, back_uri, is_private_account, policy).await)
            } else {
                None
            };

            ResolvedNftMetadataView {
                status: if from_cache {
                    STATUS_CACHED
                } else {
                    STATUS_RESOLVED
                }
                .to_string(),
                uri: raw_uri.trim().to_string(),
                is_private_account,
                source_kind,
                from_cache,
                metadata_cached_path: Some(meta_path.to_string_lossy().to_string()),
                parsed_metadata: Some(parsed_meta),
                image_uri: nested.as_ref().map(|n| n.image_uri.clone()),
                image_status: nested.as_ref().and_then(|n| n.image_status.clone()),
                image_local_path: nested.as_ref().and_then(|n| n.image_local_path.clone()),
                image_preview: nested.as_ref().and_then(|n| n.image_preview.clone()),
                image_mime_type: nested.as_ref().and_then(|n| n.image_mime_type.clone()),
                image_size_bytes: nested.as_ref().and_then(|n| n.image_size_bytes),
                image_cid: nested.as_ref().and_then(|n| n.image_cid.clone()),
                image_staging_path: nested.as_ref().and_then(|n| n.image_staging_path.clone()),
                back_image_uri: nested_back.as_ref().map(|n| n.image_uri.clone()),
                back_image_status: nested_back.as_ref().and_then(|n| n.image_status.clone()),
                back_image_local_path: nested_back
                    .as_ref()
                    .and_then(|n| n.image_local_path.clone()),
                back_image_preview: nested_back
                    .as_ref()
                    .and_then(|n| n.image_preview.clone()),
                back_image_mime_type: nested_back
                    .as_ref()
                    .and_then(|n| n.image_mime_type.clone()),
                back_image_size_bytes: nested_back.as_ref().and_then(|n| n.image_size_bytes),
                back_image_cid: nested_back.as_ref().and_then(|n| n.image_cid.clone()),
                back_image_staging_path: nested_back
                    .as_ref()
                    .and_then(|n| n.image_staging_path.clone()),
                cid: None,
                staging_path: None,
                use_mix_transport: is_private_account,
                advertise: !is_private_account,
                error: None,
                disclosure: policy.disclosure.clone(),
            }
        }
        Err((err @ MediaError::StorageUnavailable { .. }, Some((cid, staging, use_mix, adv)))) => {
            ResolvedNftMetadataView {
                status: STATUS_REQUIRES_STORAGE_MODULE.to_string(),
                uri: raw_uri.trim().to_string(),
                is_private_account,
                source_kind,
                from_cache: false,
                metadata_cached_path: None,
                parsed_metadata: None,
                image_uri: None,
                image_status: None,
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
                cid: Some(cid),
                staging_path: Some(staging.to_string_lossy().to_string()),
                use_mix_transport: use_mix,
                advertise: adv,
                error: Some(err.to_string()),
                disclosure: policy.disclosure.clone(),
            }
        }
        Err((err, _)) => ResolvedNftMetadataView {
            status: err.status_code().to_string(),
            uri: raw_uri.trim().to_string(),
            is_private_account,
            source_kind,
            from_cache: false,
            metadata_cached_path: None,
            parsed_metadata: None,
            image_uri: None,
            image_status: None,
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
            error: Some(err.to_string()),
            disclosure: policy.disclosure.clone(),
        },
    }
}

/// Validates and prepares a deterministic staging file path for Basecamp `storage_module.downloadToUrl`.
pub fn prepare_media_staging_path(
    data_dir: &Path,
    raw_uri: &str,
    media_kind: MediaKind,
) -> Result<PathBuf, MediaError> {
    let parsed = parse_media_uri(raw_uri);
    match parsed {
        ParsedMediaUri::LogosStorage { .. } | ParsedMediaUri::CentralizedHttp { .. } => {
            let cache = MediaCache::for_data_dir(data_dir);
            cache.prepare_staging_path(&parsed.canonical_string(raw_uri), media_kind)
        }
        ParsedMediaUri::Empty => Err(MediaError::MissingUri),
        ParsedMediaUri::UnsupportedScheme { scheme } => Err(MediaError::UnsupportedScheme(scheme)),
        ParsedMediaUri::Invalid { reason } => Err(MediaError::InvalidUri(reason)),
    }
}

/// Parameters for ingesting a staged media file into `<data_dir>/media_cache`.
#[derive(Debug, Clone, Copy)]
pub struct StagedMediaIngest<'a> {
    pub data_dir: &'a Path,
    pub raw_uri: &'a str,
    pub media_kind: MediaKind,
    pub staged_file_path: &'a Path,
    pub mime_opt: Option<&'a str>,
    pub standard: NftMetadataStandard,
    pub is_private_account: bool,
}

/// Validates, parses (for JSON metadata), and moves a staged file into `<data_dir>/media_cache`.
pub async fn ingest_staged_media_file(
    params: StagedMediaIngest<'_>,
    policy: &MediaPrivacyPolicy,
) -> Result<MediaIngestResult, MediaError> {
    let StagedMediaIngest {
        data_dir,
        raw_uri,
        media_kind,
        staged_file_path,
        mime_opt,
        standard,
        is_private_account,
    } = params;
    match evaluate_fetch_policy(raw_uri, is_private_account, policy) {
        MediaFetchPolicyDecision::BlockedCentralizedForPrivate => {
            return Err(MediaError::CentralizedBlockedForPrivate);
        }
        MediaFetchPolicyDecision::BlockedCentralizedDisabled => {
            return Err(MediaError::CentralizedDisabled);
        }
        MediaFetchPolicyDecision::Rejected { status, reason } => {
            return Err(match status {
                STATUS_MISSING_URI => MediaError::MissingUri,
                STATUS_UNSUPPORTED_SCHEME => MediaError::UnsupportedScheme(reason),
                _ => MediaError::InvalidUri(reason),
            });
        }
        MediaFetchPolicyDecision::AllowedDecentralized { .. }
        | MediaFetchPolicyDecision::AllowedCentralized { .. } => {}
    }

    let meta = fs::metadata(staged_file_path)?;
    if !meta.is_file() {
        return Err(MediaError::InvalidArgument(format!(
            "Staged media path '{}' is not a regular file",
            staged_file_path.display()
        )));
    }
    let max_bytes = media_kind.max_bytes();
    if meta.len() == 0 {
        return Err(MediaError::InvalidMetadata("Staged file is empty".into()));
    }
    if meta.len() > max_bytes as u64 {
        let _ = fs::remove_file(staged_file_path);
        return Err(MediaError::PayloadTooLarge {
            actual_bytes: meta.len(),
            limit_bytes: max_bytes,
        });
    }

    let bytes = fs::read(staged_file_path)?;
    let _ = fs::remove_file(staged_file_path);

    let parsed_metadata = if media_kind == MediaKind::Metadata {
        Some(parse_nft_metadata_json(&bytes, standard)?)
    } else {
        None
    };

    let parsed_uri = parse_media_uri(raw_uri);
    let canonical = parsed_uri.canonical_string(raw_uri);
    let cache = MediaCache::for_data_dir(data_dir);
    let (local_path, sidecar) = cache.store(
        &canonical,
        media_kind,
        &bytes,
        mime_opt,
        parsed_uri.source_kind(),
    )?;

    let nested = if let Some(ref meta_doc) = parsed_metadata
        && let Some(ref img_uri) = meta_doc.image
    {
        Some(resolve_nested_image(&cache, img_uri, is_private_account, policy).await)
    } else {
        None
    };
    let nested_back = if let Some(ref meta_doc) = parsed_metadata
        && let Some(ref back_uri) = meta_doc.back_image
    {
        Some(resolve_nested_image(&cache, back_uri, is_private_account, policy).await)
    } else {
        None
    };

    let preview = if media_kind == MediaKind::Asset {
        decode_image_preview(&bytes, &sidecar.mime_type)
    } else {
        None
    };

    Ok(MediaIngestResult {
        uri: canonical,
        media_kind,
        local_path: local_path.to_string_lossy().to_string(),
        preview,
        mime_type: sidecar.mime_type,
        size_bytes: sidecar.size_bytes,
        parsed_metadata,
        image_uri: nested.as_ref().map(|n| n.image_uri.clone()),
        image_status: nested.as_ref().and_then(|n| n.image_status.clone()),
        image_cid: nested.as_ref().and_then(|n| n.image_cid.clone()),
        image_staging_path: nested.as_ref().and_then(|n| n.image_staging_path.clone()),
        image_local_path: nested.as_ref().and_then(|n| n.image_local_path.clone()),
        image_preview: nested.as_ref().and_then(|n| n.image_preview.clone()),
        back_image_uri: nested_back.as_ref().map(|n| n.image_uri.clone()),
        back_image_status: nested_back.as_ref().and_then(|n| n.image_status.clone()),
        back_image_cid: nested_back.as_ref().and_then(|n| n.image_cid.clone()),
        back_image_staging_path: nested_back
            .as_ref()
            .and_then(|n| n.image_staging_path.clone()),
        back_image_local_path: nested_back
            .as_ref()
            .and_then(|n| n.image_local_path.clone()),
        back_image_preview: nested_back
            .as_ref()
            .and_then(|n| n.image_preview.clone()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn spawn_test_http_server<F>(
        handler: F,
    ) -> (String, Arc<AtomicUsize>, std::thread::JoinHandle<()>)
    where
        F: Fn(&str, &[u8]) -> (u16, Vec<(&'static str, String)>, Vec<u8>) + Send + Sync + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_clone = hits.clone();
        let stop = Arc::new(AtomicUsize::new(0));
        let stop_clone = stop.clone();

        let handle = std::thread::spawn(move || {
            // Serve up to 32 requests or until timeout (2s idle after drop check)
            let start = std::time::Instant::now();
            while start.elapsed() < Duration::from_secs(10)
                && stop_clone.load(Ordering::Relaxed) == 0
            {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                        let _ = stream.set_nonblocking(false);
                        hits_clone.fetch_add(1, Ordering::SeqCst);

                        let mut buf = Vec::new();
                        let mut tmp = [0u8; 4096];
                        let mut header_end = None;
                        while header_end.is_none() {
                            match stream.read(&mut tmp) {
                                Ok(0) => break,
                                Ok(n) => {
                                    buf.extend_from_slice(&tmp[..n]);
                                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
                                    {
                                        header_end = Some(pos + 4);
                                    }
                                }
                                Err(_) => break,
                            }
                        }

                        if let Some(h_end) = header_end {
                            let header_str = String::from_utf8_lossy(&buf[..h_end]).to_string();
                            let content_len = header_str
                                .lines()
                                .find_map(|line| {
                                    let (k, v) = line.split_once(':')?;
                                    if k.trim().eq_ignore_ascii_case("content-length") {
                                        v.trim().parse::<usize>().ok()
                                    } else {
                                        None
                                    }
                                })
                                .unwrap_or(0);
                            while buf.len() < h_end + content_len {
                                match stream.read(&mut tmp) {
                                    Ok(0) | Err(_) => break,
                                    Ok(n) => buf.extend_from_slice(&tmp[..n]),
                                }
                            }
                            let first_line = header_str.lines().next().unwrap_or("");
                            let body_slice = &buf[h_end..buf.len().min(h_end + content_len)];
                            let (code, extra_headers, resp_body) = handler(first_line, body_slice);
                            let mut resp = format!(
                                "HTTP/1.1 {} OK\r\nContent-Length: {}\r\nConnection: close\r\n",
                                code,
                                resp_body.len()
                            );
                            for (k, v) in extra_headers {
                                resp.push_str(&format!("{}: {}\r\n", k, v));
                            }
                            resp.push_str("\r\n");
                            let _ = stream.write_all(resp.as_bytes());
                            let _ = stream.write_all(&resp_body);
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });
        // Keep stop unused warning quiet while keeping handle alive
        let _ = stop;
        (format!("http://{}", addr), hits, handle)
    }

    #[test]
    fn parses_and_validates_media_uris_strictly() {
        assert_eq!(
            parse_media_uri("logos://zDz1234567890abcdef"),
            ParsedMediaUri::LogosStorage {
                cid: "zDz1234567890abcdef".into(),
                subpath: None
            }
        );
        assert_eq!(
            parse_media_uri("cid:zDz1234567890abcdef/meta.json"),
            ParsedMediaUri::LogosStorage {
                cid: "zDz1234567890abcdef".into(),
                subpath: Some("meta.json".into())
            }
        );
        assert!(matches!(
            parse_media_uri("logos://zDz1234567890abcdef/../secret"),
            ParsedMediaUri::Invalid { .. }
        ));
        assert!(matches!(
            parse_media_uri("file:///etc/passwd"),
            ParsedMediaUri::UnsupportedScheme { scheme } if scheme == "file"
        ));
        assert!(matches!(
            parse_media_uri("https://user:pass@example.com/a.json"),
            ParsedMediaUri::Invalid { .. }
        ));
        assert_eq!(parse_media_uri("   "), ParsedMediaUri::Empty);
    }

    #[test]
    fn parses_simple_and_expanded_metadata_json() {
        let simple = br#"{"name":"Logos Relic","description":"Genesis","image":"logos://zDz1234567890abcd"}"#;
        let parsed_simple = parse_nft_metadata_json(simple, NftMetadataStandard::Simple).unwrap();
        assert_eq!(parsed_simple.name.as_deref(), Some("Logos Relic"));
        assert_eq!(
            parsed_simple.image.as_deref(),
            Some("logos://zDz1234567890abcd")
        );

        let expanded = br#"{
            "name": "Expanded NFT",
            "attributes": [{"trait_type": "Tier", "value": "Founder", "display_type": "string"}],
            "properties": {"files": [{"uri": "logos://zDzImg1234567890", "type": "image/png"}]}
        }"#;
        let parsed_exp = parse_nft_metadata_json(expanded, NftMetadataStandard::Expanded).unwrap();
        assert_eq!(
            parsed_exp.image.as_deref(),
            Some("logos://zDzImg1234567890")
        );
        assert_eq!(parsed_exp.attributes.len(), 1);
        assert_eq!(parsed_exp.attributes[0].trait_type, "Tier");

        assert!(matches!(
            parse_nft_metadata_json(b"not-json", NftMetadataStandard::Simple),
            Err(MediaError::InvalidMetadata(_))
        ));
        let oversized = vec![b' '; MAX_METADATA_JSON_BYTES + 1];
        assert!(matches!(
            parse_nft_metadata_json(&oversized, NftMetadataStandard::Simple),
            Err(MediaError::PayloadTooLarge { .. })
        ));
    }

    #[tokio::test]
    async fn private_account_hard_blocks_centralized_http_with_zero_network_calls() {
        let tmp = tempfile::tempdir().unwrap();
        let (base_url, hits, _handle) = spawn_test_http_server(|_, _| {
            (
                200,
                vec![("Content-Type", "application/json".into())],
                b"{}".to_vec(),
            )
        });
        let http_uri = format!("{}/nft.json", base_url);

        // 1. Default policy: allow_centralized_media_for_private_accounts == false -> zero network calls.
        let default_policy = MediaPrivacyPolicy::default();
        assert!(!default_policy.allow_centralized_media_for_private_accounts);
        let res = resolve_nft_metadata(
            tmp.path(),
            &http_uri,
            NftMetadataStandard::Simple,
            true,
            &default_policy,
        )
        .await;
        assert_eq!(res.status, "centralized_blocked_private");
        assert_eq!(hits.load(Ordering::SeqCst), 0);

        // 2. User disables centralized fetching completely -> zero network calls even for public account.
        let disabled_policy = MediaPrivacyPolicy {
            centralized_media_fetch_enabled: false,
            allow_centralized_media_for_private_accounts: false,
            ..Default::default()
        };
        let pub_disabled = resolve_nft_metadata(
            tmp.path(),
            &http_uri,
            NftMetadataStandard::Simple,
            false,
            &disabled_policy,
        )
        .await;
        assert_eq!(pub_disabled.status, "centralized_disabled");
        assert_eq!(hits.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn public_http_fetches_and_caches_and_rejects_oversized_streams() {
        let tmp = tempfile::tempdir().unwrap();
        let tiny_png = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR".to_vec();
        let meta_template = serde_json::json!({
            "name": "Public Asset",
            "description": "Fetched cleanly",
            "image": "REPLACE_ME"
        })
        .to_string();

        let (base_url, hits, _handle) = spawn_test_http_server(move |req_line, _| {
            if req_line.starts_with("GET /meta.json ") {
                let body = meta_template.replace("REPLACE_ME", "/art.png");
                (
                    200,
                    vec![("Content-Type", "application/json".into())],
                    body.into_bytes(),
                )
            } else if req_line.starts_with("GET /art.png ") {
                (
                    200,
                    vec![("Content-Type", "image/png".into())],
                    tiny_png.clone(),
                )
            } else if req_line.starts_with("GET /oversized.json ") {
                (
                    200,
                    vec![("Content-Type", "application/json".into())],
                    vec![b'a'; MAX_METADATA_JSON_BYTES + 64],
                )
            } else {
                (404, vec![], b"not found".to_vec())
            }
        });

        let full_meta = format!("{}/meta.json", base_url);
        let full_art = format!("{}/art.png", base_url);
        let oversized_uri = format!("{}/oversized.json", base_url);
        let policy = MediaPrivacyPolicy::default();

        // Populate metadata via direct staging ingest pointing to HTTP art URL (tests nested image resolution + cache)
        let staging =
            prepare_media_staging_path(tmp.path(), &full_meta, MediaKind::Metadata).unwrap();
        let meta_bytes = serde_json::json!({
            "name": "Public Asset",
            "description": "Fetched cleanly",
            "image": full_art,
        })
        .to_string();
        fs::write(&staging, meta_bytes.as_bytes()).unwrap();
        let ingested = ingest_staged_media_file(
            StagedMediaIngest {
                data_dir: tmp.path(),
                raw_uri: &full_meta,
                media_kind: MediaKind::Metadata,
                staged_file_path: &staging,
                mime_opt: Some("application/json"),
                standard: NftMetadataStandard::Simple,
                is_private_account: false,
            },
            &policy,
        )
        .await
        .unwrap();
        assert_eq!(ingested.image_status.as_deref(), Some("resolved"));
        assert!(Path::new(ingested.image_local_path.as_deref().unwrap()).exists());
        let first_hits = hits.load(Ordering::SeqCst);
        assert_eq!(first_hits, 1);

        // Second resolve serves both metadata & nested artwork strictly from isolated cache (zero additional HTTP requests).
        let cached = resolve_nft_metadata(
            tmp.path(),
            &full_meta,
            NftMetadataStandard::Simple,
            false,
            &policy,
        )
        .await;
        assert_eq!(cached.status, "cached");
        assert_eq!(cached.image_status.as_deref(), Some("cached"));
        assert_eq!(hits.load(Ordering::SeqCst), first_hits);

        // Viewing the same cached metadata on a Private account MUST block nested centralized image URL.
        let priv_res = resolve_nft_metadata(
            tmp.path(),
            &full_meta,
            NftMetadataStandard::Simple,
            true,
            &policy,
        )
        .await;
        assert_eq!(priv_res.status, "centralized_blocked_private");
        assert_eq!(hits.load(Ordering::SeqCst), first_hits);

        // Oversized payload is rejected deterministically by streaming byte cap.
        let too_large = resolve_nft_metadata(
            tmp.path(),
            &oversized_uri,
            NftMetadataStandard::Simple,
            false,
            &policy,
        )
        .await;
        assert_eq!(too_large.status, "payload_too_large");
    }

    #[tokio::test]
    async fn logos_storage_upload_and_download_roundtrip_respects_mix_and_size_limits() {
        let tmp = tempfile::tempdir().unwrap();
        let stored_cid = "zDz9876543210logos";
        let image_cid = "zDz111122223333img";
        let tiny_png = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR".to_vec();
        let meta_json = serde_json::json!({
            "name": "Logos Storage Native",
            "description": "Decentralized collection metadata",
            "image": format!("logos://{}", image_cid)
        })
        .to_string()
        .into_bytes();

        let last_meta_query = Arc::new(std::sync::Mutex::new(String::new()));
        let last_meta_query_clone = last_meta_query.clone();

        let meta_copy = meta_json.clone();
        let png_copy = tiny_png.clone();
        let (storage_url, _hits, _handle) = spawn_test_http_server(move |req_line, body| {
            if req_line.starts_with("POST /api/storage/v1/data") {
                assert!(!body.is_empty());
                (
                    200,
                    vec![("Content-Type", "text/plain".into())],
                    stored_cid.as_bytes().to_vec(),
                )
            } else if req_line.contains(&format!(
                "/api/storage/v1/data/{}/network/manifest",
                stored_cid
            )) {
                let manifest = serde_json::json!({
                    "cid": stored_cid,
                    "datasetSize": meta_copy.len(),
                    "mimetype": "application/json"
                })
                .to_string();
                (
                    200,
                    vec![("Content-Type", "application/json".into())],
                    manifest.into_bytes(),
                )
            } else if req_line.contains(&format!(
                "/api/storage/v1/data/{}/network/stream",
                stored_cid
            )) {
                *last_meta_query_clone.lock().unwrap() = req_line.to_string();
                (
                    200,
                    vec![("Content-Type", "application/json".into())],
                    meta_copy.clone(),
                )
            } else if req_line.contains(&format!(
                "/api/storage/v1/data/{}/network/manifest",
                image_cid
            )) {
                let manifest = serde_json::json!({
                    "cid": image_cid,
                    "datasetSize": png_copy.len(),
                    "mimetype": "image/png"
                })
                .to_string();
                (
                    200,
                    vec![("Content-Type", "application/json".into())],
                    manifest.into_bytes(),
                )
            } else if req_line.contains(&format!(
                "/api/storage/v1/data/{}/network/stream",
                image_cid
            )) {
                (
                    200,
                    vec![("Content-Type", "image/png".into())],
                    png_copy.clone(),
                )
            } else {
                (404, vec![], b"missing".to_vec())
            }
        });

        // 1. Reject oversized upload before any network call.
        let big_file = tmp.path().join("too_big.bin");
        fs::write(&big_file, vec![0u8; MAX_MEDIA_ASSET_BYTES + 1]).unwrap();
        let err = upload_file_to_logos_storage(&storage_url, &big_file, None, true)
            .await
            .unwrap_err();
        assert!(matches!(err, MediaError::PayloadTooLarge { .. }));

        // 2. Valid upload succeeds and returns logos:// CID URI.
        let valid_file = tmp.path().join("meta.json");
        fs::write(&valid_file, &meta_json).unwrap();
        let up = upload_file_to_logos_storage(&storage_url, &valid_file, None, true)
            .await
            .unwrap();
        assert_eq!(up.cid, stored_cid);
        assert_eq!(up.uri, format!("logos://{}", stored_cid));

        // 3. Resolve on a Private account -> enforces transport=mix&advertise=false and fetches both metadata + PNG!
        let policy = MediaPrivacyPolicy {
            logos_storage_api_url: storage_url,
            allow_centralized_media_for_private_accounts: false,
            ..Default::default()
        };
        let resolved = resolve_nft_metadata(
            tmp.path(),
            &up.uri,
            NftMetadataStandard::Simple,
            true,
            &policy,
        )
        .await;
        assert_eq!(resolved.status, "resolved");
        assert_eq!(resolved.image_status.as_deref(), Some("resolved"));
        assert!(resolved.use_mix_transport);
        assert!(!resolved.advertise);
        let q = last_meta_query.lock().unwrap().clone();
        assert!(
            q.contains("transport=mix&advertise=false"),
            "unexpected query: {}",
            q
        );
    }

    #[test]
    fn parses_two_sided_front_and_back_metadata() {
        let json = serde_json::json!({
            "name": "Wallez Pioneer Coin",
            "description": "Two-sided collectible coin",
            "image": "logos://frontcid1234567890",
            "properties": {
                "files": [
                    { "uri": "logos://frontcid1234567890", "type": "image/jpeg", "role": "front" },
                    { "uri": "logos://backcid1234567890", "type": "image/jpeg", "role": "back" }
                ]
            }
        });
        let parsed = parse_nft_metadata_json(
            serde_json::to_vec(&json).unwrap().as_slice(),
            NftMetadataStandard::Expanded,
        )
        .unwrap();
        assert_eq!(parsed.image.as_deref(), Some("logos://frontcid1234567890"));
        assert_eq!(
            parsed.back_image.as_deref(),
            Some("logos://backcid1234567890")
        );

        let dup_json = serde_json::json!({
            "name": "Single Sided",
            "image": "logos://samecid1234567890",
            "back_image": "logos://samecid1234567890"
        });
        let dup_parsed = parse_nft_metadata_json(
            serde_json::to_vec(&dup_json).unwrap().as_slice(),
            NftMetadataStandard::Expanded,
        )
        .unwrap();
        assert_eq!(dup_parsed.back_image, None);

        let top_level_json = serde_json::json!({
            "name": "Top-Level Back",
            "image": "logos://fronttop1234567890",
            "back_image": "logos://backtop1234567890"
        });
        let top_parsed = parse_nft_metadata_json(
            serde_json::to_vec(&top_level_json).unwrap().as_slice(),
            NftMetadataStandard::Simple,
        )
        .unwrap();
        assert_eq!(
            top_parsed.back_image.as_deref(),
            Some("logos://backtop1234567890")
        );
    }

    #[test]
    fn decodes_bounded_rgba_preview_from_png_and_rejects_invalid_inputs() {
        let img = image::RgbaImage::from_pixel(2, 2, image::Rgba([255, 128, 0, 255]));
        let mut png_bytes = Vec::new();
        image::DynamicImage::ImageRgba8(img)
            .write_to(&mut std::io::Cursor::new(&mut png_bytes), image::ImageFormat::Png)
            .unwrap();

        let preview = decode_image_preview(&png_bytes, "image/png").unwrap();
        assert_eq!(preview.width, 2);
        assert_eq!(preview.height, 2);
        use base64::Engine as _;
        let raw = base64::engine::general_purpose::STANDARD
            .decode(&preview.rgba_base64)
            .unwrap();
        assert_eq!(raw.len(), 16);
        assert_eq!(&raw[0..4], &[255, 128, 0, 255]);

        assert!(decode_image_preview(b"<svg/>", "image/svg+xml").is_none());
        assert!(decode_image_preview(&[], "image/png").is_none());
        assert!(decode_image_preview(b"not-a-png", "image/png").is_none());
    }
}
