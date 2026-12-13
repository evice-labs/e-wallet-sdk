//! Program source verification (LP-0023).
//!
//! The [`ProgramVerifier`] trait abstracts how the engine checks whether a
//! program's on-chain bytecode matches a verified entry in an LP-0023 registry.
//!
//! [`LezRegVerifier`] queries the on-chain LEZ Program Registry directly via
//! `lezreg-sdk` (`jefdiesel/lez-program-registry`) over the user's configured
//! LEZ sequencer, with no local allow-list or `deployments.json` fallback.

use std::sync::Arc;

use async_trait::async_trait;
use lee::AccountId;
use lezreg_sdk::{Freshness, HttpRpc, Listed, Registry, Rpc, network_file, types};

use crate::error::{SdkError, SdkResult};

/// Verification status for a program.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerificationStatus {
    Verified { source: String },
    VerifiedExternal { source: String, registry: String },
    Stale { source: String, registry: String },
    Community { source: String, registry: String },
    Unverified,
    NotChecked { reason: String },
    Unavailable,
}

impl std::fmt::Display for VerificationStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Verified { source } => write!(f, "[✓] Verified ({})", source),
            Self::VerifiedExternal { source, registry } => {
                write!(f, "[✓] Verified ({}, via {})", source, registry)
            }
            Self::Stale { source, registry } => {
                write!(
                    f,
                    "[!] Stale ({}, code changed since registration, via {})",
                    source, registry
                )
            }
            Self::Community { source, registry } => {
                write!(
                    f,
                    "[i] Community ({}, not deployer-signed, via {})",
                    source, registry
                )
            }
            Self::Unverified => write!(f, "[!] Unverified"),
            Self::NotChecked { reason } => write!(f, "[i] Not checked: {}", reason),
            Self::Unavailable => write!(f, "[✗] Unavailable"),
        }
    }
}

/// Trait for program verification backends.
#[async_trait]
pub trait ProgramVerifier: Send + Sync {
    async fn verify(&self, program_id: &AccountId) -> VerificationStatus;
}

const REGISTRY_NAME: &str = "LEZ Program Registry";

fn non_empty(value: Option<&str>) -> Option<&str> {
    value.map(str::trim).filter(|s| !s.is_empty())
}

/// LP-0023 on-chain program verifier backed by `lezreg-sdk`.
pub struct LezRegVerifier<R: Rpc + Send + Sync + 'static = HttpRpc> {
    registry: Arc<Registry<R>>,
    enabled: bool,
}

impl<R: Rpc + Send + Sync + 'static> LezRegVerifier<R> {
    pub fn with_rpc(rpc: R, registry_id: types::AccountId, enabled: bool) -> Self {
        Self {
            registry: Arc::new(Registry::new(rpc, registry_id)),
            enabled,
        }
    }

    pub fn registry_id(&self) -> types::AccountId {
        *self.registry.registry()
    }
}

impl LezRegVerifier<HttpRpc> {
    pub fn new(sequencer_url: &str, registry_id: types::AccountId, enabled: bool) -> Self {
        Self::with_rpc(HttpRpc::new(sequencer_url), registry_id, enabled)
    }

    /// Build a verifier from explicit overrides, environment configuration, or the
    /// built-in LEZ Testnet 0.4 network profile from `lezreg-sdk`.
    pub fn from_config(
        sequencer_url_override: Option<&str>,
        registry_id_override: Option<&str>,
        enabled: bool,
    ) -> SdkResult<Self> {
        let builtin = network_file::parse(network_file::BUILTIN_RAW).map_err(|e| {
            SdkError::Internal(anyhow::anyhow!(
                "Failed to parse built-in LEZ registry network profile: {}",
                e
            ))
        })?;

        let sequencer_url = non_empty(sequencer_url_override).unwrap_or(builtin.rpc.as_str());

        let env_registry = std::env::var("LEZ_PROGRAM_REGISTRY_ID").ok();
        let resolved_registry_id =
            match non_empty(registry_id_override).or_else(|| non_empty(env_registry.as_deref())) {
                Some(raw) => types::AccountId::from_base58(raw).ok_or_else(|| {
                    SdkError::InvalidArgument(format!("Invalid LEZ program registry ID: '{}'", raw))
                })?,
                None => builtin.registry.ok_or_else(|| {
                    SdkError::Internal(anyhow::anyhow!(
                        "Built-in LEZ Testnet profile does not define a program_registry ID"
                    ))
                })?,
            };

        Ok(Self::new(sequencer_url, resolved_registry_id, enabled))
    }
}

fn short_account(id: &types::AccountId) -> String {
    let b58 = id.to_base58();
    if b58.len() <= 10 {
        b58
    } else {
        format!("{}…{}", &b58[..4], &b58[b58.len() - 4..])
    }
}

fn verify_blocking<R: Rpc + Send + Sync + 'static>(
    registry: &Registry<R>,
    program_id: types::AccountId,
) -> VerificationStatus {
    let resolved = match registry.resolve(&program_id) {
        Ok(res) => res,
        Err(err) => {
            log::warn!(
                "LP-0023 registry resolve failed for {}: {}",
                program_id.to_base58(),
                err
            );
            return VerificationStatus::Unavailable;
        }
    };

    if let Some(entry) = resolved.deployer.as_ref() {
        return match resolved.freshness() {
            Some(Freshness::Fresh) => VerificationStatus::VerifiedExternal {
                source: format!(
                    "{} v{} by {}",
                    entry.name,
                    entry.version,
                    short_account(&entry.author)
                ),
                registry: REGISTRY_NAME.to_string(),
            },
            Some(Freshness::Stale { .. }) => VerificationStatus::Stale {
                source: format!("{} v{}", entry.name, entry.version),
                registry: REGISTRY_NAME.to_string(),
            },
            Some(Freshness::NoProgram) | None => VerificationStatus::Unverified,
        };
    }

    let community: Vec<Listed> = match registry.third_party(&program_id, 5) {
        Ok(entries) => entries,
        Err(err) => {
            log::warn!(
                "LP-0023 third_party lookup failed for {}: {}",
                program_id.to_base58(),
                err
            );
            return VerificationStatus::Unavailable;
        }
    };

    let mut first_stale = None;
    for listed in &community {
        let Some(entry) = listed.entry.as_ref() else {
            continue;
        };
        match Freshness::of(entry, resolved.header.as_ref()) {
            Freshness::Fresh => {
                return VerificationStatus::Community {
                    source: format!("{} v{}", entry.name, entry.version),
                    registry: REGISTRY_NAME.to_string(),
                };
            }
            Freshness::Stale { .. } if first_stale.is_none() => {
                first_stale = Some(format!("{} v{} (community)", entry.name, entry.version));
            }
            Freshness::Stale { .. } | Freshness::NoProgram => {}
        }
    }

    if let Some(source) = first_stale {
        VerificationStatus::Stale {
            source,
            registry: REGISTRY_NAME.to_string(),
        }
    } else {
        VerificationStatus::Unverified
    }
}

#[async_trait]
impl<R: Rpc + Send + Sync + 'static> ProgramVerifier for LezRegVerifier<R> {
    async fn verify(&self, program_id: &AccountId) -> VerificationStatus {
        if !self.enabled {
            return VerificationStatus::NotChecked {
                reason: "program verification disabled by user".into(),
            };
        }

        // Intrinsic protocol programs are built into the LEZ state machine and do not
        // hold a user-deployed `ProgramHeader` account under `program_loader`.
        if *program_id == lee_core::native_token::NATIVE_TOKEN_PROGRAM_ID
            || *program_id == lee_core::program::PROGRAM_LOADER_ACCOUNT_ID
        {
            return VerificationStatus::Verified {
                source: "LEZ protocol system program".into(),
            };
        }

        let reg_program = types::AccountId::new(program_id.to_bytes());
        let registry = Arc::clone(&self.registry);

        match tokio::task::spawn_blocking(move || verify_blocking(&registry, reg_program)).await {
            Ok(status) => status,
            Err(err) => {
                log::warn!("LP-0023 verification worker join error: {}", err);
                VerificationStatus::Unavailable
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lezreg_sdk::MockRpc;
    use lezreg_sdk::types::pda::addr;
    use lezreg_sdk::types::{BuildConfig, ContentRef, Entry, Head, Link, SCHEMA, SourceRef};

    const TESTNET_REGISTRY_ID: &str = "6yM4pBfzJfKFXGzrnUF4GPurGfCnVDYRJfdnCqDLGiCP";

    fn encode_loader_header(image_id: [u8; 32], first_segment: types::AccountId) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(66);
        bytes.push(0); // LoaderEntry::Header
        bytes.extend_from_slice(&image_id);
        bytes.extend_from_slice(&first_segment.0);
        bytes.push(1); // immutable
        bytes
    }

    fn make_entry(
        kind: u8,
        program: types::AccountId,
        author: types::AccountId,
        registrant: types::AccountId,
        name: &str,
        version: &str,
        image_id: [u8; 32],
    ) -> Entry {
        Entry {
            schema: SCHEMA,
            kind,
            flags: 0,
            program,
            author,
            registrant,
            name: name.to_string(),
            version: version.to_string(),
            author_label: "Evice Labs".to_string(),
            description: "Test program".to_string(),
            tags: vec![],
            idl: ContentRef::default(),
            source: SourceRef::default(),
            build: BuildConfig::default(),
            image_id,
            registered_at: 1,
            updated_at: 1,
            revision: 1,
        }
    }

    #[tokio::test]
    async fn test_disabled_verifier_returns_not_checked() {
        let rpc = MockRpc::new();
        let reg = types::AccountId::new([1u8; 32]);
        let verifier = LezRegVerifier::with_rpc(rpc, reg, false);
        let program = AccountId::new([77u8; 32]);

        let status = verifier.verify(&program).await;
        assert!(matches!(status, VerificationStatus::NotChecked { .. }));
    }

    #[tokio::test]
    async fn test_protocol_system_programs_verified() {
        let rpc = MockRpc::new();
        let reg = types::AccountId::new([1u8; 32]);
        let verifier = LezRegVerifier::with_rpc(rpc, reg, true);

        let token_status = verifier
            .verify(&lee_core::native_token::NATIVE_TOKEN_PROGRAM_ID)
            .await;
        assert!(matches!(token_status, VerificationStatus::Verified { .. }));

        let loader_status = verifier
            .verify(&lee_core::program::PROGRAM_LOADER_ACCOUNT_ID)
            .await;
        assert!(matches!(loader_status, VerificationStatus::Verified { .. }));
    }

    #[tokio::test]
    async fn test_deployer_fresh_and_stale() {
        let rpc = MockRpc::new();
        let reg = types::AccountId::new([1u8; 32]);
        let prog_bytes = [77u8; 32];
        let prog_lez = AccountId::new(prog_bytes);
        let prog_reg = types::AccountId::new(prog_bytes);
        let author = types::AccountId::new([9u8; 32]);
        let live_image = [0xAA; 32];

        let entry = make_entry(
            types::KIND_DEPLOYER,
            prog_reg,
            author,
            author,
            "my_program",
            "0.4.1",
            live_image,
        );
        rpc.put(prog_reg, reg, &entry);
        rpc.set(
            prog_reg,
            lezreg_sdk::LOADER,
            encode_loader_header(live_image, types::AccountId::new([2u8; 32])),
        );

        let verifier = LezRegVerifier::with_rpc(rpc, reg, true);
        let fresh = verifier.verify(&prog_lez).await;
        assert!(
            matches!(fresh, VerificationStatus::VerifiedExternal { ref source, .. } if source.contains("my_program v0.4.1")),
            "expected VerifiedExternal, got {:?}",
            fresh
        );

        // Upgrade live program header without updating registry -> Stale
        let rpc_stale = MockRpc::new();
        rpc_stale.put(prog_reg, reg, &entry);
        rpc_stale.set(
            prog_reg,
            lezreg_sdk::LOADER,
            encode_loader_header([0xBB; 32], types::AccountId::new([2u8; 32])),
        );
        let verifier_stale = LezRegVerifier::with_rpc(rpc_stale, reg, true);
        let stale = verifier_stale.verify(&prog_lez).await;
        assert!(
            matches!(stale, VerificationStatus::Stale { .. }),
            "expected Stale, got {:?}",
            stale
        );
    }

    #[tokio::test]
    async fn test_unregistered_program_has_no_fallback() {
        let rpc = MockRpc::new();
        let reg = types::AccountId::new([1u8; 32]);
        let verifier = LezRegVerifier::with_rpc(rpc, reg, true);

        let unknown = AccountId::new([88u8; 32]);
        let status = verifier.verify(&unknown).await;
        assert_eq!(status, VerificationStatus::Unverified);
    }

    #[tokio::test]
    async fn test_third_party_community_entry_verified() {
        let rpc = MockRpc::new();
        let reg = types::AccountId::new([1u8; 32]);
        let prog_bytes = [55u8; 32];
        let prog_lez = AccountId::new(prog_bytes);
        let prog_reg = types::AccountId::new(prog_bytes);
        let publisher = types::AccountId::new([12u8; 32]);
        let live_image = [0xCC; 32];

        rpc.set(
            prog_reg,
            lezreg_sdk::LOADER,
            encode_loader_header(live_image, types::AccountId::new([3u8; 32])),
        );

        let tp_addr = addr::third_party_entry(&reg, &prog_reg, &publisher);
        let tp_entry = make_entry(
            types::KIND_THIRD_PARTY,
            prog_reg,
            publisher,
            publisher,
            "community_app",
            "1.0.0",
            live_image,
        );
        rpc.put(tp_addr, reg, &tp_entry);

        let head = Head {
            schema: SCHEMA,
            count: 1,
            newest: Some(tp_addr),
        };
        rpc.put(addr::program_head(&reg, &prog_reg), reg, &head);

        let link = Link {
            schema: SCHEMA,
            seq: 0,
            kind: types::KIND_THIRD_PARTY,
            program: prog_reg,
            name: "community_app".to_string(),
            author: publisher,
            prev_global: None,
            prev_name: None,
            prev_author: None,
            prev_program: None,
        };
        rpc.put(addr::link(&reg, &tp_addr), reg, &link);

        let verifier = LezRegVerifier::with_rpc(rpc, reg, true);
        let status = verifier.verify(&prog_lez).await;
        assert!(
            matches!(status, VerificationStatus::Community { ref source, .. } if source == "community_app v1.0.0"),
            "expected Community, got {:?}",
            status
        );
    }

    #[tokio::test]
    async fn test_rpc_failure_returns_unavailable_without_fallback() {
        let rpc = MockRpc::new();
        *rpc.fail.lock().unwrap() = Some("connection refused".to_string());
        let reg = types::AccountId::new([1u8; 32]);
        let verifier = LezRegVerifier::with_rpc(rpc, reg, true);

        let unknown = AccountId::new([66u8; 32]);
        let status = verifier.verify(&unknown).await;
        assert_eq!(status, VerificationStatus::Unavailable);
    }

    #[test]
    fn test_from_config_defaults_to_testnet_registry() {
        let verifier = LezRegVerifier::from_config(None, None, true).expect("valid defaults");
        assert_eq!(verifier.registry_id().to_base58(), TESTNET_REGISTRY_ID);
    }
}
