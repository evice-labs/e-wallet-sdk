//! Session management .
//!
//! Each dApp connection opens a **session**. A session carries:
//! - a unique [`SessionId`],
//! - the caller's module identity (or a fallback hash),
//! - per-account grants (`read`, `propose`),
//! - an expiry timestamp.
//!
//! Sessions are stored in-memory only (never persisted to disk).
//! The owner API can list and revoke sessions.

use lee::AccountId;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::RwLock;

/// Unique session identifier (UUID v4 string).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SessionId(pub String);

impl SessionId {
    pub fn new() -> Self {
        Self(uuid::Uuid::new_v4().to_string())
    }
}

impl fmt::Display for SessionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl Default for SessionId {
    fn default() -> Self {
        Self::new()
    }
}

/// Grant kind for a specific account or session-scoped capability within a session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum GrantKind {
    Read,
    Propose,
    IdentityRead,
    IdentityPropose,
    NftRead,
    NftProposeTransfer,
    NftMembershipProof,
}

impl GrantKind {
    /// Canonical snake_case identifier used over FFI and IPC.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Propose => "propose",
            Self::IdentityRead => "identity_read",
            Self::IdentityPropose => "identity_propose",
            Self::NftRead => "nft_read",
            Self::NftProposeTransfer => "nft_propose_transfer",
            Self::NftMembershipProof => "nft_membership_proof",
        }
    }

    /// Parses either snake_case (`nft_membership_proof`) or PascalCase (`NftMembershipProof`).
    pub fn parse_str(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "read" | "accountread" | "account_read" => Some(Self::Read),
            "propose" | "accountpropose" | "account_propose" => Some(Self::Propose),
            "identityread" | "identity_read" => Some(Self::IdentityRead),
            "identitypropose" | "identity_propose" => Some(Self::IdentityPropose),
            "nftread" | "nft_read" => Some(Self::NftRead),
            "nftproposetransfer" | "nft_propose_transfer" => Some(Self::NftProposeTransfer),
            "nftmembershipproof" | "nft_membership_proof" | "proofonly" | "proof_only" => {
                Some(Self::NftMembershipProof)
            }
            _ => None,
        }
    }

    /// Whether this capability is scoped to the session as a whole rather than a single account.
    pub fn is_session_scoped(&self) -> bool {
        matches!(
            self,
            Self::IdentityRead | Self::IdentityPropose | Self::NftMembershipProof
        )
    }

    /// High-level capability group for permission manager display.
    pub fn category(&self) -> &'static str {
        match self {
            Self::Read | Self::Propose => "account",
            Self::NftRead | Self::NftProposeTransfer => "nft",
            Self::NftMembershipProof => "proof",
            Self::IdentityRead | Self::IdentityPropose => "identity",
        }
    }

    /// Short human-readable capability title.
    pub fn human_label(&self) -> &'static str {
        match self {
            Self::Read => "View account address & balances",
            Self::Propose => "Propose transfers & contract calls",
            Self::IdentityRead => "Read pseudonymous identity commitment",
            Self::IdentityPropose => "Sign identity attestations",
            Self::NftRead => "Enumerate NFTs & collections",
            Self::NftProposeTransfer => "Propose single-asset NFT transfers",
            Self::NftMembershipProof => "Request private NFT membership proofs (Proof Only)",
        }
    }

    /// Plain-language explanation of what this capability discloses or permits.
    pub fn human_disclosure(&self, account: Option<&AccountId>) -> String {
        let short_acc = account.map(|a| {
            let s = a.to_string();
            if s.len() > 12 {
                format!("{}...{}", &s[..6], &s[s.len() - 4..])
            } else {
                s
            }
        });
        match self {
            Self::Read => match short_acc {
                Some(acc) => format!("Can see address and native/token balances for {}", acc),
                None => "Can see permitted account address and balances".to_string(),
            },
            Self::Propose => match short_acc {
                Some(acc) => format!(
                    "Can request your approval to transfer funds or call contracts from {}",
                    acc
                ),
                None => "Can request your approval to propose transactions".to_string(),
            },
            Self::IdentityRead => {
                "Can read your scoped pseudonymous commitment and domain nullifier (no account addresses)".to_string()
            }
            Self::IdentityPropose => {
                "Can request signatures for anonymous identity attestations".to_string()
            }
            Self::NftRead => match short_acc {
                Some(acc) => format!(
                    "Can list NFTs and collection holdings owned by {}",
                    acc
                ),
                None => "Can enumerate NFT holdings and collections for permitted accounts".to_string(),
            },
            Self::NftProposeTransfer => match short_acc {
                Some(acc) => format!(
                    "Can request your approval to transfer NFTs or initialize holdings on {}",
                    acc
                ),
                None => "Can request your approval to propose NFT transfers".to_string(),
            },
            Self::NftMembershipProof => {
                "Can request private collection membership proofs ONLY; cannot see account addresses, balances, NFT holdings, or propose transactions".to_string()
            }
        }
    }
}

/// A grant ties a [`GrantKind`] to a specific account.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SessionGrant {
    pub account: AccountId,
    pub kind: GrantKind,
}

#[derive(Debug, Clone)]
pub struct Session {
    pub id: SessionId,
    pub caller_identity: String,
    pub api_version: u32,
    pub grants: HashSet<SessionGrant>,
    pub created_at: Instant,
    pub ttl: Duration,
}

impl Session {
    pub fn is_expired(&self) -> bool {
        self.created_at.elapsed() >= self.ttl
    }

    /// Check whether this session has a grant of `kind` for `account`.
    pub fn has_grant(&self, account: &AccountId, kind: GrantKind) -> bool {
        if kind.is_session_scoped() {
            return match kind {
                GrantKind::NftMembershipProof => self.has_proof_grant(),
                GrantKind::IdentityRead | GrantKind::IdentityPropose => {
                    self.has_identity_grant(kind)
                }
                _ => false,
            };
        }
        // `Propose` implies `Read` for native/account operations; NFT grants remain explicit.
        self.grants.contains(&SessionGrant {
            account: *account,
            kind,
        }) || (kind == GrantKind::Read
            && self.grants.contains(&SessionGrant {
                account: *account,
                kind: GrantKind::Propose,
            }))
    }

    /// Check whether this session has identity permissions.
    /// `IdentityPropose` implies `IdentityRead`.
    pub fn has_identity_grant(&self, kind: GrantKind) -> bool {
        self.grants.iter().any(|g| {
            g.kind == kind
                || (kind == GrantKind::IdentityRead && g.kind == GrantKind::IdentityPropose)
        })
    }

    /// Check whether this session has standalone `NftMembershipProof` (`ProofOnly`) permission.
    pub fn has_proof_grant(&self) -> bool {
        self.grants
            .iter()
            .any(|g| g.kind == GrantKind::NftMembershipProof)
    }

    /// Add an identity permission grant to this session.
    pub fn add_identity_grant(&mut self, kind: GrantKind) -> bool {
        self.grants.insert(SessionGrant {
            account: AccountId::default(),
            kind,
        })
    }

    /// Add standalone `NftMembershipProof` (`ProofOnly`) permission without exposing accounts.
    pub fn add_proof_grant(&mut self) -> bool {
        self.grants.insert(SessionGrant {
            account: AccountId::default(),
            kind: GrantKind::NftMembershipProof,
        })
    }

    /// Returns whether the grant was newly inserted.
    pub fn add_grant(&mut self, account: AccountId, kind: GrantKind) -> bool {
        if kind.is_session_scoped() {
            return self.grants.insert(SessionGrant {
                account: AccountId::default(),
                kind,
            });
        }
        self.grants.insert(SessionGrant { account, kind })
    }

    pub fn revoke_grant(&mut self, account: &AccountId, kind: GrantKind) -> bool {
        self.grants.remove(&SessionGrant {
            account: *account,
            kind,
        })
    }

    /// Revoke an individual capability grant (session-scoped or account-scoped).
    pub fn revoke_session_grant(&mut self, account: Option<&AccountId>, kind: GrantKind) -> bool {
        if kind.is_session_scoped() {
            let before = self.grants.len();
            self.grants.retain(|g| g.kind != kind);
            return self.grants.len() < before;
        }
        match account {
            Some(acc) => self.revoke_grant(acc, kind),
            None => {
                let before = self.grants.len();
                self.grants.retain(|g| g.kind != kind);
                self.grants.len() < before
            }
        }
    }

    /// List accounts this session can access (`Read` / `Propose` account grants only).
    ///
    /// Session-scoped capabilities (`NftMembershipProof`, `IdentityRead`, `IdentityPropose`)
    /// and NFT-only grants never implicitly expose wallet accounts in `granted_accounts()`.
    pub fn granted_accounts(&self) -> Vec<AccountId> {
        self.grants
            .iter()
            .filter(|g| matches!(g.kind, GrantKind::Read | GrantKind::Propose))
            .map(|g| g.account)
            .collect::<HashSet<_>>()
            .into_iter()
            .collect()
    }
}

/// Thread-safe session store.
#[derive(Debug, Clone)]
pub struct SessionStore {
    sessions: Arc<RwLock<HashMap<SessionId, Session>>>,
    default_ttl: Duration,
}

impl SessionStore {
    pub fn new(default_ttl: Duration) -> Self {
        Self {
            sessions: Arc::new(RwLock::new(HashMap::new())),
            default_ttl,
        }
    }

    pub async fn create(&self, caller_identity: String, api_version: u32) -> Session {
        let session = Session {
            id: SessionId::new(),
            caller_identity,
            api_version,
            grants: HashSet::new(),
            created_at: Instant::now(),
            ttl: self.default_ttl,
        };
        let mut sessions = self.sessions.write().await;
        sessions.insert(session.id.clone(), session.clone());
        session
    }

    /// Get a session by id, returning `None` if not found or expired.
    pub async fn get(&self, id: &SessionId) -> Option<Session> {
        let sessions = self.sessions.read().await;
        sessions.get(id).and_then(|s| {
            if s.is_expired() {
                None
            } else {
                Some(s.clone())
            }
        })
    }

    /// Get a mutable reference to a session (for adding grants).
    pub async fn update<F, R>(&self, id: &SessionId, f: F) -> Option<R>
    where
        F: FnOnce(&mut Session) -> R,
    {
        let mut sessions = self.sessions.write().await;
        sessions
            .get_mut(id)
            .and_then(|s| if s.is_expired() { None } else { Some(f(s)) })
    }

    pub async fn revoke(&self, id: &SessionId) -> bool {
        let mut sessions = self.sessions.write().await;
        sessions.remove(id).is_some()
    }

    pub async fn list(&self) -> Vec<Session> {
        let sessions = self.sessions.read().await;
        sessions
            .values()
            .filter(|s| !s.is_expired())
            .cloned()
            .collect()
    }

    pub async fn purge_expired(&self) -> usize {
        let mut sessions = self.sessions.write().await;
        let before = sessions.len();
        sessions.retain(|_, s| !s.is_expired());
        before - sessions.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_account_id() -> AccountId {
        AccountId::default()
    }

    #[tokio::test]
    async fn session_lifecycle() {
        let store = SessionStore::new(Duration::from_secs(3600));
        let session = store.create("test-module".into(), 1).await;

        // Session exists
        assert!(store.get(&session.id).await.is_some());

        // No grants initially
        let s = store.get(&session.id).await.unwrap();
        assert!(!s.has_grant(&test_account_id(), GrantKind::Read));

        // Add grant
        store
            .update(&session.id, |s| {
                s.add_grant(test_account_id(), GrantKind::Read);
            })
            .await;
        let s = store.get(&session.id).await.unwrap();
        assert!(s.has_grant(&test_account_id(), GrantKind::Read));

        // Propose implies Read
        store
            .update(&session.id, |s| {
                s.add_grant(test_account_id(), GrantKind::Propose);
            })
            .await;
        let s = store.get(&session.id).await.unwrap();
        assert!(s.has_grant(&test_account_id(), GrantKind::Read));
        assert!(s.has_grant(&test_account_id(), GrantKind::Propose));

        // Revoke
        assert!(store.revoke(&session.id).await);
        assert!(store.get(&session.id).await.is_none());
    }

    #[tokio::test]
    async fn expired_session_not_returned() {
        let store = SessionStore::new(Duration::from_millis(1));
        let session = store.create("test".into(), 1).await;
        tokio::time::sleep(Duration::from_millis(10)).await;
        assert!(store.get(&session.id).await.is_none());
    }

    #[tokio::test]
    async fn proof_only_and_granular_nft_capability_isolation() {
        let store = SessionStore::new(Duration::from_secs(3600));
        let session = store.create("token-gate-dapp".into(), 1).await;
        let acc = AccountId::new([0x42; 32]);

        // Grant ONLY NftMembershipProof (ProofOnly).
        store
            .update(&session.id, |s| {
                assert!(s.add_proof_grant());
            })
            .await;
        let s = store.get(&session.id).await.unwrap();
        assert!(s.has_proof_grant());
        assert!(s.granted_accounts().is_empty());
        assert!(!s.has_grant(&acc, GrantKind::Read));
        assert!(!s.has_grant(&acc, GrantKind::Propose));
        assert!(!s.has_grant(&acc, GrantKind::NftRead));
        assert!(!s.has_grant(&acc, GrantKind::NftProposeTransfer));
        assert!(!s.has_identity_grant(GrantKind::IdentityRead));

        // Grant Read + Propose on an account: NFT capabilities remain ungranted until explicit.
        store
            .update(&session.id, |s| {
                s.add_grant(acc, GrantKind::Propose);
            })
            .await;
        let s = store.get(&session.id).await.unwrap();
        assert!(s.has_grant(&acc, GrantKind::Read));
        assert!(!s.has_grant(&acc, GrantKind::NftRead));
        assert!(!s.has_grant(&acc, GrantKind::NftProposeTransfer));

        // Grant explicit NftRead and revoke ONLY NftRead.
        store
            .update(&session.id, |s| {
                s.add_grant(acc, GrantKind::NftRead);
                assert!(s.revoke_session_grant(Some(&acc), GrantKind::NftRead));
            })
            .await;
        let s = store.get(&session.id).await.unwrap();
        assert!(!s.has_grant(&acc, GrantKind::NftRead));
        assert!(s.has_grant(&acc, GrantKind::Read));
        assert!(s.has_proof_grant());

        // Revoke ProofOnly without touching account grants.
        store
            .update(&session.id, |s| {
                assert!(s.revoke_session_grant(None, GrantKind::NftMembershipProof));
            })
            .await;
        let s = store.get(&session.id).await.unwrap();
        assert!(!s.has_proof_grant());
        assert!(s.has_grant(&acc, GrantKind::Read));
    }
}
