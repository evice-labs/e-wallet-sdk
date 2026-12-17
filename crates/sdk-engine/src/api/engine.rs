use super::*;

impl SdkEngine {
    pub fn new(
        wallet: Option<WalletCore<TestnetSequencerClient>>,
        client: TestnetSequencerClient,
        approval_handler: Arc<dyn ApprovalHandler>,
        config: SdkConfig,
    ) -> SdkResult<Self> {
        let store =
            PersistentStore::open(config.sdk_state_path.clone()).map_err(SdkError::Internal)?;

        fn first_non_empty<'a>(
            primary: Option<&'a str>,
            fallback: Option<&'a str>,
        ) -> Option<&'a str> {
            primary
                .filter(|s| !s.trim().is_empty())
                .or_else(|| fallback.filter(|s| !s.trim().is_empty()))
        }

        let lns_enabled = store.state().lns_enabled;
        let verification_enabled =
            config.program_verification_enabled && store.state().program_verification_enabled;
        let verifier_sequencer_url = first_non_empty(
            store.state().sequencer_url_override.as_deref(),
            config.sequencer_url.as_deref(),
        );
        let verifier_registry_id = first_non_empty(
            store.state().program_registry_id.as_deref(),
            config.program_registry_id.as_deref(),
        );
        let verifier = LezRegVerifier::from_config(
            verifier_sequencer_url,
            verifier_registry_id,
            verification_enabled,
        )?;

        let mut lns_config = config.lns_config.clone();
        lns_config.enabled = lns_enabled;

        Ok(Self {
            wallet: Arc::new(Mutex::new(wallet)),
            client,
            sessions: SessionStore::new(config.session_ttl),
            requests: RequestStore::new(),
            tx_queue: TxQueue::new(),
            decoders: DecoderRegistry::with_builtins(),
            verifier: Box::new(verifier),
            resolver: Box::new(LnsResolver::new(lns_config)),
            store: Arc::new(Mutex::new(store)),
            approval_handler,
            identity_secret: Arc::new(Mutex::new(None)),
            pow_manager: Arc::new(crate::pow::PowBridgeManager::new()),
            submitted_tx_nonces: Arc::new(dashmap::DashMap::new()),
            config,
        })
    }

    pub(super) async fn validate_session(
        &self,
        session_id: &SessionId,
    ) -> SdkResult<crate::session::Session> {
        self.sessions
            .get(session_id)
            .await
            .ok_or_else(|| SdkError::SessionNotFound(session_id.clone()))
    }

    pub(super) async fn require_grant(
        &self,
        session_id: &SessionId,
        account: &AccountId,
        kind: GrantKind,
    ) -> SdkResult<crate::session::Session> {
        let session = self.validate_session(session_id).await?;
        if !session.has_grant(account, kind) {
            return Err(SdkError::InsufficientGrant);
        }
        Ok(session)
    }

    pub(super) async fn require_identity_grant(
        &self,
        session_id: &SessionId,
        kind: GrantKind,
    ) -> SdkResult<crate::session::Session> {
        let session = self.validate_session(session_id).await?;
        if !session.has_identity_grant(kind) {
            return Err(SdkError::InsufficientGrant);
        }
        Ok(session)
    }

    pub(super) async fn require_proof_grant(
        &self,
        session_id: &SessionId,
    ) -> SdkResult<crate::session::Session> {
        let session = self.validate_session(session_id).await?;
        if !session.has_proof_grant() {
            return Err(SdkError::InsufficientGrant);
        }
        Ok(session)
    }

    pub async fn set_identity_secret(&self, secret: Option<crate::identity::IdentitySecret>) {
        *self.identity_secret.lock().await = secret;
    }

    pub(super) fn derive_identity_from_wallet(
        wallet: &WalletCore<TestnetSequencerClient>,
    ) -> Option<crate::identity::IdentitySecret> {
        let key_chain = wallet.storage().key_chain();
        if let Some((first_pub_id, _)) = key_chain.public_account_ids().next()
            && let Some(secret) = key_chain.pub_account_secret(first_pub_id)
            && let Ok(key_bytes) = serde_json::to_vec(secret)
        {
            return Some(crate::identity::derive_identity_secret(&key_bytes));
        }
        if let Some((first_priv_id, _)) = key_chain.private_account_ids().next()
            && let Some(managed) = key_chain.managed_private_account(first_priv_id)
            && let Ok(key_bytes) = serde_json::to_vec(&managed.keys)
        {
            return Some(crate::identity::derive_identity_secret(&key_bytes));
        }
        None
    }

    pub(super) async fn resolve_destination(&self, input: &str) -> SdkResult<AccountId> {
        match self.resolver.resolve(input).await {
            Ok(Some(dest)) => {
                if let Some(account) = dest.account {
                    Ok(account)
                } else {
                    Err(SdkError::InvalidArgument(format!(
                        "Name '{}' resolved but has no public account; private .lez transfers not yet supported",
                        dest.name
                    )))
                }
            }
            Ok(None) => parse_account_id(input),
            Err(crate::resolve::ResolveError::Disabled) if !input.ends_with(".lez") => {
                parse_account_id(input)
            }
            Err(e) => Err(SdkError::NameResolutionError(e.to_string())),
        }
    }

    /// Check whether a persistent wallet storage file already exists in the given directory.
    pub fn wallet_exists(data_dir: &std::path::Path) -> bool {
        let config = SdkConfig::new(data_dir.to_path_buf());
        config.wallet_storage_path.exists()
    }

    pub fn open_or_init(
        data_dir: PathBuf,
        password: &str,
        approval_handler: Arc<dyn ApprovalHandler>,
    ) -> SdkResult<Self> {
        let mut config = SdkConfig::new(data_dir.clone());
        if !data_dir.exists() {
            std::fs::create_dir_all(&data_dir).map_err(|e| SdkError::Internal(e.into()))?;
        }

        let store =
            PersistentStore::open(config.sdk_state_path.clone()).map_err(SdkError::Internal)?;
        let overrides = WalletConfigOverrides {
            gas_limit: store.state().gas_limit_override,
            ..Default::default()
        };
        let (client, sequencer_url) =
            build_wallet_client_with_url(&config.wallet_config_path, &overrides)?;
        config.sequencer_url = Some(sequencer_url);

        let mut store = store;

        let (wallet, initial_identity) = if config.wallet_storage_path.exists() {
            match WalletCore::new_update_chain_with_client(
                config.wallet_config_path.clone(),
                config.wallet_storage_path.clone(),
                Some(overrides.clone()),
                password,
                client.clone(),
            ) {
                Ok(w) => {
                    let id = if !store.state().locked {
                        Self::derive_identity_from_wallet(&w)
                    } else {
                        None
                    };
                    (Some(w), id)
                }
                Err(e) if password.is_empty() => {
                    log::info!(
                        "Encrypted wallet storage detected at startup; starting in locked state ({})",
                        e
                    );
                    store.state_mut().locked = true;
                    let _ = store.save();
                    (None, None)
                }
                Err(e) => return Err(SdkError::Internal(e)),
            }
        } else {
            let (wallet, _mnemonic) = WalletCore::new_init_storage_with_client(
                config.wallet_config_path.clone(),
                config.wallet_storage_path.clone(),
                Some(overrides),
                password,
                client.clone(),
            )
            .map_err(SdkError::Internal)?;
            let id = Self::derive_identity_from_wallet(&wallet);
            (Some(wallet), id)
        };

        let engine = Self::new(wallet, client, approval_handler, config)?;
        if let (Some(secret), Ok(mut guard)) = (initial_identity, engine.identity_secret.try_lock())
        {
            *guard = Some(secret);
        }
        Ok(engine)
    }

    pub async fn get_gas_limit(&self) -> u64 {
        let store = self.store.lock().await;
        if let Some(limit) = store.state().gas_limit_override {
            limit
        } else {
            let guard = self.wallet.lock().await;
            guard
                .as_ref()
                .map(|w| w.config().gas_limit)
                .unwrap_or(DEFAULT_WALLET_GAS_LIMIT)
        }
    }

    pub async fn set_gas_limit(&self, limit: u64) -> SdkResult<()> {
        {
            let mut store = self.store.lock().await;
            store.state_mut().gas_limit_override = Some(limit);
            store.save().map_err(SdkError::Internal)?;
        }
        {
            let mut guard = self.wallet.lock().await;
            if let Some(wallet) = guard.as_mut() {
                let mut cfg = wallet.config().clone();
                cfg.gas_limit = limit;
                wallet.set_config(cfg);
                if let Err(e) = wallet.store_config_changes().await {
                    log::warn!("Failed to persist updated wallet config to disk: {:?}", e);
                }
            }
        }
        Ok(())
    }

    pub async fn grant_account(
        &self,
        session_id: &SessionId,
        account: AccountId,
        kind: GrantKind,
    ) -> SdkResult<()> {
        self.sessions
            .update(session_id, |s| {
                s.add_grant(account, kind);
            })
            .await
            .ok_or_else(|| SdkError::SessionNotFound(session_id.clone()))?;
        Ok(())
    }

    /// Grant any session-scoped or account-scoped [`GrantKind`] to a session.
    pub async fn grant_session_capability(
        &self,
        session_id: &SessionId,
        account: Option<AccountId>,
        kind: GrantKind,
    ) -> SdkResult<()> {
        if kind.is_session_scoped() {
            self.sessions
                .update(session_id, |s| match kind {
                    GrantKind::NftMembershipProof => {
                        s.add_proof_grant();
                    }
                    GrantKind::IdentityRead | GrantKind::IdentityPropose => {
                        s.add_identity_grant(kind);
                    }
                    _ => {}
                })
                .await
                .ok_or_else(|| SdkError::SessionNotFound(session_id.clone()))?;
            return Ok(());
        }

        let acc = account.ok_or_else(|| {
            SdkError::InvalidArgument(format!(
                "Grant '{}' requires a target account_id",
                kind.as_str()
            ))
        })?;
        self.grant_account(session_id, acc, kind).await
    }

    pub async fn set_account_label(
        &self,
        account: AccountId,
        label: String,
        is_private: bool,
    ) -> SdkResult<()> {
        let mut guard = self.wallet.lock().await;
        let wallet = guard.as_mut().ok_or(SdkError::WalletLocked)?;
        let privacy_account = if is_private {
            AccountIdWithPrivacy::Private(account)
        } else {
            AccountIdWithPrivacy::Public(account)
        };
        let _ = wallet
            .storage_mut()
            .add_label(Label::new(label.clone()), privacy_account);
        let _ = wallet.store_persistent_data();

        let mut store = self.store.lock().await;
        store
            .state_mut()
            .account_labels
            .insert(account.to_string(), label);
        store.save().map_err(SdkError::Internal)?;
        Ok(())
    }

    pub async fn resolve_account(&self, input: &str) -> SdkResult<ResolvedAccountInfo> {
        let trimmed = input.trim();
        if trimmed.is_empty() {
            return Err(SdkError::InvalidArgument("Empty account address".into()));
        }

        // 0. Check native LEZ initial public key (PublicForeign) or private receive keys (PrivateForeign)
        if let Some(foreign) = parse_foreign_recipient(trimmed)? {
            let account_id = foreign.account_id();
            let guard = self.wallet.lock().await;
            let wallet = guard.as_ref().ok_or(SdkError::WalletLocked)?;
            let store = self.store.lock().await;
            let custom_labels = &store.state().account_labels;
            let kc = wallet.storage().key_chain();

            let (privacy, is_local, canonical_prefix, recipient_kind, fallback_prefix) =
                match &foreign {
                    ParsedForeignRecipient::PublicForeign { .. } => (
                        AccountPrivacy::Public,
                        kc.pub_account_secret(account_id).is_some(),
                        "Public",
                        "public_foreign",
                        "Public Key",
                    ),
                    ParsedForeignRecipient::PrivateForeign { .. } => (
                        AccountPrivacy::Private,
                        is_private_account_local(kc, account_id),
                        "Private",
                        "private_foreign",
                        "Private Keys",
                    ),
                };
            let label = resolve_account_label(wallet, custom_labels, account_id, &privacy)
                .or_else(|| Some(format!("{} ({})", fallback_prefix, account_id)));

            return Ok(ResolvedAccountInfo {
                account_id,
                privacy,
                canonical_address: format!("{}/{}", canonical_prefix, account_id),
                label,
                is_local,
                recipient_kind: Some(recipient_kind.to_string()),
            });
        }

        // 1. Check LNS domain name
        if trimmed.ends_with(".lez") {
            let dest = self
                .resolver
                .resolve(trimmed)
                .await
                .map_err(|e| SdkError::NameResolutionError(e.to_string()))?
                .ok_or_else(|| {
                    SdkError::InvalidArgument(format!("Name '{}' not found", trimmed))
                })?;
            let account_id = dest.account.ok_or_else(|| {
                SdkError::InvalidArgument(format!("Name '{}' has no account record", trimmed))
            })?;
            return Ok(ResolvedAccountInfo {
                account_id,
                privacy: AccountPrivacy::Public,
                canonical_address: format!("Public/{}", account_id),
                label: Some(trimmed.to_string()),
                is_local: false,
                recipient_kind: Some("public".into()),
            });
        }

        // 2. Check explicit prefix
        let (raw_str, explicit_privacy) = if let Some(stripped) = trimmed
            .strip_prefix("Public/")
            .or_else(|| trimmed.strip_prefix("public/"))
        {
            (stripped, Some(AccountPrivacy::Public))
        } else if let Some(stripped) = trimmed
            .strip_prefix("Private/")
            .or_else(|| trimmed.strip_prefix("private/"))
        {
            (stripped, Some(AccountPrivacy::Private))
        } else {
            (trimmed, None)
        };

        let account_id = raw_str.parse::<AccountId>().map_err(|e| {
            SdkError::InvalidArgument(format!("Invalid account id '{}': {}", trimmed, e))
        })?;

        let guard = self.wallet.lock().await;
        let wallet = guard.as_ref().ok_or(SdkError::WalletLocked)?;
        let store = self.store.lock().await;
        let custom_labels = &store.state().account_labels;

        let is_private_local = is_private_account_local(wallet.storage().key_chain(), account_id);
        let is_public_local = wallet
            .storage()
            .key_chain()
            .pub_account_secret(account_id)
            .is_some();

        if explicit_privacy == Some(AccountPrivacy::Private) && !is_private_local {
            return Err(SdkError::InvalidArgument(
                "External private recipient requires private receive keys (npk:vpk)".into(),
            ));
        }

        let privacy = if let Some(p) = explicit_privacy {
            p
        } else if is_private_local {
            AccountPrivacy::Private
        } else {
            AccountPrivacy::Public
        };

        let is_local = is_private_local || is_public_local;
        let (prefix, kind_str) = match privacy {
            AccountPrivacy::Public => ("Public", "public"),
            AccountPrivacy::Private => ("Private", "private"),
        };
        let canonical_address = format!("{}/{}", prefix, account_id);

        let label = resolve_account_label(wallet, custom_labels, account_id, &privacy);

        Ok(ResolvedAccountInfo {
            account_id,
            privacy,
            canonical_address,
            label,
            is_local,
            recipient_kind: Some(kind_str.into()),
        })
    }

    pub(super) async fn grant_internal_ui_sessions(&self, account_id: AccountId) {
        for s in self.sessions.list().await {
            if s.caller_identity == "internal_wallet_ui" {
                self.sessions
                    .update(&s.id, |sess| {
                        sess.add_grant(account_id, GrantKind::Read);
                        sess.add_grant(account_id, GrantKind::Propose);
                        sess.add_grant(account_id, GrantKind::NftRead);
                        sess.add_grant(account_id, GrantKind::NftProposeTransfer);
                    })
                    .await;
            }
        }
    }

    pub fn sessions(&self) -> &SessionStore {
        &self.sessions
    }

    pub fn requests(&self) -> &RequestStore {
        &self.requests
    }

    pub fn approval_handler(&self) -> &Arc<dyn ApprovalHandler> {
        &self.approval_handler
    }

    pub fn wallet(&self) -> &Arc<Mutex<Option<WalletCore<TestnetSequencerClient>>>> {
        &self.wallet
    }

    pub fn config(&self) -> &SdkConfig {
        &self.config
    }

    /// Clear the entire LNS name resolution cache.
    pub fn clear_lns_cache(&self) {
        self.resolver.clear_cache();
    }

    /// Evict a specific LNS name from the resolution cache immediately.
    pub fn evict_lns_name(&self, name: &str) {
        self.resolver.evict(name);
    }

    pub(super) async fn resolve_transfer_route(
        &self,
        from: AccountId,
        to: &str,
        from_privacy: Option<AccountPrivacy>,
    ) -> SdkResult<TransferRoute> {
        let foreign_recipient = parse_foreign_recipient(to)?;
        let to_trimmed = to.trim();
        let is_to_explicit_private = to_trimmed.to_lowercase().starts_with("private/");
        let is_to_explicit_public = to_trimmed.to_lowercase().starts_with("public/");

        let to_account = match &foreign_recipient {
            Some(parsed) => parsed.account_id(),
            None => self.resolve_destination(to).await?,
        };

        let (is_from_private, is_to_private) = {
            let guard = self.wallet.lock().await;
            let wallet = guard.as_ref().ok_or(SdkError::WalletLocked)?;
            let kc = wallet.storage().key_chain();
            let from_priv = match from_privacy {
                Some(AccountPrivacy::Private) => true,
                Some(AccountPrivacy::Public) => false,
                None => is_private_account_local(kc, from),
            };
            let to_priv = if let Some(parsed) = &foreign_recipient {
                parsed.is_private()
            } else if is_to_explicit_private {
                true
            } else if is_to_explicit_public {
                false
            } else {
                is_private_account_local(kc, to_account)
            };

            if to_priv && foreign_recipient.is_none() && !is_private_account_local(kc, to_account) {
                return Err(SdkError::InvalidArgument(
                    "External private recipient requires private receive keys (npk:vpk); bare AccountId only works for private accounts owned by this wallet."
                        .into(),
                ));
            }
            (from_priv, to_priv)
        };

        if from == to_account && is_from_private == is_to_private {
            return Err(SdkError::InvalidArgument(format!(
                "Cannot transfer to the same account: {}",
                from
            )));
        }

        Ok(TransferRoute {
            to_account,
            foreign_recipient,
            is_from_private,
            is_to_private,
        })
    }
}

pub(super) struct TransferRoute {
    pub to_account: AccountId,
    pub foreign_recipient: Option<ParsedForeignRecipient>,
    pub is_from_private: bool,
    pub is_to_private: bool,
}
