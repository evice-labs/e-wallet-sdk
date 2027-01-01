use super::*;

fn sync_seed_vault_on_write(
    seed_vault_path: &std::path::Path,
    mnemonic: &Mnemonic,
    password: &str,
) -> SdkResult<()> {
    if !password.is_empty() {
        crate::vault::SeedVault::seal_to_path(seed_vault_path, mnemonic, password)
    } else if seed_vault_path.exists() {
        let _ = std::fs::remove_file(seed_vault_path);
        Ok(())
    } else {
        Ok(())
    }
}

impl OwnerApi for SdkEngine {
    async fn create_wallet(&self, password: &str) -> SdkResult<Mnemonic> {
        let config_path = self.config.wallet_config_path.clone();
        let storage_path = self.config.wallet_storage_path.clone();

        let gas_limit_override = self.store.lock().await.state().gas_limit_override;
        let overrides = WalletConfigOverrides {
            gas_limit: gas_limit_override,
            ..Default::default()
        };
        let client = build_wallet_client(&config_path, &overrides)?;

        let (new_wallet, mnemonic) = WalletCore::new_init_storage_with_client(
            config_path,
            storage_path,
            Some(overrides),
            password,
            client,
        )
        .map_err(SdkError::Internal)?;

        let mut wallet = new_wallet;
        let _ = wallet.start_at_chain_tip().await;
        wallet.store_persistent_data().map_err(SdkError::Internal)?;
        sync_seed_vault_on_write(&self.config.seed_vault_path, &mnemonic, password)?;
        *self.wallet.lock().await = Some(wallet);

        let mut store = self.store.lock().await;
        let seed = mnemonic.to_seed(password);
        let identity = crate::identity::derive_identity_secret(&seed);
        *self.identity_secret.lock().await = Some(identity);

        store.state_mut().locked = false;
        store.state_mut().seed_backed_up = false;
        store.save().map_err(SdkError::Internal)?;

        Ok(mnemonic)
    }

    async fn restore_wallet(&self, mnemonic: &Mnemonic, password: &str) -> SdkResult<()> {
        let mut guard = self.wallet.lock().await;
        let mut wallet = match guard.take() {
            Some(w) => w,
            None => {
                let gas_limit_override = self.store.lock().await.state().gas_limit_override;
                let overrides = WalletConfigOverrides {
                    gas_limit: gas_limit_override,
                    ..Default::default()
                };
                let (w, _) = WalletCore::new_init_storage_with_client(
                    self.config.wallet_config_path.clone(),
                    self.config.wallet_storage_path.clone(),
                    Some(overrides),
                    password,
                    self.client.clone(),
                )
                .map_err(SdkError::Internal)?;
                w
            }
        };
        wallet.restore_storage(mnemonic);
        let _ = wallet.start_at_chain_tip().await;
        if !password.is_empty() {
            wallet.set_password(password).map_err(SdkError::Internal)?;
        }
        wallet.store_persistent_data().map_err(SdkError::Internal)?;
        sync_seed_vault_on_write(&self.config.seed_vault_path, mnemonic, password)?;
        *guard = Some(wallet);

        let seed = mnemonic.to_seed(password);
        let identity = crate::identity::derive_identity_secret(&seed);
        *self.identity_secret.lock().await = Some(identity);

        let mut store = self.store.lock().await;
        store.state_mut().locked = false;
        store.state_mut().seed_backed_up = true;
        store.save().map_err(SdkError::Internal)?;
        Ok(())
    }

    async fn lock(&self) -> SdkResult<()> {
        let sessions = self.sessions.list().await;
        for s in &sessions {
            self.sessions.revoke(&s.id).await;
        }
        let _ = self.pow_manager.stop_mining().await;
        *self.identity_secret.lock().await = None;
        *self.wallet.lock().await = None;
        let mut store = self.store.lock().await;
        store.state_mut().locked = true;
        store.save().map_err(SdkError::Internal)?;
        log::info!("Wallet locked, {} sessions revoked", sessions.len());
        Ok(())
    }

    async fn unlock(&self, password: &str) -> SdkResult<()> {
        let storage_path = &self.config.wallet_storage_path;
        if storage_path.exists() {
            if wallet::storage::Storage::from_path(storage_path, password).is_err() {
                return Err(SdkError::InvalidPassword);
            }

            let gas_limit_override = self.store.lock().await.state().gas_limit_override;
            let overrides = WalletConfigOverrides {
                gas_limit: gas_limit_override,
                ..Default::default()
            };
            let client = build_wallet_client(&self.config.wallet_config_path, &overrides)?;

            let loaded_wallet = WalletCore::new_update_chain_with_client(
                self.config.wallet_config_path.clone(),
                storage_path.clone(),
                Some(overrides),
                password,
                client,
            )
            .map_err(|_| SdkError::InvalidPassword)?;

            let derived_id = Self::derive_identity_from_wallet(&loaded_wallet);
            {
                let mut wallet = self.wallet.lock().await;
                *wallet = Some(loaded_wallet);
            }
            {
                let mut id_guard = self.identity_secret.lock().await;
                if id_guard.is_none() {
                    *id_guard = derived_id;
                }
            }
        }
        let mut store = self.store.lock().await;
        store.state_mut().locked = false;
        store.save().map_err(SdkError::Internal)?;
        Ok(())
    }

    async fn change_password(&self, old_password: &str, new_password: &str) -> SdkResult<()> {
        {
            let store = self.store.lock().await;
            if store.state().locked {
                return Err(SdkError::WalletLocked);
            }
        }
        {
            let guard = self.wallet.lock().await;
            if guard.is_none() {
                return Err(SdkError::WalletLocked);
            }
        }
        if old_password.is_empty() {
            return Err(SdkError::InvalidPassword);
        }
        if new_password.is_empty() {
            return Err(SdkError::InvalidArgument(
                "New password cannot be empty".into(),
            ));
        }
        if old_password == new_password {
            return Err(SdkError::InvalidArgument(
                "New password must be different from current password".into(),
            ));
        }
        let storage_path = &self.config.wallet_storage_path;
        if storage_path.exists()
            && wallet::storage::Storage::from_path(storage_path, old_password).is_err()
        {
            return Err(SdkError::InvalidPassword);
        }
        let existing_phrase = if self.config.seed_vault_path.exists() {
            Some(crate::vault::SeedVault::open_from_path(
                &self.config.seed_vault_path,
                old_password,
            )?)
        } else {
            None
        };
        let mut guard = self.wallet.lock().await;
        let wallet = guard.as_mut().ok_or(SdkError::WalletLocked)?;
        wallet
            .set_password(new_password)
            .map_err(SdkError::Internal)?;
        wallet.store_persistent_data().map_err(SdkError::Internal)?;
        if let Some(phrase) = existing_phrase {
            crate::vault::SeedVault::seal_phrase_to_path(
                &self.config.seed_vault_path,
                &phrase,
                new_password,
            )?;
        }
        let mut store = self.store.lock().await;
        store.state_mut().locked = false;
        store.save().map_err(SdkError::Internal)?;
        log::info!("Wallet encryption password changed successfully");
        Ok(())
    }

    async fn export_mnemonic(&self, password: &str) -> SdkResult<zeroize::Zeroizing<String>> {
        {
            let store = self.store.lock().await;
            if store.state().locked {
                return Err(SdkError::WalletLocked);
            }
        }
        {
            let guard = self.wallet.lock().await;
            if guard.is_none() {
                return Err(SdkError::WalletLocked);
            }
        }
        if !self.config.seed_vault_path.exists() {
            return Err(SdkError::SeedVaultNotFound);
        }
        if password.is_empty() {
            return Err(SdkError::InvalidPassword);
        }
        crate::vault::SeedVault::open_from_path(&self.config.seed_vault_path, password)
    }

    async fn set_seed_backed_up(&self, backed_up: bool) -> SdkResult<()> {
        let mut store = self.store.lock().await;
        if store.state().locked {
            return Err(SdkError::WalletLocked);
        }
        store.state_mut().seed_backed_up = backed_up;
        store.save().map_err(SdkError::Internal)?;
        Ok(())
    }

    async fn create_account_public(&self, label: Option<String>) -> SdkResult<AccountId> {
        {
            let store = self.store.lock().await;
            if store.state().locked {
                return Err(SdkError::WalletLocked);
            }
        }
        let account_id = {
            let mut guard = self.wallet.lock().await;
            let wallet = guard.as_mut().ok_or(SdkError::WalletLocked)?;
            let (account_id, _chain_index) = wallet.create_new_account_public(None);

            if let Some(label_str) = label {
                let _ = wallet.storage_mut().add_label(
                    Label::new(label_str.clone()),
                    AccountIdWithPrivacy::Public(account_id),
                );

                let mut store = self.store.lock().await;
                store
                    .state_mut()
                    .account_labels
                    .insert(account_id.to_string(), label_str);
                let _ = store.save();
            }
            wallet.store_persistent_data().map_err(SdkError::Internal)?;
            account_id
        };

        self.grant_internal_ui_sessions(account_id).await;

        Ok(account_id)
    }

    async fn create_account_private(&self, label: Option<String>) -> SdkResult<AccountId> {
        {
            let store = self.store.lock().await;
            if store.state().locked {
                return Err(SdkError::WalletLocked);
            }
        }
        let account_id = {
            let mut guard = self.wallet.lock().await;
            let wallet = guard.as_mut().ok_or(SdkError::WalletLocked)?;
            let (account_id, _chain_index) = wallet.create_new_account_private(None);

            if let Some(label_str) = label {
                let _ = wallet.storage_mut().add_label(
                    Label::new(label_str.clone()),
                    AccountIdWithPrivacy::Private(account_id),
                );

                let mut store = self.store.lock().await;
                store
                    .state_mut()
                    .account_labels
                    .insert(account_id.to_string(), label_str);
                let _ = store.save();
            }
            wallet.store_persistent_data().map_err(SdkError::Internal)?;
            account_id
        };

        self.grant_internal_ui_sessions(account_id).await;

        Ok(account_id)
    }

    async fn list_all_accounts(&self) -> SdkResult<Vec<AccountView>> {
        {
            let store = self.store.lock().await;
            if store.state().locked {
                return Err(SdkError::WalletLocked);
            }
        }
        let mut guard = self.wallet.lock().await;
        let wallet = guard.as_mut().ok_or(SdkError::WalletLocked)?;
        if wallet
            .storage()
            .key_chain()
            .private_account_ids()
            .next()
            .is_some()
        {
            ensure_private_sync_tip(wallet).await;
        }
        let store = self.store.lock().await;
        let custom_labels = &store.state().account_labels;

        // Use the key chain to enumerate all accounts
        let key_chain = wallet.storage().key_chain();
        let public_accounts = key_chain.public_account_ids();

        let mut views = Vec::new();
        for (account_id, _) in public_accounts {
            let balance = wallet.get_account_balance(account_id).await.ok();
            let label_text =
                resolve_account_label(wallet, custom_labels, account_id, &AccountPrivacy::Public);
            let public_key = export_public_key_hex(wallet, account_id);
            views.push(AccountView {
                account_id,
                privacy: AccountPrivacy::Public,
                label: label_text,
                balance,
                public_key,
                private_receive_keys: None,
            });
        }

        let private_accounts = key_chain.private_account_ids();
        for (account_id, _) in private_accounts {
            let label_text =
                resolve_account_label(wallet, custom_labels, account_id, &AccountPrivacy::Private);
            let shielded_bal = wallet
                .private_account_state(account_id)
                .and_then(|acc| acc.data.native_balance().ok())
                .unwrap_or(0);
            let private_receive_keys = export_private_receive_keys(wallet, account_id);
            views.push(AccountView {
                account_id,
                privacy: AccountPrivacy::Private,
                label: label_text,
                balance: Some(shielded_bal),
                public_key: None,
                private_receive_keys,
            });
        }

        Ok(views)
    }

    async fn list_sessions(&self) -> SdkResult<Vec<crate::session::Session>> {
        Ok(self.sessions.list().await)
    }

    async fn revoke_session(&self, session_id: &SessionId) -> SdkResult<()> {
        if self.sessions.revoke(session_id).await {
            Ok(())
        } else {
            Err(SdkError::SessionNotFound(session_id.clone()))
        }
    }

    async fn revoke_session_grant(
        &self,
        session_id: &SessionId,
        account: Option<AccountId>,
        kind: GrantKind,
    ) -> SdkResult<bool> {
        self.sessions
            .update(session_id, |s| {
                s.revoke_session_grant(account.as_ref(), kind)
            })
            .await
            .ok_or_else(|| SdkError::SessionNotFound(session_id.clone()))
    }

    async fn register_token_holding(
        &self,
        holding_id: AccountId,
        definition_id: AccountId,
        symbol: String,
        name: String,
        is_shielded: bool,
    ) -> SdkResult<()> {
        let mut store = self.store.lock().await;
        let entry = crate::store::TokenHoldingEntry {
            holding_id: holding_id.to_string(),
            definition_id: definition_id.to_string(),
            symbol,
            name,
            is_shielded,
        };
        if let Some(existing) = store
            .state_mut()
            .token_holdings
            .iter_mut()
            .find(|h| h.holding_id == entry.holding_id)
        {
            *existing = entry;
        } else {
            store.state_mut().token_holdings.push(entry);
        }
        store.save().map_err(SdkError::Internal)?;
        Ok(())
    }

    async fn list_all_token_holdings(&self) -> SdkResult<Vec<TokenHoldingView>> {
        let entries = {
            let store = self.store.lock().await;
            let mut parsed = Vec::new();
            for entry in &store.state().token_holdings {
                let holding_id = match parse_account_id(&entry.holding_id) {
                    Ok(id) => id,
                    Err(_) => continue,
                };
                let definition_id = match parse_account_id(&entry.definition_id) {
                    Ok(id) => id,
                    Err(_) => continue,
                };
                parsed.push((
                    holding_id,
                    definition_id,
                    entry.symbol.clone(),
                    entry.name.clone(),
                    entry.is_shielded,
                ));
            }
            parsed
        };

        if entries.is_empty() {
            return Ok(Vec::new());
        }

        let (client, private_balances) = {
            let guard = self.wallet.lock().await;
            let wallet = guard.as_ref().ok_or(SdkError::WalletLocked)?;
            let mut priv_map = std::collections::HashMap::new();
            for (holding_id, definition_id, _, _, is_shielded) in &entries {
                if *is_shielded {
                    let bal = wallet
                        .private_account_state(*holding_id)
                        .and_then(|acc| acc.data.actor_states.get(definition_id))
                        .map(|bytes| decode_token_actor_balance(bytes))
                        .unwrap_or(0);
                    priv_map.insert((*holding_id, *definition_id), bal);
                }
            }
            (wallet.client().clone(), priv_map)
        };

        let mut public_account_cache: std::collections::HashMap<AccountId, Option<lee::Account>> =
            std::collections::HashMap::new();
        let mut views = Vec::with_capacity(entries.len());

        for (holding_id, definition_id, symbol, name, is_shielded) in entries {
            let balance = if is_shielded {
                Some(
                    private_balances
                        .get(&(holding_id, definition_id))
                        .copied()
                        .unwrap_or(0),
                )
            } else {
                if let std::collections::hash_map::Entry::Vacant(e) =
                    public_account_cache.entry(holding_id)
                {
                    let fetched =
                        <TestnetSequencerClient as wallet::WalletSequencerClient>::get_account(
                            &client, holding_id,
                        )
                        .await
                        .ok()
                        .flatten();
                    e.insert(fetched);
                }
                match public_account_cache.get(&holding_id) {
                    Some(Some(acc)) => Some(
                        acc.data
                            .actor_states
                            .get(&definition_id)
                            .map(|bytes| decode_token_actor_balance(bytes))
                            .unwrap_or(0),
                    ),
                    Some(None) => Some(0),
                    None => None,
                }
            };

            views.push(TokenHoldingView {
                holding_id,
                definition_id,
                symbol,
                name,
                is_shielded,
                balance,
            });
        }
        Ok(views)
    }

    async fn pow_start_mining(&self, _threads: u32) -> SdkResult<crate::pow::PowStatusView> {
        {
            let store = self.store.lock().await;
            if store.state().locked {
                return Err(SdkError::WalletLocked);
            }
        }
        self.pow_manager.start_mining().await
    }

    async fn pow_stop_mining(&self) -> SdkResult<crate::pow::PowStatusView> {
        self.pow_manager.stop_mining().await
    }

    async fn pow_status(&self) -> SdkResult<crate::pow::PowStatusView> {
        Ok(self.pow_manager.status().await)
    }

    async fn channel_deposit(
        &self,
        recipient_account: &str,
        amount_str: &str,
    ) -> SdkResult<crate::pow::ChannelDepositResult> {
        let recipient_id = parse_account_id(recipient_account)?;
        crate::pow::execute_channel_deposit(
            &self.pow_manager,
            &self.wallet,
            &self.store,
            recipient_id,
            amount_str,
        )
        .await
    }

    async fn get_bridge_deposit_status(
        &self,
        tx_hash: &str,
        deposit_op_id: Option<&str>,
    ) -> SdkResult<crate::pow::BridgeDepositStatusView> {
        crate::pow::query_bridge_deposit_status(
            &self.pow_manager,
            &self.client,
            tx_hash,
            deposit_op_id,
        )
        .await
    }

    async fn get_transaction_status(&self, tx_hash_str: &str) -> SdkResult<TransactionStatusView> {
        let clean_hex = tx_hash_str.trim().trim_start_matches("0x").to_lowercase();
        let bytes = hex::decode(&clean_hex)
            .map_err(|e| SdkError::InvalidArgument(format!("Invalid tx_hash hex: {}", e)))?;
        if bytes.len() != 32 {
            return Err(SdkError::InvalidArgument(
                "tx_hash must be 32 bytes (64 hex characters)".into(),
            ));
        }
        let hash = common::HashType(bytes.try_into().unwrap());
        let client = self.client.clone();

        let included_block = match client.get_transaction(hash).await {
            Ok(Some((_tx, block_id))) => Some(block_id),
            Ok(None) => None,
            Err(e) => {
                return Err(SdkError::Internal(anyhow::anyhow!(
                    "Sequencer get_transaction error: {:?}",
                    e
                )));
            }
        };

        if let Some(block_id) = included_block {
            self.submitted_tx_nonces.remove(&clean_hex);
            let receipt = client.get_transaction_receipt(hash).await.ok().flatten();
            let (status, fee_paid, gas_exec, gas_stor) = match receipt {
                Some(r) => (
                    if r.success { "confirmed" } else { "failed" }.to_string(),
                    Some(r.fee.fee_base.saturating_add(r.fee.tip).to_string()),
                    Some(r.fee.gas_exec),
                    Some(r.fee.gas_stor),
                ),
                None => ("confirmed".to_string(), None, None, None),
            };
            return Ok(TransactionStatusView {
                tx_hash: tx_hash_str.to_string(),
                status,
                block_id: Some(block_id),
                fee_paid,
                gas_exec,
                gas_stor,
            });
        }

        // Mempool drop detection: if the tx is not in any block and the sender's
        // on-chain nonce has already moved past `tx_nonce`, the tx was superseded/dropped.
        if let Some(entry) = self.submitted_tx_nonces.get(&clean_hex) {
            let (sender_id, tx_nonce) = *entry.value();
            drop(entry);
            if let Ok(nonces) = client.get_accounts_nonces(vec![sender_id]).await
                && let Some(on_chain_nonce) = nonces.into_iter().next()
                && on_chain_nonce.0 > tx_nonce.0
            {
                self.submitted_tx_nonces.remove(&clean_hex);
                return Ok(TransactionStatusView {
                    tx_hash: tx_hash_str.to_string(),
                    status: "dropped".to_string(),
                    block_id: None,
                    fee_paid: None,
                    gas_exec: None,
                    gas_stor: None,
                });
            }
        }

        Ok(TransactionStatusView {
            tx_hash: tx_hash_str.to_string(),
            status: "pending".to_string(),
            block_id: None,
            fee_paid: None,
            gas_exec: None,
            gas_stor: None,
        })
    }

    async fn register_nft_program(&self, program_id: AccountId) -> SdkResult<()> {
        let id_str = program_id.to_string();
        let mut store = self.store.lock().await;
        if program_id != default_nft_program_id()
            && !store.state().nft_program_ids.contains(&id_str)
        {
            store.state_mut().nft_program_ids.push(id_str);
            store.save().map_err(SdkError::Internal)?;
        }
        Ok(())
    }

    async fn list_nft_programs(&self) -> SdkResult<Vec<AccountId>> {
        let store = self.store.lock().await;
        let mut programs = vec![default_nft_program_id()];
        for raw in &store.state().nft_program_ids {
            if let Ok(parsed) = parse_account_id(raw)
                && !programs.contains(&parsed)
            {
                programs.push(parsed);
            }
        }
        Ok(programs)
    }

    async fn list_all_nfts(
        &self,
        account_filter: Option<AccountId>,
        include_empty: bool,
    ) -> SdkResult<Vec<NftItemView>> {
        list_all_nfts_shared(&self.wallet, &self.store, account_filter, include_empty).await
    }

    async fn list_all_nft_collections(
        &self,
        account_filter: Option<AccountId>,
    ) -> SdkResult<Vec<NftCollectionView>> {
        let items = self.list_all_nfts(account_filter, false).await?;
        Ok(group_nfts_by_collection(items))
    }

    async fn get_nft_detail(
        &self,
        account_id: AccountId,
        nft_program_id: Option<AccountId>,
    ) -> SdkResult<NftItemView> {
        {
            let store = self.store.lock().await;
            if store.state().locked {
                return Err(SdkError::WalletLocked);
            }
        }
        let prog_id = nft_program_id.unwrap_or_else(default_nft_program_id);

        let (is_private, label, local_bytes, client) = {
            let guard = self.wallet.lock().await;
            let wallet = guard.as_ref().ok_or(SdkError::WalletLocked)?;
            let store = self.store.lock().await;
            let custom_labels = &store.state().account_labels;
            let kc = wallet.storage().key_chain();
            let is_priv = is_private_account_local(kc, account_id);
            let privacy = if is_priv {
                AccountPrivacy::Private
            } else {
                AccountPrivacy::Public
            };
            let label = resolve_account_label(wallet, custom_labels, account_id, &privacy);
            let bytes = if is_priv {
                wallet
                    .private_account_state(account_id)
                    .and_then(|acc| acc.data.actor_states.get(&prog_id))
                    .map(|s| s.as_ref().to_vec())
            } else {
                None
            };
            (is_priv, label, bytes, wallet.client().clone())
        };

        let raw_bytes = if is_private {
            local_bytes.unwrap_or_default()
        } else {
            let acc = <TestnetSequencerClient as wallet::WalletSequencerClient>::get_account_view(
                &client,
                lee::Actor::new(account_id, prog_id),
            )
            .await
            .map_err(|e| SdkError::Internal(anyhow::anyhow!("Sequencer error: {:?}", e)))?;
            acc.and_then(|a| {
                a.data
                    .actor_states
                    .get(&prog_id)
                    .map(|s| s.as_ref().to_vec())
            })
            .unwrap_or_default()
        };

        let Some(holding_state) = decode_nft_state(&raw_bytes)? else {
            return Err(SdkError::AccountNotFound(format!(
                "No NFT state on account {} under program {}",
                account_id, prog_id
            )));
        };

        let def_id = match &holding_state {
            nft_core::NftState::Master(m) => m.definition_id,
            nft_core::NftState::Copy(c) => c.definition_id,
            nft_core::NftState::Definition(_) => {
                return Err(SdkError::InvalidArgument(format!(
                    "Account {} is an NFT collection definition, not a holding",
                    account_id
                )));
            }
        };

        let def_res = <TestnetSequencerClient as wallet::WalletSequencerClient>::get_account_view(
            &client,
            lee::Actor::new(def_id, prog_id),
        )
        .await;
        let lookup = match def_res {
            Ok(Some(acc)) => {
                let bytes = acc.data.actor_states.get(&prog_id).map(|s| s.as_ref());
                DefinitionLookup::from_actor_result(Ok(bytes))
            }
            Ok(None) => DefinitionLookup::Missing,
            Err(e) => DefinitionLookup::RpcError(format!("{:?}", e)),
        };

        let privacy = if is_private {
            AccountPrivacy::Private
        } else {
            AccountPrivacy::Public
        };

        build_nft_item_from_states(account_id, prog_id, privacy, label, &holding_state, &lookup)
            .ok_or_else(|| SdkError::AccountNotFound(account_id.to_string()))
    }

    async fn list_pending_nft_credits(&self) -> SdkResult<Vec<PendingNftCreditView>> {
        {
            let store = self.store.lock().await;
            if store.state().locked {
                return Err(SdkError::WalletLocked);
            }
        }
        let nft_programs = self.list_nft_programs().await?;
        let mut guard = self.wallet.lock().await;
        let wallet = guard.as_mut().ok_or(SdkError::WalletLocked)?;
        let discovered = discover_pending_nft_credits(wallet, &nft_programs).await?;
        Ok(discovered.into_iter().map(|(_, view)| view).collect())
    }

    async fn claim_pending_nft_credits(&self) -> SdkResult<Vec<String>> {
        {
            let store = self.store.lock().await;
            if store.state().locked {
                return Err(SdkError::WalletLocked);
            }
        }
        let nft_programs = self.list_nft_programs().await?;
        let mut guard = self.wallet.lock().await;
        let wallet = guard.as_mut().ok_or(SdkError::WalletLocked)?;
        let discovered = discover_pending_nft_credits(wallet, &nft_programs).await?;

        let mut tx_hashes = Vec::with_capacity(discovered.len());
        for (pending, _view) in discovered {
            let (tx_hash, _) = wallet.receive_pending_message(pending).await.map_err(|e| {
                SdkError::Internal(anyhow::anyhow!("Claim NFT credit failed: {:?}", e))
            })?;
            if let Err(e) = finish_and_sync_transaction(wallet, tx_hash).await {
                log::warn!(
                    "finish_and_sync_transaction warning while claiming NFT credit {}: {:?}",
                    tx_hash,
                    e
                );
                sync_if_within_gap(wallet).await;
            }
            tx_hashes.push(hex::encode(tx_hash));
        }
        Ok(tx_hashes)
    }

    async fn get_media_privacy_policy(&self) -> SdkResult<MediaPrivacyPolicy> {
        let store = self.store.lock().await;
        let st = store.state();
        Ok(MediaPrivacyPolicy::from_store_fields(
            st.centralized_media_fetch_enabled,
            st.allow_centralized_media_for_private_accounts,
            st.logos_storage_api_url.as_deref(),
        ))
    }

    async fn set_media_privacy_policy(
        &self,
        centralized_enabled: bool,
        allow_for_private: bool,
        logos_storage_api_url: Option<String>,
    ) -> SdkResult<MediaPrivacyPolicy> {
        let normalized_url =
            crate::media::normalize_storage_api_url(logos_storage_api_url.as_deref())
                .map_err(|e| SdkError::MediaError(e.to_string()))?;

        let mut store = self.store.lock().await;
        if store.state().locked {
            return Err(SdkError::WalletLocked);
        }
        {
            let st = store.state_mut();
            st.centralized_media_fetch_enabled = centralized_enabled;
            st.allow_centralized_media_for_private_accounts = allow_for_private;
            st.logos_storage_api_url = normalized_url;
        }
        store.save().map_err(SdkError::Internal)?;

        let st = store.state();
        Ok(MediaPrivacyPolicy::from_store_fields(
            st.centralized_media_fetch_enabled,
            st.allow_centralized_media_for_private_accounts,
            st.logos_storage_api_url.as_deref(),
        ))
    }

    async fn resolve_nft_metadata(
        &self,
        uri: &str,
        standard: crate::nft::NftMetadataStandard,
        is_private_account: bool,
    ) -> SdkResult<ResolvedNftMetadataView> {
        let policy = {
            let store = self.store.lock().await;
            if store.state().locked {
                return Err(SdkError::WalletLocked);
            }
            let st = store.state();
            MediaPrivacyPolicy::from_store_fields(
                st.centralized_media_fetch_enabled,
                st.allow_centralized_media_for_private_accounts,
                st.logos_storage_api_url.as_deref(),
            )
        };
        if let Some(drawn) = crate::nft::resolve_drawn_picture(uri, is_private_account, &policy) {
            return Ok(drawn);
        }
        let data_dir = self
            .config
            .sdk_state_path
            .parent()
            .unwrap_or_else(|| std::path::Path::new("."));
        if let lez_nft_sdk::PictureSource::OnChain(cid) = lez_nft_sdk::PictureSource::of(uri) {
            let net = crate::nft::default_mint_network();
            return Ok(crate::nft::resolve_onchain_chunk_picture(
                data_dir,
                &self.client,
                &net,
                &cid,
                None,
                is_private_account,
                &policy,
            )
            .await);
        }
        Ok(
            crate::media::resolve_nft_metadata(
                data_dir,
                uri,
                standard,
                is_private_account,
                &policy,
            )
            .await,
        )
    }

    async fn upload_nft_media(
        &self,
        file_path: &std::path::Path,
        mime_type: Option<&str>,
        advertise: bool,
    ) -> SdkResult<LogosStorageUploadResult> {
        let storage_url = {
            let store = self.store.lock().await;
            if store.state().locked {
                return Err(SdkError::WalletLocked);
            }
            MediaPrivacyPolicy::from_store_fields(
                store.state().centralized_media_fetch_enabled,
                store.state().allow_centralized_media_for_private_accounts,
                store.state().logos_storage_api_url.as_deref(),
            )
            .logos_storage_api_url
        };
        crate::media::upload_file_to_logos_storage(&storage_url, file_path, mime_type, advertise)
            .await
            .map_err(|e| SdkError::MediaError(e.to_string()))
    }

    async fn prepare_media_staging_path(
        &self,
        uri: &str,
        media_kind: MediaKind,
    ) -> SdkResult<std::path::PathBuf> {
        {
            let store = self.store.lock().await;
            if store.state().locked {
                return Err(SdkError::WalletLocked);
            }
        }
        let data_dir = self
            .config
            .sdk_state_path
            .parent()
            .unwrap_or_else(|| std::path::Path::new("."));
        crate::media::prepare_media_staging_path(data_dir, uri, media_kind)
            .map_err(|e| SdkError::MediaError(e.to_string()))
    }

    async fn ingest_nft_media_file(
        &self,
        uri: &str,
        media_kind: MediaKind,
        staged_file_path: &std::path::Path,
        mime_type: Option<&str>,
        standard: crate::nft::NftMetadataStandard,
        is_private_account: bool,
    ) -> SdkResult<MediaIngestResult> {
        let policy = {
            let store = self.store.lock().await;
            if store.state().locked {
                return Err(SdkError::WalletLocked);
            }
            let st = store.state();
            MediaPrivacyPolicy::from_store_fields(
                st.centralized_media_fetch_enabled,
                st.allow_centralized_media_for_private_accounts,
                st.logos_storage_api_url.as_deref(),
            )
        };
        let data_dir = self
            .config
            .sdk_state_path
            .parent()
            .unwrap_or_else(|| std::path::Path::new("."));
        crate::media::ingest_staged_media_file(
            crate::media::StagedMediaIngest {
                data_dir,
                raw_uri: uri,
                media_kind,
                staged_file_path,
                mime_opt: mime_type,
                standard,
                is_private_account,
            },
            &policy,
        )
        .await
        .map_err(|e| SdkError::MediaError(e.to_string()))
    }

    async fn derive_nft_membership_public_key(
        &self,
        collection_id: AccountId,
        nft_program_id: Option<AccountId>,
    ) -> SdkResult<MembershipPublicKeyView> {
        let nft_prog = nft_program_id.unwrap_or_else(default_nft_program_id);
        let root_secret = resolve_membership_root_secret(self).await?;
        let holdings = self.list_all_nfts(None, false).await?;
        let holding = crate::nft::proof::select_owned_collection_holding(
            &holdings,
            collection_id,
            nft_program_id,
        )?;

        let sk = crate::nft::proof::derive_holding_member_secret(
            &root_secret,
            holding.nft_program_id,
            collection_id,
            holding.holding_account_id,
        )?;
        let epoch_key = crate::nft::proof::proof_epoch_storage_key(
            holding.nft_program_id,
            collection_id,
            holding.holding_account_id,
        );
        let store = self.store.lock().await;
        let current_epoch = *store.state().nft_proof_epochs.get(&epoch_key).unwrap_or(&0);
        let _ = nft_prog;

        Ok(MembershipPublicKeyView {
            nft_program_id: holding.nft_program_id,
            collection_id,
            member_public_key_hex: hex::encode(sk.public_key_bytes()),
            current_epoch,
        })
    }

    async fn generate_collection_membership_proof(
        &self,
        req: MembershipProofRequest,
    ) -> SdkResult<GeneratedMembershipProof> {
        generate_collection_membership_proof_shared(
            &self.wallet,
            &self.client,
            &self.store,
            &self.identity_secret,
            req,
        )
        .await
    }

    async fn verify_nft_membership_proof(
        &self,
        mut req: VerifyMembershipProofRequest,
    ) -> SdkResult<MembershipVerificationOutcome> {
        let expected_prog = req
            .expected_nft_program_id
            .unwrap_or_else(default_nft_program_id);
        let (expected_ctx, _) = crate::nft::proof::parse_context_id(&req.expected_context)?;

        if let Some(gate_acc) = req.gate_account_id {
            let gate_prog = resolve_gate_program_id(req.gate_program_id)?;
            let gate_state = match crate::nft::proof::fetch_onchain_gate_state(
                &self.client,
                gate_acc,
                gate_prog,
            )
            .await
            {
                Ok(st) => st,
                Err(SdkError::ProofError { message, .. }) => {
                    let parsed = crate::nft::proof::parse_proof_payload(&req.proof_payload)
                        .ok()
                        .map(|(p, _)| p);
                    return Ok(crate::nft::proof::outcome_from_error(
                        nft_membership_verifier::VerifyError::AnchorUnavailable,
                        message,
                        expected_prog,
                        req.expected_collection_id,
                        expected_ctx,
                        req.current_block,
                        parsed.as_ref(),
                    ));
                }
                Err(e) => return Err(e),
            };

            if req.expected_nft_program_id.is_none() {
                req.expected_nft_program_id = Some(AccountId::new(gate_state.nft_program_id));
            }
            req.anchor_block_id = Some(gate_state.anchor_block_id);
            req.ring_keys_hex = Some(gate_state.member_keys.iter().map(hex::encode).collect());
            req.expected_set_root_hex = Some(hex::encode(gate_state.set_root));
            for (ctx, nul) in &gate_state.used_context_nullifiers {
                req.used_context_nullifiers_hex
                    .push((hex::encode(ctx), hex::encode(nul)));
            }
            for tag in &gate_state.revoked_epoch_tags {
                req.revoked_epoch_tags_hex.push(hex::encode(tag));
            }
        }

        if req.current_block.is_none() {
            match self.client.get_last_block_id().await {
                Ok(tip) => req.current_block = Some(tip),
                Err(e) => {
                    let parsed = crate::nft::proof::parse_proof_payload(&req.proof_payload)
                        .ok()
                        .map(|(p, _)| p);
                    return Ok(crate::nft::proof::outcome_from_error(
                        nft_membership_verifier::VerifyError::AnchorUnavailable,
                        format!("Failed querying current block from sequencer: {:?}", e),
                        req.expected_nft_program_id.unwrap_or(expected_prog),
                        req.expected_collection_id,
                        expected_ctx,
                        None,
                        parsed.as_ref(),
                    ));
                }
            }
        }

        let extra_revoked = if req.include_local_revocations {
            let store = self.store.lock().await;
            let mut tags = Vec::with_capacity(store.state().nft_revoked_epoch_tags.len());
            for raw_hex in &store.state().nft_revoked_epoch_tags {
                if let Ok(bytes) = crate::nft::proof::decode_hex_32(raw_hex, "revoked_epoch_tag") {
                    tags.push(bytes);
                }
            }
            tags
        } else {
            Vec::new()
        };

        crate::nft::proof::verify_proof_offchain_standalone(&req, &extra_revoked)
    }

    async fn list_known_mint_collections(&self) -> SdkResult<Vec<crate::nft::MintCollectionView>> {
        {
            let store = self.store.lock().await;
            if store.state().locked {
                return Err(SdkError::WalletLocked);
            }
        }
        let net = crate::nft::default_mint_network();
        crate::nft::load_verified_known_collections(&self.client, &net).await
    }

    async fn inspect_mint_collection(
        &self,
        config_or_def_id: AccountId,
    ) -> SdkResult<crate::nft::MintCollectionView> {
        {
            let store = self.store.lock().await;
            if store.state().locked {
                return Err(SdkError::WalletLocked);
            }
        }
        let net = crate::nft::default_mint_network();
        let col =
            crate::nft::load_verified_collection(&self.client, &net, config_or_def_id).await?;
        let is_known = net.known.iter().any(|k| k.config == col.config);
        Ok(crate::nft::mint_collection_to_view(&col, is_known))
    }

    async fn get_minted_copy_info(
        &self,
        holding_account_id: AccountId,
        definition_id: AccountId,
        config_id_opt: Option<AccountId>,
    ) -> SdkResult<Option<crate::nft::MintedCopyInfoView>> {
        let is_private_holding = {
            let store = self.store.lock().await;
            if store.state().locked {
                return Err(SdkError::WalletLocked);
            }
            drop(store);
            let guard = self.wallet.lock().await;
            let wallet = guard.as_ref().ok_or(SdkError::WalletLocked)?;
            wallet
                .storage()
                .key_chain()
                .private_account_ids()
                .any(|(id, _)| id == holding_account_id)
        };
        let data_dir = self
            .config
            .sdk_state_path
            .parent()
            .unwrap_or_else(|| std::path::Path::new("."));
        if !is_private_holding
            && let Some(cached) = crate::nft::load_cached_minted_copy_info(
                data_dir,
                holding_account_id,
                definition_id,
                config_id_opt,
            )
        {
            return Ok(Some(cached));
        }
        let net = crate::nft::default_mint_network();
        let fetched = crate::nft::load_minted_copy_info(
            &self.client,
            &net,
            holding_account_id,
            definition_id,
            config_id_opt,
        )
        .await?;
        if !is_private_holding
            && let Some(ref info) = fetched
            && let Err(err) = crate::nft::store_cached_minted_copy_info(data_dir, info)
        {
            log::warn!("Failed caching minted copy info: {}", err);
        }
        Ok(fetched)
    }

    async fn propose_claim_minted_nft(
        &self,
        session_id: &SessionId,
        config_id: AccountId,
        payer_account_id: AccountId,
        holding_account_id_opt: Option<AccountId>,
        prompt_opt: Option<String>,
    ) -> SdkResult<crate::nft::ClaimMintedNftResult> {
        {
            let store = self.store.lock().await;
            if store.state().locked {
                return Err(SdkError::WalletLocked);
            }
        }

        // Verify payer belongs to this wallet's Public accounts (mint claims execute publicly).
        let payer_is_owned_public = {
            let guard = self.wallet.lock().await;
            let wallet = guard.as_ref().ok_or(SdkError::WalletLocked)?;
            wallet
                .storage()
                .key_chain()
                .public_account_ids()
                .any(|(id, _)| id == payer_account_id)
        };
        if !payer_is_owned_public {
            return Err(SdkError::InvalidArgument(
                "Claim payer must be a Public account owned by this wallet (shielded accounts cannot claim directly; transfer privately afterward).".into(),
            ));
        }

        // Load and cryptographically verify collection config against its NFT definition.
        let net = crate::nft::default_mint_network();
        let collection =
            crate::nft::load_verified_collection(&self.client, &net, config_id).await?;
        if collection.minter.is_some_and(|m| m != payer_account_id) {
            return Err(SdkError::InvalidArgument(
                lez_nft_sdk::ClaimError::MinterOnly.to_string(),
            ));
        }
        if collection.sold_out() {
            return Err(SdkError::InvalidArgument(
                lez_nft_sdk::ClaimError::SoldOut.to_string(),
            ));
        }

        // Check live payer native balance covers the collection price before creating any slot.
        let payer_balance =
            <TestnetSequencerClient as wallet::WalletSequencerClient>::get_account_balance(
                &self.client,
                payer_account_id,
            )
            .await
            .map_err(|e| {
                SdkError::Internal(anyhow::anyhow!("Failed reading payer balance: {}", e))
            })?;
        if payer_balance < collection.price {
            return Err(SdkError::InvalidArgument(format!(
                "Insufficient LGO balance on payer account: have {} units, need {} units for claim price.",
                payer_balance, collection.price
            )));
        }
        if payer_balance == 0 {
            return Err(SdkError::InvalidArgument(
                "Payer account has 0 LGO balance and cannot cover transaction fees.".into(),
            ));
        }

        // Validate prompt (v5) and check on-chain words reservation before creating any slot.
        let prompt_trimmed = prompt_opt
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        if collection.version == lez_nft_sdk::MintVersion::V5 {
            let Some(prompt) = prompt_trimmed else {
                return Err(SdkError::InvalidArgument(
                    lez_nft_sdk::ClaimError::NeedsPrompt.to_string(),
                ));
            };
            let words_read = collection
                .words_read(prompt)
                .map_err(|e| SdkError::InvalidArgument(e.to_string()))?;
            let words_raw = crate::nft::minted::read_actor_bytes(&self.client, words_read).await?;
            match lez_nft_sdk::words_owner(&words_raw) {
                lez_nft_sdk::WordsOwner::Free => {}
                lez_nft_sdk::WordsOwner::Copy { holding, number } => {
                    return Err(SdkError::InvalidArgument(format!(
                        "Those prompt words were already claimed (copy #{} at {}). Try different words.",
                        number, holding
                    )));
                }
                lez_nft_sdk::WordsOwner::Unreadable => {
                    return Err(SdkError::InvalidArgument(
                        "Those prompt words are already reserved on-chain.".into(),
                    ));
                }
            }
        } else if prompt_trimmed.is_some() {
            return Err(SdkError::InvalidArgument(
                lez_nft_sdk::ClaimError::NoPrompt.to_string(),
            ));
        }

        // Resolve holding account: validate explicit Public empty account, or create & persist fresh slot.
        let (holding_account_id, auto_created_holding) = match holding_account_id_opt {
            Some(explicit_holding) => {
                let is_owned_public = {
                    let guard = self.wallet.lock().await;
                    let wallet = guard.as_ref().ok_or(SdkError::WalletLocked)?;
                    wallet
                        .storage()
                        .key_chain()
                        .public_account_ids()
                        .any(|(id, _)| id == explicit_holding)
                };
                if !is_owned_public {
                    return Err(SdkError::InvalidArgument(
                        "Holding account must be a Public account owned by this wallet.".into(),
                    ));
                }
                let existing_raw = crate::nft::minted::read_actor_bytes(
                    &self.client,
                    lez_nft_sdk::Read {
                        account: explicit_holding,
                        program: collection.nft_program,
                    },
                )
                .await?;
                if !existing_raw.is_empty() {
                    return Err(SdkError::InvalidArgument(
                        "Selected holding account already has an NFT state. Choose an empty Public account or auto-create a fresh slot.".into(),
                    ));
                }
                (explicit_holding, false)
            }
            None => {
                let safe_name = lez_nft_sdk::clean_text(&collection.name);
                let label = if safe_name.is_empty() {
                    "NFT Claim Slot".to_string()
                } else {
                    format!("NFT: {}", safe_name)
                };
                let new_id = self.create_account_public(Some(label)).await?;
                (new_id, true)
            }
        };

        let plan = collection
            .claim(payer_account_id, holding_account_id, prompt_trimmed)
            .map_err(|e| SdkError::InvalidArgument(e.to_string()))?;
        let mentions = crate::nft::minted::claim_mentions(&plan);

        let safe_col_name = lez_nft_sdk::clean_text(&collection.name);
        let desc = match prompt_trimmed {
            Some(p) => format!(
                "Claim NFT from '{}' (price: {} units, holding: {}, prompt: '{}')",
                safe_col_name,
                collection.price,
                holding_account_id,
                lez_nft_sdk::clean_text(p)
            ),
            None => format!(
                "Claim NFT from '{}' (price: {} units, holding: {})",
                safe_col_name, collection.price, holding_account_id
            ),
        };

        // Ensure payer and holding accounts have Propose grant in this session? Never escalate silently —
        // let propose_pub_tx enforce GrantKind::Propose strictly as designed.
        let request_id = self
            .propose_pub_tx(
                session_id,
                mentions,
                0,
                Some(payer_account_id),
                plan.message,
                Some(desc),
            )
            .await?;

        Ok(crate::nft::ClaimMintedNftResult {
            request_id: request_id.to_string(),
            config_id: collection.config,
            definition_id: collection.definition,
            holding_account_id,
            payer_account_id,
            price: collection.price.to_string(),
            auto_created_holding,
        })
    }
}

async fn resolve_membership_root_secret(
    engine: &SdkEngine,
) -> SdkResult<zeroize::Zeroizing<[u8; 32]>> {
    resolve_membership_root_secret_shared(&engine.wallet, &engine.store, &engine.identity_secret)
        .await
}

async fn resolve_membership_root_secret_shared(
    wallet_arc: &Arc<Mutex<Option<WalletCore<TestnetSequencerClient>>>>,
    store_arc: &Arc<Mutex<PersistentStore>>,
    identity_arc: &Arc<Mutex<Option<crate::identity::IdentitySecret>>>,
) -> SdkResult<zeroize::Zeroizing<[u8; 32]>> {
    {
        let store = store_arc.lock().await;
        if store.state().locked {
            return Err(SdkError::WalletLocked);
        }
    }
    if let Some(secret) = identity_arc.lock().await.as_ref() {
        return Ok(zeroize::Zeroizing::new(*secret.as_bytes()));
    }
    let derived = {
        let guard = wallet_arc.lock().await;
        let wallet = guard.as_ref().ok_or(SdkError::WalletLocked)?;
        SdkEngine::derive_identity_from_wallet(wallet)
    };
    let secret = derived.ok_or(SdkError::WalletNotInitialized)?;
    let out = zeroize::Zeroizing::new(*secret.as_bytes());
    *identity_arc.lock().await = Some(secret);
    Ok(out)
}

async fn list_nft_programs_shared(store_arc: &Arc<Mutex<PersistentStore>>) -> Vec<AccountId> {
    let store = store_arc.lock().await;
    let mut programs = vec![default_nft_program_id()];
    for raw in &store.state().nft_program_ids {
        if let Ok(parsed) = parse_account_id(raw)
            && !programs.contains(&parsed)
        {
            programs.push(parsed);
        }
    }
    programs
}

pub(super) async fn list_all_nfts_shared(
    wallet_arc: &Arc<Mutex<Option<WalletCore<TestnetSequencerClient>>>>,
    store_arc: &Arc<Mutex<PersistentStore>>,
    account_filter: Option<AccountId>,
    include_empty: bool,
) -> SdkResult<Vec<NftItemView>> {
    {
        let store = store_arc.lock().await;
        if store.state().locked {
            return Err(SdkError::WalletLocked);
        }
    }
    let nft_programs = list_nft_programs_shared(store_arc).await;

    struct RawHolding {
        account_id: AccountId,
        program_id: AccountId,
        privacy: AccountPrivacy,
        label: Option<String>,
        state: nft_core::NftState,
    }

    let mut raw_holdings: Vec<RawHolding> = Vec::new();
    let mut public_targets: Vec<(AccountId, Option<String>)> = Vec::new();

    let client = {
        let mut guard = wallet_arc.lock().await;
        let wallet = guard.as_mut().ok_or(SdkError::WalletLocked)?;
        if wallet
            .storage()
            .key_chain()
            .private_account_ids()
            .next()
            .is_some()
        {
            ensure_private_sync_tip(wallet).await;
        }
        let store = store_arc.lock().await;
        let custom_labels = &store.state().account_labels;
        let kc = wallet.storage().key_chain();

        for (acc_id, _) in kc.private_account_ids() {
            if account_filter.is_some_and(|filter| filter != acc_id) {
                continue;
            }
            let label =
                resolve_account_label(wallet, custom_labels, acc_id, &AccountPrivacy::Private);
            if let Some(acc) = wallet.private_account_state(acc_id) {
                for &prog_id in &nft_programs {
                    if let Some(bytes) = acc.data.actor_states.get(&prog_id) {
                        match decode_nft_state(bytes.as_ref()) {
                            Ok(Some(state)) => raw_holdings.push(RawHolding {
                                account_id: acc_id,
                                program_id: prog_id,
                                privacy: AccountPrivacy::Private,
                                label: label.clone(),
                                state,
                            }),
                            Ok(None) => {}
                            Err(e) => log::warn!(
                                "Skipping unreadable NFT state on private account {} program {}: {:?}",
                                acc_id,
                                prog_id,
                                e
                            ),
                        }
                    }
                }
            }
        }

        for (acc_id, _) in kc.public_account_ids() {
            if account_filter.is_some_and(|filter| filter != acc_id) {
                continue;
            }
            let label =
                resolve_account_label(wallet, custom_labels, acc_id, &AccountPrivacy::Public);
            public_targets.push((acc_id, label));
        }

        wallet.client().clone()
    };

    for (acc_id, label) in public_targets {
        if let Ok(Some(acc)) =
            <TestnetSequencerClient as wallet::WalletSequencerClient>::get_account(&client, acc_id)
                .await
        {
            for &prog_id in &nft_programs {
                if let Some(bytes) = acc.data.actor_states.get(&prog_id) {
                    match decode_nft_state(bytes.as_ref()) {
                        Ok(Some(state)) => raw_holdings.push(RawHolding {
                            account_id: acc_id,
                            program_id: prog_id,
                            privacy: AccountPrivacy::Public,
                            label: label.clone(),
                            state,
                        }),
                        Ok(None) => {}
                        Err(e) => log::warn!(
                            "Skipping unreadable NFT state on public account {} program {}: {:?}",
                            acc_id,
                            prog_id,
                            e
                        ),
                    }
                }
            }
        }
    }

    let mut def_cache: std::collections::HashMap<(AccountId, AccountId), DefinitionLookup> =
        std::collections::HashMap::new();
    for h in &raw_holdings {
        let def_id = match &h.state {
            nft_core::NftState::Master(m) => m.definition_id,
            nft_core::NftState::Copy(c) => c.definition_id,
            nft_core::NftState::Definition(_) => continue,
        };
        if let std::collections::hash_map::Entry::Vacant(entry) =
            def_cache.entry((h.program_id, def_id))
        {
            let res = <TestnetSequencerClient as wallet::WalletSequencerClient>::get_account_view(
                &client,
                lee::Actor::new(def_id, h.program_id),
            )
            .await;
            let lookup = match res {
                Ok(Some(acc)) => {
                    let raw_opt = acc.data.actor_states.get(&h.program_id).map(|s| s.as_ref());
                    DefinitionLookup::from_actor_result(Ok(raw_opt))
                }
                Ok(None) => DefinitionLookup::Missing,
                Err(e) => DefinitionLookup::RpcError(format!("{:?}", e)),
            };
            entry.insert(lookup);
        }
    }

    let mut items = Vec::new();
    for h in raw_holdings {
        let def_id = match &h.state {
            nft_core::NftState::Master(m) => m.definition_id,
            nft_core::NftState::Copy(c) => c.definition_id,
            nft_core::NftState::Definition(_) => continue,
        };
        let lookup = def_cache
            .get(&(h.program_id, def_id))
            .unwrap_or(&DefinitionLookup::Missing);
        if let Some(item) = build_nft_item_from_states(
            h.account_id,
            h.program_id,
            h.privacy,
            h.label,
            &h.state,
            lookup,
        ) && (include_empty || item.is_owned)
        {
            items.push(item);
        }
    }

    items.sort_by(|a, b| {
        let name_a = a.collection_name.as_deref().unwrap_or("");
        let name_b = b.collection_name.as_deref().unwrap_or("");
        name_a
            .to_lowercase()
            .cmp(&name_b.to_lowercase())
            .then_with(|| {
                a.definition_id
                    .to_string()
                    .cmp(&b.definition_id.to_string())
            })
            .then_with(|| {
                a.holding_account_id
                    .to_string()
                    .cmp(&b.holding_account_id.to_string())
            })
    });

    Ok(items)
}

pub(super) async fn generate_collection_membership_proof_shared(
    wallet_arc: &Arc<Mutex<Option<WalletCore<TestnetSequencerClient>>>>,
    client: &TestnetSequencerClient,
    store_arc: &Arc<Mutex<PersistentStore>>,
    identity_arc: &Arc<Mutex<Option<crate::identity::IdentitySecret>>>,
    req: MembershipProofRequest,
) -> SdkResult<GeneratedMembershipProof> {
    let root_secret =
        resolve_membership_root_secret_shared(wallet_arc, store_arc, identity_arc).await?;
    let (context_id, context_label) = crate::nft::proof::parse_context_id(&req.context)?;
    let validity_blocks = req.validity_blocks.unwrap_or(DEFAULT_PROOF_VALIDITY_BLOCKS);

    let holdings = list_all_nfts_shared(wallet_arc, store_arc, None, false).await?;
    let matching_holdings = crate::nft::proof::select_owned_collection_holdings(
        &holdings,
        req.collection_id,
        req.nft_program_id,
    )?;
    let default_holding = matching_holdings[0];
    let mut holding_account_id = default_holding.holding_account_id;
    let mut nft_program_id = default_holding.nft_program_id;
    let collection_id = default_holding.definition_id;

    let (anchor_block_id, chain_tip, ring_keys) = if let Some(gate_acc) = req.gate_account_id {
        let gate_prog = resolve_gate_program_id(req.gate_program_id)?;
        let state =
            crate::nft::proof::fetch_onchain_gate_state(client, gate_acc, gate_prog).await?;
        let state_prog = AccountId::new(state.nft_program_id);
        let mut matched_holding = None;
        for candidate in &matching_holdings {
            if candidate.nft_program_id != state_prog {
                continue;
            }
            let candidate_sk = crate::nft::proof::derive_holding_member_secret(
                &root_secret,
                candidate.nft_program_id,
                collection_id,
                candidate.holding_account_id,
            )?;
            if state.member_keys.contains(&candidate_sk.public_key_bytes()) {
                matched_holding = Some(*candidate);
                break;
            }
        }
        let selected = match matched_holding {
            Some(h) => h,
            None => {
                let any_same_prog = matching_holdings
                    .iter()
                    .any(|c| c.nft_program_id == state_prog);
                if !any_same_prog {
                    return Err(SdkError::ProofError {
                        code: nft_membership_verifier::VerifyError::CollectionMismatch
                            .code()
                            .into(),
                        message: "On-chain gate is bound to a different NFT program".into(),
                    });
                }
                return Err(SdkError::ProofError {
                    code: nft_membership_verifier::VerifyError::NotAMember
                        .code()
                        .into(),
                    message: "No owned holding member key is registered in the gate anonymity ring"
                        .into(),
                });
            }
        };
        holding_account_id = selected.holding_account_id;
        nft_program_id = selected.nft_program_id;
        if state.collection_id != *collection_id.value() {
            return Err(SdkError::ProofError {
                code: nft_membership_verifier::VerifyError::CollectionMismatch
                    .code()
                    .into(),
                message: "On-chain gate is bound to a different NFT collection".into(),
            });
        }
        let tip = match req.anchor_block_id {
            Some(override_anchor) => override_anchor.max(state.anchor_block_id),
            None => client
                .get_last_block_id()
                .await
                .map_err(|e| SdkError::ProofError {
                    code: nft_membership_verifier::VerifyError::AnchorUnavailable
                        .code()
                        .into(),
                    message: format!("Failed querying chain tip from sequencer: {:?}", e),
                })?,
        };
        (state.anchor_block_id, tip, state.member_keys)
    } else {
        let tip = match req.anchor_block_id {
            Some(explicit) => explicit,
            None => client
                .get_last_block_id()
                .await
                .map_err(|e| SdkError::ProofError {
                    code: nft_membership_verifier::VerifyError::AnchorUnavailable
                        .code()
                        .into(),
                    message: format!("Failed querying chain tip from sequencer: {:?}", e),
                })?,
        };
        let keys = if req.ring_keys_hex.is_empty() {
            let sk = crate::nft::proof::derive_holding_member_secret(
                &root_secret,
                nft_program_id,
                collection_id,
                holding_account_id,
            )?;
            vec![sk.public_key_bytes()]
        } else {
            let decoded = crate::nft::proof::decode_ring_keys_hex(&req.ring_keys_hex)?;
            let mut matched_holding = None;
            for candidate in &matching_holdings {
                let candidate_sk = crate::nft::proof::derive_holding_member_secret(
                    &root_secret,
                    candidate.nft_program_id,
                    collection_id,
                    candidate.holding_account_id,
                )?;
                if decoded.contains(&candidate_sk.public_key_bytes()) {
                    matched_holding = Some(*candidate);
                    break;
                }
            }
            let selected = matched_holding.ok_or_else(|| SdkError::ProofError {
                code: nft_membership_verifier::VerifyError::NotAMember
                    .code()
                    .into(),
                message: "Signer member key must appear in the supplied anonymity ring".into(),
            })?;
            holding_account_id = selected.holding_account_id;
            nft_program_id = selected.nft_program_id;
            decoded
        };
        (tip, tip, keys)
    };

    let expires_at_block =
        crate::nft::proof::compute_proof_block_window(anchor_block_id, chain_tip, validity_blocks)?;

    let mut store = store_arc.lock().await;
    if store.state().locked {
        return Err(SdkError::WalletLocked);
    }

    crate::nft::proof::generate_proof_atomic_with_store(crate::nft::proof::ResolvedProofParams {
        root_secret,
        holding_account_id,
        nft_program_id,
        collection_id,
        context_id,
        context_label,
        anchor_block_id,
        expires_at_block,
        ring_keys,
        store: &mut store,
    })
}

pub(super) fn resolve_gate_program_id(explicit: Option<AccountId>) -> SdkResult<AccountId> {
    if let Some(id) = explicit {
        return Ok(id);
    }
    const EMBEDDED_DEPLOYMENTS: &str = include_str!("../../../../deployments.json");
    let raw_json = std::fs::read_to_string("deployments.json")
        .unwrap_or_else(|_| EMBEDDED_DEPLOYMENTS.to_string());
    if let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw_json)
        && let Some(header) = val
            .get("nft_gate_verifier_program_header")
            .and_then(|v| v.as_str())
    {
        return parse_account_id(header);
    }
    Err(SdkError::InvalidArgument(
        "gate_program_id is required when querying a gate account and deployments.json has no nft_gate_verifier_program_header"
            .into(),
    ))
}
