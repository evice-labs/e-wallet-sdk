use super::*;

impl DAppApi for SdkEngine {
    async fn sdk_info(&self) -> SdkResult<SdkInfo> {
        let store = self.store.lock().await;
        Ok(SdkInfo {
            sdk_version: crate::SDK_VERSION.to_string(),
            api_version: crate::API_VERSION,
            network: "testnet-0.4".to_string(),
            wallet_initialized: true,
            wallet_locked: store.state().locked,
            has_seed_vault: self.config.seed_vault_path.exists(),
            seed_backed_up: store.state().seed_backed_up,
        })
    }

    async fn connect(&self, caller_identity: String, api_version: u32) -> SdkResult<SessionId> {
        {
            let store = self.store.lock().await;
            if store.state().locked {
                return Err(SdkError::WalletLocked);
            }
        }
        let is_internal_ui = caller_identity == "internal_wallet_ui";
        let session = self.sessions.create(caller_identity, api_version).await;
        if is_internal_ui {
            let owned_ids: Vec<AccountId> = {
                let guard = self.wallet.lock().await;
                let wallet = guard.as_ref().ok_or(SdkError::WalletLocked)?;
                let kc = wallet.storage().key_chain();
                kc.public_account_ids()
                    .map(|(id, _)| id)
                    .chain(kc.private_account_ids().map(|(id, _)| id))
                    .collect()
            };
            self.sessions
                .update(&session.id, |s| {
                    s.add_identity_grant(GrantKind::IdentityRead);
                    s.add_identity_grant(GrantKind::IdentityPropose);
                    s.add_proof_grant();
                    for acc in &owned_ids {
                        s.add_grant(*acc, GrantKind::Read);
                        s.add_grant(*acc, GrantKind::Propose);
                        s.add_grant(*acc, GrantKind::NftRead);
                        s.add_grant(*acc, GrantKind::NftProposeTransfer);
                    }
                })
                .await;
        }
        log::info!("Session created: {}", session.id);
        Ok(session.id)
    }

    async fn disconnect(&self, session_id: &SessionId) -> SdkResult<()> {
        if self.sessions.revoke(session_id).await {
            Ok(())
        } else {
            Err(SdkError::SessionNotFound(session_id.clone()))
        }
    }

    async fn request_accounts(&self, session_id: &SessionId) -> SdkResult<Vec<AccountView>> {
        let session = self.validate_session(session_id).await?;
        let all_accounts = self.list_all_accounts().await?;

        let selected = self
            .approval_handler
            .request_account_selection(
                session.caller_identity.clone(),
                all_accounts,
                self.config.approval_timeout,
            )
            .await;

        for acc in &selected {
            self.sessions
                .update(session_id, |s| {
                    s.add_grant(*acc, GrantKind::Read);
                    s.add_grant(*acc, GrantKind::Propose);
                })
                .await;
        }

        self.list_accounts(session_id).await
    }

    async fn list_accounts(&self, session_id: &SessionId) -> SdkResult<Vec<AccountView>> {
        let session = self.validate_session(session_id).await?;
        let granted = session.granted_accounts();
        if granted.is_empty() {
            if session.has_proof_grant() {
                return Err(SdkError::InsufficientGrant);
            }
            return Ok(Vec::new());
        }
        let guard = self.wallet.lock().await;
        let wallet = guard.as_ref().ok_or(SdkError::WalletLocked)?;

        let mut views = Vec::new();
        for account_id in granted {
            let is_private = is_private_account_local(wallet.storage().key_chain(), account_id);
            let (privacy, balance, public_key, private_receive_keys) = if is_private {
                let shielded_bal = wallet
                    .private_account_state(account_id)
                    .and_then(|acc| acc.data.native_balance().ok())
                    .unwrap_or(0);
                (
                    AccountPrivacy::Private,
                    Some(shielded_bal),
                    None,
                    export_private_receive_keys(wallet, account_id),
                )
            } else {
                (
                    AccountPrivacy::Public,
                    wallet.get_account_balance(account_id).await.ok(),
                    export_public_key_hex(wallet, account_id),
                    None,
                )
            };
            views.push(AccountView {
                account_id,
                privacy,
                label: None,
                balance,
                public_key,
                private_receive_keys,
            });
        }
        Ok(views)
    }

    async fn get_balance(&self, session_id: &SessionId, account: &AccountId) -> SdkResult<u128> {
        self.require_grant(session_id, account, GrantKind::Read)
            .await?;
        let guard = self.wallet.lock().await;
        let wallet = guard.as_ref().ok_or(SdkError::WalletLocked)?;
        if is_private_account_local(wallet.storage().key_chain(), *account) {
            let shielded = wallet
                .private_account_state(*account)
                .and_then(|acc| acc.data.native_balance().ok())
                .unwrap_or(0);
            Ok(shielded)
        } else {
            wallet
                .get_account_balance(*account)
                .await
                .map_err(SdkError::Internal)
        }
    }

    async fn propose_native_transfer(
        &self,
        session_id: &SessionId,
        from: AccountId,
        to: String,
        amount: u128,
        from_privacy: Option<AccountPrivacy>,
    ) -> SdkResult<RequestId> {
        self.require_grant(session_id, &from, GrantKind::Propose)
            .await?;

        if amount == 0 {
            return Err(SdkError::InvalidArgument(
                "Transfer amount must be greater than zero".into(),
            ));
        }

        let TransferRoute {
            to_account,
            foreign_recipient,
            is_from_private,
            is_to_private,
        } = self.resolve_transfer_route(from, &to, from_privacy).await?;

        let request = PendingRequest::new(
            session_id.clone(),
            RequestKind::NativeTransfer {
                from,
                to: to_account,
                amount,
            },
        );
        let request_id = request.id.clone();

        let current_gas_limit = self.get_gas_limit().await;
        let summary = ApprovalPrompt::auto_summary(&request);
        let effects = EffectSimulator::native_transfer(from, to_account, amount, current_gas_limit);

        let verification = self
            .verifier
            .verify(&lee_core::native_token::NATIVE_TOKEN_PROGRAM_ID)
            .await;
        let (ver_status, ver_badge, ver_source) = ApprovalPrompt::verification_parts(&verification);

        let prompt = ApprovalPrompt {
            request: request.clone(),
            summary,
            dapp_identity: self
                .sessions
                .get(session_id)
                .await
                .map(|s| s.caller_identity.clone())
                .unwrap_or_else(|| "unknown".into()),
            effects: Some(format!("{:?}", effects.source)),
            verification_status: Some(ver_status),
            verification_badge: Some(ver_badge),
            verification_source: ver_source,
            discloses: vec![],
            does_not_disclose: vec![],
            grants_account_access: true,
            warnings: effects.warnings,
        };

        self.requests.insert(request).await;
        self.tx_queue
            .enqueue(crate::queue::QueueEntry {
                request_id: request_id.clone(),
                priority: 0,
            })
            .await;

        let handler = self.approval_handler.clone();
        let requests = self.requests.clone();
        let wallet = self.wallet.clone();
        let submitted_tx_nonces = self.submitted_tx_nonces.clone();
        let rid = request_id.clone();
        let timeout = self.config.approval_timeout;

        tokio::spawn(async move {
            let decision = handler.request_approval(prompt, timeout).await;
            match decision {
                ApprovalDecision::Approve => {
                    requests.set_status(&rid, RequestStatus::Approved).await;
                    let mut guard = wallet.lock().await;
                    let Some(w) = guard.as_mut() else {
                        requests
                            .set_status(
                                &rid,
                                RequestStatus::Failed {
                                    reason: "Wallet is locked".into(),
                                },
                            )
                            .await;
                        return;
                    };

                    ensure_private_sync_tip(w).await;
                    sync_if_within_gap(w).await;

                    let sender = if is_from_private {
                        wallet::AccountIdentity::PrivateOwned(from)
                    } else {
                        wallet::AccountIdentity::Public(from)
                    };

                    let recipient = resolve_recipient_identity(
                        w.storage().key_chain(),
                        to_account,
                        is_to_private,
                        foreign_recipient,
                    );

                    let pre_nonce = if !is_from_private {
                        w.get_accounts_nonces(&[from])
                            .await
                            .ok()
                            .and_then(|v| v.into_iter().next())
                    } else {
                        None
                    };

                    let transfer_res = {
                        let facade =
                            wallet::program_facades::native_token_transfer::NativeTokenTransfer(w);
                        facade
                            .transfer(
                                sender,
                                recipient,
                                amount,
                                wallet::program_facades::CreditDelivery::Automatic,
                            )
                            .await
                    };
                    match transfer_res {
                        Ok((tx_hash, _secrets)) => {
                            if let Some(tx_nonce) = pre_nonce {
                                submitted_tx_nonces.insert(hex::encode(tx_hash), (from, tx_nonce));
                            }
                            if let Err(e) = finish_and_sync_transaction(w, tx_hash).await {
                                log::warn!(
                                    "finish_and_sync_transaction warning for {}: {:?}",
                                    tx_hash,
                                    e
                                );
                                sync_if_within_gap(w).await;
                            }
                            requests
                                .set_status(&rid, RequestStatus::Submitted { tx_hash })
                                .await;
                        }
                        Err(e) => {
                            let raw_err = format!("{:?}", e);
                            let reason = if raw_err.contains("Fee reserve of")
                                && raw_err.contains("holds less than the transferred amount")
                            {
                                format!(
                                    "{} (Hint: When shielding to a fresh 0-balance private account, the transfer amount must exceed the private transaction fee reserve)",
                                    raw_err
                                )
                            } else {
                                raw_err
                            };
                            requests
                                .set_status(&rid, RequestStatus::Failed { reason })
                                .await;
                        }
                    }
                }
                ApprovalDecision::Reject => {
                    requests.set_status(&rid, RequestStatus::Rejected).await;
                }
            }
        });

        Ok(request_id)
    }

    async fn propose_token_transfer(
        &self,
        session_id: &SessionId,
        from_holding: AccountId,
        to_holding: AccountId,
        definition: AccountId,
        amount: u128,
    ) -> SdkResult<RequestId> {
        self.require_grant(session_id, &from_holding, GrantKind::Propose)
            .await?;

        if amount == 0 {
            return Err(SdkError::InvalidArgument(
                "Transfer amount must be greater than zero".into(),
            ));
        }

        if from_holding == to_holding {
            let guard = self.wallet.lock().await;
            let wallet = guard.as_ref().ok_or(SdkError::WalletLocked)?;
            let kc = wallet.storage().key_chain();
            let is_from_private = is_private_account_local(kc, from_holding);
            let is_to_private = is_private_account_local(kc, to_holding);
            if is_from_private == is_to_private {
                return Err(SdkError::InvalidArgument(format!(
                    "Cannot transfer to the same holding account: {}",
                    from_holding
                )));
            }
        }

        let request = PendingRequest::new(
            session_id.clone(),
            RequestKind::TokenTransfer {
                from_holding,
                to_holding,
                definition,
                amount,
            },
        );
        let request_id = request.id.clone();

        let current_gas_limit = self.get_gas_limit().await;
        let summary = ApprovalPrompt::auto_summary(&request);
        let effects = EffectSimulator::token_transfer(
            from_holding,
            to_holding,
            definition,
            amount,
            current_gas_limit,
        );

        let verification = self.verifier.verify(&definition).await;
        let (ver_status, ver_badge, ver_source) = ApprovalPrompt::verification_parts(&verification);

        let prompt = ApprovalPrompt {
            request: request.clone(),
            summary,
            dapp_identity: self
                .sessions
                .get(session_id)
                .await
                .map(|s| s.caller_identity.clone())
                .unwrap_or_else(|| "unknown".into()),
            effects: Some(format!("{:?}", effects.source)),
            verification_status: Some(ver_status),
            verification_badge: Some(ver_badge),
            verification_source: ver_source,
            discloses: vec![],
            does_not_disclose: vec![],
            grants_account_access: true,
            warnings: effects.warnings,
        };

        self.requests.insert(request).await;
        self.tx_queue
            .enqueue(crate::queue::QueueEntry {
                request_id: request_id.clone(),
                priority: 0,
            })
            .await;

        let handler = self.approval_handler.clone();
        let requests = self.requests.clone();
        let wallet = self.wallet.clone();
        let submitted_tx_nonces = self.submitted_tx_nonces.clone();
        let rid = request_id.clone();
        let timeout = self.config.approval_timeout;

        tokio::spawn(async move {
            let decision = handler.request_approval(prompt, timeout).await;
            match decision {
                ApprovalDecision::Approve => {
                    requests.set_status(&rid, RequestStatus::Approved).await;
                    let guard = wallet.lock().await;
                    let Some(w) = guard.as_ref() else {
                        requests
                            .set_status(
                                &rid,
                                RequestStatus::Failed {
                                    reason: "Wallet is locked".into(),
                                },
                            )
                            .await;
                        return;
                    };
                    let kc = w.storage().key_chain();
                    let is_from_private = is_private_account_local(kc, from_holding);
                    let is_to_private = is_private_account_local(kc, to_holding);

                    let sender_actor = if is_from_private {
                        wallet::AccountIdentity::PrivateOwned(from_holding)
                            .select_program_actor_state(definition)
                    } else {
                        wallet::AccountIdentity::Public(from_holding)
                            .select_program_actor_state(definition)
                    };

                    let recipient_actor = if is_to_private {
                        wallet::AccountIdentity::PrivateOwned(to_holding)
                            .select_program_actor_state(definition)
                            .without_authorization()
                    } else {
                        wallet::AccountIdentity::PublicNoSign(to_holding)
                            .select_program_actor_state(definition)
                    };

                    let pre_nonce = if !is_from_private {
                        w.get_accounts_nonces(&[from_holding])
                            .await
                            .ok()
                            .and_then(|v| v.into_iter().next())
                    } else {
                        None
                    };
                    let accounts = vec![sender_actor, recipient_actor];
                    let message = amount.to_le_bytes().to_vec();
                    match w.send_pub_tx(accounts, 0, message).await {
                        Ok(tx_hash) => {
                            if let Some(tx_nonce) = pre_nonce {
                                submitted_tx_nonces
                                    .insert(hex::encode(tx_hash), (from_holding, tx_nonce));
                            }
                            requests
                                .set_status(&rid, RequestStatus::Submitted { tx_hash })
                                .await;
                        }
                        Err(e) => {
                            requests
                                .set_status(
                                    &rid,
                                    RequestStatus::Failed {
                                        reason: format!("{:?}", e),
                                    },
                                )
                                .await;
                        }
                    }
                }
                ApprovalDecision::Reject => {
                    requests.set_status(&rid, RequestStatus::Rejected).await;
                }
            }
        });

        Ok(request_id)
    }

    async fn propose_transaction(
        &self,
        session_id: &SessionId,
        mentions: Vec<AccountId>,
        calldata: Vec<u8>,
        description: Option<String>,
    ) -> SdkResult<RequestId> {
        if let Some(primary) = mentions.first() {
            self.require_grant(session_id, primary, GrantKind::Propose)
                .await?;
        } else {
            return Err(SdkError::InvalidArgument(
                "Transaction must mention at least one account".into(),
            ));
        }

        let request = PendingRequest::new(
            session_id.clone(),
            RequestKind::GenericCall {
                mentions: mentions.clone(),
                calldata: calldata.clone(),
                description,
            },
        );
        let request_id = request.id.clone();

        let decoded = mentions
            .first()
            .map(|primary| self.decoders.decode(primary, &calldata));

        let summary = if let Some(ref d) = decoded {
            if d.operation != "Unknown" {
                format!("{}: {}", d.program, d.operation)
            } else {
                ApprovalPrompt::auto_summary(&request)
            }
        } else {
            ApprovalPrompt::auto_summary(&request)
        };

        let effects_source = if let Some(ref d) = decoded {
            if d.operation != "Unknown" {
                format!("Decoded({})", d.operation)
            } else {
                format!(
                    "{:?}",
                    EffectSimulator::unavailable(wallet::DEFAULT_GAS_LIMIT).source
                )
            }
        } else {
            format!(
                "{:?}",
                EffectSimulator::unavailable(wallet::DEFAULT_GAS_LIMIT).source
            )
        };

        let (ver_status, ver_badge, ver_source) = if let Some(primary) = mentions.first() {
            let v = self.verifier.verify(primary).await;
            let (s, b, src) = ApprovalPrompt::verification_parts(&v);
            (Some(s), Some(b), src)
        } else {
            (None, None, None)
        };

        let prompt = ApprovalPrompt {
            request: request.clone(),
            summary,
            dapp_identity: self
                .sessions
                .get(session_id)
                .await
                .map(|s| s.caller_identity.clone())
                .unwrap_or_else(|| "unknown".into()),
            effects: Some(effects_source),
            verification_status: ver_status,
            verification_badge: ver_badge,
            verification_source: ver_source,
            discloses: vec![],
            does_not_disclose: vec![],
            grants_account_access: true,
            warnings: vec![],
        };

        self.requests.insert(request).await;
        self.tx_queue
            .enqueue(crate::queue::QueueEntry {
                request_id: request_id.clone(),
                priority: 0,
            })
            .await;

        let handler = self.approval_handler.clone();
        let requests = self.requests.clone();
        let wallet = self.wallet.clone();
        let submitted_tx_nonces = self.submitted_tx_nonces.clone();
        let rid = request_id.clone();
        let timeout = self.config.approval_timeout;
        let mentions_to_send = mentions.clone();
        let calldata_to_send = calldata.clone();

        tokio::spawn(async move {
            let decision = handler.request_approval(prompt, timeout).await;
            match decision {
                ApprovalDecision::Approve => {
                    requests.set_status(&rid, RequestStatus::Approved).await;
                    let guard = wallet.lock().await;
                    let Some(w) = guard.as_ref() else {
                        requests
                            .set_status(
                                &rid,
                                RequestStatus::Failed {
                                    reason: "Wallet is locked".into(),
                                },
                            )
                            .await;
                        return;
                    };
                    if let Some(primary) = mentions_to_send.first() {
                        let program = *primary;
                        let kc = w.storage().key_chain();
                        let mut accounts = Vec::with_capacity(mentions_to_send.len());
                        for (idx, &acc) in mentions_to_send.iter().enumerate() {
                            let is_private = is_private_account_local(kc, acc);
                            let is_owned_public = kc.public_account_ids().any(|(id, _)| id == acc);

                            let identity = if is_private {
                                wallet::AccountIdentity::PrivateOwned(acc)
                            } else if idx == 0 || is_owned_public {
                                wallet::AccountIdentity::Public(acc)
                            } else {
                                wallet::AccountIdentity::PublicNoSign(acc)
                            };
                            accounts.push(identity.select_program_actor_state(program));
                        }
                        let is_primary_private = is_private_account_local(kc, *primary);
                        let pre_nonce = if !is_primary_private {
                            w.get_accounts_nonces(&[*primary])
                                .await
                                .ok()
                                .and_then(|v| v.into_iter().next())
                        } else {
                            None
                        };
                        match w.send_pub_tx(accounts, 0, calldata_to_send).await {
                            Ok(tx_hash) => {
                                if let Some(tx_nonce) = pre_nonce {
                                    submitted_tx_nonces
                                        .insert(hex::encode(tx_hash), (*primary, tx_nonce));
                                }
                                requests
                                    .set_status(&rid, RequestStatus::Submitted { tx_hash })
                                    .await;
                            }
                            Err(e) => {
                                requests
                                    .set_status(
                                        &rid,
                                        RequestStatus::Failed {
                                            reason: format!("{:?}", e),
                                        },
                                    )
                                    .await;
                            }
                        }
                    }
                }
                ApprovalDecision::Reject => {
                    requests.set_status(&rid, RequestStatus::Rejected).await;
                }
            }
        });

        Ok(request_id)
    }

    async fn propose_contract_call(
        &self,
        session_id: &SessionId,
        program_id: AccountId,
        payer_id: AccountId,
        mentions: Vec<AccountId>,
        calldata: Vec<u8>,
        description: Option<String>,
    ) -> SdkResult<RequestId> {
        self.require_grant(session_id, &payer_id, GrantKind::Propose)
            .await?;

        let request = PendingRequest::new(
            session_id.clone(),
            RequestKind::ContractCall {
                program_id,
                payer_id,
                mentions: mentions.clone(),
                calldata: calldata.clone(),
                description: description.clone(),
            },
        );
        let request_id = request.id.clone();

        let decoded = self.decoders.decode(&program_id, &calldata);
        let summary = if decoded.operation != "Unknown" {
            format!("{}: {}", decoded.program, decoded.operation)
        } else if let Some(ref desc) = description {
            desc.clone()
        } else {
            ApprovalPrompt::auto_summary(&request)
        };

        let effects_source = if decoded.operation != "Unknown" {
            format!("Decoded({})", decoded.operation)
        } else {
            format!(
                "{:?}",
                EffectSimulator::unavailable(wallet::DEFAULT_GAS_LIMIT).source
            )
        };

        let verification = self.verifier.verify(&program_id).await;
        let (ver_status, ver_badge, ver_source) = ApprovalPrompt::verification_parts(&verification);

        let prompt = ApprovalPrompt {
            request: request.clone(),
            summary,
            dapp_identity: self
                .sessions
                .get(session_id)
                .await
                .map(|s| s.caller_identity.clone())
                .unwrap_or_else(|| "unknown".into()),
            effects: Some(effects_source),
            verification_status: Some(ver_status),
            verification_badge: Some(ver_badge),
            verification_source: ver_source,
            discloses: vec![],
            does_not_disclose: vec![],
            grants_account_access: true,
            warnings: vec![],
        };

        self.requests.insert(request).await;
        self.tx_queue
            .enqueue(crate::queue::QueueEntry {
                request_id: request_id.clone(),
                priority: 0,
            })
            .await;

        let handler = self.approval_handler.clone();
        let requests = self.requests.clone();
        let wallet = self.wallet.clone();
        let submitted_tx_nonces = self.submitted_tx_nonces.clone();
        let rid = request_id.clone();
        let timeout = self.config.approval_timeout;

        tokio::spawn(async move {
            let decision = handler.request_approval(prompt, timeout).await;
            match decision {
                ApprovalDecision::Approve => {
                    requests.set_status(&rid, RequestStatus::Approved).await;
                    let guard = wallet.lock().await;
                    let Some(w) = guard.as_ref() else {
                        requests
                            .set_status(
                                &rid,
                                RequestStatus::Failed {
                                    reason: "Wallet is locked".into(),
                                },
                            )
                            .await;
                        return;
                    };

                    let kc = w.storage().key_chain();
                    let mut accounts = Vec::with_capacity(mentions.len());
                    for &acc in &mentions {
                        let is_private = is_private_account_local(kc, acc);
                        let is_owned_public = kc.public_account_ids().any(|(id, _)| id == acc);

                        let identity = if is_private {
                            wallet::AccountIdentity::PrivateOwned(acc)
                        } else if acc == payer_id || is_owned_public {
                            wallet::AccountIdentity::Public(acc)
                        } else {
                            wallet::AccountIdentity::PublicNoSign(acc)
                        };
                        accounts.push(identity.select_program_actor_state(program_id));
                    }

                    let is_payer_private = is_private_account_local(kc, payer_id);
                    let pre_nonce = if !is_payer_private {
                        w.get_accounts_nonces(&[payer_id])
                            .await
                            .ok()
                            .and_then(|v| v.into_iter().next())
                    } else {
                        None
                    };
                    match w
                        .send_pub_tx_paid_by(accounts, 0, calldata, Some(payer_id))
                        .await
                    {
                        Ok(tx_hash) => {
                            if let Some(tx_nonce) = pre_nonce {
                                submitted_tx_nonces
                                    .insert(hex::encode(tx_hash), (payer_id, tx_nonce));
                            }
                            requests
                                .set_status(&rid, RequestStatus::Submitted { tx_hash })
                                .await;
                        }
                        Err(e) => {
                            requests
                                .set_status(
                                    &rid,
                                    RequestStatus::Failed {
                                        reason: format!("{:?}", e),
                                    },
                                )
                                .await;
                        }
                    }
                }
                ApprovalDecision::Reject => {
                    requests.set_status(&rid, RequestStatus::Rejected).await;
                }
            }
        });

        Ok(request_id)
    }

    async fn propose_pub_tx(
        &self,
        session_id: &SessionId,
        mentions: Vec<crate::request::PubTxMention>,
        root_index: usize,
        payer_id: Option<AccountId>,
        calldata: Vec<u8>,
        description: Option<String>,
    ) -> SdkResult<RequestId> {
        use crate::request::PubTxIdentity;
        use std::collections::BTreeSet;

        if mentions.is_empty() {
            return Err(SdkError::InvalidArgument(
                "mentions must not be empty".to_string(),
            ));
        }
        if root_index >= mentions.len() {
            return Err(SdkError::InvalidArgument(format!(
                "root_index ({}) out of bounds for {} mentions",
                root_index,
                mentions.len()
            )));
        }

        // Collect every account that will sign or pay fees and enforce Propose grant on each.
        let mut signing_accounts: Vec<AccountId> = Vec::new();
        let mut seen_signers: BTreeSet<[u8; 32]> = BTreeSet::new();
        for m in &mentions {
            if let PubTxIdentity::Public { account_id } = m.identity
                && seen_signers.insert(*account_id.value())
            {
                signing_accounts.push(account_id);
            }
        }
        if let Some(payer) = payer_id
            && seen_signers.insert(*payer.value())
        {
            signing_accounts.push(payer);
        }
        if signing_accounts.is_empty() {
            return Err(SdkError::InvalidArgument(
                "multi-actor pub tx requires at least one public signing mention or explicit payer_id"
                    .to_string(),
            ));
        }
        for acc in &signing_accounts {
            self.require_grant(session_id, acc, GrantKind::Propose)
                .await?;
        }

        let native_prog = lee_core::native_token::NATIVE_TOKEN_PROGRAM_ID;
        let root_program = mentions[root_index].program_id;

        // Build human-readable summary, effects, and security warnings for ApprovalModal.
        let mut granted_programs: Vec<AccountId> = Vec::new();
        let mut pda_count: usize = 0;
        for m in &mentions {
            if matches!(m.identity, PubTxIdentity::Public { .. })
                && m.authorizes
                && !granted_programs.contains(&m.program_id)
            {
                granted_programs.push(m.program_id);
            }
            if matches!(m.identity, PubTxIdentity::PublicPda { .. }) {
                pda_count += 1;
            }
        }

        let fmt_prog = |p: &AccountId| -> String {
            if *p == native_prog {
                "NATIVE_TOKEN_PROGRAM".to_string()
            } else {
                let s = p.to_string();
                if s.len() > 14 {
                    format!("{}...", &s[..14])
                } else {
                    s
                }
            }
        };

        let request = PendingRequest::new(
            session_id.clone(),
            RequestKind::MultiActorPubTx {
                mentions: mentions.clone(),
                root_index,
                payer_id,
                calldata: calldata.clone(),
                description: description.clone(),
            },
        );
        let request_id = request.id.clone();

        let decoded = self.decoders.decode(&root_program, &calldata);
        let summary = if let Some(ref desc) = description {
            desc.clone()
        } else if decoded.operation != "Unknown" {
            format!("{}: {}", decoded.program, decoded.operation)
        } else {
            ApprovalPrompt::auto_summary(&request)
        };

        let granted_labels: Vec<String> = granted_programs.iter().map(fmt_prog).collect();
        let effects_desc = format!(
            "Multi-actor tx: root={}, signer grants=[{}], mentions={}, PDAs={}, calldata={} bytes",
            fmt_prog(&root_program),
            granted_labels.join(", "),
            mentions.len(),
            pda_count,
            calldata.len()
        );

        let mut warnings: Vec<String> = Vec::new();
        if granted_programs.contains(&native_prog) && granted_programs.len() > 1 {
            warnings.push(
                "Grants NATIVE_TOKEN_PROGRAM signing authority alongside another program in a single transaction"
                    .to_string(),
            );
        }

        let verification = self.verifier.verify(&root_program).await;
        let (ver_status, ver_badge, ver_source) = ApprovalPrompt::verification_parts(&verification);

        let prompt = ApprovalPrompt {
            request: request.clone(),
            summary,
            dapp_identity: self
                .sessions
                .get(session_id)
                .await
                .map(|s| s.caller_identity.clone())
                .unwrap_or_else(|| "unknown".into()),
            effects: Some(effects_desc),
            verification_status: Some(ver_status),
            verification_badge: Some(ver_badge),
            verification_source: ver_source,
            discloses: vec![],
            does_not_disclose: vec![],
            grants_account_access: true,
            warnings,
        };

        self.requests.insert(request).await;
        self.tx_queue
            .enqueue(crate::queue::QueueEntry {
                request_id: request_id.clone(),
                priority: 0,
            })
            .await;

        let handler = self.approval_handler.clone();
        let requests = self.requests.clone();
        let wallet = self.wallet.clone();
        let submitted_tx_nonces = self.submitted_tx_nonces.clone();
        let rid = request_id.clone();
        let timeout = self.config.approval_timeout;
        let nonce_track_account = payer_id.or_else(|| signing_accounts.first().copied());

        tokio::spawn(async move {
            let decision = handler.request_approval(prompt, timeout).await;
            match decision {
                ApprovalDecision::Approve => {
                    requests.set_status(&rid, RequestStatus::Approved).await;
                    let guard = wallet.lock().await;
                    let Some(w) = guard.as_ref() else {
                        requests
                            .set_status(
                                &rid,
                                RequestStatus::Failed {
                                    reason: "Wallet is locked".into(),
                                },
                            )
                            .await;
                        return;
                    };

                    let mut accounts = Vec::with_capacity(mentions.len());
                    for m in &mentions {
                        let identity = match m.identity {
                            PubTxIdentity::Public { account_id } => {
                                wallet::AccountIdentity::Public(account_id)
                            }
                            PubTxIdentity::PublicNoSign { account_id } => {
                                wallet::AccountIdentity::PublicNoSign(account_id)
                            }
                            PubTxIdentity::PublicPda { pda_program, seed } => {
                                wallet::AccountIdentity::PublicPda {
                                    program: pda_program,
                                    seed: lee_core::program::PdaSeed::new(seed),
                                }
                            }
                        };
                        let mention = identity.select_program_actor_state(m.program_id);
                        let mention = if m.authorizes {
                            mention
                        } else {
                            mention.without_authorization()
                        };
                        accounts.push(mention);
                    }

                    let pre_nonce = if let Some(track_acc) = nonce_track_account {
                        w.get_accounts_nonces(&[track_acc])
                            .await
                            .ok()
                            .and_then(|v| v.into_iter().next())
                            .map(|n| (track_acc, n))
                    } else {
                        None
                    };

                    match w
                        .send_pub_tx_paid_by(accounts, root_index, calldata, payer_id)
                        .await
                    {
                        Ok(tx_hash) => {
                            if let Some((acc, tx_nonce)) = pre_nonce {
                                submitted_tx_nonces.insert(hex::encode(tx_hash), (acc, tx_nonce));
                            }
                            requests
                                .set_status(&rid, RequestStatus::Submitted { tx_hash })
                                .await;
                        }
                        Err(e) => {
                            requests
                                .set_status(
                                    &rid,
                                    RequestStatus::Failed {
                                        reason: format!("{:?}", e),
                                    },
                                )
                                .await;
                        }
                    }
                }
                ApprovalDecision::Reject => {
                    requests.set_status(&rid, RequestStatus::Rejected).await;
                }
            }
        });

        Ok(request_id)
    }

    async fn propose_nft_transfer(
        &self,
        session_id: &SessionId,
        from_account: AccountId,
        to: String,
        nft_program_id: Option<AccountId>,
        definition_id: Option<AccountId>,
        from_privacy: Option<AccountPrivacy>,
    ) -> SdkResult<RequestId> {
        self.require_grant(session_id, &from_account, GrantKind::NftProposeTransfer)
            .await?;

        let prog_id = nft_program_id.unwrap_or_else(default_nft_program_id);
        let TransferRoute {
            to_account,
            foreign_recipient,
            is_from_private,
            is_to_private,
        } = self
            .resolve_transfer_route(from_account, &to, from_privacy)
            .await?;

        let (private_raw_bytes, client) = {
            let guard = self.wallet.lock().await;
            let wallet = guard.as_ref().ok_or(SdkError::WalletLocked)?;
            let priv_bytes = if is_from_private {
                wallet
                    .private_account_state(from_account)
                    .and_then(|acc| acc.data.actor_states.get(&prog_id))
                    .map(|s| s.as_ref().to_vec())
            } else {
                None
            };
            (priv_bytes, wallet.client().clone())
        };

        // Validate ownership and collection before creating the approval prompt.
        let sender_raw_bytes = if is_from_private {
            private_raw_bytes.unwrap_or_default()
        } else {
            <TestnetSequencerClient as wallet::WalletSequencerClient>::get_account_view(
                &client,
                lee::Actor::new(from_account, prog_id),
            )
            .await
            .map_err(|e| SdkError::Internal(anyhow::anyhow!("Sequencer error: {:?}", e)))?
            .and_then(|acc| {
                acc.data
                    .actor_states
                    .get(&prog_id)
                    .map(|s| s.as_ref().to_vec())
            })
            .unwrap_or_default()
        };

        let parsed_state = decode_nft_state(&sender_raw_bytes)?;
        let (resolved_def_id, kind) =
            validate_transferable_holding(parsed_state.as_ref(), definition_id)?;
        let holding_kind_str = match kind {
            crate::nft::NftHoldingKind::Master { print_balance } => {
                format!("Master (print_balance={})", print_balance)
            }
            crate::nft::NftHoldingKind::Copy { .. } => "Printed Copy".to_string(),
        };

        let request = PendingRequest::new(
            session_id.clone(),
            RequestKind::NftTransfer {
                from_account,
                to_account,
                nft_program_id: prog_id,
                definition_id: resolved_def_id,
                holding_kind: holding_kind_str.clone(),
                scope: NftTransferScope::SingleAsset,
            },
        );
        let request_id = request.id.clone();

        let current_gas_limit = self.get_gas_limit().await;
        let summary = ApprovalPrompt::auto_summary(&request);
        let effects = EffectSimulator::nft_transfer(
            from_account,
            to_account,
            prog_id,
            resolved_def_id,
            &holding_kind_str,
            current_gas_limit,
        );
        let verification = self.verifier.verify(&prog_id).await;
        let (ver_status, ver_badge, ver_source) = ApprovalPrompt::verification_parts(&verification);

        let mut warnings = effects.warnings;
        if matches!(kind, crate::nft::NftHoldingKind::Master { .. }) {
            warnings.push(
                "Transfers the NFT Master holding and all remaining print rights to the recipient"
                    .to_string(),
            );
        }

        let prompt = ApprovalPrompt {
            request: request.clone(),
            summary,
            dapp_identity: self
                .sessions
                .get(session_id)
                .await
                .map(|s| s.caller_identity.clone())
                .unwrap_or_else(|| "unknown".into()),
            effects: Some(format!(
                "Single-asset NFT transfer ({}, collection {}, recipient {})",
                holding_kind_str, resolved_def_id, to_account
            )),
            verification_status: Some(ver_status),
            verification_badge: Some(ver_badge),
            verification_source: ver_source,
            discloses: vec![
                format!(
                    "Transfers single NFT holding {} ({})",
                    from_account, holding_kind_str
                ),
                format!("Collection {}", resolved_def_id),
                format!("Recipient {}", to_account),
            ],
            does_not_disclose: vec![
                "Single-asset approval only — does NOT grant collection-wide transfer authority"
                    .to_string(),
            ],
            grants_account_access: true,
            warnings,
        };

        self.requests.insert(request).await;
        self.tx_queue
            .enqueue(crate::queue::QueueEntry {
                request_id: request_id.clone(),
                priority: 0,
            })
            .await;

        let handler = self.approval_handler.clone();
        let requests = self.requests.clone();
        let wallet = self.wallet.clone();
        let submitted_tx_nonces = self.submitted_tx_nonces.clone();
        let rid = request_id.clone();
        let timeout = self.config.approval_timeout;
        let is_foreign_private = is_to_private
            && matches!(
                foreign_recipient,
                Some(ParsedForeignRecipient::PrivateForeign { .. })
            );

        tokio::spawn(async move {
            let decision = handler.request_approval(prompt, timeout).await;
            match decision {
                ApprovalDecision::Approve => {
                    requests.set_status(&rid, RequestStatus::Approved).await;
                    let mut guard = wallet.lock().await;
                    let Some(w) = guard.as_mut() else {
                        requests
                            .set_status(
                                &rid,
                                RequestStatus::Failed {
                                    reason: "Wallet is locked".into(),
                                },
                            )
                            .await;
                        return;
                    };

                    ensure_private_sync_tip(w).await;
                    sync_if_within_gap(w).await;

                    let sender = if is_from_private {
                        wallet::AccountIdentity::PrivateOwned(from_account)
                    } else {
                        wallet::AccountIdentity::Public(from_account)
                    };
                    let recipient = resolve_recipient_identity(
                        w.storage().key_chain(),
                        to_account,
                        is_to_private,
                        foreign_recipient,
                    );

                    let pre_nonce = if !is_from_private {
                        w.get_accounts_nonces(&[from_account])
                            .await
                            .ok()
                            .and_then(|v| v.into_iter().next())
                    } else {
                        None
                    };

                    let deferred_private = is_from_private && is_to_private && is_foreign_private;
                    match execute_nft_transfer(
                        w,
                        sender,
                        recipient,
                        prog_id,
                        Some(resolved_def_id),
                        deferred_private,
                    )
                    .await
                    {
                        Ok((tx_hash, _secrets)) => {
                            if let Some(tx_nonce) = pre_nonce {
                                submitted_tx_nonces
                                    .insert(hex::encode(tx_hash), (from_account, tx_nonce));
                            }
                            if let Err(e) = finish_and_sync_transaction(w, tx_hash).await {
                                log::warn!(
                                    "finish_and_sync_transaction warning for NFT tx {}: {:?}",
                                    tx_hash,
                                    e
                                );
                                sync_if_within_gap(w).await;
                            }
                            requests
                                .set_status(&rid, RequestStatus::Submitted { tx_hash })
                                .await;
                        }
                        Err(e) => {
                            requests
                                .set_status(
                                    &rid,
                                    RequestStatus::Failed {
                                        reason: format!("{:?}", e),
                                    },
                                )
                                .await;
                        }
                    }
                }
                ApprovalDecision::Reject => {
                    requests.set_status(&rid, RequestStatus::Rejected).await;
                }
            }
        });

        Ok(request_id)
    }

    async fn propose_nft_initialize_holding(
        &self,
        session_id: &SessionId,
        account: AccountId,
        definition_id: AccountId,
        nft_program_id: Option<AccountId>,
        account_privacy: Option<AccountPrivacy>,
    ) -> SdkResult<RequestId> {
        self.require_grant(session_id, &account, GrantKind::NftProposeTransfer)
            .await?;

        if account == definition_id {
            return Err(SdkError::InvalidArgument(
                "NFT holding account and definition account cannot be identical".into(),
            ));
        }

        let prog_id = nft_program_id.unwrap_or_else(default_nft_program_id);
        let is_private = {
            let guard = self.wallet.lock().await;
            let wallet = guard.as_ref().ok_or(SdkError::WalletLocked)?;
            let kc = wallet.storage().key_chain();
            match account_privacy {
                Some(AccountPrivacy::Private) => true,
                Some(AccountPrivacy::Public) => false,
                None => is_private_account_local(kc, account),
            }
        };

        let request = PendingRequest::new(
            session_id.clone(),
            RequestKind::NftInitializeHolding {
                account,
                nft_program_id: prog_id,
                definition_id,
            },
        );
        let request_id = request.id.clone();

        let current_gas_limit = self.get_gas_limit().await;
        let summary = ApprovalPrompt::auto_summary(&request);
        let effects = EffectSimulator::nft_initialize_holding(
            account,
            prog_id,
            definition_id,
            current_gas_limit,
        );
        let verification = self.verifier.verify(&prog_id).await;
        let (ver_status, ver_badge, ver_source) = ApprovalPrompt::verification_parts(&verification);

        let prompt = ApprovalPrompt {
            request: request.clone(),
            summary,
            dapp_identity: self
                .sessions
                .get(session_id)
                .await
                .map(|s| s.caller_identity.clone())
                .unwrap_or_else(|| "unknown".into()),
            effects: Some(format!(
                "Initialize NFT holding on {} for collection {}",
                account, definition_id
            )),
            verification_status: Some(ver_status),
            verification_badge: Some(ver_badge),
            verification_source: ver_source,
            discloses: vec![format!(
                "Initializes single holding slot {} for collection {}",
                account, definition_id
            )],
            does_not_disclose: vec![],
            grants_account_access: true,
            warnings: effects.warnings,
        };

        self.requests.insert(request).await;
        self.tx_queue
            .enqueue(crate::queue::QueueEntry {
                request_id: request_id.clone(),
                priority: 0,
            })
            .await;

        let handler = self.approval_handler.clone();
        let requests = self.requests.clone();
        let wallet = self.wallet.clone();
        let submitted_tx_nonces = self.submitted_tx_nonces.clone();
        let rid = request_id.clone();
        let timeout = self.config.approval_timeout;

        tokio::spawn(async move {
            let decision = handler.request_approval(prompt, timeout).await;
            match decision {
                ApprovalDecision::Approve => {
                    requests.set_status(&rid, RequestStatus::Approved).await;
                    let mut guard = wallet.lock().await;
                    let Some(w) = guard.as_mut() else {
                        requests
                            .set_status(
                                &rid,
                                RequestStatus::Failed {
                                    reason: "Wallet is locked".into(),
                                },
                            )
                            .await;
                        return;
                    };

                    ensure_private_sync_tip(w).await;
                    sync_if_within_gap(w).await;

                    let holder = if is_private {
                        wallet::AccountIdentity::PrivateOwned(account)
                    } else {
                        wallet::AccountIdentity::Public(account)
                    };

                    let pre_nonce = if !is_private {
                        w.get_accounts_nonces(&[account])
                            .await
                            .ok()
                            .and_then(|v| v.into_iter().next())
                    } else {
                        None
                    };

                    match execute_nft_initialize_holding(w, holder, definition_id, prog_id).await {
                        Ok((tx_hash, _secrets)) => {
                            if let Some(tx_nonce) = pre_nonce {
                                submitted_tx_nonces
                                    .insert(hex::encode(tx_hash), (account, tx_nonce));
                            }
                            if let Err(e) = finish_and_sync_transaction(w, tx_hash).await {
                                log::warn!(
                                    "finish_and_sync_transaction warning for NFT init tx {}: {:?}",
                                    tx_hash,
                                    e
                                );
                                sync_if_within_gap(w).await;
                            }
                            requests
                                .set_status(&rid, RequestStatus::Submitted { tx_hash })
                                .await;
                        }
                        Err(e) => {
                            requests
                                .set_status(
                                    &rid,
                                    RequestStatus::Failed {
                                        reason: format!("{:?}", e),
                                    },
                                )
                                .await;
                        }
                    }
                }
                ApprovalDecision::Reject => {
                    requests.set_status(&rid, RequestStatus::Rejected).await;
                }
            }
        });

        Ok(request_id)
    }

    async fn dapp_list_nfts(
        &self,
        session_id: &SessionId,
        account_id: AccountId,
        include_empty: bool,
    ) -> SdkResult<Vec<NftItemView>> {
        self.require_grant(session_id, &account_id, GrantKind::NftRead)
            .await?;
        super::owner::list_all_nfts_shared(
            &self.wallet,
            &self.store,
            Some(account_id),
            include_empty,
        )
        .await
    }

    async fn dapp_list_nft_collections(
        &self,
        session_id: &SessionId,
        account_id: AccountId,
    ) -> SdkResult<Vec<NftCollectionView>> {
        self.require_grant(session_id, &account_id, GrantKind::NftRead)
            .await?;
        let items =
            super::owner::list_all_nfts_shared(&self.wallet, &self.store, Some(account_id), false)
                .await?;
        Ok(group_nfts_by_collection(items))
    }

    async fn dapp_request_membership_proof(
        &self,
        session_id: &SessionId,
        req: MembershipProofRequest,
    ) -> SdkResult<RequestId> {
        let session = self.require_proof_grant(session_id).await?;
        let _ = crate::nft::proof::parse_context_id(&req.context)?;
        let validity_blocks = req.validity_blocks.unwrap_or(DEFAULT_PROOF_VALIDITY_BLOCKS);
        if validity_blocks == 0 || validity_blocks > crate::nft::MAX_PROOF_VALIDITY_BLOCKS {
            return Err(SdkError::InvalidArgument(format!(
                "validity_blocks must be between 1 and {} blocks",
                crate::nft::MAX_PROOF_VALIDITY_BLOCKS
            )));
        }

        let nft_prog_id = req.nft_program_id.unwrap_or_else(default_nft_program_id);
        let verify_target = match req.gate_program_id {
            Some(gate_prog) => gate_prog,
            None => super::owner::resolve_gate_program_id(None).unwrap_or(nft_prog_id),
        };
        let verification = self.verifier.verify(&verify_target).await;
        let (ver_status, ver_badge, ver_source) = ApprovalPrompt::verification_parts(&verification);

        let request = PendingRequest::new(
            session_id.clone(),
            RequestKind::NftMembershipProof {
                collection_id: req.collection_id,
                context: req.context.clone(),
                nft_program_id: nft_prog_id,
                validity_blocks,
                gate_account_id: req.gate_account_id,
                gate_program_id: req.gate_program_id,
            },
        );
        let request_id = request.id.clone();
        let summary = ApprovalPrompt::auto_summary(&request);

        let prompt = ApprovalPrompt {
            request: request.clone(),
            summary,
            dapp_identity: session.caller_identity.clone(),
            effects: Some(format!(
                "Prove collection {} membership for context '{}' (valid {} blocks)",
                req.collection_id, req.context, validity_blocks
            )),
            verification_status: Some(ver_status),
            verification_badge: Some(ver_badge),
            verification_source: ver_source,
            discloses: vec![
                format!(
                    "Confirms you hold at least one NFT in collection {}",
                    req.collection_id
                ),
                format!(
                    "Scoped to context '{}' for {} blocks",
                    req.context, validity_blocks
                ),
                "Advances monotonic proof epoch (supersedes older proofs for that holding)"
                    .to_string(),
            ],
            does_not_disclose: vec![
                "Does NOT reveal wallet account addresses or public keys".to_string(),
                "Does NOT reveal account balances or NFT inventory".to_string(),
                "Does NOT reveal which specific token or holding proves membership".to_string(),
                "Approving does NOT grant account access or transaction rights".to_string(),
            ],
            grants_account_access: false,
            warnings: vec![],
        };

        self.requests.insert(request).await;
        self.tx_queue
            .enqueue(crate::queue::QueueEntry {
                request_id: request_id.clone(),
                priority: 0,
            })
            .await;

        let handler = self.approval_handler.clone();
        let requests = self.requests.clone();
        let wallet = self.wallet.clone();
        let client = self.client.clone();
        let store = self.store.clone();
        let identity_secret = self.identity_secret.clone();
        let rid = request_id.clone();
        let timeout = self.config.approval_timeout;

        tokio::spawn(async move {
            let decision = handler.request_approval(prompt, timeout).await;
            match decision {
                ApprovalDecision::Approve => {
                    requests.set_status(&rid, RequestStatus::Approved).await;
                    match super::owner::generate_collection_membership_proof_shared(
                        &wallet,
                        &client,
                        &store,
                        &identity_secret,
                        req,
                    )
                    .await
                    {
                        Ok(bundle) => match serde_json::to_string(&bundle) {
                            Ok(proof_json) => {
                                requests
                                    .set_status(&rid, RequestStatus::ProofReady { proof_json })
                                    .await;
                            }
                            Err(e) => {
                                requests
                                    .set_status(
                                        &rid,
                                        RequestStatus::Failed {
                                            reason: format!("Proof serialization error: {}", e),
                                        },
                                    )
                                    .await;
                            }
                        },
                        Err(e) => {
                            requests
                                .set_status(
                                    &rid,
                                    RequestStatus::Failed {
                                        reason: e.to_string(),
                                    },
                                )
                                .await;
                        }
                    }
                }
                ApprovalDecision::Reject => {
                    requests.set_status(&rid, RequestStatus::Rejected).await;
                }
            }
        });

        Ok(request_id)
    }

    async fn dapp_get_nft_gate_state(
        &self,
        gate_account_id: AccountId,
        gate_program_id: Option<AccountId>,
    ) -> SdkResult<NftGateStateView> {
        let gate_prog = super::owner::resolve_gate_program_id(gate_program_id)?;
        let gate_state =
            crate::nft::proof::fetch_onchain_gate_state(&self.client, gate_account_id, gate_prog)
                .await?;
        Ok(crate::nft::proof::gate_state_to_view(
            gate_prog,
            gate_account_id,
            &gate_state,
        ))
    }

    async fn dapp_submit_nft_gate_proof(
        &self,
        session_id: &SessionId,
        req: SubmitNftGateProofRequest,
    ) -> SdkResult<RequestId> {
        let session = self.require_proof_grant(session_id).await?;
        let (expected_context_id, _) = crate::nft::proof::parse_context_id(&req.expected_context)?;
        let submission_id_bytes = crate::nft::proof::parse_submission_id_bytes(&req.submission_id)?;
        let (proof, _) =
            crate::nft::proof::parse_proof_payload(&req.proof_payload).map_err(|err| {
                SdkError::ProofError {
                    code: err.code().into(),
                    message: crate::nft::proof::describe_verify_error(err).into(),
                }
            })?;

        let gate_program_id = super::owner::resolve_gate_program_id(req.gate_program_id)?;
        let gate_state = crate::nft::proof::fetch_onchain_gate_state(
            &self.client,
            req.gate_account_id,
            gate_program_id,
        )
        .await?;
        let current_block_hint =
            self.client
                .get_last_block_id()
                .await
                .map_err(|e| SdkError::ProofError {
                    code: nft_membership_verifier::VerifyError::AnchorUnavailable
                        .code()
                        .into(),
                    message: format!("Failed querying current block from sequencer: {:?}", e),
                })?;

        let verify_req = nft_membership_verifier::VerificationRequest {
            expected_nft_program_id: gate_state.nft_program_id,
            expected_collection_id: gate_state.collection_id,
            expected_context_id,
        };
        let verify_snap = nft_membership_verifier::VerificationSnapshot {
            anchor_block_id: gate_state.anchor_block_id,
            current_block: current_block_hint,
            ring_keys: &gate_state.member_keys,
            expected_set_root: gate_state.set_root,
            used_context_nullifiers: &gate_state.used_context_nullifiers,
            revoked_epoch_tags: &gate_state.revoked_epoch_tags,
        };
        let verified =
            nft_membership_verifier::verify_membership_proof(&proof, &verify_req, &verify_snap)
                .map_err(|err| SdkError::ProofError {
                    code: err.code().into(),
                    message: crate::nft::proof::describe_verify_error(err).into(),
                })?;

        let calldata = crate::nft::proof::encode_verify_and_gate_calldata(
            expected_context_id,
            current_block_hint,
            submission_id_bytes,
            proof,
        )?;
        let collection_id = AccountId::new(gate_state.collection_id);
        let verification = self.verifier.verify(&gate_program_id).await;
        let (ver_status, ver_badge, ver_source) = ApprovalPrompt::verification_parts(&verification);

        let request = PendingRequest::new(
            session_id.clone(),
            RequestKind::NftGateAction {
                gate_program_id,
                gate_account_id: req.gate_account_id,
                collection_id,
                context: req.expected_context.clone(),
                submission_id_hex: hex::encode(submission_id_bytes),
                context_nullifier_hex: hex::encode(verified.context_nullifier),
            },
        );
        let request_id = request.id.clone();
        let summary = ApprovalPrompt::auto_summary(&request);

        let prompt = ApprovalPrompt {
            request: request.clone(),
            summary,
            dapp_identity: session.caller_identity.clone(),
            effects: Some(format!(
                "Verify ZK proof on gate {} for collection {} (context '{}', block {})",
                req.gate_account_id, collection_id, req.expected_context, current_block_hint
            )),
            verification_status: Some(ver_status),
            verification_badge: Some(ver_badge),
            verification_source: ver_source,
            discloses: vec![
                format!(
                    "Submits zero-knowledge membership proof for collection {} to gate program {}",
                    collection_id, gate_program_id
                ),
                format!(
                    "Emits anonymous GateVerified event with attribution ID {} and context nullifier",
                    hex::encode(submission_id_bytes)
                ),
                "Uses an internal wallet public account solely to pay LEZ network gas without disclosing it to the dApp"
                    .to_string(),
            ],
            does_not_disclose: vec![
                "Does NOT reveal wallet addresses or public keys to the requesting dApp"
                    .to_string(),
                "Does NOT reveal account balances or NFT inventory".to_string(),
                "Does NOT reveal which specific token or holding proves membership".to_string(),
                "Approving does NOT grant account access to this dApp".to_string(),
            ],
            grants_account_access: false,
            warnings: vec![],
        };

        self.requests.insert(request).await;
        self.tx_queue
            .enqueue(crate::queue::QueueEntry {
                request_id: request_id.clone(),
                priority: 0,
            })
            .await;

        let handler = self.approval_handler.clone();
        let requests = self.requests.clone();
        let wallet = self.wallet.clone();
        let submitted_tx_nonces = self.submitted_tx_nonces.clone();
        let gate_account_id = req.gate_account_id;
        let rid = request_id.clone();
        let timeout = self.config.approval_timeout;

        tokio::spawn(async move {
            let decision = handler.request_approval(prompt, timeout).await;
            match decision {
                ApprovalDecision::Approve => {
                    requests.set_status(&rid, RequestStatus::Approved).await;
                    let mut guard = wallet.lock().await;
                    let Some(w) = guard.as_mut() else {
                        requests
                            .set_status(
                                &rid,
                                RequestStatus::Failed {
                                    reason: "Wallet is locked".into(),
                                },
                            )
                            .await;
                        return;
                    };

                    let pub_ids: Vec<AccountId> = w
                        .storage()
                        .key_chain()
                        .public_account_ids()
                        .map(|(id, _)| id)
                        .collect();
                    if pub_ids.is_empty() {
                        requests
                            .set_status(
                                &rid,
                                RequestStatus::Failed {
                                    reason: "No public account available in wallet to pay LEZ network fee for on-chain gate verification. Create and fund a public account or use off-chain verification.".into(),
                                },
                            )
                            .await;
                        return;
                    }

                    let mut payer_id = pub_ids[0];
                    let mut best_balance: u128 = 0;
                    for candidate in &pub_ids {
                        let bal = w.get_account_balance(*candidate).await.unwrap_or(0);
                        if bal > best_balance {
                            best_balance = bal;
                            payer_id = *candidate;
                        }
                    }

                    let pre_nonce = w
                        .get_accounts_nonces(&[payer_id])
                        .await
                        .ok()
                        .and_then(|v| v.into_iter().next());

                    let mentions = vec![
                        wallet::AccountIdentity::PublicNoSign(gate_account_id)
                            .select_program_actor_state(gate_program_id),
                    ];
                    match w
                        .send_pub_tx_paid_by(mentions, 0, calldata, Some(payer_id))
                        .await
                    {
                        Ok(tx_hash) => {
                            if let Some(tx_nonce) = pre_nonce {
                                submitted_tx_nonces
                                    .insert(hex::encode(tx_hash), (payer_id, tx_nonce));
                            }
                            if let Err(e) = finish_and_sync_transaction(w, tx_hash).await {
                                log::warn!(
                                    "finish_and_sync_transaction warning for gate tx {}: {:?}",
                                    tx_hash,
                                    e
                                );
                                sync_if_within_gap(w).await;
                            }
                            requests
                                .set_status(&rid, RequestStatus::Submitted { tx_hash })
                                .await;
                        }
                        Err(e) => {
                            requests
                                .set_status(
                                    &rid,
                                    RequestStatus::Failed {
                                        reason: format!("{:?}", e),
                                    },
                                )
                                .await;
                        }
                    }
                }
                ApprovalDecision::Reject => {
                    requests.set_status(&rid, RequestStatus::Rejected).await;
                }
            }
        });

        Ok(request_id)
    }

    async fn list_token_holdings(
        &self,
        session_id: &SessionId,
    ) -> SdkResult<Vec<TokenHoldingView>> {
        let session = self.validate_session(session_id).await?;
        let granted: std::collections::HashSet<AccountId> =
            session.granted_accounts().into_iter().collect();
        if granted.is_empty() {
            return Err(SdkError::InsufficientGrant);
        }
        let all = self.list_all_token_holdings().await?;
        Ok(all
            .into_iter()
            .filter(|h| granted.contains(&h.holding_id))
            .collect())
    }

    async fn get_request_status(&self, request_id: &RequestId) -> SdkResult<RequestStatus> {
        self.requests
            .get_status(request_id)
            .await
            .ok_or_else(|| SdkError::RequestNotFound(request_id.clone()))
    }

    async fn cancel_request(&self, request_id: &RequestId) -> SdkResult<()> {
        let status = self.get_request_status(request_id).await?;
        if status == RequestStatus::PendingApproval {
            self.requests
                .set_status(request_id, RequestStatus::Cancelled)
                .await;
            Ok(())
        } else {
            Err(SdkError::RequestAlreadyFinalized)
        }
    }

    async fn resolve_name(
        &self,
        session_id: &SessionId,
        name: &str,
    ) -> SdkResult<crate::resolve::ResolvedDestination> {
        let _session = self.validate_session(session_id).await?;
        match self.resolver.resolve(name).await {
            Ok(Some(dest)) => Ok(dest),
            Ok(None) => Err(SdkError::InvalidArgument(format!(
                "'{}' is not a .lez name",
                name
            ))),
            Err(e) => Err(SdkError::NameResolutionError(e.to_string())),
        }
    }

    async fn resolve_name_fresh(
        &self,
        session_id: &SessionId,
        name: &str,
    ) -> SdkResult<crate::resolve::ResolvedDestination> {
        let _session = self.validate_session(session_id).await?;
        match self.resolver.resolve_fresh(name).await {
            Ok(Some(dest)) => Ok(dest),
            Ok(None) => Err(SdkError::InvalidArgument(format!(
                "'{}' is not a .lez name",
                name
            ))),
            Err(e) => Err(SdkError::NameResolutionError(e.to_string())),
        }
    }

    async fn request_identity_access(
        &self,
        session_id: &SessionId,
        kind: GrantKind,
    ) -> SdkResult<()> {
        let _ = self.validate_session(session_id).await?;
        if kind != GrantKind::IdentityRead && kind != GrantKind::IdentityPropose {
            return Err(SdkError::InvalidArgument(
                "Must specify IdentityRead or IdentityPropose".into(),
            ));
        }
        self.sessions
            .update(session_id, |s| {
                s.add_identity_grant(kind);
            })
            .await
            .ok_or_else(|| SdkError::SessionNotFound(session_id.clone()))?;
        Ok(())
    }

    async fn get_identity_commitment(
        &self,
        session_id: &SessionId,
    ) -> SdkResult<crate::identity::IdentityCommitment> {
        self.require_identity_grant(session_id, GrantKind::IdentityRead)
            .await?;
        let guard = self.identity_secret.lock().await;
        let secret = guard.as_ref().ok_or(SdkError::WalletLocked)?;
        Ok(crate::identity::derive_identity_commitment(secret))
    }

    async fn derive_scoped_nullifier(
        &self,
        session_id: &SessionId,
        scope_id: &str,
    ) -> SdkResult<crate::identity::ScopedNullifier> {
        self.require_identity_grant(session_id, GrantKind::IdentityRead)
            .await?;
        let guard = self.identity_secret.lock().await;
        let secret = guard.as_ref().ok_or(SdkError::WalletLocked)?;
        Ok(crate::identity::derive_scoped_nullifier(secret, scope_id))
    }

    async fn sign_identity_attestation(
        &self,
        session_id: &SessionId,
        scope_id: &str,
        message: &[u8],
    ) -> SdkResult<crate::identity::AttestationPayload> {
        self.require_identity_grant(session_id, GrantKind::IdentityPropose)
            .await?;
        let guard = self.identity_secret.lock().await;
        let secret = guard.as_ref().ok_or(SdkError::WalletLocked)?;
        crate::identity::sign_identity_attestation(secret, scope_id, message)
    }

    async fn prepare_identity_registration(
        &self,
        session_id: &SessionId,
        scope_id: &str,
        node_pubkeys: &[[u8; 32]],
        threshold_k: u8,
    ) -> SdkResult<crate::identity::RegistrationPayload> {
        self.require_identity_grant(session_id, GrantKind::IdentityPropose)
            .await?;
        let guard = self.identity_secret.lock().await;
        let secret = guard.as_ref().ok_or(SdkError::WalletLocked)?;
        crate::identity::prepare_identity_registration(secret, scope_id, node_pubkeys, threshold_k)
    }
}
