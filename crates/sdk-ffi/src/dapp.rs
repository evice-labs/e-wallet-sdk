use crate::*;

/// Connect an untrusted caller module and open a session.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn e_wallet_connect(
    engine: *mut FfiSdkEngine,
    caller_identity: *const c_char,
    api_version: u32,
) -> *mut c_char {
    catch_ffi(error_json("FFI panic"), || {
        if engine.is_null() {
            return error_json("Null engine handle");
        }
        let caller_str = match unsafe { parse_c_str(caller_identity) } {
            Ok(s) => s,
            Err(e) => return error_json(e),
        };
        let ffi = unsafe { &*engine };
        match ffi
            .runtime
            .block_on(ffi.engine.connect(caller_str.to_string(), api_version))
        {
            Ok(session_id) => {
                let json = serde_json::json!({
                    "ok": true,
                    "session_id": session_id.0
                });
                to_c_string(&json.to_string())
            }
            Err(e) => error_json(&format!("{:?}", e)),
        }
    })
}

/// Disconnect and terminate a dApp session.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn e_wallet_disconnect(
    engine: *mut FfiSdkEngine,
    session_id: *const c_char,
) -> *mut c_char {
    catch_ffi(error_json("FFI panic"), || {
        if engine.is_null() {
            return error_json("Null engine handle");
        }
        let sess_str = match unsafe { parse_c_str(session_id) } {
            Ok(s) => s,
            Err(e) => return error_json(e),
        };
        let sid = SessionId(sess_str.to_string());
        let ffi = unsafe { &*engine };
        match ffi.runtime.block_on(ffi.engine.disconnect(&sid)) {
            Ok(_) => success_json(),
            Err(e) => error_json(&format!("{:?}", e)),
        }
    })
}

/// Request accounts to share with a session.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn e_wallet_request_accounts(
    engine: *mut FfiSdkEngine,
    session_id: *const c_char,
) -> *mut c_char {
    catch_ffi(error_json("FFI panic"), || {
        if engine.is_null() {
            return error_json("Null engine handle");
        }
        let sess_str = match unsafe { parse_c_str(session_id) } {
            Ok(s) => s,
            Err(e) => return error_json(e),
        };
        let sid = SessionId(sess_str.to_string());
        let ffi = unsafe { &*engine };
        match ffi.runtime.block_on(ffi.engine.request_accounts(&sid)) {
            Ok(views) => {
                let dtos: Vec<AccountViewDto> = views.iter().map(AccountViewDto::from).collect();
                let json = serde_json::json!({
                    "ok": true,
                    "accounts": dtos
                });
                to_c_string(&json.to_string())
            }
            Err(e) => error_json(&format!("{:?}", e)),
        }
    })
}

/// List accounts permitted for a session.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn e_wallet_list_accounts(
    engine: *mut FfiSdkEngine,
    session_id: *const c_char,
) -> *mut c_char {
    catch_ffi(error_json("FFI panic"), || {
        if engine.is_null() {
            return error_json("Null engine handle");
        }
        let sess_str = match unsafe { parse_c_str(session_id) } {
            Ok(s) => s,
            Err(e) => return error_json(e),
        };
        let sid = SessionId(sess_str.to_string());
        let ffi = unsafe { &*engine };
        match ffi.runtime.block_on(ffi.engine.list_accounts(&sid)) {
            Ok(views) => {
                let dtos: Vec<AccountViewDto> = views.iter().map(AccountViewDto::from).collect();
                let json = serde_json::json!({
                    "ok": true,
                    "accounts": dtos
                });
                to_c_string(&json.to_string())
            }
            Err(e) => error_json(&format!("{:?}", e)),
        }
    })
}

/// Grant an account-scoped permission (`"read"`, `"propose"`, `"nft_read"`, or `"nft_propose_transfer"`) to a session.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn e_wallet_grant_account(
    engine: *mut FfiSdkEngine,
    session_id: *const c_char,
    account_id: *const c_char,
    grant_kind: *const c_char,
) -> *mut c_char {
    catch_ffi(error_json("FFI panic"), || {
        if engine.is_null() {
            return error_json("Null engine handle");
        }
        let sess_str = match unsafe { parse_c_str(session_id) } {
            Ok(s) => s,
            Err(e) => return error_json(e),
        };
        let acc_str = match unsafe { parse_c_str(account_id) } {
            Ok(s) => s,
            Err(e) => return error_json(e),
        };
        let kind_str = match unsafe { parse_c_str(grant_kind) } {
            Ok(s) => s,
            Err(e) => return error_json(e),
        };

        let sid = SessionId(sess_str.to_string());
        let acc = match parse_account_id_str(acc_str) {
            Ok(a) => a,
            Err(e) => return error_json(&format!("Invalid account ID: {}", e)),
        };
        let kind = match GrantKind::parse_str(kind_str) {
            Some(k) if !k.is_session_scoped() => k,
            Some(k) => {
                return error_json(&format!(
                    "Grant '{}' is session-scoped; use e_wallet_grant_session_capability",
                    k.as_str()
                ));
            }
            None => {
                return error_json(
                    "Invalid grant kind (must be 'read', 'propose', 'nft_read', or 'nft_propose_transfer')",
                );
            }
        };

        let ffi = unsafe { &*engine };
        match ffi
            .runtime
            .block_on(ffi.engine.grant_account(&sid, acc, kind))
        {
            Ok(_) => success_json(),
            Err(e) => error_json(&format!("{:?}", e)),
        }
    })
}

/// Grant any capability (`"nft_membership_proof"`, `"nft_read"`, `"nft_propose_transfer"`, `"read"`, `"propose"`, `"identity_read"`, `"identity_propose"`) to a session.
///
/// Session-scoped capabilities such as `"nft_membership_proof"` do not require or expose an `account_id_opt`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn e_wallet_grant_session_capability(
    engine: *mut FfiSdkEngine,
    session_id: *const c_char,
    account_id_opt: *const c_char,
    grant_kind: *const c_char,
) -> *mut c_char {
    catch_ffi(error_json("FFI panic"), || {
        if engine.is_null() {
            return error_json("Null engine handle");
        }
        let sess_str = match unsafe { parse_c_str(session_id) } {
            Ok(s) => s,
            Err(e) => return error_json(e),
        };
        let acc_opt = match unsafe { parse_c_str_optional(account_id_opt) } {
            Ok(Some(s)) => match parse_account_id_str(s) {
                Ok(a) => Some(a),
                Err(e) => return error_json(&format!("Invalid account ID: {}", e)),
            },
            Ok(None) => None,
            Err(e) => return error_json(e),
        };
        let kind_str = match unsafe { parse_c_str(grant_kind) } {
            Ok(s) => s,
            Err(e) => return error_json(e),
        };
        let Some(kind) = GrantKind::parse_str(kind_str) else {
            return error_json(
                "Invalid grant_kind (expected read, propose, nft_read, nft_propose_transfer, nft_membership_proof, identity_read, or identity_propose)",
            );
        };

        let sid = SessionId(sess_str.to_string());
        let ffi = unsafe { &*engine };
        match ffi
            .runtime
            .block_on(ffi.engine.grant_session_capability(&sid, acc_opt, kind))
        {
            Ok(_) => {
                let json = serde_json::json!({
                    "ok": true,
                    "session_id": sid.0,
                    "grant_kind": kind.as_str(),
                    "account_id": acc_opt.map(|a| a.to_string()),
                });
                to_c_string(&json.to_string())
            }
            Err(e) => error_json(&format!("{:?}", e)),
        }
    })
}

/// Revoke an individual capability grant from a session without tearing down unrelated capabilities.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn e_wallet_revoke_session_grant(
    engine: *mut FfiSdkEngine,
    session_id: *const c_char,
    account_id_opt: *const c_char,
    grant_kind: *const c_char,
) -> *mut c_char {
    catch_ffi(error_json("FFI panic"), || {
        if engine.is_null() {
            return error_json("Null engine handle");
        }
        let sess_str = match unsafe { parse_c_str(session_id) } {
            Ok(s) => s,
            Err(e) => return error_json(e),
        };
        let acc_opt = match unsafe { parse_c_str_optional(account_id_opt) } {
            Ok(Some(s)) => match parse_account_id_str(s) {
                Ok(a) => Some(a),
                Err(e) => return error_json(&format!("Invalid account ID: {}", e)),
            },
            Ok(None) => None,
            Err(e) => return error_json(e),
        };
        let kind_str = match unsafe { parse_c_str(grant_kind) } {
            Ok(s) => s,
            Err(e) => return error_json(e),
        };
        let Some(kind) = GrantKind::parse_str(kind_str) else {
            return error_json(
                "Invalid grant_kind (expected read, propose, nft_read, nft_propose_transfer, nft_membership_proof, identity_read, or identity_propose)",
            );
        };

        let sid = SessionId(sess_str.to_string());
        let ffi = unsafe { &*engine };
        match ffi
            .runtime
            .block_on(ffi.engine.revoke_session_grant(&sid, acc_opt, kind))
        {
            Ok(revoked) => {
                let json = serde_json::json!({
                    "ok": true,
                    "revoked": revoked,
                    "grant_kind": kind.as_str(),
                });
                to_c_string(&json.to_string())
            }
            Err(e) => error_json(&format!("{:?}", e)),
        }
    })
}

/// Get native balance for a specific granted account.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn e_wallet_get_balance(
    engine: *mut FfiSdkEngine,
    session_id: *const c_char,
    account_id: *const c_char,
) -> *mut c_char {
    catch_ffi(error_json("FFI panic"), || {
        if engine.is_null() {
            return error_json("Null engine handle");
        }
        let sess_str = match unsafe { parse_c_str(session_id) } {
            Ok(s) => s,
            Err(e) => return error_json(e),
        };
        let acc_str = match unsafe { parse_c_str(account_id) } {
            Ok(s) => s,
            Err(e) => return error_json(e),
        };
        let sid = SessionId(sess_str.to_string());
        let acc = match AccountId::from_str(acc_str) {
            Ok(a) => a,
            Err(e) => return error_json(&format!("Invalid account ID: {:?}", e)),
        };

        let ffi = unsafe { &*engine };
        match ffi.runtime.block_on(ffi.engine.get_balance(&sid, &acc)) {
            Ok(balance) => {
                let json = serde_json::json!({
                    "ok": true,
                    "balance": balance.to_string()
                });
                to_c_string(&json.to_string())
            }
            Err(e) => error_json(&format!("{:?}", e)),
        }
    })
}

/// Propose a native token transfer (accepts .lez names as `to`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn e_wallet_propose_native_transfer(
    engine: *mut FfiSdkEngine,
    session_id: *const c_char,
    from_account: *const c_char,
    to_account_or_name: *const c_char,
    amount_str: *const c_char,
) -> *mut c_char {
    catch_ffi(error_json("FFI panic"), || {
        if engine.is_null() {
            return error_json("Null engine handle");
        }
        let sess_str = match unsafe { parse_c_str(session_id) } {
            Ok(s) => s,
            Err(e) => return error_json(e),
        };
        let from_str = match unsafe { parse_c_str(from_account) } {
            Ok(s) => s,
            Err(e) => return error_json(e),
        };
        let to_str = match unsafe { parse_c_str(to_account_or_name) } {
            Ok(s) => s,
            Err(e) => return error_json(e),
        };
        let amt_str = match unsafe { parse_c_str(amount_str) } {
            Ok(s) => s,
            Err(e) => return error_json(e),
        };

        let sid = SessionId(sess_str.to_string());
        let from = match parse_account_id_str(from_str) {
            Ok(a) => a,
            Err(e) => return error_json(&format!("Invalid from account ID: {}", e)),
        };
        let amount = match amt_str.parse::<u128>() {
            Ok(a) => a,
            Err(e) => return error_json(&format!("Invalid amount integer: {:?}", e)),
        };

        let from_lower = from_str.trim().to_lowercase();
        let from_privacy = if from_lower.starts_with("public/") {
            Some(sdk_engine::api::AccountPrivacy::Public)
        } else if from_lower.starts_with("private/") {
            Some(sdk_engine::api::AccountPrivacy::Private)
        } else {
            None
        };

        let ffi = unsafe { &*engine };
        match ffi.runtime.block_on(ffi.engine.propose_native_transfer(
            &sid,
            from,
            to_str.to_string(),
            amount,
            from_privacy,
        )) {
            Ok(req_id) => {
                let json = serde_json::json!({
                    "ok": true,
                    "request_id": req_id.0,
                    "status": "pending_approval"
                });
                to_c_string(&json.to_string())
            }
            Err(e) => error_json(&format!("{:?}", e)),
        }
    })
}

/// Propose a fungible token program transfer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn e_wallet_propose_token_transfer(
    engine: *mut FfiSdkEngine,
    session_id: *const c_char,
    from_holding: *const c_char,
    to_holding: *const c_char,
    definition_id: *const c_char,
    amount_str: *const c_char,
) -> *mut c_char {
    catch_ffi(error_json("FFI panic"), || {
        if engine.is_null() {
            return error_json("Null engine handle");
        }
        let sess_str = match unsafe { parse_c_str(session_id) } {
            Ok(s) => s,
            Err(e) => return error_json(e),
        };
        let from_str = match unsafe { parse_c_str(from_holding) } {
            Ok(s) => s,
            Err(e) => return error_json(e),
        };
        let to_str = match unsafe { parse_c_str(to_holding) } {
            Ok(s) => s,
            Err(e) => return error_json(e),
        };
        let def_str = match unsafe { parse_c_str(definition_id) } {
            Ok(s) => s,
            Err(e) => return error_json(e),
        };
        let amt_str = match unsafe { parse_c_str(amount_str) } {
            Ok(s) => s,
            Err(e) => return error_json(e),
        };

        let sid = SessionId(sess_str.to_string());
        let from = match AccountId::from_str(from_str) {
            Ok(a) => a,
            Err(e) => return error_json(&format!("Invalid from_holding: {:?}", e)),
        };
        let to = match AccountId::from_str(to_str) {
            Ok(a) => a,
            Err(e) => return error_json(&format!("Invalid to_holding: {:?}", e)),
        };
        let def = match AccountId::from_str(def_str) {
            Ok(a) => a,
            Err(e) => return error_json(&format!("Invalid definition_id: {:?}", e)),
        };
        let amount = match amt_str.parse::<u128>() {
            Ok(a) => a,
            Err(e) => return error_json(&format!("Invalid amount: {:?}", e)),
        };

        let ffi = unsafe { &*engine };
        match ffi.runtime.block_on(
            ffi.engine
                .propose_token_transfer(&sid, from, to, def, amount),
        ) {
            Ok(req_id) => {
                let json = serde_json::json!({
                    "ok": true,
                    "request_id": req_id.0,
                    "status": "pending_approval"
                });
                to_c_string(&json.to_string())
            }
            Err(e) => error_json(&format!("{:?}", e)),
        }
    })
}

/// Propose a generic smart contract transaction.
/// `mentions_json`: JSON array of AccountId strings.
/// `calldata_hex`: Hex string of instruction calldata.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn e_wallet_propose_transaction(
    engine: *mut FfiSdkEngine,
    session_id: *const c_char,
    mentions_json: *const c_char,
    calldata_hex: *const c_char,
    description: *const c_char,
) -> *mut c_char {
    catch_ffi(error_json("FFI panic"), || {
        if engine.is_null() {
            return error_json("Null engine handle");
        }
        let sess_str = match unsafe { parse_c_str(session_id) } {
            Ok(s) => s,
            Err(e) => return error_json(e),
        };
        let mentions_str = match unsafe { parse_c_str(mentions_json) } {
            Ok(s) => s,
            Err(e) => return error_json(e),
        };
        let calldata_str = match unsafe { parse_c_str(calldata_hex) } {
            Ok(s) => s,
            Err(e) => return error_json(e),
        };
        let desc_opt = unsafe { parse_c_str_optional(description) }
            .ok()
            .flatten()
            .map(|s| s.to_string());

        let raw_mentions: Vec<String> = match serde_json::from_str(mentions_str) {
            Ok(m) => m,
            Err(e) => return error_json(&format!("Invalid mentions JSON array: {:?}", e)),
        };

        let mut mentions = Vec::new();
        for m in raw_mentions {
            match AccountId::from_str(&m) {
                Ok(a) => mentions.push(a),
                Err(e) => {
                    return error_json(&format!("Invalid mention account ID '{}': {:?}", m, e));
                }
            }
        }

        let calldata = match hex::decode(calldata_str) {
            Ok(b) => b,
            Err(e) => return error_json(&format!("Invalid calldata hex: {:?}", e)),
        };

        let sid = SessionId(sess_str.to_string());
        let ffi = unsafe { &*engine };
        match ffi.runtime.block_on(
            ffi.engine
                .propose_transaction(&sid, mentions, calldata, desc_opt),
        ) {
            Ok(req_id) => {
                let json = serde_json::json!({
                    "ok": true,
                    "request_id": req_id.0,
                    "status": "pending_approval"
                });
                to_c_string(&json.to_string())
            }
            Err(e) => error_json(&format!("{:?}", e)),
        }
    })
}

/// Propose an explicit smart contract call with program_id and payer_id.
/// `mentions_json`: JSON array of AccountId strings.
/// `calldata_hex`: Hex string of instruction calldata.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn e_wallet_propose_contract_call(
    engine: *mut FfiSdkEngine,
    session_id: *const c_char,
    program_id: *const c_char,
    payer_id: *const c_char,
    mentions_json: *const c_char,
    calldata_hex: *const c_char,
    description: *const c_char,
) -> *mut c_char {
    catch_ffi(error_json("FFI panic"), || {
        if engine.is_null() {
            return error_json("Null engine handle");
        }
        let sess_str = match unsafe { parse_c_str(session_id) } {
            Ok(s) => s,
            Err(e) => return error_json(e),
        };
        let prog_str = match unsafe { parse_c_str(program_id) } {
            Ok(s) => s,
            Err(e) => return error_json(e),
        };
        let payer_str = match unsafe { parse_c_str(payer_id) } {
            Ok(s) => s,
            Err(e) => return error_json(e),
        };
        let mentions_str = match unsafe { parse_c_str(mentions_json) } {
            Ok(s) => s,
            Err(e) => return error_json(e),
        };
        let calldata_str = match unsafe { parse_c_str(calldata_hex) } {
            Ok(s) => s,
            Err(e) => return error_json(e),
        };
        let desc_opt = match unsafe { parse_c_str(description) } {
            Ok(s) if !s.is_empty() => Some(s.to_string()),
            _ => None,
        };

        let sid = SessionId(sess_str.to_string());
        let program = match parse_account_id_str(prog_str) {
            Ok(a) => a,
            Err(e) => return error_json(&format!("Invalid program_id: {}", e)),
        };
        let payer = match parse_account_id_str(payer_str) {
            Ok(a) => a,
            Err(e) => return error_json(&format!("Invalid payer_id: {}", e)),
        };

        let raw_mentions: Vec<String> = match serde_json::from_str(mentions_str) {
            Ok(v) => v,
            Err(e) => return error_json(&format!("Invalid mentions_json array: {:?}", e)),
        };
        let mut mentions = Vec::with_capacity(raw_mentions.len());
        for m in raw_mentions {
            match parse_account_id_str(&m) {
                Ok(a) => mentions.push(a),
                Err(e) => return error_json(&format!("Invalid mention account: {}", e)),
            }
        }

        let clean_calldata = calldata_str
            .trim()
            .trim_start_matches("0x")
            .trim_start_matches("0X");
        let calldata = match hex::decode(clean_calldata) {
            Ok(b) => b,
            Err(e) => return error_json(&format!("Invalid calldata hex: {:?}", e)),
        };

        let ffi = unsafe { &*engine };
        match ffi.runtime.block_on(
            ffi.engine
                .propose_contract_call(&sid, program, payer, mentions, calldata, desc_opt),
        ) {
            Ok(req_id) => {
                let json = serde_json::json!({
                    "ok": true,
                    "request_id": req_id.0,
                    "status": "pending_approval"
                });
                to_c_string(&json.to_string())
            }
            Err(e) => error_json(&format!("{:?}", e)),
        }
    })
}

/// JSON schema for a single per-actor mention in `e_wallet_propose_pub_tx`.
#[derive(serde::Deserialize)]
struct RawPubTxMention {
    /// `"public"`, `"public_no_sign"`, or `"public_pda"`.
    kind: String,
    /// Required for `"public"` and `"public_no_sign"`.
    #[serde(default)]
    account_id: Option<String>,
    /// Program whose actor state is selected (Base58/hex, or `"native"` / `"NATIVE_TOKEN_PROGRAM_ID"`).
    program_id: String,
    /// Optional for `"public_pda"` (defaults to `program_id` when omitted).
    #[serde(default)]
    pda_program: Option<String>,
    /// Required for `"public_pda"`: 32-byte hex seed (optional `0x` prefix).
    #[serde(default)]
    seed_hex: Option<String>,
    /// Whether this actor grants authorization (defaults to `true`).
    #[serde(default)]
    authorizes: Option<bool>,
}

fn parse_program_id_or_alias(s: &str) -> Result<lee::AccountId, String> {
    let trimmed = s.trim();
    if trimmed.eq_ignore_ascii_case("native")
        || trimmed.eq_ignore_ascii_case("native_token")
        || trimmed.eq_ignore_ascii_case("NATIVE_TOKEN_PROGRAM_ID")
    {
        return Ok(lee_core::native_token::NATIVE_TOKEN_PROGRAM_ID);
    }
    parse_account_id_str(trimmed)
}

fn parse_pub_tx_mentions_json(mentions_str: &str) -> Result<Vec<sdk_engine::PubTxMention>, String> {
    let raw_list: Vec<RawPubTxMention> = serde_json::from_str(mentions_str)
        .map_err(|e| format!("Invalid mentions_json array: {:?}", e))?;
    let mut out = Vec::with_capacity(raw_list.len());
    for (idx, item) in raw_list.into_iter().enumerate() {
        let program_id = parse_program_id_or_alias(&item.program_id)
            .map_err(|e| format!("Invalid mention[{}].program_id: {}", idx, e))?;
        let kind_norm = item.kind.trim().to_ascii_lowercase();
        let identity = match kind_norm.as_str() {
            "public" => {
                let raw_acc = item
                    .account_id
                    .as_deref()
                    .ok_or_else(|| format!("mention[{}] (public) requires account_id", idx))?;
                let account_id = parse_account_id_str(raw_acc)
                    .map_err(|e| format!("Invalid mention[{}].account_id: {}", idx, e))?;
                sdk_engine::PubTxIdentity::Public { account_id }
            }
            "public_no_sign" | "publicnosign" => {
                let raw_acc = item.account_id.as_deref().ok_or_else(|| {
                    format!("mention[{}] (public_no_sign) requires account_id", idx)
                })?;
                let account_id = parse_account_id_str(raw_acc)
                    .map_err(|e| format!("Invalid mention[{}].account_id: {}", idx, e))?;
                sdk_engine::PubTxIdentity::PublicNoSign { account_id }
            }
            "public_pda" | "publicpda" | "pda" => {
                let pda_program = match item.pda_program.as_deref() {
                    Some(p) if !p.trim().is_empty() => parse_program_id_or_alias(p)
                        .map_err(|e| format!("Invalid mention[{}].pda_program: {}", idx, e))?,
                    _ => program_id,
                };
                let seed_raw = item
                    .seed_hex
                    .as_deref()
                    .ok_or_else(|| format!("mention[{}] (public_pda) requires seed_hex", idx))?;
                let clean_seed = seed_raw
                    .trim()
                    .trim_start_matches("0x")
                    .trim_start_matches("0X");
                let seed_bytes = hex::decode(clean_seed)
                    .map_err(|e| format!("Invalid mention[{}].seed_hex: {:?}", idx, e))?;
                let seed: [u8; 32] = seed_bytes.try_into().map_err(|v: Vec<u8>| {
                    format!(
                        "Invalid mention[{}].seed_hex: expected 32 bytes, got {}",
                        idx,
                        v.len()
                    )
                })?;
                sdk_engine::PubTxIdentity::PublicPda { pda_program, seed }
            }
            other => {
                return Err(format!(
                    "Invalid mention[{}].kind '{}': expected 'public', 'public_no_sign', or 'public_pda'",
                    idx, other
                ));
            }
        };
        out.push(sdk_engine::PubTxMention {
            identity,
            program_id,
            authorizes: item.authorizes.unwrap_or(true),
        });
    }
    Ok(out)
}

/// Propose an arbitrary multi-actor public transaction (`send_pub_tx_paid_by`).
///
/// - `mentions_json`: JSON array of `{kind, account_id?, program_id, pda_program?, seed_hex?, authorizes?}`.
///   `program_id` accepts Base58/hex AccountId or `"native"` / `"NATIVE_TOKEN_PROGRAM_ID"`.
/// - `root_index`: Index into `mentions_json` identifying the root actor receiving `calldata_hex`.
/// - `payer_id`: Optional fee payer AccountId string (NULL or empty string lets wallet pick).
/// - `calldata_hex`: Hex-encoded instruction calldata (e.g. custom Borsh message).
/// - `description`: Optional human-readable summary displayed in the wallet approval prompt.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn e_wallet_propose_pub_tx(
    engine: *mut FfiSdkEngine,
    session_id: *const c_char,
    mentions_json: *const c_char,
    root_index: u32,
    payer_id: *const c_char,
    calldata_hex: *const c_char,
    description: *const c_char,
) -> *mut c_char {
    catch_ffi(error_json("FFI panic"), || {
        if engine.is_null() {
            return error_json("Null engine handle");
        }
        let sess_str = match unsafe { parse_c_str(session_id) } {
            Ok(s) => s,
            Err(e) => return error_json(e),
        };
        let mentions_str = match unsafe { parse_c_str(mentions_json) } {
            Ok(s) => s,
            Err(e) => return error_json(e),
        };
        let payer_opt = match unsafe { parse_c_str(payer_id) } {
            Ok(s) if !s.trim().is_empty() => match parse_account_id_str(s) {
                Ok(a) => Some(a),
                Err(e) => return error_json(&format!("Invalid payer_id: {}", e)),
            },
            _ => None,
        };
        let calldata_str = match unsafe { parse_c_str(calldata_hex) } {
            Ok(s) => s,
            Err(e) => return error_json(e),
        };
        let desc_opt = match unsafe { parse_c_str(description) } {
            Ok(s) if !s.is_empty() => Some(s.to_string()),
            _ => None,
        };

        let mentions = match parse_pub_tx_mentions_json(mentions_str) {
            Ok(v) => v,
            Err(e) => return error_json(&e),
        };

        let clean_calldata = calldata_str
            .trim()
            .trim_start_matches("0x")
            .trim_start_matches("0X");
        let calldata = match hex::decode(clean_calldata) {
            Ok(b) => b,
            Err(e) => return error_json(&format!("Invalid calldata hex: {:?}", e)),
        };

        let sid = SessionId(sess_str.to_string());
        let ffi = unsafe { &*engine };
        match ffi.runtime.block_on(ffi.engine.propose_pub_tx(
            &sid,
            mentions,
            root_index as usize,
            payer_opt,
            calldata,
            desc_opt,
        )) {
            Ok(req_id) => {
                let json = serde_json::json!({
                    "ok": true,
                    "request_id": req_id.0,
                    "status": "pending_approval"
                });
                to_c_string(&json.to_string())
            }
            Err(e) => error_json(&format!("{:?}", e)),
        }
    })
}

/// List token holdings accessible to the session.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn e_wallet_list_token_holdings(
    engine: *mut FfiSdkEngine,
    session_id: *const c_char,
) -> *mut c_char {
    catch_ffi(error_json("FFI panic"), || {
        if engine.is_null() {
            return error_json("Null engine handle");
        }
        let sess_str = match unsafe { parse_c_str(session_id) } {
            Ok(s) => s,
            Err(e) => return error_json(e),
        };
        let sid = SessionId(sess_str.to_string());
        let ffi = unsafe { &*engine };
        match ffi.runtime.block_on(ffi.engine.list_token_holdings(&sid)) {
            Ok(holdings) => {
                let dtos: Vec<TokenHoldingDto> =
                    holdings.iter().map(TokenHoldingDto::from).collect();
                ok_json(&dtos)
            }
            Err(e) => error_json(&format!("{:?}", e)),
        }
    })
}

/// Privileged Owner API: List all tracked token holdings.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn e_wallet_list_all_token_holdings(
    engine: *mut FfiSdkEngine,
) -> *mut c_char {
    catch_ffi(error_json("FFI panic"), || {
        if engine.is_null() {
            return error_json("Null engine handle");
        }
        let ffi = unsafe { &*engine };
        match ffi.runtime.block_on(ffi.engine.list_all_token_holdings()) {
            Ok(holdings) => {
                let dtos: Vec<TokenHoldingDto> =
                    holdings.iter().map(TokenHoldingDto::from).collect();
                ok_json(&dtos)
            }
            Err(e) => error_json(&format!("{:?}", e)),
        }
    })
}

/// Privileged Owner API: Register or update a tracked token holding.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn e_wallet_register_token_holding(
    engine: *mut FfiSdkEngine,
    holding_id: *const c_char,
    definition_id: *const c_char,
    symbol: *const c_char,
    name: *const c_char,
    is_shielded: bool,
) -> *mut c_char {
    catch_ffi(error_json("FFI panic"), || {
        if engine.is_null() {
            return error_json("Null engine handle");
        }
        let h_str = match unsafe { parse_c_str(holding_id) } {
            Ok(s) => s,
            Err(e) => return error_json(e),
        };
        let d_str = match unsafe { parse_c_str(definition_id) } {
            Ok(s) => s,
            Err(e) => return error_json(e),
        };
        let sym_str = match unsafe { parse_c_str(symbol) } {
            Ok(s) => s,
            Err(e) => return error_json(e),
        };
        let name_str = match unsafe { parse_c_str(name) } {
            Ok(s) => s,
            Err(e) => return error_json(e),
        };

        let hid = match AccountId::from_str(h_str) {
            Ok(a) => a,
            Err(e) => return error_json(&format!("Invalid holding_id: {:?}", e)),
        };
        let did = match AccountId::from_str(d_str) {
            Ok(a) => a,
            Err(e) => return error_json(&format!("Invalid definition_id: {:?}", e)),
        };

        let ffi = unsafe { &*engine };
        match ffi.runtime.block_on(ffi.engine.register_token_holding(
            hid,
            did,
            sym_str.to_string(),
            name_str.to_string(),
            is_shielded,
        )) {
            Ok(()) => ok_json(&serde_json::json!({ "registered": true })),
            Err(e) => error_json(&format!("{:?}", e)),
        }
    })
}

/// Get the current status of a proposed transaction request.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn e_wallet_get_request_status(
    engine: *mut FfiSdkEngine,
    request_id: *const c_char,
) -> *mut c_char {
    catch_ffi(error_json("FFI panic"), || {
        if engine.is_null() {
            return error_json("Null engine handle");
        }
        let req_str = match unsafe { parse_c_str(request_id) } {
            Ok(s) => s,
            Err(e) => return error_json(e),
        };
        let rid = RequestId(req_str.to_string());
        let ffi = unsafe { &*engine };
        match ffi.runtime.block_on(ffi.engine.get_request_status(&rid)) {
            Ok(status) => ok_json(&RequestStatusDto::from(&status)),
            Err(e) => error_json(&format!("{:?}", e)),
        }
    })
}

/// Query the on-chain status of a transaction by its 32-byte hex hash.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn e_wallet_get_transaction_status(
    engine: *mut FfiSdkEngine,
    tx_hash: *const c_char,
) -> *mut c_char {
    catch_ffi(error_json("FFI panic"), || {
        if engine.is_null() {
            return error_json("Null engine handle");
        }
        let hash_str = match unsafe { parse_c_str(tx_hash) } {
            Ok(s) => s,
            Err(e) => return error_json(e),
        };
        let ffi = unsafe { &*engine };
        match ffi
            .runtime
            .block_on(ffi.engine.get_transaction_status(hash_str))
        {
            Ok(view) => ok_json(&view),
            Err(e) => error_json(&format!("{:?}", e)),
        }
    })
}

/// Cancel a pending transaction request before approval.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn e_wallet_cancel_request(
    engine: *mut FfiSdkEngine,
    request_id: *const c_char,
) -> *mut c_char {
    catch_ffi(error_json("FFI panic"), || {
        if engine.is_null() {
            return error_json("Null engine handle");
        }
        let req_str = match unsafe { parse_c_str(request_id) } {
            Ok(s) => s,
            Err(e) => return error_json(e),
        };
        let rid = RequestId(req_str.to_string());
        let ffi = unsafe { &*engine };
        match ffi.runtime.block_on(ffi.engine.cancel_request(&rid)) {
            Ok(_) => success_json(),
            Err(e) => error_json(&format!("{:?}", e)),
        }
    })
}

/// Resolve a `.lez` human-readable domain name.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn e_wallet_resolve_name(
    engine: *mut FfiSdkEngine,
    session_id: *const c_char,
    name: *const c_char,
) -> *mut c_char {
    catch_ffi(error_json("FFI panic"), || {
        if engine.is_null() {
            return error_json("Null engine handle");
        }
        let sess_str = match unsafe { parse_c_str(session_id) } {
            Ok(s) => s,
            Err(e) => return error_json(e),
        };
        let name_str = match unsafe { parse_c_str(name) } {
            Ok(s) => s,
            Err(e) => return error_json(e),
        };
        let sid = SessionId(sess_str.to_string());
        let ffi = unsafe { &*engine };
        match ffi
            .runtime
            .block_on(ffi.engine.resolve_name(&sid, name_str))
        {
            Ok(dest) => ok_json(&ResolvedDestinationDto::from(&dest)),
            Err(e) => error_json(&format!("{:?}", e)),
        }
    })
}

/// Resolve an account identifier (raw Base58, prefixed Public/..., prefixed Private/..., or *.lez name).
/// Identifies privacy type, canonical address format, and user label.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn e_wallet_resolve_account(
    engine: *mut FfiSdkEngine,
    input: *const c_char,
) -> *mut c_char {
    catch_ffi(error_json("FFI panic"), || {
        if engine.is_null() {
            return error_json("Null engine handle");
        }
        let input_str = match unsafe { parse_c_str(input) } {
            Ok(s) => s,
            Err(e) => return error_json(e),
        };
        let ffi = unsafe { &*engine };
        match ffi.runtime.block_on(ffi.engine.resolve_account(input_str)) {
            Ok(info) => {
                let json = serde_json::json!({
                    "ok": true,
                    "account_id": info.account_id.to_string(),
                    "privacy": match info.privacy {
                        AccountPrivacy::Public => "public",
                        AccountPrivacy::Private => "private",
                    },
                    "canonical_address": info.canonical_address,
                    "label": info.label,
                    "is_local": info.is_local,
                    "recipient_kind": info.recipient_kind,
                });
                to_c_string(&json.to_string())
            }
            Err(e) => error_json(&format!("{:?}", e)),
        }
    })
}

#[cfg(test)]
mod pub_tx_tests {
    use super::*;

    #[test]
    fn parses_fns_dual_signer_and_pda_mentions() {
        let user_id = lee::AccountId::new([0x11; 32]).to_string();
        let fns_prog = lee::AccountId::new([0x22; 32]);
        let treasury_id = lee::AccountId::new([0x33; 32]).to_string();
        let seed_hex = format!("0x{}", hex::encode([0xAB; 32]));

        let json = serde_json::json!([
            {
                "kind": "public",
                "account_id": user_id,
                "program_id": fns_prog.to_string(),
                "authorizes": true
            },
            {
                "kind": "public",
                "account_id": user_id,
                "program_id": "native"
            },
            {
                "kind": "public_pda",
                "program_id": fns_prog.to_string(),
                "seed_hex": seed_hex
            },
            {
                "kind": "public_no_sign",
                "account_id": treasury_id,
                "program_id": "NATIVE_TOKEN_PROGRAM_ID",
                "authorizes": false
            }
        ])
        .to_string();

        let parsed = parse_pub_tx_mentions_json(&json).expect("valid mentions JSON");
        assert_eq!(parsed.len(), 4);
        assert_eq!(parsed[0].program_id, fns_prog);
        assert!(parsed[0].authorizes);
        assert_eq!(
            parsed[1].program_id,
            lee_core::native_token::NATIVE_TOKEN_PROGRAM_ID
        );
        assert!(parsed[1].authorizes);
        assert_eq!(
            parsed[2].identity,
            sdk_engine::PubTxIdentity::PublicPda {
                pda_program: fns_prog,
                seed: [0xAB; 32],
            }
        );
        assert!(!parsed[3].authorizes);
    }

    #[test]
    fn rejects_invalid_pda_seed_length() {
        let fns_prog = lee::AccountId::new([0x22; 32]).to_string();
        let json = serde_json::json!([
            {
                "kind": "public_pda",
                "program_id": fns_prog,
                "seed_hex": "deadbeef"
            }
        ])
        .to_string();

        let err = parse_pub_tx_mentions_json(&json).unwrap_err();
        assert!(
            err.contains("expected 32 bytes"),
            "unexpected error: {}",
            err
        );
    }
}
