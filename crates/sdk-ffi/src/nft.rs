use crate::*;
use sdk_engine::{
    GeneratedMembershipProof, MembershipProofRequest, MintCollectionView, MintedCopyInfoView,
    NftCollectionView, NftItemView, PendingNftCreditView, SdkError, SubmitNftGateProofRequest,
    VerifyMembershipProofRequest,
};

#[derive(Serialize)]
struct MintCollectionsResponse {
    collections: Vec<MintCollectionView>,
}

#[derive(Serialize)]
struct MintedCopyInfoResponse {
    copy_info: Option<MintedCopyInfoView>,
}

#[derive(Serialize)]
struct NftItemsResponse {
    nfts: Vec<NftItemView>,
}

#[derive(Serialize)]
struct NftCollectionsResponse {
    collections: Vec<NftCollectionView>,
}

#[derive(Serialize)]
struct PendingNftCreditsResponse {
    credits: Vec<PendingNftCreditView>,
}

fn parse_optional_account_id(ptr: *const c_char) -> Result<Option<AccountId>, String> {
    match unsafe { parse_c_str_optional(ptr) } {
        Ok(Some(s)) => parse_account_id_str(s)
            .map(Some)
            .map_err(|e| format!("Invalid account_id: {}", e)),
        Ok(None) => Ok(None),
        Err(e) => Err(e.to_string()),
    }
}

/// Register an additional LEZ v0.4 NFT program ID to track across wallet accounts.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn e_wallet_register_nft_program(
    engine: *mut FfiSdkEngine,
    program_id: *const c_char,
) -> *mut c_char {
    catch_ffi(error_json("FFI panic"), || {
        if engine.is_null() {
            return error_json("Null engine handle");
        }
        let prog_str = match unsafe { parse_c_str(program_id) } {
            Ok(s) => s,
            Err(e) => return error_json(e),
        };
        let prog_id = match parse_account_id_str(prog_str) {
            Ok(id) => id,
            Err(e) => return error_json(&format!("Invalid NFT program_id: {}", e)),
        };
        let ffi = unsafe { &*engine };
        match ffi
            .runtime
            .block_on(ffi.engine.register_nft_program(prog_id))
        {
            Ok(()) => {
                let json = serde_json::json!({
                    "ok": true,
                    "program_id": prog_id.to_string()
                });
                to_c_string(&json.to_string())
            }
            Err(e) => error_json(&format!("{:?}", e)),
        }
    })
}

/// List all NFT program IDs tracked by this wallet (includes the canonical LEZ v0.4 NFT program).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn e_wallet_list_nft_programs(engine: *mut FfiSdkEngine) -> *mut c_char {
    catch_ffi(error_json("FFI panic"), || {
        if engine.is_null() {
            return error_json("Null engine handle");
        }
        let ffi = unsafe { &*engine };
        match ffi.runtime.block_on(ffi.engine.list_nft_programs()) {
            Ok(programs) => {
                let ids: Vec<String> = programs.into_iter().map(|p| p.to_string()).collect();
                let json = serde_json::json!({
                    "ok": true,
                    "programs": ids
                });
                to_c_string(&json.to_string())
            }
            Err(e) => error_json(&format!("{:?}", e)),
        }
    })
}

/// List all NFTs held by the wallet (or filtered to `account_id_opt`).
/// Set `include_empty` to `true` to include unowned/initialized-but-empty NFT holding slots.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn e_wallet_list_all_nfts(
    engine: *mut FfiSdkEngine,
    account_id_opt: *const c_char,
    include_empty: bool,
) -> *mut c_char {
    catch_ffi(error_json("FFI panic"), || {
        if engine.is_null() {
            return error_json("Null engine handle");
        }
        let acc_filter = match parse_optional_account_id(account_id_opt) {
            Ok(opt) => opt,
            Err(e) => return error_json(&e),
        };
        let ffi = unsafe { &*engine };
        match ffi
            .runtime
            .block_on(ffi.engine.list_all_nfts(acc_filter, include_empty))
        {
            Ok(nfts) => ok_json(&NftItemsResponse { nfts }),
            Err(e) => error_json(&format!("{:?}", e)),
        }
    })
}

/// List NFT holdings grouped by collection (`definition_id`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn e_wallet_list_all_nft_collections(
    engine: *mut FfiSdkEngine,
    account_id_opt: *const c_char,
) -> *mut c_char {
    catch_ffi(error_json("FFI panic"), || {
        if engine.is_null() {
            return error_json("Null engine handle");
        }
        let acc_filter = match parse_optional_account_id(account_id_opt) {
            Ok(opt) => opt,
            Err(e) => return error_json(&e),
        };
        let ffi = unsafe { &*engine };
        match ffi
            .runtime
            .block_on(ffi.engine.list_all_nft_collections(acc_filter))
        {
            Ok(collections) => ok_json(&NftCollectionsResponse { collections }),
            Err(e) => error_json(&format!("{:?}", e)),
        }
    })
}

/// Inspect a single NFT holding account (`account_id`) and resolve its collection metadata.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn e_wallet_get_nft_detail(
    engine: *mut FfiSdkEngine,
    account_id: *const c_char,
    nft_program_id_opt: *const c_char,
) -> *mut c_char {
    catch_ffi(error_json("FFI panic"), || {
        if engine.is_null() {
            return error_json("Null engine handle");
        }
        let acc_str = match unsafe { parse_c_str(account_id) } {
            Ok(s) => s,
            Err(e) => return error_json(e),
        };
        let acc_id = match parse_account_id_str(acc_str) {
            Ok(id) => id,
            Err(e) => return error_json(&format!("Invalid account_id: {}", e)),
        };
        let prog_opt = match unsafe { parse_c_str_optional(nft_program_id_opt) } {
            Ok(Some(s)) => match parse_account_id_str(s) {
                Ok(id) => Some(id),
                Err(e) => return error_json(&format!("Invalid nft_program_id: {}", e)),
            },
            Ok(None) => None,
            Err(e) => return error_json(e),
        };
        let ffi = unsafe { &*engine };
        match ffi
            .runtime
            .block_on(ffi.engine.get_nft_detail(acc_id, prog_opt))
        {
            Ok(nft) => ok_json(&nft),
            Err(e) => error_json(&format!("{:?}", e)),
        }
    })
}

/// Propose an NFT transfer (`nft_core::Message::Transfer`).
///
/// `to_account_or_keys` accepts Base58, `Public/...`, `Private/...`, `PublicKey/...`,
/// `npk:vpk` private receive keys, or `.lez` names.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn e_wallet_propose_nft_transfer(
    engine: *mut FfiSdkEngine,
    session_id: *const c_char,
    from_account: *const c_char,
    to_account_or_keys: *const c_char,
    nft_program_id_opt: *const c_char,
    definition_id_opt: *const c_char,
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
        let to_str = match unsafe { parse_c_str(to_account_or_keys) } {
            Ok(s) => s,
            Err(e) => return error_json(e),
        };
        let from_lower = from_str.trim().to_ascii_lowercase();
        let from_privacy = if from_lower.starts_with("private/") {
            Some(AccountPrivacy::Private)
        } else if from_lower.starts_with("public/") {
            Some(AccountPrivacy::Public)
        } else {
            None
        };
        let from_id = match parse_account_id_str(from_str) {
            Ok(id) => id,
            Err(e) => return error_json(&format!("Invalid from_account: {}", e)),
        };
        let prog_opt = match unsafe { parse_c_str_optional(nft_program_id_opt) } {
            Ok(Some(s)) => match parse_account_id_str(s) {
                Ok(id) => Some(id),
                Err(e) => return error_json(&format!("Invalid nft_program_id: {}", e)),
            },
            Ok(None) => None,
            Err(e) => return error_json(e),
        };
        let def_opt = match unsafe { parse_c_str_optional(definition_id_opt) } {
            Ok(Some(s)) => match parse_account_id_str(s) {
                Ok(id) => Some(id),
                Err(e) => return error_json(&format!("Invalid definition_id: {}", e)),
            },
            Ok(None) => None,
            Err(e) => return error_json(e),
        };

        let ffi = unsafe { &*engine };
        let sid = SessionId(sess_str.to_string());
        match ffi.runtime.block_on(ffi.engine.propose_nft_transfer(
            &sid,
            from_id,
            to_str.to_string(),
            prog_opt,
            def_opt,
            from_privacy,
        )) {
            Ok(req_id) => {
                let json = serde_json::json!({
                    "ok": true,
                    "request_id": req_id.0
                });
                to_c_string(&json.to_string())
            }
            Err(e) => error_json(&format!("{:?}", e)),
        }
    })
}

/// Propose initializing an account's NFT holding slot (`nft_core::Message::InitializeHolding`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn e_wallet_propose_nft_initialize_holding(
    engine: *mut FfiSdkEngine,
    session_id: *const c_char,
    account_id: *const c_char,
    definition_id: *const c_char,
    nft_program_id_opt: *const c_char,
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
        let def_str = match unsafe { parse_c_str(definition_id) } {
            Ok(s) => s,
            Err(e) => return error_json(e),
        };
        let acc_lower = acc_str.trim().to_ascii_lowercase();
        let acc_privacy = if acc_lower.starts_with("private/") {
            Some(AccountPrivacy::Private)
        } else if acc_lower.starts_with("public/") {
            Some(AccountPrivacy::Public)
        } else {
            None
        };
        let acc_id = match parse_account_id_str(acc_str) {
            Ok(id) => id,
            Err(e) => return error_json(&format!("Invalid account_id: {}", e)),
        };
        let def_id = match parse_account_id_str(def_str) {
            Ok(id) => id,
            Err(e) => return error_json(&format!("Invalid definition_id: {}", e)),
        };
        let prog_opt = match unsafe { parse_c_str_optional(nft_program_id_opt) } {
            Ok(Some(s)) => match parse_account_id_str(s) {
                Ok(id) => Some(id),
                Err(e) => return error_json(&format!("Invalid nft_program_id: {}", e)),
            },
            Ok(None) => None,
            Err(e) => return error_json(e),
        };

        let ffi = unsafe { &*engine };
        let sid = SessionId(sess_str.to_string());
        match ffi
            .runtime
            .block_on(ffi.engine.propose_nft_initialize_holding(
                &sid,
                acc_id,
                def_id,
                prog_opt,
                acc_privacy,
            )) {
            Ok(req_id) => {
                let json = serde_json::json!({
                    "ok": true,
                    "request_id": req_id.0
                });
                to_c_string(&json.to_string())
            }
            Err(e) => error_json(&format!("{:?}", e)),
        }
    })
}

/// Discover incoming unclaimed private NFT credits waiting in the publication mailbox.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn e_wallet_list_pending_nft_credits(
    engine: *mut FfiSdkEngine,
) -> *mut c_char {
    catch_ffi(error_json("FFI panic"), || {
        if engine.is_null() {
            return error_json("Null engine handle");
        }
        let ffi = unsafe { &*engine };
        match ffi.runtime.block_on(ffi.engine.list_pending_nft_credits()) {
            Ok(credits) => ok_json(&PendingNftCreditsResponse { credits }),
            Err(e) => error_json(&format!("{:?}", e)),
        }
    })
}

/// Claim all pending private NFT credits via `receive_pending_message`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn e_wallet_claim_pending_nft_credits(
    engine: *mut FfiSdkEngine,
) -> *mut c_char {
    catch_ffi(error_json("FFI panic"), || {
        if engine.is_null() {
            return error_json("Null engine handle");
        }
        let ffi = unsafe { &*engine };
        match ffi.runtime.block_on(ffi.engine.claim_pending_nft_credits()) {
            Ok(tx_hashes) => {
                let json = serde_json::json!({
                    "ok": true,
                    "tx_hashes": tx_hashes
                });
                to_c_string(&json.to_string())
            }
            Err(e) => error_json(&format!("{:?}", e)),
        }
    })
}

#[derive(serde::Deserialize, Default)]
struct ProofGenerateOptions {
    #[serde(default)]
    nft_program_id: Option<String>,
    #[serde(default)]
    validity_blocks: Option<u64>,
    #[serde(default)]
    gate_account_id: Option<String>,
    #[serde(default)]
    gate_program_id: Option<String>,
    #[serde(default)]
    ring_keys_hex: Vec<String>,
    #[serde(default)]
    anchor_block_id: Option<u64>,
}

#[derive(serde::Deserialize, Default)]
struct ProofVerifyOptions {
    #[serde(default)]
    nft_program_id: Option<String>,
    #[serde(default)]
    gate_account_id: Option<String>,
    #[serde(default)]
    gate_program_id: Option<String>,
    #[serde(default)]
    anchor_block_id: Option<u64>,
    #[serde(default)]
    current_block: Option<u64>,
    #[serde(default)]
    ring_keys_hex: Option<Vec<String>>,
    #[serde(default)]
    expected_set_root_hex: Option<String>,
    #[serde(default)]
    used_context_nullifiers_hex: Vec<(String, String)>,
    #[serde(default)]
    revoked_epoch_tags_hex: Vec<String>,
    #[serde(default)]
    include_local_revocations: bool,
}

fn parse_opt_account(opt: &Option<String>, field: &str) -> Result<Option<AccountId>, String> {
    match opt.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => parse_account_id_str(raw)
            .map(Some)
            .map_err(|e| format!("Invalid {}: {}", field, e)),
        None => Ok(None),
    }
}

fn sdk_error_json(err: SdkError) -> *mut c_char {
    match err {
        SdkError::ProofError { code, message } => {
            let wrapped = serde_json::json!({
                "ok": false,
                "code": code,
                "error": message,
            });
            to_c_string(&wrapped.to_string())
        }
        other => error_json(&other.to_string()),
    }
}

/// Derive the wallet's public blinded collection membership key (`P = x * G`) and current epoch.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn e_wallet_get_nft_membership_public_key(
    engine: *mut FfiSdkEngine,
    collection_id: *const c_char,
    nft_program_id_opt: *const c_char,
) -> *mut c_char {
    catch_ffi(error_json("FFI panic"), || {
        if engine.is_null() {
            return error_json("Null engine handle");
        }
        let col_str = match unsafe { parse_c_str(collection_id) } {
            Ok(s) => s,
            Err(e) => return error_json(e),
        };
        let col_id = match parse_account_id_str(col_str) {
            Ok(id) => id,
            Err(e) => return error_json(&format!("Invalid collection_id: {}", e)),
        };
        let prog_opt = match parse_optional_account_id(nft_program_id_opt) {
            Ok(opt) => opt,
            Err(e) => return error_json(&e),
        };

        let ffi = unsafe { &*engine };
        match ffi.runtime.block_on(
            ffi.engine
                .derive_nft_membership_public_key(col_id, prog_opt),
        ) {
            Ok(view) => ok_json(&view),
            Err(e) => sdk_error_json(e),
        }
    })
}

/// Generate a zero-knowledge private NFT collection membership proof (`GK-MultiTag`).
///
/// Advances the per-holding monotonic epoch counter so previously issued proofs for that
/// holding become deterministically superseded. Passing `validity_blocks == 0` uses the
/// default proof window (`1,200` blocks) unless overridden in `options_json_opt`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn e_wallet_generate_nft_membership_proof(
    engine: *mut FfiSdkEngine,
    collection_id: *const c_char,
    context: *const c_char,
    validity_blocks: u64,
    options_json_opt: *const c_char,
) -> *mut c_char {
    catch_ffi(error_json("FFI panic"), || {
        if engine.is_null() {
            return error_json("Null engine handle");
        }
        let col_str = match unsafe { parse_c_str(collection_id) } {
            Ok(s) => s,
            Err(e) => return error_json(e),
        };
        let col_id = match parse_account_id_str(col_str) {
            Ok(id) => id,
            Err(e) => return error_json(&format!("Invalid collection_id: {}", e)),
        };
        let ctx_str = match unsafe { parse_c_str(context) } {
            Ok(s) => s,
            Err(e) => return error_json(e),
        };
        let opts: ProofGenerateOptions = match unsafe { parse_c_str_optional(options_json_opt) } {
            Ok(Some(raw)) => match serde_json::from_str(raw) {
                Ok(parsed) => parsed,
                Err(e) => return error_json(&format!("Invalid options_json: {}", e)),
            },
            Ok(None) => ProofGenerateOptions::default(),
            Err(e) => return error_json(e),
        };

        let nft_program_id = match parse_opt_account(&opts.nft_program_id, "nft_program_id") {
            Ok(v) => v,
            Err(e) => return error_json(&e),
        };
        let gate_account_id = match parse_opt_account(&opts.gate_account_id, "gate_account_id") {
            Ok(v) => v,
            Err(e) => return error_json(&e),
        };
        let gate_program_id = match parse_opt_account(&opts.gate_program_id, "gate_program_id") {
            Ok(v) => v,
            Err(e) => return error_json(&e),
        };

        let req = MembershipProofRequest {
            collection_id: col_id,
            context: ctx_str.to_string(),
            nft_program_id,
            validity_blocks: opts
                .validity_blocks
                .or((validity_blocks > 0).then_some(validity_blocks)),
            gate_account_id,
            gate_program_id,
            ring_keys_hex: opts.ring_keys_hex,
            anchor_block_id: opts.anchor_block_id,
        };

        let ffi = unsafe { &*engine };
        match ffi
            .runtime
            .block_on(ffi.engine.generate_collection_membership_proof(req))
        {
            Ok(bundle) => {
                let json_str = serde_json::to_string(&bundle).unwrap_or_default();
                let mut obj = serde_json::to_value(&bundle).unwrap_or(serde_json::Value::Null);
                if let serde_json::Value::Object(ref mut map) = obj {
                    map.insert("ok".to_string(), serde_json::Value::Bool(true));
                    map.insert(
                        "bundle_json".to_string(),
                        serde_json::Value::String(json_str),
                    );
                }
                to_c_string(&obj.to_string())
            }
            Err(e) => sdk_error_json(e),
        }
    })
}

/// Deterministically verify an NFT collection membership proof off-chain (or against an anchored
/// on-chain `nft-gate-verifier` state when `gate_account_id` is supplied in `options_json_opt`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn e_wallet_verify_nft_membership_proof(
    engine: *mut FfiSdkEngine,
    proof_payload: *const c_char,
    expected_collection_id: *const c_char,
    expected_context: *const c_char,
    options_json_opt: *const c_char,
) -> *mut c_char {
    catch_ffi(error_json("FFI panic"), || {
        if engine.is_null() {
            return error_json("Null engine handle");
        }
        let payload_str = match unsafe { parse_c_str(proof_payload) } {
            Ok(s) => s,
            Err(e) => return error_json(e),
        };
        let col_str = match unsafe { parse_c_str(expected_collection_id) } {
            Ok(s) => s,
            Err(e) => return error_json(e),
        };
        let col_id = match parse_account_id_str(col_str) {
            Ok(id) => id,
            Err(e) => return error_json(&format!("Invalid expected_collection_id: {}", e)),
        };
        let ctx_str = match unsafe { parse_c_str(expected_context) } {
            Ok(s) => s,
            Err(e) => return error_json(e),
        };
        let opts: ProofVerifyOptions = match unsafe { parse_c_str_optional(options_json_opt) } {
            Ok(Some(raw)) => match serde_json::from_str(raw) {
                Ok(parsed) => parsed,
                Err(e) => return error_json(&format!("Invalid options_json: {}", e)),
            },
            Ok(None) => ProofVerifyOptions::default(),
            Err(e) => return error_json(e),
        };

        let expected_nft_program_id =
            match parse_opt_account(&opts.nft_program_id, "nft_program_id") {
                Ok(v) => v,
                Err(e) => return error_json(&e),
            };
        let gate_account_id = match parse_opt_account(&opts.gate_account_id, "gate_account_id") {
            Ok(v) => v,
            Err(e) => return error_json(&e),
        };
        let gate_program_id = match parse_opt_account(&opts.gate_program_id, "gate_program_id") {
            Ok(v) => v,
            Err(e) => return error_json(&e),
        };

        let req = VerifyMembershipProofRequest {
            proof_payload: payload_str.to_string(),
            expected_collection_id: col_id,
            expected_context: ctx_str.to_string(),
            expected_nft_program_id,
            gate_account_id,
            gate_program_id,
            anchor_block_id: opts.anchor_block_id,
            current_block: opts.current_block,
            ring_keys_hex: opts.ring_keys_hex,
            expected_set_root_hex: opts.expected_set_root_hex,
            used_context_nullifiers_hex: opts.used_context_nullifiers_hex,
            revoked_epoch_tags_hex: opts.revoked_epoch_tags_hex,
            include_local_revocations: opts.include_local_revocations,
        };

        let ffi = unsafe { &*engine };
        match ffi
            .runtime
            .block_on(ffi.engine.verify_nft_membership_proof(req))
        {
            Ok(outcome) => ok_json(&outcome),
            Err(e) => sdk_error_json(e),
        }
    })
}

/// List NFTs held by `account_id` for a dApp session with `GrantKind::NftRead`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn e_wallet_dapp_list_nfts(
    engine: *mut FfiSdkEngine,
    session_id: *const c_char,
    account_id: *const c_char,
    include_empty: bool,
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
        let acc_id = match parse_account_id_str(acc_str) {
            Ok(id) => id,
            Err(e) => return error_json(&format!("Invalid account_id: {}", e)),
        };
        let sid = SessionId(sess_str.to_string());
        let ffi = unsafe { &*engine };
        match ffi
            .runtime
            .block_on(ffi.engine.dapp_list_nfts(&sid, acc_id, include_empty))
        {
            Ok(nfts) => ok_json(&NftItemsResponse { nfts }),
            Err(e) => error_json(&format!("{:?}", e)),
        }
    })
}

/// List NFT collections held by `account_id` for a dApp session with `GrantKind::NftRead`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn e_wallet_dapp_list_nft_collections(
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
        let acc_id = match parse_account_id_str(acc_str) {
            Ok(id) => id,
            Err(e) => return error_json(&format!("Invalid account_id: {}", e)),
        };
        let sid = SessionId(sess_str.to_string());
        let ffi = unsafe { &*engine };
        match ffi
            .runtime
            .block_on(ffi.engine.dapp_list_nft_collections(&sid, acc_id))
        {
            Ok(collections) => ok_json(&NftCollectionsResponse { collections }),
            Err(e) => error_json(&format!("{:?}", e)),
        }
    })
}

/// Request a private collection membership proof (`ProofOnly`) via a dApp session.
///
/// Requires ONLY `GrantKind::NftMembershipProof`. Does not disclose or require account access;
/// creates an approval prompt (`status: "pending_approval"`) and resolves to `RequestStatus::ProofReady`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn e_wallet_dapp_request_membership_proof(
    engine: *mut FfiSdkEngine,
    session_id: *const c_char,
    collection_id: *const c_char,
    context: *const c_char,
    validity_blocks: u64,
    options_json_opt: *const c_char,
) -> *mut c_char {
    catch_ffi(error_json("FFI panic"), || {
        if engine.is_null() {
            return error_json("Null engine handle");
        }
        let sess_str = match unsafe { parse_c_str(session_id) } {
            Ok(s) => s,
            Err(e) => return error_json(e),
        };
        let col_str = match unsafe { parse_c_str(collection_id) } {
            Ok(s) => s,
            Err(e) => return error_json(e),
        };
        let col_id = match parse_account_id_str(col_str) {
            Ok(id) => id,
            Err(e) => return error_json(&format!("Invalid collection_id: {}", e)),
        };
        let ctx_str = match unsafe { parse_c_str(context) } {
            Ok(s) => s,
            Err(e) => return error_json(e),
        };
        let opts: ProofGenerateOptions = match unsafe { parse_c_str_optional(options_json_opt) } {
            Ok(Some(raw)) => match serde_json::from_str(raw) {
                Ok(parsed) => parsed,
                Err(e) => return error_json(&format!("Invalid options_json: {}", e)),
            },
            Ok(None) => ProofGenerateOptions::default(),
            Err(e) => return error_json(e),
        };

        let nft_program_id = match parse_opt_account(&opts.nft_program_id, "nft_program_id") {
            Ok(v) => v,
            Err(e) => return error_json(&e),
        };
        let gate_account_id = match parse_opt_account(&opts.gate_account_id, "gate_account_id") {
            Ok(v) => v,
            Err(e) => return error_json(&e),
        };
        let gate_program_id = match parse_opt_account(&opts.gate_program_id, "gate_program_id") {
            Ok(v) => v,
            Err(e) => return error_json(&e),
        };

        let req = MembershipProofRequest {
            collection_id: col_id,
            context: ctx_str.to_string(),
            nft_program_id,
            validity_blocks: opts
                .validity_blocks
                .or((validity_blocks > 0).then_some(validity_blocks)),
            gate_account_id,
            gate_program_id,
            ring_keys_hex: opts.ring_keys_hex,
            anchor_block_id: opts.anchor_block_id,
        };

        let sid = SessionId(sess_str.to_string());
        let ffi = unsafe { &*engine };
        match ffi
            .runtime
            .block_on(ffi.engine.dapp_request_membership_proof(&sid, req))
        {
            Ok(req_id) => {
                let json = serde_json::json!({
                    "ok": true,
                    "request_id": req_id.0,
                    "status": "pending_approval"
                });
                to_c_string(&json.to_string())
            }
            Err(e) => sdk_error_json(e),
        }
    })
}

/// Inspect an initialized on-chain `nft-gate-verifier` state without requiring account access.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn e_wallet_get_nft_gate_state(
    engine: *mut FfiSdkEngine,
    gate_account_id: *const c_char,
    gate_program_id_opt: *const c_char,
) -> *mut c_char {
    catch_ffi(error_json("FFI panic"), || {
        if engine.is_null() {
            return error_json("Null engine handle");
        }
        let gate_str = match unsafe { parse_c_str(gate_account_id) } {
            Ok(s) => s,
            Err(e) => return error_json(e),
        };
        let gate_id = match parse_account_id_str(gate_str) {
            Ok(id) => id,
            Err(e) => return error_json(&format!("Invalid gate_account_id: {}", e)),
        };
        let gate_prog_opt = match parse_optional_account_id(gate_program_id_opt) {
            Ok(opt) => opt,
            Err(e) => return error_json(&e),
        };

        let ffi = unsafe { &*engine };
        match ffi
            .runtime
            .block_on(ffi.engine.dapp_get_nft_gate_state(gate_id, gate_prog_opt))
        {
            Ok(state) => ok_json(&state),
            Err(e) => sdk_error_json(e),
        }
    })
}

/// Submit a private membership proof to an on-chain gate program (`ProofOnly`).
///
/// Requires ONLY `GrantKind::NftMembershipProof`. Does not require or expose wallet accounts
/// to the requesting dApp.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn e_wallet_dapp_submit_nft_gate_proof(
    engine: *mut FfiSdkEngine,
    session_id: *const c_char,
    gate_account_id: *const c_char,
    gate_program_id_opt: *const c_char,
    expected_context: *const c_char,
    submission_id: *const c_char,
    proof_payload: *const c_char,
) -> *mut c_char {
    catch_ffi(error_json("FFI panic"), || {
        if engine.is_null() {
            return error_json("Null engine handle");
        }
        let sess_str = match unsafe { parse_c_str(session_id) } {
            Ok(s) => s,
            Err(e) => return error_json(e),
        };
        let gate_str = match unsafe { parse_c_str(gate_account_id) } {
            Ok(s) => s,
            Err(e) => return error_json(e),
        };
        let gate_id = match parse_account_id_str(gate_str) {
            Ok(id) => id,
            Err(e) => return error_json(&format!("Invalid gate_account_id: {}", e)),
        };
        let gate_prog_opt = match parse_optional_account_id(gate_program_id_opt) {
            Ok(opt) => opt,
            Err(e) => return error_json(&e),
        };
        let ctx_str = match unsafe { parse_c_str(expected_context) } {
            Ok(s) => s,
            Err(e) => return error_json(e),
        };
        let sub_str = match unsafe { parse_c_str(submission_id) } {
            Ok(s) => s,
            Err(e) => return error_json(e),
        };
        let payload_str = match unsafe { parse_c_str(proof_payload) } {
            Ok(s) => s,
            Err(e) => return error_json(e),
        };

        let req = SubmitNftGateProofRequest {
            gate_account_id: gate_id,
            gate_program_id: gate_prog_opt,
            expected_context: ctx_str.to_string(),
            submission_id: sub_str.to_string(),
            proof_payload: payload_str.to_string(),
        };

        let sid = SessionId(sess_str.to_string());
        let ffi = unsafe { &*engine };
        match ffi
            .runtime
            .block_on(ffi.engine.dapp_submit_nft_gate_proof(&sid, req))
        {
            Ok(req_id) => {
                let json = serde_json::json!({
                    "ok": true,
                    "request_id": req_id.0,
                    "status": "pending_approval"
                });
                to_c_string(&json.to_string())
            }
            Err(e) => sdk_error_json(e),
        }
    })
}

/// Lists verified built-in LNS Jef NFT SDK mint-program collections (v1–v5) on testnet.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn e_wallet_list_known_mint_collections(
    engine: *mut FfiSdkEngine,
) -> *mut c_char {
    catch_ffi(error_json("FFI panic"), || {
        if engine.is_null() {
            return error_json("Null engine handle");
        }
        let ffi = unsafe { &*engine };
        match ffi
            .runtime
            .block_on(ffi.engine.list_known_mint_collections())
        {
            Ok(collections) => ok_json(&MintCollectionsResponse { collections }),
            Err(e) => sdk_error_json(e),
        }
    })
}

/// Inspects and cryptographically verifies an LNS Jef NFT SDK mint collection by config or known definition ID.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn e_wallet_inspect_mint_collection(
    engine: *mut FfiSdkEngine,
    config_or_def_id: *const c_char,
) -> *mut c_char {
    catch_ffi(error_json("FFI panic"), || {
        if engine.is_null() {
            return error_json("Null engine handle");
        }
        let raw_id = match unsafe { parse_c_str(config_or_def_id) } {
            Ok(s) => s,
            Err(e) => return error_json(e),
        };
        let id = match parse_account_id_str(raw_id) {
            Ok(v) => v,
            Err(e) => return error_json(&format!("Invalid collection/config ID: {}", e)),
        };
        let ffi = unsafe { &*engine };
        match ffi
            .runtime
            .block_on(ffi.engine.inspect_mint_collection(id))
        {
            Ok(collection) => ok_json(&collection),
            Err(e) => sdk_error_json(e),
        }
    })
}

/// Reads and sanitizes the on-chain mint copy record (edition number, prompt, or game note).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn e_wallet_get_minted_copy_info(
    engine: *mut FfiSdkEngine,
    holding_account_id: *const c_char,
    definition_id: *const c_char,
    config_id_opt: *const c_char,
) -> *mut c_char {
    catch_ffi(error_json("FFI panic"), || {
        if engine.is_null() {
            return error_json("Null engine handle");
        }
        let holding_str = match unsafe { parse_c_str(holding_account_id) } {
            Ok(s) => s,
            Err(e) => return error_json(e),
        };
        let holding_id = match parse_account_id_str(holding_str) {
            Ok(v) => v,
            Err(e) => return error_json(&format!("Invalid holding_account_id: {}", e)),
        };
        let def_str = match unsafe { parse_c_str(definition_id) } {
            Ok(s) => s,
            Err(e) => return error_json(e),
        };
        let def_id = match parse_account_id_str(def_str) {
            Ok(v) => v,
            Err(e) => return error_json(&format!("Invalid definition_id: {}", e)),
        };
        let cfg_opt = match parse_optional_account_id(config_id_opt) {
            Ok(opt) => opt,
            Err(e) => return error_json(&e),
        };
        let ffi = unsafe { &*engine };
        match ffi
            .runtime
            .block_on(ffi.engine.get_minted_copy_info(holding_id, def_id, cfg_opt))
        {
            Ok(copy_info) => ok_json(&MintedCopyInfoResponse { copy_info }),
            Err(e) => sdk_error_json(e),
        }
    })
}

/// Proposes a public mint-claim transaction via the standard approval prompt.
/// Passing NULL or empty `holding_account_id_opt` auto-creates and persists a fresh Public holding slot.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn e_wallet_propose_claim_minted_nft(
    engine: *mut FfiSdkEngine,
    session_id: *const c_char,
    config_id: *const c_char,
    payer_account_id: *const c_char,
    holding_account_id_opt: *const c_char,
    prompt_opt: *const c_char,
) -> *mut c_char {
    catch_ffi(error_json("FFI panic"), || {
        if engine.is_null() {
            return error_json("Null engine handle");
        }
        let sess_str = match unsafe { parse_c_str(session_id) } {
            Ok(s) => s,
            Err(e) => return error_json(e),
        };
        let cfg_str = match unsafe { parse_c_str(config_id) } {
            Ok(s) => s,
            Err(e) => return error_json(e),
        };
        let cfg_id = match parse_account_id_str(cfg_str) {
            Ok(v) => v,
            Err(e) => return error_json(&format!("Invalid config_id: {}", e)),
        };
        let payer_str = match unsafe { parse_c_str(payer_account_id) } {
            Ok(s) => s,
            Err(e) => return error_json(e),
        };
        let payer_id = match parse_account_id_str(payer_str) {
            Ok(v) => v,
            Err(e) => return error_json(&format!("Invalid payer_account_id: {}", e)),
        };
        let holding_opt = match parse_optional_account_id(holding_account_id_opt) {
            Ok(opt) => opt,
            Err(e) => return error_json(&e),
        };
        let prompt = match unsafe { parse_c_str_optional(prompt_opt) } {
            Ok(opt) => opt.map(ToString::to_string),
            Err(e) => return error_json(e),
        };
        let sid = SessionId(sess_str.to_string());
        let ffi = unsafe { &*engine };
        match ffi.runtime.block_on(ffi.engine.propose_claim_minted_nft(
            &sid,
            cfg_id,
            payer_id,
            holding_opt,
            prompt,
        )) {
            Ok(result) => ok_json(&result),
            Err(e) => sdk_error_json(e),
        }
    })
}

fn _assert_generated_proof_send(_: &GeneratedMembershipProof) {}
