use crate::*;
use sdk_engine::{NftCollectionView, NftItemView, PendingNftCreditView};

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
