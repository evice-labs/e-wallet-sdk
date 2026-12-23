//! C-ABI FFI layer for the Evice Wallet SDK (Logos Execution Zone).
//!
//! This crate exposes the `sdk-engine` API as `extern "C"` functions
//! consumed by the Basecamp core module (`wallet-provider`) and third-party
//! native integrations via cbindgen.
//!
//! # Conventions
//! - Opaque handle structs wrap inner Rust types (`FfiSdkEngine`).
//! - Structured payloads are exchanged as UTF-8 JSON strings (`*mut c_char`),
//!   allocated by Rust and freed using [`e_wallet_free_string`].
//! - All JSON responses include `{"ok": true, ...}` on success or
//!   `{"ok": false, "error": "..."}` on failure.
//! - All functions perform null-pointer checks before dereferencing and
//!   catch internal panics via `catch_unwind`.

#![allow(clippy::missing_safety_doc)]

use async_trait::async_trait;
use dashmap::DashMap;
use lee::AccountId;
use sdk_engine::SdkEngine;
use sdk_engine::api::{AccountPrivacy, AccountView, DAppApi, OwnerApi, SdkInfo};
use sdk_engine::approval::{ApprovalDecision, ApprovalHandler, ApprovalPrompt};
use sdk_engine::request::{RequestId, RequestKind, RequestStatus};
use sdk_engine::session::{GrantKind, SessionId};
use serde::Serialize;
use std::ffi::{CStr, CString};
use std::os::raw::c_char;
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::Arc;
use std::sync::Mutex;
use std::time::Duration;

/// Opaque handle representing an active Evice Wallet Engine instance.
pub struct FfiSdkEngine {
    pub(crate) engine: Arc<SdkEngine>,
    pub(crate) approval_handler: Arc<FfiApprovalHandler>,
    pub(crate) runtime: tokio::runtime::Runtime,
}

// PUBLIC C-ABI INTERFACE

/// Free any string previously returned by a `e_wallet_*` function.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn e_wallet_free_string(ptr: *mut c_char) {
    if !ptr.is_null() {
        unsafe {
            drop(CString::from_raw(ptr));
        }
    }
}

/// Returns the SDK version as a static C string.
#[unsafe(no_mangle)]
pub extern "C" fn lez_sdk_version() -> *const c_char {
    static VERSION: &str = concat!(env!("CARGO_PKG_VERSION"), "\0");
    VERSION.as_ptr() as *const c_char
}

/// Returns the SDK API capability version number.
#[unsafe(no_mangle)]
pub extern "C" fn lez_sdk_api_version() -> u32 {
    sdk_engine::API_VERSION
}

/// Create an SdkEngine handle from a data directory path.
///
/// Check whether a persistent wallet storage file already exists in the given directory.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn e_wallet_exists(data_dir: *const c_char) -> bool {
    catch_ffi(false, || {
        let dir_str = match unsafe { parse_c_str(data_dir) } {
            Ok(s) => s,
            Err(_) => return false,
        };
        SdkEngine::wallet_exists(std::path::Path::new(dir_str))
    })
}

/// Returns `NULL` on fatal initialization error.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn e_wallet_engine_new(data_dir: *const c_char) -> *mut FfiSdkEngine {
    unsafe { e_wallet_engine_new_with_password(data_dir, std::ptr::null()) }
}

/// Create an SdkEngine handle with an optional storage password.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn e_wallet_engine_new_with_password(
    data_dir: *const c_char,
    password: *const c_char,
) -> *mut FfiSdkEngine {
    catch_ffi(std::ptr::null_mut(), || {
        let dir_str = match unsafe { parse_c_str(data_dir) } {
            Ok(s) => s,
            Err(_) => return std::ptr::null_mut(),
        };
        let pass_str = unsafe { parse_c_str_optional(password) }
            .ok()
            .flatten()
            .unwrap_or("");

        let path = PathBuf::from(dir_str);
        let approval = Arc::new(FfiApprovalHandler::new());

        let engine = match SdkEngine::open_or_init(path, pass_str, approval.clone()) {
            Ok(e) => Arc::new(e),
            Err(e) => {
                log::error!("Failed to initialize SdkEngine: {:?}", e);
                return std::ptr::null_mut();
            }
        };

        let runtime = match tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
        {
            Ok(rt) => rt,
            Err(e) => {
                log::error!("Failed to start Tokio runtime: {:?}", e);
                return std::ptr::null_mut();
            }
        };

        Box::into_raw(Box::new(FfiSdkEngine {
            engine,
            approval_handler: approval,
            runtime,
        }))
    })
}

/// Free an SdkEngine handle and release associated resources.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn e_wallet_engine_free(engine: *mut FfiSdkEngine) {
    if !engine.is_null() {
        unsafe {
            drop(Box::from_raw(engine));
        }
    }
}

mod approval;
mod dapp;
mod dto;
mod identity;
mod media;
mod nft;
mod pow;
mod wallet;

pub use approval::*;
pub use dapp::*;
pub use dto::*;
pub use identity::*;
pub use media::*;
pub use nft::*;
pub use pow::*;
pub use wallet::*;

// UNIT TESTS

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CStr;

    #[test]
    fn test_version_exports() {
        let v_ptr = lez_sdk_version();
        assert!(!v_ptr.is_null());
        let v_str = unsafe { CStr::from_ptr(v_ptr) }.to_str().unwrap();
        assert_eq!(v_str, env!("CARGO_PKG_VERSION"));

        let api_v = lez_sdk_api_version();
        assert_eq!(api_v, sdk_engine::API_VERSION);
    }

    #[test]
    fn test_ffi_engine_lifecycle_and_owner_flows() {
        let tmp_dir = std::env::temp_dir().join(format!("test_e_wallet_{}", uuid::Uuid::new_v4()));
        let _ = std::fs::create_dir_all(&tmp_dir);
        let path_str = CString::new(tmp_dir.to_str().unwrap()).unwrap();

        let engine = unsafe { e_wallet_engine_new(path_str.as_ptr()) };
        assert!(!engine.is_null());

        // Create wallet
        let pass_str = CString::new("testpass123").unwrap();
        let res_ptr = unsafe { e_wallet_create_wallet(engine, pass_str.as_ptr()) };
        assert!(!res_ptr.is_null());
        let res_str = unsafe { CStr::from_ptr(res_ptr) }.to_str().unwrap();
        let parsed: serde_json::Value = serde_json::from_str(res_str).unwrap();
        assert_eq!(parsed["ok"], true);
        assert!(parsed["mnemonic"].as_str().is_some());
        unsafe { e_wallet_free_string(res_ptr) };

        // Create public account
        let label_str = CString::new("test_public").unwrap();
        let acc_ptr = unsafe { e_wallet_create_account_public(engine, label_str.as_ptr()) };
        assert!(!acc_ptr.is_null());
        let acc_str = unsafe { CStr::from_ptr(acc_ptr) }.to_str().unwrap();
        let acc_json: serde_json::Value = serde_json::from_str(acc_str).unwrap();
        assert_eq!(acc_json["ok"], true);
        let pub_account_id = acc_json["account_id"].as_str().unwrap().to_string();
        unsafe { e_wallet_free_string(acc_ptr) };

        // List accounts
        let list_ptr = unsafe { e_wallet_list_all_accounts(engine) };
        assert!(!list_ptr.is_null());
        let list_str = unsafe { CStr::from_ptr(list_ptr) }.to_str().unwrap();
        let list_json: serde_json::Value = serde_json::from_str(list_str).unwrap();
        assert_eq!(list_json["ok"], true);
        assert!(!list_json["accounts"].as_array().unwrap().is_empty());
        unsafe { e_wallet_free_string(list_ptr) };

        // Connect dApp session
        let caller_str = CString::new("basecamp_demo").unwrap();
        let conn_ptr = unsafe { e_wallet_connect(engine, caller_str.as_ptr(), 1) };
        assert!(!conn_ptr.is_null());
        let conn_str = unsafe { CStr::from_ptr(conn_ptr) }.to_str().unwrap();
        let conn_json: serde_json::Value = serde_json::from_str(conn_str).unwrap();
        assert_eq!(conn_json["ok"], true);
        let session_id = conn_json["session_id"].as_str().unwrap().to_string();
        unsafe { e_wallet_free_string(conn_ptr) };

        let sess_cstr = CString::new(session_id.clone()).unwrap();
        let acc_cstr = CString::new(pub_account_id.clone()).unwrap();
        let grant_cstr = CString::new("read").unwrap();

        // Grant read access
        let grant_res_ptr = unsafe {
            e_wallet_grant_account(
                engine,
                sess_cstr.as_ptr(),
                acc_cstr.as_ptr(),
                grant_cstr.as_ptr(),
            )
        };
        let grant_res_str = unsafe { CStr::from_ptr(grant_res_ptr) }.to_str().unwrap();
        let grant_json: serde_json::Value = serde_json::from_str(grant_res_str).unwrap();
        assert_eq!(grant_json["ok"], true);
        unsafe { e_wallet_free_string(grant_res_ptr) };

        // Request Identity Grant
        let id_grant_cstr = CString::new("IdentityRead").unwrap();
        let id_req_ptr = unsafe {
            e_wallet_request_identity_access(engine, sess_cstr.as_ptr(), id_grant_cstr.as_ptr())
        };
        let id_req_str = unsafe { CStr::from_ptr(id_req_ptr) }.to_str().unwrap();
        let id_req_json: serde_json::Value = serde_json::from_str(id_req_str).unwrap();
        assert_eq!(id_req_json["ok"], true);
        unsafe { e_wallet_free_string(id_req_ptr) };

        // Get Identity Commitment
        let comm_ptr = unsafe { e_wallet_get_identity_commitment(engine, sess_cstr.as_ptr()) };
        let comm_str = unsafe { CStr::from_ptr(comm_ptr) }.to_str().unwrap();
        let comm_json: serde_json::Value = serde_json::from_str(comm_str).unwrap();
        assert_eq!(comm_json["ok"], true);
        assert!(comm_json["commitment"].as_str().is_some());
        unsafe { e_wallet_free_string(comm_ptr) };

        // Derive Scoped Nullifier
        let scope_cstr = CString::new("forum_gov_alpha").unwrap();
        let null_ptr = unsafe {
            e_wallet_derive_scoped_nullifier(engine, sess_cstr.as_ptr(), scope_cstr.as_ptr())
        };
        let null_str = unsafe { CStr::from_ptr(null_ptr) }.to_str().unwrap();
        let null_json: serde_json::Value = serde_json::from_str(null_str).unwrap();
        assert_eq!(null_json["ok"], true);
        assert_eq!(null_json["scope_id"], "forum_gov_alpha");
        assert!(null_json["nullifier"].as_str().is_some());
        unsafe { e_wallet_free_string(null_ptr) };

        // Cleanup
        unsafe { e_wallet_engine_free(engine) };
    }

    unsafe extern "C" fn mock_sync_reject_cb(
        _prompt_json: *const c_char,
        _user_data: *mut std::ffi::c_void,
    ) -> i32 {
        0 // reject immediately
    }

    unsafe extern "C" fn mock_deferred_cb(
        _prompt_json: *const c_char,
        _user_data: *mut std::ffi::c_void,
    ) -> i32 {
        -1 // deferred modal
    }

    #[test]
    fn test_ffi_approval_callback_sync_rejection() {
        let tmp_dir =
            std::env::temp_dir().join(format!("test_e_wallet_sync_rej_{}", uuid::Uuid::new_v4()));
        let _ = std::fs::create_dir_all(&tmp_dir);
        let path_str = CString::new(tmp_dir.to_str().unwrap()).unwrap();

        let engine = unsafe { e_wallet_engine_new(path_str.as_ptr()) };
        assert!(!engine.is_null());

        let cb_res = unsafe {
            e_wallet_set_approval_callback(engine, mock_sync_reject_cb, std::ptr::null_mut())
        };
        unsafe { e_wallet_free_string(cb_res) };

        let pass_str = CString::new("testpass123").unwrap();
        let _ = unsafe { e_wallet_create_wallet(engine, pass_str.as_ptr()) };
        let label = CString::new("alice").unwrap();
        let acc_ptr = unsafe { e_wallet_create_account_public(engine, label.as_ptr()) };
        let acc_str = unsafe { CStr::from_ptr(acc_ptr) }.to_str().unwrap();
        let acc_json: serde_json::Value = serde_json::from_str(acc_str).unwrap();
        let from_acc = acc_json["account_id"].as_str().unwrap().to_string();
        unsafe { e_wallet_free_string(acc_ptr) };

        let label_bob = CString::new("bob").unwrap();
        let bob_ptr = unsafe { e_wallet_create_account_public(engine, label_bob.as_ptr()) };
        let bob_str = unsafe { CStr::from_ptr(bob_ptr) }.to_str().unwrap();
        let bob_json: serde_json::Value = serde_json::from_str(bob_str).unwrap();
        let to_acc = bob_json["account_id"].as_str().unwrap().to_string();
        unsafe { e_wallet_free_string(bob_ptr) };

        let caller = CString::new("test_dapp").unwrap();
        let conn_ptr = unsafe { e_wallet_connect(engine, caller.as_ptr(), 1) };
        let conn_str = unsafe { CStr::from_ptr(conn_ptr) }.to_str().unwrap();
        let conn_json: serde_json::Value = serde_json::from_str(conn_str).unwrap();
        let sid = conn_json["session_id"].as_str().unwrap().to_string();
        unsafe { e_wallet_free_string(conn_ptr) };

        let sess_cstr = CString::new(sid).unwrap();
        let acc_cstr = CString::new(from_acc).unwrap();
        let grant_cstr = CString::new("propose").unwrap();
        let g_res = unsafe {
            e_wallet_grant_account(
                engine,
                sess_cstr.as_ptr(),
                acc_cstr.as_ptr(),
                grant_cstr.as_ptr(),
            )
        };
        unsafe { e_wallet_free_string(g_res) };

        let to_cstr = CString::new(to_acc).unwrap();
        let amt_cstr = CString::new("500").unwrap();
        let prop_ptr = unsafe {
            e_wallet_propose_native_transfer(
                engine,
                sess_cstr.as_ptr(),
                acc_cstr.as_ptr(),
                to_cstr.as_ptr(),
                amt_cstr.as_ptr(),
            )
        };
        let prop_str = unsafe { CStr::from_ptr(prop_ptr) }.to_str().unwrap();
        let prop_json: serde_json::Value = serde_json::from_str(prop_str).unwrap();
        assert_eq!(prop_json["ok"], true);
        let req_id = prop_json["request_id"].as_str().unwrap().to_string();
        unsafe { e_wallet_free_string(prop_ptr) };

        std::thread::sleep(std::time::Duration::from_millis(50));

        let req_cstr = CString::new(req_id).unwrap();
        let status_ptr = unsafe { e_wallet_get_request_status(engine, req_cstr.as_ptr()) };
        let status_str = unsafe { CStr::from_ptr(status_ptr) }.to_str().unwrap();
        let status_json: serde_json::Value = serde_json::from_str(status_str).unwrap();
        assert_eq!(status_json["ok"], true);
        assert_eq!(status_json["status"], "rejected");
        unsafe { e_wallet_free_string(status_ptr) };

        unsafe { e_wallet_engine_free(engine) };
    }

    #[test]
    fn test_ffi_approval_callback_async_deferred_resolution() {
        let tmp_dir =
            std::env::temp_dir().join(format!("test_e_wallet_async_def_{}", uuid::Uuid::new_v4()));
        let _ = std::fs::create_dir_all(&tmp_dir);
        let path_str = CString::new(tmp_dir.to_str().unwrap()).unwrap();

        let engine = unsafe { e_wallet_engine_new(path_str.as_ptr()) };
        assert!(!engine.is_null());

        let cb_res = unsafe {
            e_wallet_set_approval_callback(engine, mock_deferred_cb, std::ptr::null_mut())
        };
        unsafe { e_wallet_free_string(cb_res) };

        let pass_str = CString::new("testpass123").unwrap();
        let _ = unsafe { e_wallet_create_wallet(engine, pass_str.as_ptr()) };
        let label = CString::new("alice").unwrap();
        let acc_ptr = unsafe { e_wallet_create_account_public(engine, label.as_ptr()) };
        let acc_str = unsafe { CStr::from_ptr(acc_ptr) }.to_str().unwrap();
        let acc_json: serde_json::Value = serde_json::from_str(acc_str).unwrap();
        let from_acc = acc_json["account_id"].as_str().unwrap().to_string();
        unsafe { e_wallet_free_string(acc_ptr) };

        let label_bob = CString::new("bob").unwrap();
        let bob_ptr = unsafe { e_wallet_create_account_public(engine, label_bob.as_ptr()) };
        let bob_str = unsafe { CStr::from_ptr(bob_ptr) }.to_str().unwrap();
        let bob_json: serde_json::Value = serde_json::from_str(bob_str).unwrap();
        let to_acc = bob_json["account_id"].as_str().unwrap().to_string();
        unsafe { e_wallet_free_string(bob_ptr) };

        let caller = CString::new("test_dapp").unwrap();
        let conn_ptr = unsafe { e_wallet_connect(engine, caller.as_ptr(), 1) };
        let conn_str = unsafe { CStr::from_ptr(conn_ptr) }.to_str().unwrap();
        let conn_json: serde_json::Value = serde_json::from_str(conn_str).unwrap();
        let sid = conn_json["session_id"].as_str().unwrap().to_string();
        unsafe { e_wallet_free_string(conn_ptr) };

        let sess_cstr = CString::new(sid).unwrap();
        let acc_cstr = CString::new(from_acc).unwrap();
        let grant_cstr = CString::new("propose").unwrap();
        let g_res = unsafe {
            e_wallet_grant_account(
                engine,
                sess_cstr.as_ptr(),
                acc_cstr.as_ptr(),
                grant_cstr.as_ptr(),
            )
        };
        unsafe { e_wallet_free_string(g_res) };

        let to_cstr = CString::new(to_acc).unwrap();
        let amt_cstr = CString::new("1000").unwrap();
        let prop_ptr = unsafe {
            e_wallet_propose_native_transfer(
                engine,
                sess_cstr.as_ptr(),
                acc_cstr.as_ptr(),
                to_cstr.as_ptr(),
                amt_cstr.as_ptr(),
            )
        };
        let prop_str = unsafe { CStr::from_ptr(prop_ptr) }.to_str().unwrap();
        let prop_json: serde_json::Value = serde_json::from_str(prop_str).unwrap();
        assert_eq!(prop_json["ok"], true);
        let req_id = prop_json["request_id"].as_str().unwrap().to_string();
        unsafe { e_wallet_free_string(prop_ptr) };

        std::thread::sleep(std::time::Duration::from_millis(50));

        let req_cstr = CString::new(req_id.clone()).unwrap();
        let status_ptr = unsafe { e_wallet_get_request_status(engine, req_cstr.as_ptr()) };
        let status_str = unsafe { CStr::from_ptr(status_ptr) }.to_str().unwrap();
        let status_json: serde_json::Value = serde_json::from_str(status_str).unwrap();
        assert_eq!(status_json["ok"], true);
        assert_eq!(status_json["status"], "pending_approval");
        unsafe { e_wallet_free_string(status_ptr) };

        // Host submits decision: 0 (Reject)
        let dec_ptr = unsafe { e_wallet_submit_approval_decision(engine, req_cstr.as_ptr(), 0) };
        let dec_str = unsafe { CStr::from_ptr(dec_ptr) }.to_str().unwrap();
        let dec_json: serde_json::Value = serde_json::from_str(dec_str).unwrap();
        assert_eq!(dec_json["ok"], true);
        unsafe { e_wallet_free_string(dec_ptr) };

        std::thread::sleep(std::time::Duration::from_millis(50));

        let status_ptr2 = unsafe { e_wallet_get_request_status(engine, req_cstr.as_ptr()) };
        let status_str2 = unsafe { CStr::from_ptr(status_ptr2) }.to_str().unwrap();
        let status_json2: serde_json::Value = serde_json::from_str(status_str2).unwrap();
        assert_eq!(status_json2["ok"], true);
        assert_eq!(status_json2["status"], "rejected");
        unsafe { e_wallet_free_string(status_ptr2) };

        unsafe { e_wallet_engine_free(engine) };
    }

    fn read_and_free_json(ptr: *mut c_char) -> serde_json::Value {
        assert!(!ptr.is_null());
        let s = unsafe { CStr::from_ptr(ptr) }.to_str().unwrap().to_string();
        unsafe { e_wallet_free_string(ptr) };
        serde_json::from_str(&s).unwrap()
    }

    #[test]
    fn test_ffi_seed_vault_backup_and_reveal_lifecycle() {
        let tmp_dir =
            std::env::temp_dir().join(format!("test_e_wallet_seed_vault_{}", uuid::Uuid::new_v4()));
        let _ = std::fs::create_dir_all(&tmp_dir);
        let path_str = CString::new(tmp_dir.to_str().unwrap()).unwrap();

        let engine = unsafe { e_wallet_engine_new(path_str.as_ptr()) };
        assert!(!engine.is_null());

        let pass1 = CString::new("initial-pass-123").unwrap();
        let created = read_and_free_json(unsafe { e_wallet_create_wallet(engine, pass1.as_ptr()) });
        assert_eq!(created["ok"], true);
        let original_mnemonic = created["mnemonic"].as_str().unwrap().to_string();

        let info1 = read_and_free_json(unsafe { e_wallet_sdk_info(engine) });
        assert_eq!(info1["ok"], true);
        assert_eq!(info1["has_seed_vault"], true);
        assert_eq!(info1["seed_backed_up"], false);

        let wrong = CString::new("wrong-pass-123").unwrap();
        let exp_wrong =
            read_and_free_json(unsafe { e_wallet_export_mnemonic(engine, wrong.as_ptr()) });
        assert_eq!(exp_wrong["ok"], false);

        let exp_ok =
            read_and_free_json(unsafe { e_wallet_export_mnemonic(engine, pass1.as_ptr()) });
        assert_eq!(exp_ok["ok"], true);
        assert_eq!(exp_ok["mnemonic"], original_mnemonic);

        let mark_res = read_and_free_json(unsafe { e_wallet_set_seed_backed_up(engine, true) });
        assert_eq!(mark_res["ok"], true);
        let info2 = read_and_free_json(unsafe { e_wallet_sdk_info(engine) });
        assert_eq!(info2["seed_backed_up"], true);

        let pass2 = CString::new("rotated-pass-456").unwrap();
        let chg_res = read_and_free_json(unsafe {
            e_wallet_change_password(engine, pass1.as_ptr(), pass2.as_ptr())
        });
        assert_eq!(chg_res["ok"], true);

        let exp_old =
            read_and_free_json(unsafe { e_wallet_export_mnemonic(engine, pass1.as_ptr()) });
        assert_eq!(exp_old["ok"], false);
        let exp_new =
            read_and_free_json(unsafe { e_wallet_export_mnemonic(engine, pass2.as_ptr()) });
        assert_eq!(exp_new["ok"], true);
        assert_eq!(exp_new["mnemonic"], original_mnemonic);

        let lock_res = read_and_free_json(unsafe { e_wallet_lock(engine) });
        assert_eq!(lock_res["ok"], true);
        let exp_locked =
            read_and_free_json(unsafe { e_wallet_export_mnemonic(engine, pass2.as_ptr()) });
        assert_eq!(exp_locked["ok"], false);

        let unlock_res = read_and_free_json(unsafe { e_wallet_unlock(engine, pass2.as_ptr()) });
        assert_eq!(unlock_res["ok"], true);
        let exp_unlocked =
            read_and_free_json(unsafe { e_wallet_export_mnemonic(engine, pass2.as_ptr()) });
        assert_eq!(exp_unlocked["ok"], true);
        assert_eq!(exp_unlocked["mnemonic"], original_mnemonic);

        let restored_phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art";
        let mnem_cstr = CString::new(restored_phrase).unwrap();
        let rest_res = read_and_free_json(unsafe {
            e_wallet_restore_wallet(engine, mnem_cstr.as_ptr(), pass2.as_ptr())
        });
        assert_eq!(rest_res["ok"], true);
        let info3 = read_and_free_json(unsafe { e_wallet_sdk_info(engine) });
        assert_eq!(info3["has_seed_vault"], true);
        assert_eq!(info3["seed_backed_up"], true);
        let exp_restored =
            read_and_free_json(unsafe { e_wallet_export_mnemonic(engine, pass2.as_ptr()) });
        assert_eq!(exp_restored["mnemonic"], restored_phrase);

        unsafe { e_wallet_engine_free(engine) };
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn test_ffi_restore_over_existing_locked_keystore_with_new_password() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "test_e_wallet_restore_locked_{}",
            uuid::Uuid::new_v4()
        ));
        let _ = std::fs::create_dir_all(&tmp_dir);
        let path_str = CString::new(tmp_dir.to_str().unwrap()).unwrap();

        // 1. Create an initial encrypted wallet under old_pass
        let engine1 = unsafe { e_wallet_engine_new(path_str.as_ptr()) };
        assert!(!engine1.is_null());
        let old_pass = CString::new("old-vault-pass-123").unwrap();
        let created =
            read_and_free_json(unsafe { e_wallet_create_wallet(engine1, old_pass.as_ptr()) });
        assert_eq!(created["ok"], true);
        unsafe { e_wallet_engine_free(engine1) };

        // Simulate a v0.4.2 legacy keystore (no seed_vault.json)
        let _ = std::fs::remove_file(tmp_dir.join("seed_vault.json"));

        // 2. Cold-start reopen in locked mode (empty password)
        let engine2 = unsafe { e_wallet_engine_new(path_str.as_ptr()) };
        assert!(!engine2.is_null());
        let info_locked = read_and_free_json(unsafe { e_wallet_sdk_info(engine2) });
        assert_eq!(info_locked["ok"], true);
        assert_eq!(info_locked["wallet_locked"], true);
        assert_eq!(info_locked["has_seed_vault"], false);

        // Wrong password change_password while locked must fail with WalletLocked
        let new_pass = CString::new("brand-new-pass-999").unwrap();
        let chg_locked = read_and_free_json(unsafe {
            e_wallet_change_password(engine2, old_pass.as_ptr(), new_pass.as_ptr())
        });
        assert_eq!(chg_locked["ok"], false);

        // 3. Restore from 24-word seed with a completely different new password
        let restored_phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art";
        let mnem_cstr = CString::new(restored_phrase).unwrap();
        let rest_res = read_and_free_json(unsafe {
            e_wallet_restore_wallet(engine2, mnem_cstr.as_ptr(), new_pass.as_ptr())
        });
        assert_eq!(
            rest_res["ok"], true,
            "restore_wallet failed: {:?}",
            rest_res
        );

        // 4. Verify SeedVault was created and backed_up == true
        let info_restored = read_and_free_json(unsafe { e_wallet_sdk_info(engine2) });
        assert_eq!(info_restored["wallet_locked"], false);
        assert_eq!(info_restored["has_seed_vault"], true);
        assert_eq!(info_restored["seed_backed_up"], true);

        // Same password change must be rejected
        let chg_same = read_and_free_json(unsafe {
            e_wallet_change_password(engine2, new_pass.as_ptr(), new_pass.as_ptr())
        });
        assert_eq!(chg_same["ok"], false);

        // Wrong current password change must be rejected
        let chg_wrong = read_and_free_json(unsafe {
            e_wallet_change_password(
                engine2,
                old_pass.as_ptr(),
                CString::new("another-pass-777").unwrap().as_ptr(),
            )
        });
        assert_eq!(chg_wrong["ok"], false);

        unsafe { e_wallet_engine_free(engine2) };

        // 5. Cold-start reopen again: old_pass fails, new_pass succeeds and exports restored_phrase
        let engine3 = unsafe { e_wallet_engine_new(path_str.as_ptr()) };
        assert!(!engine3.is_null());
        let unlock_old = read_and_free_json(unsafe { e_wallet_unlock(engine3, old_pass.as_ptr()) });
        assert_eq!(unlock_old["ok"], false);
        let unlock_new = read_and_free_json(unsafe { e_wallet_unlock(engine3, new_pass.as_ptr()) });
        assert_eq!(unlock_new["ok"], true);
        let exp =
            read_and_free_json(unsafe { e_wallet_export_mnemonic(engine3, new_pass.as_ptr()) });
        assert_eq!(exp["ok"], true);
        assert_eq!(exp["mnemonic"], restored_phrase);

        unsafe { e_wallet_engine_free(engine3) };
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn test_ffi_nft_programs_discovery_and_transfer_validation() {
        let tmp_dir =
            std::env::temp_dir().join(format!("test_e_wallet_nft_{}", uuid::Uuid::new_v4()));
        let _ = std::fs::create_dir_all(&tmp_dir);
        let path_str = CString::new(tmp_dir.to_str().unwrap()).unwrap();

        let engine = unsafe { e_wallet_engine_new(path_str.as_ptr()) };
        assert!(!engine.is_null());

        let pass = CString::new("nft-pass-123").unwrap();
        let created = read_and_free_json(unsafe { e_wallet_create_wallet(engine, pass.as_ptr()) });
        assert_eq!(created["ok"], true);

        let priv_label = CString::new("Vault NFT").unwrap();
        let priv_res = read_and_free_json(unsafe {
            e_wallet_create_account_private(engine, priv_label.as_ptr())
        });
        assert_eq!(priv_res["ok"], true);
        let priv_id = priv_res["account_id"].as_str().unwrap().to_string();

        let pub_label = CString::new("Public Dest").unwrap();
        let pub_res = read_and_free_json(unsafe {
            e_wallet_create_account_public(engine, pub_label.as_ptr())
        });
        assert_eq!(pub_res["ok"], true);
        let pub_id = pub_res["account_id"].as_str().unwrap().to_string();

        // Default canonical LEZ v0.4 NFT program is always present.
        let progs = read_and_free_json(unsafe { e_wallet_list_nft_programs(engine) });
        assert_eq!(progs["ok"], true);
        let list = progs["programs"].as_array().unwrap();
        assert!(
            list.iter()
                .any(|v| v.as_str() == Some(sdk_engine::DEFAULT_NFT_PROGRAM_ID))
        );

        // Register custom NFT program ID.
        let custom_prog = AccountId::new([9u8; 32]).to_string();
        let custom_cstr = CString::new(custom_prog.as_str()).unwrap();
        let reg = read_and_free_json(unsafe {
            e_wallet_register_nft_program(engine, custom_cstr.as_ptr())
        });
        assert_eq!(reg["ok"], true);

        let progs2 = read_and_free_json(unsafe { e_wallet_list_nft_programs(engine) });
        assert!(
            progs2["programs"]
                .as_array()
                .unwrap()
                .iter()
                .any(|v| v.as_str() == Some(custom_prog.as_str()))
        );

        // Empty NFT listing & collections succeed on fresh keystore without network errors failing empty private views.
        let priv_cstr = CString::new(priv_id.clone()).unwrap();
        let nfts = read_and_free_json(unsafe {
            e_wallet_list_all_nfts(engine, priv_cstr.as_ptr(), false)
        });
        assert_eq!(nfts["ok"], true);
        assert!(nfts["nfts"].as_array().unwrap().is_empty());

        let cols = read_and_free_json(unsafe {
            e_wallet_list_all_nft_collections(engine, priv_cstr.as_ptr())
        });
        assert_eq!(cols["ok"], true);
        assert!(cols["collections"].as_array().unwrap().is_empty());

        // Proposing transfer of an unowned private NFT holding must be rejected before approval.
        let caller = CString::new("nft_dapp").unwrap();
        let conn = read_and_free_json(unsafe { e_wallet_connect(engine, caller.as_ptr(), 1) });
        let sid = CString::new(conn["session_id"].as_str().unwrap()).unwrap();
        let grant_kind = CString::new("propose").unwrap();
        let _ = read_and_free_json(unsafe {
            e_wallet_grant_account(
                engine,
                sid.as_ptr(),
                priv_cstr.as_ptr(),
                grant_kind.as_ptr(),
            )
        });

        // Fungible "propose" alone must be rejected by NFT transfer (requires explicit nft_propose_transfer).
        let to_cstr = CString::new(pub_id).unwrap();
        let reject_fungible_only = read_and_free_json(unsafe {
            e_wallet_propose_nft_transfer(
                engine,
                sid.as_ptr(),
                priv_cstr.as_ptr(),
                to_cstr.as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
            )
        });
        assert_eq!(reject_fungible_only["ok"], false);
        assert!(
            reject_fungible_only["error"]
                .as_str()
                .unwrap_or("")
                .contains("InsufficientGrant"),
            "expected InsufficientGrant without nft_propose_transfer, got {:?}",
            reject_fungible_only
        );

        // Grant explicit nft_propose_transfer -> passes capability check and rejects unowned holding.
        let nft_grant_kind = CString::new("nft_propose_transfer").unwrap();
        let g2 = read_and_free_json(unsafe {
            e_wallet_grant_account(
                engine,
                sid.as_ptr(),
                priv_cstr.as_ptr(),
                nft_grant_kind.as_ptr(),
            )
        });
        assert_eq!(g2["ok"], true);
        let reject_tx = read_and_free_json(unsafe {
            e_wallet_propose_nft_transfer(
                engine,
                sid.as_ptr(),
                priv_cstr.as_ptr(),
                to_cstr.as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
            )
        });
        assert_eq!(reject_tx["ok"], false);
        assert!(
            !reject_tx["error"]
                .as_str()
                .unwrap_or("")
                .contains("InsufficientGrant"),
            "expected ownership error rather than InsufficientGrant, got {:?}",
            reject_tx
        );

        unsafe { e_wallet_engine_free(engine) };
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn test_ffi_media_policy_blocking_and_staging_ingest() {
        let tmp_dir =
            std::env::temp_dir().join(format!("test_e_wallet_media_{}", uuid::Uuid::new_v4()));
        let _ = std::fs::create_dir_all(&tmp_dir);
        let path_str = CString::new(tmp_dir.to_str().unwrap()).unwrap();

        let engine = unsafe { e_wallet_engine_new(path_str.as_ptr()) };
        assert!(!engine.is_null());

        let pass_str = CString::new("mediapass123").unwrap();
        let create_json =
            read_and_free_json(unsafe { e_wallet_create_wallet(engine, pass_str.as_ptr()) });
        assert_eq!(create_json["ok"], true);

        let pol_json = read_and_free_json(unsafe { e_wallet_get_media_privacy_policy(engine) });
        assert_eq!(pol_json["ok"], true);
        assert_eq!(pol_json["centralized_media_fetch_enabled"], true);
        assert_eq!(
            pol_json["allow_centralized_media_for_private_accounts"],
            false
        );

        let http_uri = CString::new("https://cdn.example.invalid/nft.json").unwrap();
        let res_json = read_and_free_json(unsafe {
            e_wallet_resolve_nft_metadata(engine, http_uri.as_ptr(), std::ptr::null(), true)
        });
        assert_eq!(res_json["ok"], true);
        assert_eq!(res_json["status"], "centralized_blocked_private");

        let logos_uri = CString::new("logos://zDz1234567890abcdef").unwrap();
        let kind_meta = CString::new("metadata").unwrap();
        let st_json = read_and_free_json(unsafe {
            e_wallet_prepare_media_staging_path(engine, logos_uri.as_ptr(), kind_meta.as_ptr())
        });
        assert_eq!(st_json["ok"], true);
        let staging_path = st_json["staging_path"].as_str().unwrap().to_string();
        std::fs::write(
            &staging_path,
            br#"{"name":"Stage NFT","description":"Ingested via storage_module"}"#,
        )
        .unwrap();

        let c_staging = CString::new(staging_path).unwrap();
        let c_mime = CString::new("application/json").unwrap();
        let ing_json = read_and_free_json(unsafe {
            e_wallet_ingest_nft_media_file(
                engine,
                logos_uri.as_ptr(),
                kind_meta.as_ptr(),
                c_staging.as_ptr(),
                c_mime.as_ptr(),
                std::ptr::null(),
                true,
            )
        });
        assert_eq!(ing_json["ok"], true);
        assert_eq!(ing_json["parsed_metadata"]["name"], "Stage NFT");

        let cached_json = read_and_free_json(unsafe {
            e_wallet_resolve_nft_metadata(engine, logos_uri.as_ptr(), std::ptr::null(), true)
        });
        assert_eq!(cached_json["ok"], true);
        assert_eq!(cached_json["status"], "cached");

        let set_json = read_and_free_json(unsafe {
            e_wallet_set_media_privacy_policy(engine, false, false, std::ptr::null())
        });
        assert_eq!(set_json["ok"], true);
        assert_eq!(set_json["centralized_media_fetch_enabled"], false);

        unsafe { e_wallet_engine_free(engine) };
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn test_ffi_nft_membership_proof_errors_and_verification() {
        let tmp_dir =
            std::env::temp_dir().join(format!("test_e_wallet_proof_ffi_{}", uuid::Uuid::new_v4()));
        let _ = std::fs::create_dir_all(&tmp_dir);
        let path_str = CString::new(tmp_dir.to_str().unwrap()).unwrap();

        let engine = unsafe { e_wallet_engine_new(path_str.as_ptr()) };
        assert!(!engine.is_null());

        let pass_str = CString::new("proofpass123").unwrap();
        let create_json =
            read_and_free_json(unsafe { e_wallet_create_wallet(engine, pass_str.as_ptr()) });
        assert_eq!(create_json["ok"], true);

        let col_id = AccountId::new([0x22_u8; 32]).to_string();
        let c_col = CString::new(col_id.as_str()).unwrap();
        let c_ctx = CString::new("ffi-token-gate").unwrap();

        // Generating proof without holding any NFT in collection must return NOT_A_MEMBER.
        let gen_err = read_and_free_json(unsafe {
            e_wallet_generate_nft_membership_proof(
                engine,
                c_col.as_ptr(),
                c_ctx.as_ptr(),
                1200,
                std::ptr::null(),
            )
        });
        assert_eq!(gen_err["ok"], false);
        assert_eq!(gen_err["code"], "NOT_A_MEMBER");

        // Verifying malformed payload must return MALFORMED_PROOF deterministically.
        let c_malformed = CString::new("not-valid-json-or-borsh").unwrap();
        let c_opts = CString::new(r#"{"current_block": 150}"#).unwrap();
        let mal_res = read_and_free_json(unsafe {
            e_wallet_verify_nft_membership_proof(
                engine,
                c_malformed.as_ptr(),
                c_col.as_ptr(),
                c_ctx.as_ptr(),
                c_opts.as_ptr(),
            )
        });
        assert_eq!(mal_res["ok"], true);
        assert_eq!(mal_res["valid"], false);
        assert_eq!(mal_res["code"], "MALFORMED_PROOF");

        // Construct a real GK-MultiTag proof and verify VALID, CONTEXT_MISMATCH, PROOF_EXPIRED,
        // PROOF_SUPERSEDED, and INVALID_PROOF cleanly through FFI.
        let nft_prog = AccountId::from_str(sdk_engine::DEFAULT_NFT_PROGRAM_ID).unwrap();
        let col_acc = AccountId::from_str(&col_id).unwrap();
        let (ctx_bytes, _) = sdk_engine::nft::proof::parse_context_id("ffi-token-gate").unwrap();
        let sk = nft_membership_prover::MemberSecretKey::derive(
            &[0x11_u8; 32],
            nft_prog.value(),
            col_acc.value(),
            &[0x33_u8; 32],
        )
        .unwrap();
        let ring = vec![sk.public_key_bytes()];
        let mut rng = rand::rngs::OsRng;
        let proof_e0 = nft_membership_prover::generate_membership_proof(
            &nft_membership_prover::ProveInput {
                secret_key: &sk,
                nft_program_id: *nft_prog.value(),
                collection_id: *col_acc.value(),
                anchor_block_id: 100,
                expires_at_block: 500,
                context_id: ctx_bytes,
                epoch: 0,
                revocation_depth: 0,
                ring_keys: &ring,
            },
            &mut rng,
        )
        .unwrap();
        let proof_e1 = nft_membership_prover::generate_membership_proof(
            &nft_membership_prover::ProveInput {
                secret_key: &sk,
                nft_program_id: *nft_prog.value(),
                collection_id: *col_acc.value(),
                anchor_block_id: 100,
                expires_at_block: 500,
                context_id: ctx_bytes,
                epoch: 1,
                revocation_depth: 1,
                ring_keys: &ring,
            },
            &mut rng,
        )
        .unwrap();

        let bundle = sdk_engine::GeneratedMembershipProof {
            protocol: "Wallez-NFT-Membership-v1".into(),
            scheme: "GK-MultiTag (Ristretto255 + SHA-256)".into(),
            nft_program_id: nft_prog,
            collection_id: col_acc,
            context_label: Some("ffi-token-gate".into()),
            context_id_hex: hex::encode(ctx_bytes),
            anchor_block_id: 100,
            expires_at_block: 500,
            epoch: 0,
            set_root_hex: hex::encode(proof_e0.public_inputs.set_root),
            context_nullifier_hex: hex::encode(proof_e0.context_nullifier),
            current_epoch_tag_hex: hex::encode(proof_e0.current_epoch_tag),
            prior_revocation_tags_hex: Vec::new(),
            ring_size: 1,
            ring_keys_hex: vec![hex::encode(sk.public_key_bytes())],
            proof_size_bytes: 0,
            proving_time_ms: 0.0,
            proof_borsh_hex: String::new(),
            proof: proof_e0.clone(),
        };
        let c_bundle = CString::new(serde_json::to_string(&bundle).unwrap()).unwrap();

        // VALID
        let ok_res = read_and_free_json(unsafe {
            e_wallet_verify_nft_membership_proof(
                engine,
                c_bundle.as_ptr(),
                c_col.as_ptr(),
                c_ctx.as_ptr(),
                c_opts.as_ptr(),
            )
        });
        assert_eq!(ok_res["ok"], true);
        assert_eq!(ok_res["valid"], true);
        assert_eq!(ok_res["code"], "VALID");

        // CONTEXT_MISMATCH
        let c_other_ctx = CString::new("other-context").unwrap();
        let ctx_err = read_and_free_json(unsafe {
            e_wallet_verify_nft_membership_proof(
                engine,
                c_bundle.as_ptr(),
                c_col.as_ptr(),
                c_other_ctx.as_ptr(),
                c_opts.as_ptr(),
            )
        });
        assert_eq!(ctx_err["valid"], false);
        assert_eq!(ctx_err["code"], "CONTEXT_MISMATCH");

        // PROOF_EXPIRED
        let c_exp_opts = CString::new(r#"{"current_block": 500}"#).unwrap();
        let exp_err = read_and_free_json(unsafe {
            e_wallet_verify_nft_membership_proof(
                engine,
                c_bundle.as_ptr(),
                c_col.as_ptr(),
                c_ctx.as_ptr(),
                c_exp_opts.as_ptr(),
            )
        });
        assert_eq!(exp_err["valid"], false);
        assert_eq!(exp_err["code"], "PROOF_EXPIRED");

        // PROOF_SUPERSEDED
        let sup_opts_json = serde_json::json!({
            "current_block": 150,
            "revoked_epoch_tags_hex": [hex::encode(proof_e1.prior_revocation_tags[0])]
        })
        .to_string();
        let c_sup_opts = CString::new(sup_opts_json).unwrap();
        let sup_err = read_and_free_json(unsafe {
            e_wallet_verify_nft_membership_proof(
                engine,
                c_bundle.as_ptr(),
                c_col.as_ptr(),
                c_ctx.as_ptr(),
                c_sup_opts.as_ptr(),
            )
        });
        assert_eq!(sup_err["valid"], false);
        assert_eq!(sup_err["code"], "PROOF_SUPERSEDED");

        // INVALID_PROOF (tampered scalar)
        let mut tampered_bundle = bundle;
        tampered_bundle.proof.zd[0] ^= 0x01;
        let c_tampered = CString::new(serde_json::to_string(&tampered_bundle).unwrap()).unwrap();
        let inv_err = read_and_free_json(unsafe {
            e_wallet_verify_nft_membership_proof(
                engine,
                c_tampered.as_ptr(),
                c_col.as_ptr(),
                c_ctx.as_ptr(),
                c_opts.as_ptr(),
            )
        });
        assert_eq!(inv_err["valid"], false);
        assert_eq!(inv_err["code"], "INVALID_PROOF");

        unsafe { e_wallet_engine_free(engine) };
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn test_ffi_proof_only_isolation_unbundled_grants_and_revocation() {
        let tmp_dir =
            std::env::temp_dir().join(format!("test_e_wallet_proof_only_{}", uuid::Uuid::new_v4()));
        let _ = std::fs::create_dir_all(&tmp_dir);
        let path_str = CString::new(tmp_dir.to_str().unwrap()).unwrap();

        let engine = unsafe { e_wallet_engine_new(path_str.as_ptr()) };
        assert!(!engine.is_null());

        let cb_res = unsafe {
            e_wallet_set_approval_callback(engine, mock_sync_reject_cb, std::ptr::null_mut())
        };
        unsafe { e_wallet_free_string(cb_res) };

        let pass = CString::new("proof-only-ffi-pass").unwrap();
        assert_eq!(
            read_and_free_json(unsafe { e_wallet_create_wallet(engine, pass.as_ptr()) })["ok"],
            true
        );

        let pub_res = read_and_free_json(unsafe {
            e_wallet_create_account_public(engine, CString::new("Holder").unwrap().as_ptr())
        });
        assert_eq!(pub_res["ok"], true);
        let pub_id = pub_res["account_id"].as_str().unwrap().to_string();

        let conn = read_and_free_json(unsafe {
            e_wallet_connect(engine, CString::new("token_gate_app").unwrap().as_ptr(), 1)
        });
        assert_eq!(conn["ok"], true);
        let sid_str = conn["session_id"].as_str().unwrap().to_string();
        let c_sid = CString::new(sid_str.as_str()).unwrap();
        let c_acc = CString::new(pub_id.as_str()).unwrap();

        // Grant ProofOnly capability without account access.
        let cap_proof = CString::new("nft_membership_proof").unwrap();
        let grant_res = read_and_free_json(unsafe {
            e_wallet_grant_session_capability(
                engine,
                c_sid.as_ptr(),
                std::ptr::null(),
                cap_proof.as_ptr(),
            )
        });
        assert_eq!(grant_res["ok"], true);

        // Session list reports human-readable label, disclosure, and proof_only=true.
        let sessions_res = read_and_free_json(unsafe { e_wallet_list_sessions(engine) });
        assert_eq!(sessions_res["ok"], true);
        let sess_obj = sessions_res["sessions"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["session_id"].as_str() == Some(sid_str.as_str()))
            .expect("session should be listed");
        assert_eq!(sess_obj["proof_only"], true);
        assert!(sess_obj["grants"].as_array().unwrap().is_empty());
        let caps = sess_obj["capabilities"].as_array().unwrap();
        assert_eq!(caps.len(), 1);
        assert_eq!(caps[0]["kind"], "nft_membership_proof");
        assert!(!caps[0]["label"].as_str().unwrap_or("").is_empty());
        assert!(
            caps[0]["disclosure"]
                .as_str()
                .unwrap_or("")
                .contains("membership proofs")
        );

        // ProofOnly cannot enumerate accounts, read balances, list NFTs, or propose transfers.
        assert_eq!(
            read_and_free_json(unsafe { e_wallet_list_accounts(engine, c_sid.as_ptr()) })["ok"],
            false
        );
        assert_eq!(
            read_and_free_json(unsafe {
                e_wallet_get_balance(engine, c_sid.as_ptr(), c_acc.as_ptr())
            })["ok"],
            false
        );
        assert_eq!(
            read_and_free_json(unsafe {
                e_wallet_dapp_list_nfts(engine, c_sid.as_ptr(), c_acc.as_ptr(), false)
            })["ok"],
            false
        );
        assert_eq!(
            read_and_free_json(unsafe {
                e_wallet_dapp_list_nft_collections(engine, c_sid.as_ptr(), c_acc.as_ptr())
            })["ok"],
            false
        );
        assert_eq!(
            read_and_free_json(unsafe {
                e_wallet_propose_native_transfer(
                    engine,
                    c_sid.as_ptr(),
                    c_acc.as_ptr(),
                    c_acc.as_ptr(),
                    CString::new("10").unwrap().as_ptr(),
                )
            })["ok"],
            false
        );
        assert_eq!(
            read_and_free_json(unsafe {
                e_wallet_propose_nft_transfer(
                    engine,
                    c_sid.as_ptr(),
                    c_acc.as_ptr(),
                    c_acc.as_ptr(),
                    std::ptr::null(),
                    std::ptr::null(),
                )
            })["ok"],
            false
        );

        // ProofOnly CAN submit a membership proof approval request (rejected by callback -> status "rejected").
        let c_col = CString::new(AccountId::new([0x44; 32]).to_string()).unwrap();
        let c_ctx = CString::new("ffi-proof-only-gate").unwrap();
        let proof_req = read_and_free_json(unsafe {
            e_wallet_dapp_request_membership_proof(
                engine,
                c_sid.as_ptr(),
                c_col.as_ptr(),
                c_ctx.as_ptr(),
                600,
                std::ptr::null(),
            )
        });
        assert_eq!(proof_req["ok"], true);
        let req_id = CString::new(proof_req["request_id"].as_str().unwrap()).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(50));
        let st_res =
            read_and_free_json(unsafe { e_wallet_get_request_status(engine, req_id.as_ptr()) });
        assert_eq!(st_res["status"], "rejected");

        // Individual capability revocation revokes ProofOnly cleanly.
        let rev_res = read_and_free_json(unsafe {
            e_wallet_revoke_session_grant(
                engine,
                c_sid.as_ptr(),
                std::ptr::null(),
                cap_proof.as_ptr(),
            )
        });
        assert_eq!(rev_res["ok"], true);
        assert_eq!(rev_res["revoked"], true);

        let proof_req_after = read_and_free_json(unsafe {
            e_wallet_dapp_request_membership_proof(
                engine,
                c_sid.as_ptr(),
                c_col.as_ptr(),
                c_ctx.as_ptr(),
                600,
                std::ptr::null(),
            )
        });
        assert_eq!(proof_req_after["ok"], false);

        // Gate inspection validation and ProofOnly check for gate proof submission.
        let bad_gate_state = read_and_free_json(unsafe {
            e_wallet_get_nft_gate_state(
                engine,
                CString::new("not-an-account-id").unwrap().as_ptr(),
                std::ptr::null(),
            )
        });
        assert_eq!(bad_gate_state["ok"], false);

        let c_gate = CString::new(AccountId::new([0x55; 32]).to_string()).unwrap();
        let c_gate_prog = CString::new(AccountId::new([0x56; 32]).to_string()).unwrap();
        let c_sub = CString::new("c8e4d91a-7b32-4f68-9e14-2a5d8c3f7b01").unwrap();
        let c_payload = CString::new("malformed").unwrap();
        let denied_gate_submit = read_and_free_json(unsafe {
            e_wallet_dapp_submit_nft_gate_proof(
                engine,
                c_sid.as_ptr(),
                c_gate.as_ptr(),
                c_gate_prog.as_ptr(),
                c_ctx.as_ptr(),
                c_sub.as_ptr(),
                c_payload.as_ptr(),
            )
        });
        assert_eq!(denied_gate_submit["ok"], false);

        unsafe { e_wallet_engine_free(engine) };
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }
}
