use crate::*;
use sdk_engine::NftMetadataStandard;
use sdk_engine::media::MediaKind;
use std::path::Path;

fn parse_metadata_standard_opt(ptr: *const c_char) -> Result<NftMetadataStandard, String> {
    match unsafe { parse_c_str_optional(ptr) } {
        Ok(None) => Ok(NftMetadataStandard::Simple),
        Ok(Some(raw)) => match raw.trim().to_ascii_lowercase().as_str() {
            "simple" => Ok(NftMetadataStandard::Simple),
            "expanded" => Ok(NftMetadataStandard::Expanded),
            other => Err(format!(
                "Invalid metadata standard '{}': expected 'simple' or 'expanded'",
                other
            )),
        },
        Err(e) => Err(e.to_string()),
    }
}

/// Read the persisted NFT media privacy policy, Logos Storage endpoint, and payload size limits.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn e_wallet_get_media_privacy_policy(
    engine: *mut FfiSdkEngine,
) -> *mut c_char {
    catch_ffi(error_json("FFI panic"), || {
        if engine.is_null() {
            return error_json("Null engine handle");
        }
        let ffi = unsafe { &*engine };
        match ffi.runtime.block_on(ffi.engine.get_media_privacy_policy()) {
            Ok(policy) => ok_json(&policy),
            Err(e) => error_json(&format!("{:?}", e)),
        }
    })
}

/// Update and persist NFT media privacy settings and optional Logos Storage REST API URL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn e_wallet_set_media_privacy_policy(
    engine: *mut FfiSdkEngine,
    centralized_enabled: bool,
    allow_for_private: bool,
    logos_storage_url_opt: *const c_char,
) -> *mut c_char {
    catch_ffi(error_json("FFI panic"), || {
        if engine.is_null() {
            return error_json("Null engine handle");
        }
        let storage_url = match unsafe { parse_c_str_optional(logos_storage_url_opt) } {
            Ok(opt) => opt.map(ToString::to_string),
            Err(e) => return error_json(e),
        };
        let ffi = unsafe { &*engine };
        match ffi.runtime.block_on(ffi.engine.set_media_privacy_policy(
            centralized_enabled,
            allow_for_private,
            storage_url,
        )) {
            Ok(policy) => ok_json(&policy),
            Err(e) => error_json(&format!("{:?}", e)),
        }
    })
}

/// Resolve NFT metadata JSON and primary image under the active privacy policy.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn e_wallet_resolve_nft_metadata(
    engine: *mut FfiSdkEngine,
    uri: *const c_char,
    standard_opt: *const c_char,
    is_private_account: bool,
) -> *mut c_char {
    catch_ffi(error_json("FFI panic"), || {
        if engine.is_null() {
            return error_json("Null engine handle");
        }
        let uri_str = match unsafe { parse_c_str(uri) } {
            Ok(s) => s,
            Err(e) => return error_json(e),
        };
        let standard = match parse_metadata_standard_opt(standard_opt) {
            Ok(s) => s,
            Err(e) => return error_json(&e),
        };
        let ffi = unsafe { &*engine };
        match ffi.runtime.block_on(ffi.engine.resolve_nft_metadata(
            uri_str,
            standard,
            is_private_account,
        )) {
            Ok(resolved) => ok_json(&resolved),
            Err(e) => error_json(&format!("{:?}", e)),
        }
    })
}

/// Upload a local metadata JSON or artwork file to Logos Storage (`<= 16 MiB`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn e_wallet_upload_nft_media(
    engine: *mut FfiSdkEngine,
    file_path: *const c_char,
    mime_type_opt: *const c_char,
    advertise: bool,
) -> *mut c_char {
    catch_ffi(error_json("FFI panic"), || {
        if engine.is_null() {
            return error_json("Null engine handle");
        }
        let path_str = match unsafe { parse_c_str(file_path) } {
            Ok(s) => s,
            Err(e) => return error_json(e),
        };
        let mime_opt = match unsafe { parse_c_str_optional(mime_type_opt) } {
            Ok(opt) => opt,
            Err(e) => return error_json(e),
        };
        let ffi = unsafe { &*engine };
        match ffi.runtime.block_on(ffi.engine.upload_nft_media(
            Path::new(path_str),
            mime_opt,
            advertise,
        )) {
            Ok(res) => ok_json(&res),
            Err(e) => error_json(&format!("{:?}", e)),
        }
    })
}

/// Prepare a deterministic local staging file path for Basecamp `storage_module.downloadToUrl`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn e_wallet_prepare_media_staging_path(
    engine: *mut FfiSdkEngine,
    uri: *const c_char,
    media_kind: *const c_char,
) -> *mut c_char {
    catch_ffi(error_json("FFI panic"), || {
        if engine.is_null() {
            return error_json("Null engine handle");
        }
        let uri_str = match unsafe { parse_c_str(uri) } {
            Ok(s) => s,
            Err(e) => return error_json(e),
        };
        let kind_str = match unsafe { parse_c_str(media_kind) } {
            Ok(s) => s,
            Err(e) => return error_json(e),
        };
        let kind = match MediaKind::parse(kind_str) {
            Ok(k) => k,
            Err(e) => return error_json(&e.to_string()),
        };
        let ffi = unsafe { &*engine };
        match ffi
            .runtime
            .block_on(ffi.engine.prepare_media_staging_path(uri_str, kind))
        {
            Ok(path) => {
                let json = serde_json::json!({
                    "ok": true,
                    "staging_path": path.to_string_lossy()
                });
                to_c_string(&json.to_string())
            }
            Err(e) => error_json(&format!("{:?}", e)),
        }
    })
}

/// Validate, parse (when metadata), and ingest a `storage_module`-staged file into the wallet cache.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn e_wallet_ingest_nft_media_file(
    engine: *mut FfiSdkEngine,
    uri: *const c_char,
    media_kind: *const c_char,
    staged_file_path: *const c_char,
    mime_type_opt: *const c_char,
    standard_opt: *const c_char,
    is_private_account: bool,
) -> *mut c_char {
    catch_ffi(error_json("FFI panic"), || {
        if engine.is_null() {
            return error_json("Null engine handle");
        }
        let uri_str = match unsafe { parse_c_str(uri) } {
            Ok(s) => s,
            Err(e) => return error_json(e),
        };
        let kind_str = match unsafe { parse_c_str(media_kind) } {
            Ok(s) => s,
            Err(e) => return error_json(e),
        };
        let kind = match MediaKind::parse(kind_str) {
            Ok(k) => k,
            Err(e) => return error_json(&e.to_string()),
        };
        let staged_str = match unsafe { parse_c_str(staged_file_path) } {
            Ok(s) => s,
            Err(e) => return error_json(e),
        };
        let mime_opt = match unsafe { parse_c_str_optional(mime_type_opt) } {
            Ok(opt) => opt,
            Err(e) => return error_json(e),
        };
        let standard = match parse_metadata_standard_opt(standard_opt) {
            Ok(s) => s,
            Err(e) => return error_json(&e),
        };
        let ffi = unsafe { &*engine };
        match ffi.runtime.block_on(ffi.engine.ingest_nft_media_file(
            uri_str,
            kind,
            Path::new(staged_str),
            mime_opt,
            standard,
            is_private_account,
        )) {
            Ok(ingested) => ok_json(&ingested),
            Err(e) => error_json(&format!("{:?}", e)),
        }
    })
}
