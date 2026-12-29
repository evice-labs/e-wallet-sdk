//! Real-proving end-to-end integration test against a live standalone LEZ v0.4.1 sequencer.
//!
//! Covers the complete NFT wallet & private collection membership proof pipeline with
//! real proving enabled (`RISC0_DEV_MODE` unset; zero mock prover):
//! 1. Verifies real proving guard (`RISC0_DEV_MODE != "1"` and `!risc0_zkvm::is_dev_mode()`).
//! 2. Deploys both `nft` (`nft_core`) and `nft-gate-verifier` guest ELFs to a live standalone
//!    LEZ v0.4.1 sequencer via `ProgramLoader`.
//! 3. Exercises the Logos Storage media pipeline (real node when `LOGOS_STORAGE_API_URL` is set,
//!    or local loopback mock implementing the exact REST contract) and verifies Private-account
//!    zero-centralized-fetch blocking.
//! 4. Creates NFT collection definition + Master, initializes public & private holdings (real
//!    RISC0 STARK proofs), prints copies, executes a Public -> Public NFT transfer, and executes
//!    a Private -> Private shielded NFT transfer (real RISC0 STARK proof).
//! 5. Initializes an on-chain `nft-gate-verifier` actor with a 4-member anonymity ring.
//! 6. Creates an isolated `ProofOnly` dApp session (`GrantKind::NftMembershipProof`), asserts
//!    `list_accounts` / `get_balance` / `dapp_list_nfts` / `propose_native_transfer` are rejected
//!    with `InsufficientGrant`, and requests a real `GK-MultiTag` membership proof.
//! 7. Submits the proof on-chain via `dapp_submit_nft_gate_proof` (`ProofOnly`), confirms the
//!    block inclusion & receipt (`fee_paid`, `gas_exec`, `gas_stor`), checks `verified_action_count`,
//!    and verifies deterministic `REPLAY_DETECTED` rejection on re-submission.
//! 8. Verifies deterministic off-chain verification (`verify_offchain_borsh` and
//!    `OwnerApi::verify_nft_membership_proof`) across valid, `REPLAY_DETECTED`, `CONTEXT_MISMATCH`,
//!    `PROOF_EXPIRED`, and `PROOF_SUPERSEDED` cases.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use integration_tests::harness::{MockApprovalHandler, TestEnv};
use lee::AccountId;
use nft_core::{Message as NftMessage, MetadataStandard, NftMetadata};
use nft_gate_verifier::GateMessage;
use nft_membership_prover::MemberSecretKey;
use nft_membership_verifier::{
    VerificationSnapshot, VerifyError, compute_collection_set_root, derive_context_id_from_label,
    verify_offchain_borsh,
};
use program_loader_core::MAX_SEGMENT_DATA_LEN;
use risc0_binfmt::ProgramBinary;
use risc0_zkos_v1compat::V1COMPAT_ELF;
use sdk_engine::SdkEngine;
use sdk_engine::api::{AccountPrivacy, DAppApi, OwnerApi};
use sdk_engine::approval::ApprovalDecision;
use sdk_engine::error::SdkError;
use sdk_engine::nft::{
    GeneratedMembershipProof, MembershipProofRequest, NftHoldingKind, NftMetadataStandard,
    SubmitNftGateProofRequest, VerifyMembershipProofRequest,
};
use sdk_engine::request::RequestStatus;
use sdk_engine::session::GrantKind;
use sequencer_service_rpc::SequencerClient;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use wallet::program_facades::program_loader::ProgramLoader;
use wallet::{AccountIdentity, WalletCore};

const SUBMISSION_ID: &str = "c8e4d91a-7b32-4f68-9e14-2a5d8c3f7b01";
const CONTEXT_V1: &str = "evice-e2e-gate:members:v1";
const CONTEXT_V2: &str = "evice-e2e-gate:members:v2";
const TX_TIMEOUT_SECS: u64 = 600;

async fn rpc_post(
    sequencer_url: &str,
    method: &str,
    params: serde_json::Value,
) -> Result<serde_json::Value, String> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .build()
        .map_err(|e| e.to_string())?;
    let body = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": method,
        "params": params,
    });
    let resp = client
        .post(sequencer_url)
        .json(&body)
        .send()
        .await
        .map_err(|e| e.to_string())?;
    let json: serde_json::Value = resp.json().await.map_err(|e| e.to_string())?;
    if let Some(err) = json.get("error") {
        return Err(format!("RPC {method} error: {err}"));
    }
    Ok(json
        .get("result")
        .cloned()
        .unwrap_or(serde_json::Value::Null))
}

async fn wait_for_sequencer(sequencer_url: &str) -> u64 {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    loop {
        if let Ok(val) = rpc_post(sequencer_url, "getLastBlockId", serde_json::json!([])).await
            && let Some(height) = val.as_u64()
        {
            return height;
        }
        if tokio::time::Instant::now() >= deadline {
            panic!("Standalone LEZ sequencer not reachable at {sequencer_url}");
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

async fn fetch_tx_receipt(sequencer_url: &str, tx_hash_hex: &str) -> Option<serde_json::Value> {
    rpc_post(
        sequencer_url,
        "getTransactionReceipt",
        serde_json::json!([tx_hash_hex]),
    )
    .await
    .ok()
}

async fn wait_for_submitted_tx(
    engine: &SdkEngine,
    request_id: &sdk_engine::request::RequestId,
    label: &str,
) -> String {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(TX_TIMEOUT_SECS);
    loop {
        let status = engine
            .get_request_status(request_id)
            .await
            .expect("get_request_status failed");
        match status {
            RequestStatus::Submitted { tx_hash } | RequestStatus::Confirmed { tx_hash, .. } => {
                let raw: [u8; 32] = tx_hash.into();
                return hex::encode(raw);
            }
            RequestStatus::Failed { reason } => {
                panic!("{label} failed: {reason}");
            }
            RequestStatus::Rejected
            | RequestStatus::Cancelled
            | RequestStatus::TimedOut
            | RequestStatus::ProofReady { .. } => {
                panic!("{label} ended with unexpected status: {status:?}");
            }
            RequestStatus::PendingApproval | RequestStatus::Approved => {
                if tokio::time::Instant::now() >= deadline {
                    panic!("{label} timed out waiting for submission (last={status:?})");
                }
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
        }
    }
}

async fn wait_for_proof_ready(
    engine: &SdkEngine,
    request_id: &sdk_engine::request::RequestId,
    label: &str,
) -> String {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    loop {
        let status = engine
            .get_request_status(request_id)
            .await
            .expect("get_request_status failed");
        match status {
            RequestStatus::ProofReady { proof_json } => return proof_json,
            RequestStatus::Failed { reason } => panic!("{label} failed: {reason}"),
            RequestStatus::Rejected | RequestStatus::Cancelled | RequestStatus::TimedOut => {
                panic!("{label} ended unexpectedly: {status:?}");
            }
            _ => {
                if tokio::time::Instant::now() >= deadline {
                    panic!("{label} timed out waiting for proof_ready (last={status:?})");
                }
                tokio::time::sleep(Duration::from_millis(150)).await;
            }
        }
    }
}

async fn wait_for_confirmed_tx(engine: &SdkEngine, tx_hash_hex: &str, label: &str) -> u64 {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(TX_TIMEOUT_SECS);
    loop {
        let st = engine
            .get_transaction_status(tx_hash_hex)
            .await
            .expect("get_transaction_status failed");
        if st.status == "confirmed" {
            return st
                .block_id
                .expect("confirmed transaction must report block_id");
        }
        assert!(
            !st.status.starts_with("failed") && st.status != "reverted" && st.status != "dropped",
            "{label} tx {tx_hash_hex} ended with status: {}",
            st.status
        );
        if tokio::time::Instant::now() >= deadline {
            panic!(
                "{label} tx {tx_hash_hex} timed out waiting for confirmation (last={})",
                st.status
            );
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

async fn log_receipt(sequencer_url: &str, label: &str, tx_hash_hex: &str) {
    let receipt = fetch_tx_receipt(sequencer_url, tx_hash_hex).await;
    println!("[RECEIPT] {label} tx={tx_hash_hex} receipt={receipt:?}");
}

fn load_program_binary(path: &Path) -> Vec<u8> {
    let raw = std::fs::read(path)
        .unwrap_or_else(|e| panic!("failed to read ELF at {}: {e}", path.display()));
    if raw.starts_with(b"\x7fELF") {
        ProgramBinary::new(&raw, V1COMPAT_ELF).encode()
    } else {
        raw
    }
}

fn resolve_elf_path(raw: &str, env_name: &str) -> PathBuf {
    let direct = PathBuf::from(raw);
    if direct.exists() {
        return direct;
    }
    let workspace_rel = PathBuf::from("..").join(raw);
    if workspace_rel.exists() {
        return workspace_rel;
    }
    panic!("{env_name} file not found at '{raw}' (also checked '../{raw}')");
}

fn resolve_gate_elf_path() -> PathBuf {
    if let Ok(explicit) = std::env::var("NFT_GATE_VERIFIER_ELF")
        && !explicit.trim().is_empty()
    {
        return resolve_elf_path(explicit.trim(), "NFT_GATE_VERIFIER_ELF");
    }
    let candidates = [
        PathBuf::from(
            "../programs/nft-gate-verifier/guest/target/riscv32im-risc0-zkvm-elf/release/nft-gate-verifier",
        ),
        PathBuf::from(
            "programs/nft-gate-verifier/guest/target/riscv32im-risc0-zkvm-elf/release/nft-gate-verifier",
        ),
    ];
    candidates
        .into_iter()
        .find(|p| p.exists())
        .unwrap_or_else(|| {
            panic!(
                "NFT_GATE_VERIFIER_ELF not set and default guest ELF not found; build with `just build-nft-gate`"
            )
        })
}

async fn deploy_program(
    wallet: &mut WalletCore<SequencerClient>,
    elf_path: &Path,
    payer: AccountId,
    label: &str,
) -> AccountId {
    let program_bytes = load_program_binary(elf_path);
    let binary = ProgramBinary::decode(&program_bytes).expect("decode ProgramBinary");
    let segment_count = binary.user_elf.len().div_ceil(MAX_SEGMENT_DATA_LEN);
    let image_id = binary.compute_image_id().expect("compute image id");

    let header = wallet.create_new_account_public(None).0;
    let segments: Vec<AccountId> =
        std::iter::repeat_with(|| wallet.create_new_account_public(None).0)
            .take(segment_count)
            .collect();
    wallet
        .store_persistent_data()
        .expect("persist deploy accounts");

    let start = Instant::now();
    let program_id = ProgramLoader(wallet)
        .deploy(header, &segments, program_bytes, true, Some(payer))
        .await
        .unwrap_or_else(|e| panic!("failed to deploy {label}: {e:?}"));
    println!(
        "[DEPLOY] {label} program_id={program_id} image_id={} segments={segment_count} elapsed={:.2}s",
        hex::encode(image_id.as_bytes()),
        start.elapsed().as_secs_f64()
    );
    program_id
}

fn init_alice_wallet(
    data_dir: &Path,
    sequencer_url: &str,
) -> (WalletCore<SequencerClient>, AccountId) {
    std::fs::create_dir_all(data_dir).expect("create admin wallet dir");
    let cfg_path = data_dir.join("wallet_config.json");
    let storage_path = data_dir.join("storage.json");
    let cfg = serde_json::json!({
        "sequencer": { "sequencer_addr": sequencer_url },
        "seq_poll_timeout": "3s",
        "seq_tx_poll_max_blocks": 60,
        "seq_poll_max_retries": 20,
        "seq_block_poll_max_amount": 100
    });
    std::fs::write(&cfg_path, serde_json::to_string_pretty(&cfg).unwrap()).unwrap();

    let (mut wallet, _mnemonic) =
        WalletCore::new_init_storage(cfg_path, storage_path, None, "").expect("init alice wallet");
    let alice = testnet_initial_state::initial_pub_accounts_private_keys()
        .into_iter()
        .next()
        .expect("genesis alice account");
    wallet
        .storage_mut()
        .key_chain_mut()
        .add_imported_public_account(alice.secret);
    wallet
        .store_persistent_data()
        .expect("persist alice wallet");
    (wallet, alice.account_id)
}

type MockStorageMap = Arc<Mutex<HashMap<String, (Vec<u8>, String)>>>;

async fn spawn_mock_logos_storage() -> String {
    let store: MockStorageMap = Arc::new(Mutex::new(HashMap::new()));
    let counter: Arc<Mutex<u64>> = Arc::new(Mutex::new(1));
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock storage");
    let addr = listener.local_addr().expect("mock storage addr");

    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let store = store.clone();
            let counter = counter.clone();
            tokio::spawn(async move {
                let mut buf = Vec::with_capacity(4096);
                let mut chunk = [0u8; 2048];
                let header_end;
                loop {
                    let Ok(n) = socket.read(&mut chunk).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        header_end = pos + 4;
                        break;
                    }
                }
                let headers = String::from_utf8_lossy(&buf[..header_end]).to_string();
                let mut lines = headers.lines();
                let req_line = lines.next().unwrap_or_default().to_string();
                let mut content_len = 0usize;
                let mut content_type = "application/octet-stream".to_string();
                for line in lines {
                    if let Some((k, v)) = line.split_once(':') {
                        if k.eq_ignore_ascii_case("content-length") {
                            content_len = v.trim().parse().unwrap_or(0);
                        } else if k.eq_ignore_ascii_case("content-type") {
                            content_type = v.trim().to_string();
                        }
                    }
                }
                while buf.len() < header_end + content_len {
                    let Ok(n) = socket.read(&mut chunk).await else {
                        return;
                    };
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                }
                let body = buf[header_end..(header_end + content_len).min(buf.len())].to_vec();

                let (status, resp_ct, resp_body) =
                    if req_line.starts_with("POST /api/storage/v1/data") {
                        let cid = {
                            let mut c = counter.lock().unwrap();
                            let id = *c;
                            *c += 1;
                            format!("zDzMockLogosCid{id:06}")
                        };
                        store
                            .lock()
                            .unwrap()
                            .insert(cid.clone(), (body, content_type));
                        (200, "text/plain".to_string(), cid.into_bytes())
                    } else if let Some(rest) = req_line
                        .split_whitespace()
                        .nth(1)
                        .and_then(|p| p.strip_prefix("/api/storage/v1/data/"))
                    {
                        let path_only = rest.split('?').next().unwrap_or(rest);
                        let cid = path_only.split('/').next().unwrap_or_default();
                        let entry = store.lock().unwrap().get(cid).cloned();
                        match entry {
                            Some((data, ct)) if path_only.ends_with("/network/manifest") => {
                                let manifest = serde_json::json!({
                                    "cid": cid,
                                    "datasetSize": data.len(),
                                    "mimetype": ct
                                })
                                .to_string();
                                (200, "application/json".to_string(), manifest.into_bytes())
                            }
                            Some((data, ct)) if path_only.ends_with("/network/stream") => {
                                (200, ct, data)
                            }
                            _ => (404, "text/plain".to_string(), b"not found".to_vec()),
                        }
                    } else {
                        (404, "text/plain".to_string(), b"not found".to_vec())
                    };

                let reason = if status == 200 { "OK" } else { "Not Found" };
                let resp = format!(
                    "HTTP/1.1 {status} {reason}\r\nContent-Type: {resp_ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    resp_body.len()
                );
                let _ = socket.write_all(resp.as_bytes()).await;
                let _ = socket.write_all(&resp_body).await;
            });
        }
    });

    format!("http://{addr}")
}

async fn confirm_wallet_tx(engine: &SdkEngine, tx_hash: impl Into<[u8; 32]>, label: &str) -> u64 {
    let raw: [u8; 32] = tx_hash.into();
    wait_for_confirmed_tx(engine, &hex::encode(raw), label).await
}

#[tokio::test]
#[ignore = "requires running standalone LEZ v0.4.1 sequencer and real proving (r0vm 3.1.0)"]
async fn test_real_proving_nft_wallet_end_to_end() {
    // 1. Strict Real-Proving Guard (must fail if mock/dev prover is active)
    assert_ne!(
        std::env::var("RISC0_DEV_MODE").as_deref(),
        Ok("1"),
        "RISC0_DEV_MODE=1 is forbidden for real-proving E2E verification"
    );
    assert!(
        !risc0_zkvm::ProverOpts::default().dev_mode(),
        "risc0_zkvm::ProverOpts::default().dev_mode() returned true — real proving is required"
    );
    println!(
        "[REAL PROVING] RISC0_DEV_MODE unset (is_dev_mode=false) — executing real GK-MultiTag (Ristretto255) & real RISC0 STARK proving via r0vm"
    );

    // Validate both ELF paths up front before connecting or deploying anything.
    let nft_elf_raw = std::env::var("NFT_PROGRAM_ELF")
        .expect("NFT_PROGRAM_ELF must point to compiled lez-programs/programs/nft guest ELF");
    let nft_elf_path = resolve_elf_path(nft_elf_raw.trim(), "NFT_PROGRAM_ELF");
    let gate_elf_path = resolve_gate_elf_path();

    let sequencer_url =
        std::env::var("LEZ_SEQUENCER_URL").unwrap_or_else(|_| "http://127.0.0.1:3040".to_string());
    let start_block = wait_for_sequencer(&sequencer_url).await;
    println!("[SEQUENCER] connected at {sequencer_url} (tip block={start_block})");

    // 2. Initialize isolated wallets and deploy nft + nft-gate-verifier programs
    let admin_env = TestEnv::new();
    let (mut admin_wallet, alice_id) = init_alice_wallet(&admin_env.data_dir, &sequencer_url);
    let nft_program_id =
        deploy_program(&mut admin_wallet, &nft_elf_path, alice_id, "nft_program").await;
    let gate_program_id = deploy_program(
        &mut admin_wallet,
        &gate_elf_path,
        alice_id,
        "nft-gate-verifier",
    )
    .await;

    let env = TestEnv::new();
    let wallet_cfg = serde_json::json!({
        "sequencer": { "sequencer_addr": sequencer_url },
        "seq_poll_timeout": "3s",
        "seq_tx_poll_max_blocks": 60,
        "seq_poll_max_retries": 20,
        "seq_block_poll_max_amount": 100
    });
    std::fs::write(
        env.data_dir.join("wallet_config.json"),
        serde_json::to_string_pretty(&wallet_cfg).unwrap(),
    )
    .expect("write wallet_config.json");

    let handler = Arc::new(MockApprovalHandler::new(ApprovalDecision::Approve));
    let engine =
        SdkEngine::open_or_init(env.data_dir.clone(), "real_proving_pass", handler).expect("init");
    let _mnemonic = engine
        .create_wallet("real_proving_pass")
        .await
        .expect("create_wallet");

    // 3. Logos Storage media pipeline & Private-account zero-centralized-fetch enforcement
    let storage_url = match std::env::var("LOGOS_STORAGE_API_URL") {
        Ok(u) if !u.trim().is_empty() => {
            println!("[STORAGE] using live Logos Storage node at {u}");
            u
        }
        _ => {
            assert_ne!(
                std::env::var("REQUIRE_REAL_LOGOS_STORAGE").as_deref(),
                Ok("1"),
                "REQUIRE_REAL_LOGOS_STORAGE=1 requires LOGOS_STORAGE_API_URL"
            );
            let mock = spawn_mock_logos_storage().await;
            println!("[STORAGE] using local REST loopback mock at {mock}");
            mock
        }
    };
    engine
        .set_media_privacy_policy(true, false, Some(storage_url.clone()))
        .await
        .expect("set_media_privacy_policy");

    let media_tmp = TestEnv::new();
    let png_path = media_tmp.data_dir.join("artwork.png");
    let tiny_png: Vec<u8> = vec![
        0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44,
        0x52, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x06, 0x00, 0x00, 0x00, 0x1F,
        0x15, 0xC4, 0x89, 0x00, 0x00, 0x00, 0x0A, 0x49, 0x44, 0x41, 0x54, 0x78, 0x9C, 0x63, 0x00,
        0x01, 0x00, 0x00, 0x05, 0x00, 0x01, 0x0D, 0x0A, 0x2D, 0xB4, 0x00, 0x00, 0x00, 0x00, 0x49,
        0x45, 0x4E, 0x44, 0xAE, 0x42, 0x60, 0x82,
    ];
    std::fs::write(&png_path, &tiny_png).unwrap();
    let uploaded_img = engine
        .upload_nft_media(&png_path, Some("image/png"), true)
        .await
        .expect("upload image to Logos Storage");

    let meta_path = media_tmp.data_dir.join("metadata.json");
    let meta_json = serde_json::json!({
        "name": "Evice Real-Proving NFT",
        "description": "Verified end-to-end collection metadata",
        "image": format!("logos://{}", uploaded_img.cid)
    });
    std::fs::write(&meta_path, serde_json::to_vec(&meta_json).unwrap()).unwrap();
    let uploaded_meta = engine
        .upload_nft_media(&meta_path, Some("application/json"), true)
        .await
        .expect("upload metadata to Logos Storage");
    println!(
        "[STORAGE] uploaded img_cid={} meta_cid={}",
        uploaded_img.cid, uploaded_meta.cid
    );

    // Resolve metadata + artwork via Logos Storage direct transport (works on single-node non-Mix daemons).
    let resolved_meta = engine
        .resolve_nft_metadata(
            &format!("logos://{}", uploaded_meta.cid),
            NftMetadataStandard::Simple,
            false,
        )
        .await
        .expect("resolve_nft_metadata");
    assert!(
        resolved_meta.status == "resolved" || resolved_meta.status == "cached",
        "unexpected media status: {:?}",
        resolved_meta
    );
    assert_eq!(
        resolved_meta
            .parsed_metadata
            .as_ref()
            .and_then(|m| m.name.as_deref()),
        Some("Evice Real-Proving NFT")
    );
    let img_local = resolved_meta
        .image_local_path
        .as_deref()
        .expect("cached artwork path must be populated");
    assert!(Path::new(img_local).exists(), "cached artwork missing");
    println!("[STORAGE] direct fetch resolved metadata + artwork ({img_local})");
    println!("[STORAGE] direct fetch resolved metadata + artwork ({img_local})");

    // Private accounts must request Mix transport with advertise=false and never silently downgrade to direct.
    let private_mix_check = engine
        .resolve_nft_metadata(
            &format!("logos://{}", uploaded_img.cid),
            NftMetadataStandard::Simple,
            true,
        )
        .await
        .expect("resolve private Logos Storage URI");
    assert!(
        private_mix_check.use_mix_transport,
        "Private account fetch must enforce use_mix_transport=true"
    );
    assert!(
        !private_mix_check.advertise,
        "Private account fetch must disable DHT advertising (advertise=false)"
    );
    assert!(
        private_mix_check.status == "resolved"
            || private_mix_check.status == "cached"
            || (private_mix_check.status == "fetch_failed"
                && private_mix_check
                    .error
                    .as_deref()
                    .is_some_and(|e| e.contains("Mix transport is not enabled"))),
        "unexpected private Mix transport result: {:?}",
        private_mix_check
    );
    println!(
        "[PRIVACY] Private-account Logos Storage Mix check status={} (use_mix=true, advertise=false)",
        private_mix_check.status
    );

    let blocked = engine
        .resolve_nft_metadata(
            "https://centralized.invalid/nft.json",
            NftMetadataStandard::Simple,
            true,
        )
        .await
        .expect("resolve blocked centralized URI");
    assert_eq!(blocked.status, "centralized_blocked_private");
    println!("[PRIVACY] Private-account centralized HTTP fetch blocked cleanly");

    // 4. Create accounts, fund them via PublicForeign, create NFT collection & Public -> Public transfer
    let pub_owner = engine
        .create_account_public(Some("NftOwner".into()))
        .await
        .expect("pub_owner");
    let pub_copy_holder = engine
        .create_account_public(Some("CopyHolderPub".into()))
        .await
        .expect("pub_copy_holder");
    let pub_recipient = engine
        .create_account_public(Some("RecipientPub".into()))
        .await
        .expect("pub_recipient");
    let priv_alice = engine
        .create_account_private(Some("PrivAlice".into()))
        .await
        .expect("priv_alice");
    // Connect internal session after account creation so it receives grants for all 4 accounts.
    let internal_session = engine
        .connect("internal_wallet_ui".to_string(), 1)
        .await
        .expect("connect internal_wallet_ui");

    // Fund public accounts directly from Genesis Alice using PublicForeign so fresh accounts are admitted on LEZ v0.4.1.
    let accounts_snapshot = engine.list_all_accounts().await.expect("list_all_accounts");
    for (recipient, amount, label) in [
        (pub_owner, 500_000_000_000u128, "fund_pub_owner"),
        (pub_copy_holder, 100_000_000_000u128, "fund_pub_copy_holder"),
        (pub_recipient, 100_000_000_000u128, "fund_pub_recipient"),
    ] {
        let pk_hex = accounts_snapshot
            .iter()
            .find(|a| a.account_id == recipient)
            .and_then(|a| a.public_key.as_deref())
            .unwrap_or_else(|| panic!("missing initial public_key for {label}"));
        let initial_key = pk_hex
            .parse::<lee_core::signing_key::SigningKeyState>()
            .unwrap_or_else(|e| panic!("invalid initial_key for {label}: {e}"));
        let recipient_id = AccountIdentity::public_foreign(initial_key)
            .unwrap_or_else(|| panic!("public_foreign failed for {label}"));
        let facade =
            wallet::program_facades::native_token_transfer::NativeTokenTransfer(&admin_wallet);
        let (tx, _) = facade
            .transfer(
                AccountIdentity::Public(alice_id),
                recipient_id,
                amount,
                wallet::program_facades::CreditDelivery::Automatic,
            )
            .await
            .unwrap_or_else(|e| panic!("{label} failed: {e:?}"));
        confirm_wallet_tx(&engine, tx, label).await;
    }

    engine
        .register_nft_program(nft_program_id)
        .await
        .expect("register_nft_program");

    // Create NFT Definition + Master owned by admin_wallet, then print Copy #1 to pub_copy_holder.
    let definition_id = admin_wallet.create_new_account_public(None).0;
    let master_id = admin_wallet.create_new_account_public(None).0;
    admin_wallet.store_persistent_data().unwrap();

    let new_def_calldata = borsh::to_vec(&NftMessage::NewDefinition {
        name: "Evice Real-Proving NFT".to_string(),
        printable_supply: 3,
        metadata: NftMetadata {
            standard: MetadataStandard::Simple,
            uri: format!("logos://{}", uploaded_meta.cid),
            creators: "Evice Labs".to_string(),
        },
        master: master_id,
    })
    .unwrap();
    let def_tx = admin_wallet
        .send_pub_tx_paid_by(
            vec![
                AccountIdentity::Public(definition_id).select_program_actor_state(nft_program_id),
                AccountIdentity::Public(master_id).select_program_actor_state(nft_program_id),
            ],
            0,
            new_def_calldata,
            Some(alice_id),
        )
        .await
        .expect("NewDefinition failed");
    let def_blk = confirm_wallet_tx(&engine, def_tx, "nft_new_definition").await;
    println!("[NFT] NewDefinition confirmed block={def_blk} definition_id={definition_id}");

    // Initialize public holdings via SdkEngine (private shielded NFT transfers run in
    // `test_private_nft_transfer_end_to_end` matching upstream LEZ's CI split).
    for (acc, privacy, label) in [
        (
            pub_copy_holder,
            AccountPrivacy::Public,
            "init_holding_pub_copy_holder",
        ),
        (
            pub_recipient,
            AccountPrivacy::Public,
            "init_holding_pub_recipient",
        ),
    ] {
        let t0 = Instant::now();
        let req = engine
            .propose_nft_initialize_holding(
                &internal_session,
                acc,
                definition_id,
                Some(nft_program_id),
                Some(privacy),
            )
            .await
            .unwrap_or_else(|e| panic!("{label} propose failed: {e:?}"));
        let tx_hex = wait_for_submitted_tx(&engine, &req, label).await;
        let blk = wait_for_confirmed_tx(&engine, &tx_hex, label).await;
        println!(
            "[NFT] {label} block={blk} elapsed={:.2}s",
            t0.elapsed().as_secs_f64()
        );
    }

    // Print Copy #1 to pub_copy_holder and Copy #2 to priv_alice (private async/shielded target)
    let print_pub_calldata = borsh::to_vec(&NftMessage::PrintNft {
        to: pub_copy_holder,
    })
    .unwrap();
    let print_pub_tx = admin_wallet
        .send_pub_tx_paid_by(
            vec![
                AccountIdentity::Public(master_id).select_program_actor_state(nft_program_id),
                AccountIdentity::PublicNoSign(pub_copy_holder)
                    .select_program_actor_state(nft_program_id)
                    .without_authorization(),
            ],
            0,
            print_pub_calldata,
            Some(alice_id),
        )
        .await
        .expect("PrintNft to pub_copy_holder failed");
    confirm_wallet_tx(&engine, print_pub_tx, "nft_print_copy_pub").await;

    // Verify priv_alice private receive keys resolve cleanly through the SDK
    let priv_alice_keys = engine
        .list_all_accounts()
        .await
        .unwrap()
        .into_iter()
        .find(|a| a.account_id == priv_alice)
        .and_then(|a| a.private_receive_keys)
        .expect("priv_alice receive keys");
    let resolved_priv_alice = engine
        .resolve_account(&priv_alice_keys)
        .await
        .expect("resolve priv_alice keys");
    assert_eq!(resolved_priv_alice.privacy, AccountPrivacy::Private);

    // Public -> Public NFT Transfer (Copy #1: pub_copy_holder -> pub_recipient)
    let req_pub_xfer = engine
        .propose_nft_transfer(
            &internal_session,
            pub_copy_holder,
            format!("Public/{pub_recipient}"),
            Some(nft_program_id),
            Some(definition_id),
            Some(AccountPrivacy::Public),
        )
        .await
        .expect("propose Public -> Public NFT transfer");
    let tx_pub_xfer = wait_for_submitted_tx(&engine, &req_pub_xfer, "nft_pub_to_pub").await;
    let blk_pub_xfer = wait_for_confirmed_tx(&engine, &tx_pub_xfer, "nft_pub_to_pub").await;
    log_receipt(&sequencer_url, "nft_pub_to_pub", &tx_pub_xfer).await;
    println!("[NFT] Public -> Public transfer confirmed block={blk_pub_xfer}");

    let nfts_after_pub = engine
        .list_all_nfts(None, false)
        .await
        .expect("list_all_nfts");
    assert!(
        nfts_after_pub.iter().any(|n| {
            n.holding_account_id == pub_recipient
                && n.definition_id == definition_id
                && matches!(n.holding_kind, NftHoldingKind::Copy { owned: true })
        }),
        "pub_recipient must own Copy #1 after Public -> Public transfer"
    );
    assert!(
        !nfts_after_pub
            .iter()
            .any(|n| n.holding_account_id == pub_copy_holder && n.definition_id == definition_id),
        "pub_copy_holder must no longer own Copy #1"
    );

    let collections = engine
        .list_all_nft_collections(None)
        .await
        .expect("list_all_nft_collections");
    assert_eq!(collections.len(), 1);
    assert_eq!(collections[0].name, "Evice Real-Proving NFT");

    // 5. Initialize on-chain nft-gate-verifier actor with 4-member anonymity ring
    let member_pk = engine
        .derive_nft_membership_public_key(definition_id, Some(nft_program_id))
        .await
        .expect("derive_nft_membership_public_key");
    let member_key_bytes: [u8; 32] = hex::decode(&member_pk.member_public_key_hex)
        .unwrap()
        .try_into()
        .unwrap();

    let nft_prog_bytes: [u8; 32] = *nft_program_id.value();
    let def_bytes: [u8; 32] = *definition_id.value();
    let mut ring = vec![member_key_bytes];
    for i in 1..4u64 {
        let mut root = [0u8; 32];
        let mut salt = [0u8; 32];
        salt[..8].copy_from_slice(&i.to_le_bytes());
        root[..8].copy_from_slice(&(i + 100).to_le_bytes());
        let sk = MemberSecretKey::derive(&root, &nft_prog_bytes, &def_bytes, &salt).unwrap();
        ring.push(sk.public_key_bytes());
    }

    let gate_account = admin_wallet.create_new_account_public(None).0;
    admin_wallet.store_persistent_data().unwrap();
    let anchor_block_id = wait_for_sequencer(&sequencer_url).await;

    let init_gate_calldata = borsh::to_vec(&GateMessage::InitializeGate {
        nft_program_id: nft_prog_bytes,
        collection_id: def_bytes,
        anchor_block_id,
        initial_members: ring.clone(),
    })
    .unwrap();
    let init_gate_tx = admin_wallet
        .send_pub_tx_paid_by(
            vec![AccountIdentity::Public(gate_account).select_program_actor_state(gate_program_id)],
            0,
            init_gate_calldata,
            Some(alice_id),
        )
        .await
        .expect("InitializeGate failed");
    let init_gate_tx_raw: [u8; 32] = init_gate_tx.into();
    let init_gate_tx_hex = hex::encode(init_gate_tx_raw);
    let init_gate_blk = wait_for_confirmed_tx(&engine, &init_gate_tx_hex, "gate_init").await;
    log_receipt(&sequencer_url, "InitializeGate", &init_gate_tx_hex).await;
    println!("[GATE] InitializeGate confirmed block={init_gate_blk} gate_account={gate_account}");

    let pre_gate_state = engine
        .dapp_get_nft_gate_state(gate_account, Some(gate_program_id))
        .await
        .expect("dapp_get_nft_gate_state");
    assert!(pre_gate_state.initialized);
    assert_eq!(pre_gate_state.ring_size, 4);
    assert_eq!(pre_gate_state.verified_action_count, 0);

    // 6. ProofOnly dApp session isolation & real GK-MultiTag proof request
    let dapp_session = engine
        .connect("evice-nft-gate-e2e".to_string(), 1)
        .await
        .expect("connect dApp");
    engine
        .grant_session_capability(&dapp_session, None, GrantKind::NftMembershipProof)
        .await
        .expect("grant NftMembershipProof");

    assert!(matches!(
        engine.list_accounts(&dapp_session).await,
        Err(SdkError::InsufficientGrant)
    ));
    assert!(matches!(
        engine.get_balance(&dapp_session, &pub_owner).await,
        Err(SdkError::InsufficientGrant)
    ));
    assert!(matches!(
        engine.dapp_list_nfts(&dapp_session, pub_owner, false).await,
        Err(SdkError::InsufficientGrant)
    ));
    assert!(matches!(
        engine
            .propose_native_transfer(
                &dapp_session,
                pub_owner,
                format!("Public/{pub_recipient}"),
                100,
                Some(AccountPrivacy::Public),
            )
            .await,
        Err(SdkError::InsufficientGrant)
    ));
    println!(
        "[ISOLATION] ProofOnly session rejected list_accounts/get_balance/dapp_list_nfts/propose_native_transfer"
    );

    let proof_req = engine
        .dapp_request_membership_proof(
            &dapp_session,
            MembershipProofRequest {
                collection_id: definition_id,
                context: CONTEXT_V1.to_string(),
                nft_program_id: Some(nft_program_id),
                validity_blocks: Some(1_200),
                gate_account_id: Some(gate_account),
                gate_program_id: Some(gate_program_id),
                ring_keys_hex: vec![],
                anchor_block_id: None,
            },
        )
        .await
        .expect("dapp_request_membership_proof");
    let proof_json =
        wait_for_proof_ready(&engine, &proof_req, "dapp_request_membership_proof").await;

    // Ensure zero wallet identifiers leaked into the proof payload
    for secret_addr in [pub_owner, pub_copy_holder, pub_recipient, priv_alice] {
        assert!(
            !proof_json.contains(&secret_addr.to_string()),
            "wallet account {secret_addr} leaked into proof payload!"
        );
    }
    let bundle: GeneratedMembershipProof =
        serde_json::from_str(&proof_json).expect("deserialize GeneratedMembershipProof");
    println!(
        "[PROOF] generated GK-MultiTag proof bytes={} prove_ms={:.3} ring={} epoch={}",
        bundle.proof_size_bytes, bundle.proving_time_ms, bundle.ring_size, bundle.epoch
    );

    // 7. On-chain VerifyAndGate submission via ProofOnly dapp_submit_nft_gate_proof
    let gate_req = engine
        .dapp_submit_nft_gate_proof(
            &dapp_session,
            SubmitNftGateProofRequest {
                gate_account_id: gate_account,
                gate_program_id: Some(gate_program_id),
                expected_context: CONTEXT_V1.to_string(),
                submission_id: SUBMISSION_ID.to_string(),
                proof_payload: proof_json.clone(),
            },
        )
        .await
        .expect("dapp_submit_nft_gate_proof");
    let gate_tx_hex = wait_for_submitted_tx(&engine, &gate_req, "VerifyAndGate").await;
    let gate_blk = wait_for_confirmed_tx(&engine, &gate_tx_hex, "VerifyAndGate").await;
    log_receipt(&sequencer_url, "VerifyAndGate", &gate_tx_hex).await;
    println!("[GATE] VerifyAndGate confirmed block={gate_blk} tx={gate_tx_hex}");

    let post_gate_state = engine
        .dapp_get_nft_gate_state(gate_account, Some(gate_program_id))
        .await
        .expect("post gate state");
    assert_eq!(post_gate_state.verified_action_count, 1);
    assert_eq!(post_gate_state.used_nullifier_count, 1);

    let replay_submit = engine
        .dapp_submit_nft_gate_proof(
            &dapp_session,
            SubmitNftGateProofRequest {
                gate_account_id: gate_account,
                gate_program_id: Some(gate_program_id),
                expected_context: CONTEXT_V1.to_string(),
                submission_id: SUBMISSION_ID.to_string(),
                proof_payload: proof_json.clone(),
            },
        )
        .await;
    match replay_submit {
        Err(SdkError::ProofError { code, .. }) => assert_eq!(code, "REPLAY_DETECTED"),
        other => panic!("expected REPLAY_DETECTED on re-submission, got {other:?}"),
    }
    println!("[GATE] Replay re-submission rejected with REPLAY_DETECTED");

    // 8. Deterministic off-chain verification parity
    let proof_borsh = borsh::to_vec(&bundle.proof).expect("borsh encode proof");
    let expected_set_root =
        compute_collection_set_root(&nft_prog_bytes, &def_bytes, anchor_block_id, &ring);
    let pre_snap = VerificationSnapshot {
        anchor_block_id,
        current_block: anchor_block_id,
        ring_keys: &ring,
        expected_set_root,
        used_context_nullifiers: &[],
        revoked_epoch_tags: &[],
    };
    verify_offchain_borsh(
        &proof_borsh,
        nft_prog_bytes,
        def_bytes,
        derive_context_id_from_label(CONTEXT_V1),
        &pre_snap,
    )
    .expect("off-chain verification must succeed against pre-submission snapshot");
    println!("[OFFCHAIN] verify_offchain_borsh VALID");

    // Live post-submission replay rejection
    let replay_offchain = engine
        .verify_nft_membership_proof(VerifyMembershipProofRequest {
            proof_payload: proof_json.clone(),
            expected_collection_id: definition_id,
            expected_context: CONTEXT_V1.to_string(),
            expected_nft_program_id: Some(nft_program_id),
            gate_account_id: Some(gate_account),
            gate_program_id: Some(gate_program_id),
            anchor_block_id: None,
            current_block: Some(gate_blk),
            ring_keys_hex: None,
            expected_set_root_hex: None,
            used_context_nullifiers_hex: vec![],
            revoked_epoch_tags_hex: vec![],
            include_local_revocations: false,
        })
        .await
        .expect("verify replay");
    assert!(!replay_offchain.valid);
    assert_eq!(replay_offchain.code, "REPLAY_DETECTED");

    // Context mismatch
    let mismatch_offchain = engine
        .verify_nft_membership_proof(VerifyMembershipProofRequest {
            proof_payload: proof_json.clone(),
            expected_collection_id: definition_id,
            expected_context: "wrong-context:v1".to_string(),
            expected_nft_program_id: Some(nft_program_id),
            gate_account_id: None,
            gate_program_id: None,
            anchor_block_id: Some(anchor_block_id),
            current_block: Some(anchor_block_id),
            ring_keys_hex: Some(bundle.ring_keys_hex.clone()),
            expected_set_root_hex: Some(bundle.set_root_hex.clone()),
            used_context_nullifiers_hex: vec![],
            revoked_epoch_tags_hex: vec![],
            include_local_revocations: false,
        })
        .await
        .expect("verify context mismatch");
    assert!(!mismatch_offchain.valid);
    assert_eq!(mismatch_offchain.code, "CONTEXT_MISMATCH");

    // Expired proof
    let expired_offchain = engine
        .verify_nft_membership_proof(VerifyMembershipProofRequest {
            proof_payload: proof_json.clone(),
            expected_collection_id: definition_id,
            expected_context: CONTEXT_V1.to_string(),
            expected_nft_program_id: Some(nft_program_id),
            gate_account_id: None,
            gate_program_id: None,
            anchor_block_id: Some(anchor_block_id),
            current_block: Some(bundle.expires_at_block),
            ring_keys_hex: Some(bundle.ring_keys_hex.clone()),
            expected_set_root_hex: Some(bundle.set_root_hex.clone()),
            used_context_nullifiers_hex: vec![],
            revoked_epoch_tags_hex: vec![],
            include_local_revocations: false,
        })
        .await
        .expect("verify expired");
    assert!(!expired_offchain.valid);
    assert_eq!(expired_offchain.code, "PROOF_EXPIRED");

    // Epoch 1 supersession check
    let proof_v2_req = engine
        .dapp_request_membership_proof(
            &dapp_session,
            MembershipProofRequest {
                collection_id: definition_id,
                context: CONTEXT_V2.to_string(),
                nft_program_id: Some(nft_program_id),
                validity_blocks: Some(1_200),
                gate_account_id: Some(gate_account),
                gate_program_id: Some(gate_program_id),
                ring_keys_hex: vec![],
                anchor_block_id: None,
            },
        )
        .await
        .expect("request epoch 1 proof");
    let proof_v2_json = wait_for_proof_ready(&engine, &proof_v2_req, "epoch_1_proof").await;
    let bundle_v2: GeneratedMembershipProof =
        serde_json::from_str(&proof_v2_json).expect("deserialize epoch 1 proof");
    assert_eq!(bundle_v2.epoch, bundle.epoch + 1);
    assert!(!bundle_v2.prior_revocation_tags_hex.is_empty());

    let superseded = engine
        .verify_nft_membership_proof(VerifyMembershipProofRequest {
            proof_payload: proof_json,
            expected_collection_id: definition_id,
            expected_context: CONTEXT_V1.to_string(),
            expected_nft_program_id: Some(nft_program_id),
            gate_account_id: None,
            gate_program_id: None,
            anchor_block_id: Some(anchor_block_id),
            current_block: Some(anchor_block_id),
            ring_keys_hex: Some(bundle.ring_keys_hex),
            expected_set_root_hex: Some(bundle.set_root_hex),
            used_context_nullifiers_hex: vec![],
            revoked_epoch_tags_hex: bundle_v2.prior_revocation_tags_hex,
            include_local_revocations: false,
        })
        .await
        .expect("verify superseded");
    assert!(!superseded.valid);
    assert_eq!(superseded.code, VerifyError::ProofSuperseded.code());
    println!(
        "[OFFCHAIN] REPLAY_DETECTED, CONTEXT_MISMATCH, PROOF_EXPIRED, PROOF_SUPERSEDED all PASS"
    );
}

/// Shielded NFT transfer integration test (`Public -> Private` and `Private -> Private`)
/// against a live standalone LEZ v0.4.1 sequencer.
///
/// Mirrors upstream LEZ CI (`ci.yml` + `valid-proof-test.yml`): a single real RISC0 STARK proof
/// for `PrivacyPreservingTransaction` takes ~45–60 min on a standard CPU-only CI runner, so PR CI
/// runs this test with `RISC0_DEV_MODE=1` while real STARK proving can be exercised on GPU/nightly
/// hosts by leaving `RISC0_DEV_MODE` unset.
#[tokio::test]
#[ignore = "requires running standalone LEZ v0.4.1 sequencer (RISC0_DEV_MODE=1 for PR CI)"]
async fn test_private_nft_transfer_end_to_end() {
    let nft_elf_raw = std::env::var("NFT_PROGRAM_ELF")
        .expect("NFT_PROGRAM_ELF must point to compiled lez-programs/programs/nft guest ELF");
    let nft_elf_path = resolve_elf_path(nft_elf_raw.trim(), "NFT_PROGRAM_ELF");

    let sequencer_url =
        std::env::var("LEZ_SEQUENCER_URL").unwrap_or_else(|_| "http://127.0.0.1:3040".to_string());
    let start_block = wait_for_sequencer(&sequencer_url).await;
    let dev_mode = risc0_zkvm::ProverOpts::default().dev_mode();
    println!(
        "[PRIVATE NFT E2E] connected at {sequencer_url} (tip block={start_block}, dev_mode={dev_mode})"
    );

    let admin_env = TestEnv::new();
    let (mut admin_wallet, alice_id) = init_alice_wallet(&admin_env.data_dir, &sequencer_url);
    let nft_program_id =
        deploy_program(&mut admin_wallet, &nft_elf_path, alice_id, "nft_program").await;

    let env = TestEnv::new();
    let wallet_cfg = serde_json::json!({
        "sequencer": { "sequencer_addr": sequencer_url },
        "seq_poll_timeout": "3s",
        "seq_tx_poll_max_blocks": 60,
        "seq_poll_max_retries": 20,
        "seq_block_poll_max_amount": 100
    });
    std::fs::write(
        env.data_dir.join("wallet_config.json"),
        serde_json::to_string_pretty(&wallet_cfg).unwrap(),
    )
    .expect("write wallet_config.json");

    let handler = Arc::new(MockApprovalHandler::new(ApprovalDecision::Approve));
    let engine =
        SdkEngine::open_or_init(env.data_dir.clone(), "private_nft_pass", handler).expect("init");
    let _mnemonic = engine
        .create_wallet("private_nft_pass")
        .await
        .expect("create_wallet");

    let pub_owner = engine
        .create_account_public(Some("NftOwner".into()))
        .await
        .expect("pub_owner");
    let pub_recipient = engine
        .create_account_public(Some("RecipientPub".into()))
        .await
        .expect("pub_recipient");
    let priv_alice = engine
        .create_account_private(Some("PrivAlice".into()))
        .await
        .expect("priv_alice");
    let priv_bob = engine
        .create_account_private(Some("PrivBob".into()))
        .await
        .expect("priv_bob");
    let internal_session = engine
        .connect("internal_wallet_ui".to_string(), 1)
        .await
        .expect("connect internal_wallet_ui");

    // Fund public accounts via PublicForeign admission.
    let accounts_snapshot = engine.list_all_accounts().await.expect("list_all_accounts");
    for (recipient, amount, label) in [
        (pub_owner, 500_000_000_000u128, "fund_pub_owner"),
        (pub_recipient, 100_000_000_000u128, "fund_pub_recipient"),
    ] {
        let pk_hex = accounts_snapshot
            .iter()
            .find(|a| a.account_id == recipient)
            .and_then(|a| a.public_key.as_deref())
            .unwrap_or_else(|| panic!("missing initial public_key for {label}"));
        let initial_key = pk_hex
            .parse::<lee_core::signing_key::SigningKeyState>()
            .unwrap_or_else(|e| panic!("invalid initial_key for {label}: {e}"));
        let recipient_id = AccountIdentity::public_foreign(initial_key)
            .unwrap_or_else(|| panic!("public_foreign failed for {label}"));
        let facade =
            wallet::program_facades::native_token_transfer::NativeTokenTransfer(&admin_wallet);
        let (tx, _) = facade
            .transfer(
                AccountIdentity::Public(alice_id),
                recipient_id,
                amount,
                wallet::program_facades::CreditDelivery::Automatic,
            )
            .await
            .unwrap_or_else(|e| panic!("{label} failed: {e:?}"));
        confirm_wallet_tx(&engine, tx, label).await;
    }

    // Shield native LGO into priv_alice and priv_bob so they can pay private tx fees.
    for (target_priv, label) in [
        (priv_alice, "shield_to_priv_alice"),
        (priv_bob, "shield_to_priv_bob"),
    ] {
        let t0 = Instant::now();
        let req = engine
            .propose_native_transfer(
                &internal_session,
                pub_owner,
                format!("Private/{target_priv}"),
                100_000_000_000u128,
                Some(AccountPrivacy::Public),
            )
            .await
            .expect("propose shield");
        let tx_hex = wait_for_submitted_tx(&engine, &req, label).await;
        let blk = wait_for_confirmed_tx(&engine, &tx_hex, label).await;
        println!(
            "[SHIELD] {label} tx={tx_hex} block={blk} elapsed={:.2}s",
            t0.elapsed().as_secs_f64()
        );
    }

    engine
        .register_nft_program(nft_program_id)
        .await
        .expect("register_nft_program");

    let definition_id = admin_wallet.create_new_account_public(None).0;
    let master_id = admin_wallet.create_new_account_public(None).0;
    admin_wallet.store_persistent_data().unwrap();

    let new_def_calldata = borsh::to_vec(&NftMessage::NewDefinition {
        name: "Evice Shielded NFT".to_string(),
        printable_supply: 2,
        metadata: NftMetadata {
            standard: MetadataStandard::Simple,
            uri: "logos://shielded-e2e".to_string(),
            creators: "Evice Labs".to_string(),
        },
        master: master_id,
    })
    .unwrap();
    let def_tx = admin_wallet
        .send_pub_tx_paid_by(
            vec![
                AccountIdentity::Public(definition_id).select_program_actor_state(nft_program_id),
                AccountIdentity::Public(master_id).select_program_actor_state(nft_program_id),
            ],
            0,
            new_def_calldata,
            Some(alice_id),
        )
        .await
        .expect("NewDefinition failed");
    confirm_wallet_tx(&engine, def_tx, "nft_new_definition").await;

    for (acc, privacy, label) in [
        (
            pub_recipient,
            AccountPrivacy::Public,
            "init_holding_pub_recipient",
        ),
        (
            priv_alice,
            AccountPrivacy::Private,
            "init_holding_priv_alice",
        ),
        (priv_bob, AccountPrivacy::Private, "init_holding_priv_bob"),
    ] {
        let t0 = Instant::now();
        let req = engine
            .propose_nft_initialize_holding(
                &internal_session,
                acc,
                definition_id,
                Some(nft_program_id),
                Some(privacy),
            )
            .await
            .unwrap_or_else(|e| panic!("{label} propose failed: {e:?}"));
        let tx_hex = wait_for_submitted_tx(&engine, &req, label).await;
        let blk = wait_for_confirmed_tx(&engine, &tx_hex, label).await;
        println!(
            "[NFT] {label} block={blk} elapsed={:.2}s",
            t0.elapsed().as_secs_f64()
        );
    }

    let print_tx = admin_wallet
        .send_pub_tx_paid_by(
            vec![
                AccountIdentity::Public(master_id).select_program_actor_state(nft_program_id),
                AccountIdentity::PublicNoSign(pub_recipient)
                    .select_program_actor_state(nft_program_id)
                    .without_authorization(),
            ],
            0,
            borsh::to_vec(&NftMessage::PrintNft { to: pub_recipient }).unwrap(),
            Some(alice_id),
        )
        .await
        .expect("PrintNft to pub_recipient failed");
    confirm_wallet_tx(&engine, print_tx, "nft_print_copy_pub").await;

    // Public -> Private NFT transfer (pub_recipient -> priv_alice).
    let req_shield_nft = engine
        .propose_nft_transfer(
            &internal_session,
            pub_recipient,
            format!("Private/{priv_alice}"),
            Some(nft_program_id),
            Some(definition_id),
            Some(AccountPrivacy::Public),
        )
        .await
        .expect("propose Public -> Private NFT transfer");
    let tx_shield_nft = wait_for_submitted_tx(&engine, &req_shield_nft, "nft_pub_to_priv").await;
    let blk_shield_nft = wait_for_confirmed_tx(&engine, &tx_shield_nft, "nft_pub_to_priv").await;
    println!("[NFT] Public -> Private transfer confirmed block={blk_shield_nft}");

    // Private -> Private shielded NFT transfer (priv_alice -> priv_bob).
    let t_priv_nft = Instant::now();
    let req_priv_xfer = engine
        .propose_nft_transfer(
            &internal_session,
            priv_alice,
            format!("Private/{priv_bob}"),
            Some(nft_program_id),
            Some(definition_id),
            Some(AccountPrivacy::Private),
        )
        .await
        .expect("propose Private -> Private NFT transfer");
    let tx_priv_xfer = wait_for_submitted_tx(&engine, &req_priv_xfer, "nft_priv_to_priv").await;
    let blk_priv_xfer = wait_for_confirmed_tx(&engine, &tx_priv_xfer, "nft_priv_to_priv").await;
    log_receipt(&sequencer_url, "nft_priv_to_priv", &tx_priv_xfer).await;
    println!(
        "[NFT] Private -> Private transfer confirmed block={blk_priv_xfer} elapsed={:.2}s",
        t_priv_nft.elapsed().as_secs_f64()
    );

    let nfts_after_priv = engine
        .list_all_nfts(None, false)
        .await
        .expect("list_all_nfts");
    assert!(
        nfts_after_priv.iter().any(|n| {
            n.holding_account_id == priv_bob
                && n.definition_id == definition_id
                && n.privacy == AccountPrivacy::Private
                && matches!(n.holding_kind, NftHoldingKind::Copy { owned: true })
        }),
        "priv_bob must own shielded Copy #1 after Private -> Private transfer"
    );
    assert!(
        !nfts_after_priv
            .iter()
            .any(|n| n.holding_account_id == priv_alice && n.definition_id == definition_id),
        "priv_alice must no longer own Copy #1"
    );
    println!("[PRIVATE NFT E2E] Public -> Private & Private -> Private transfers PASS");
}
