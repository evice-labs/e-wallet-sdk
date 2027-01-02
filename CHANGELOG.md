## Changelog

All notable changes to the Evice Wallet SDK are documented in this file.

## [v0.5.2] - 2027-01-02

### Redeployed Wallez Pioneer Edition & NFT Metadata Schema Docs
- **Wallez Pioneer Edition Collection IDs (`crates/lez-nft-sdk/src/network.rs`, `crates/sdk-engine/src/nft/minted.rs`):**
  - Updated the built-in Testnet 0.4 **Wallez Pioneer Edition** entry in `Network::testnet().known` and unit tests to the clean redeploy (`CONFIG_ID` `BKvXYBmZhrGegEkU5g8nyg6vHVwgNaT4XQQzvrnheUjU`, `DEFINITION_ID` `BJYkfhU5ECH3myGBSP1nR3S3GcXeiC5ZMnmYgBZ8hoNK`, block `38677`, `tx c3cd82ab1ef01a02492cc07a5f5c9894205b29e565d78fb362aa79096d17ace1`, URI `logos://zDvZRwzm4vSfWQ4tvHcqc2PKPF68mARvh5K6WsUKb5VPFHHkJTAQ`) so on-chain `MintStateV3.description` matches the Logos Storage metadata description exactly.
- **NFT Metadata Schema & Version Bump (`docs/nft/README.md`, `docs/sdk-api-reference.md`, `docs/nft/developer-integration-guide.md`, `Cargo.toml`):**
  - Added the **NFT Creation Fields & Metadata Schema** section documenting recommended on-chain and JSON fields, noted that `parsed_metadata` is omitted on direct image URIs in `e_wallet_resolve_nft_metadata`, and bumped workspace version from `0.5.1` to `0.5.2`.

## [v0.5.1] - 2027-01-02

### Mint Program Self-Claim, Per-Copy Artwork, Wallez Pioneer Edition & Real-Proving E2E
- **LNS Jef NFT SDK Mint Integration (`crates/lez-nft-sdk`, `crates/sdk-engine/src/nft/minted.rs`, `crates/sdk-ffi/src/nft.rs` — PR #43, #45, #47):**
  - Added the zero-network/zero-key `lez-nft-sdk` crate supporting mint programs v1–v5, verified config/definition checks (`Collection::check`), hash-verified parallel ChunkTech `cid://` picture fetching (up to `8` concurrent reads, `256` tx ceiling, `15s` timeout), sanitized `CopyInfo` decoding, and approval-gated public self-claim via `propose_pub_tx`.
  - Exported 4 new C-ABI functions (`e_wallet_list_known_mint_collections`, `e_wallet_inspect_mint_collection`, `e_wallet_get_minted_copy_info`, `e_wallet_propose_claim_minted_nft`), bringing the total to **82** exported `e_wallet_*` symbols.
- **Deterministic Prompt-Drawn Zombies Artwork & Per-Copy Caching (`crates/zombie-art`, `crates/sdk-engine/src/nft/{minted.rs,mod.rs}`, `crates/sdk-engine/src/api/owner.rs` — PR #46, #50):**
  - Added `zombie-art` drawing each Zombies NFT copy (`80×80 → 480×480` RGBA8) deterministically from its on-chain prompt with zero network or disk I/O.
  - Added `NftItemView.has_per_copy_picture` backed by a `LazyLock<Network>` default config lookup, plus atomic bounded copy-info caching (`<data_dir>/media_cache/copy_info/<sha256>.json`, `<= 16 KiB`, URI allowlist, public holdings only).
- **2-Sided NFT Media & Lanczos3 Previews (`crates/sdk-engine/src/media.rs` — PR #45, #49):**
  - Added optional 2-sided `back_image` parsing/staging and bounded RGBA8 `DecodedImagePreview` buffers (`<= 512px` max edge) downscaled with `FilterType::Lanczos3`.
- **Wallez Pioneer Edition & Dispatcher Mint Tooling (`crates/lez-nft-sdk/src/network.rs`, `tools/dispatcher/src/mint.rs` — PR #48):**
  - Added `lez-dispatcher create-mint-collection` (Mint V3) and passwordless `mint-stats` (v1–v5), and registered **Wallez Pioneer Edition** (`CONFIG_ID` `Bm5xpA2Eu5np83hdrdSqAAYgTrfoQHmYtPSWU59iijZ1`, `DEFINITION_ID` `5iwHPFdSzbdgaxG1kvtVjeqx1n1BVvoT6z3TEmuJn38c`, block `37839`, `111` free open self-claim copies) in `Network::testnet().known`.
- **Real-Proving E2E & Private NFT Catalog Fix (`crates/sdk-engine/`, `.github/workflows/real-proving-e2e.yml`, `docs/` — PR #42):**
  - Fixed loading the deployed NFT program catalog for privacy-preserving NFT transactions, added the split real-proving E2E CI workflow (gate proof E2E + shielded private NFT transfer), reorganized global/domain docs, and recorded revision 2 Logos Storage IDL CIDs.
- **Version Bump & Docs (`Cargo.toml`, `docs/sdk-api-reference.md`, `docs/nft/developer-integration-guide.md`):**
  - Bumped workspace version from `0.5.0` to `0.5.1` and updated API reference & integration guide docs.

## [v0.5.0] - 2026-12-25

### Native NFT Wallet, Logos Storage Media Privacy, ZK Membership Proofs & ProofOnly Gate APIs
- **Program Registry Verifier (`crates/sdk-engine/src/verifier.rs`):**
  - Replaced legacy verification logic with `LezRegVerifier` (`lezreg-sdk`, read-only) querying the live LEZ Program Registry directly without fallback.
- **Native Public/Private NFT Engine & CLI (`crates/sdk-engine/src/nft/`, `crates/cli/`):**
  - Added `nft_core` Public/Private NFT discovery, pending credit detection, holding initialization, transfers, collection grouping, C-ABI bindings, and `evice-wallet nft` CLI subcommands.
- **Logos Storage Media Resolver & Privacy Policy (`crates/sdk-engine/src/media/`):**
  - Added `logos-storage-module` upload/download integration, explicit media privacy policies (blocking centralized HTTP fetches for Private accounts with zero network calls), and local media staging.
- **ZK Collection Membership Prover & Gate Verifier (`crates/nft-membership/`, `programs/nft-gate-verifier/`):**
  - Implemented deterministic `#![no_std]` `nft-membership-verifier` (`GK-MultiTag` over Ristretto255), client `nft-membership-prover`, RISC0 `nft-gate-verifier` actor program, monotonic epoch store, and pure-Rust `offchain_verify` example.
- **Standalone `ProofOnly` Sessions & Granular Capabilities (`crates/sdk-engine/src/session.rs`, `request.rs`, `approval.rs`, `api/dapp.rs`):**
  - Added `NftMembershipProof`, `NftRead`, and `NftProposeTransfer` (`SingleAsset` / `CollectionWide`) grants with per-grant revocation (`revoke_session_grant`), strict isolation blocking `ProofOnly` sessions from account/balance/NFT enumeration and proposals, and bounded automatic block-sync guards (`MAX_AUTO_SYNC_BLOCK_GAP`).
- **On-Chain NFT Gate Submission, Tooling & Testnet Registry (`crates/sdk-ffi/`, `crates/evidence-tool/`, `tools/dispatcher/`, `idl/`, `lezreg/`, `deployments.json`):**
  - Added `dapp_get_nft_gate_state` and `dapp_submit_nft_gate_proof` (`ProofOnly`, **78** exported `e_wallet_*` C-ABI symbols, **0** `PolicyApprovalHandler`), regenerated `include/e_wallet_sdk.h`, consolidated attribution IDs in `submissions.json`, added `evidence-tool --mode nft-gate` and `lez-dispatcher` gate commands.
  - Deployed `nft-gate-verifier` on LEZ Testnet (`Public/2F6F336P6Df1WUosDZFnH9kWRmR9U1748zPgSoBFUXrN`, `DeployAndRegister`, block `29791`), recorded it in `deployments.json` and `evidence-tool` defaults, registered `testimonial-program` (`4VCQdNTLDSuex6EyVW7zGDo6EKN6C2FdA9wbYVWLWXak`, block `29804`), and added SPEL IDLs (`idl/*.json`) and `lezreg/*.toml` manifests.
  - Bumped workspace version in `Cargo.toml` to `0.5.0`.

## [v0.4.4] - 2026-12-10

### Vault Passphrase Rotation Hardening & Locked-Keystore Restore Coverage
- **Passphrase Rotation Validation (`crates/sdk-engine/src/api/owner.rs`):**
  - Updated `OwnerApi::change_password` to enforce locked-wallet checks (`SdkError::WalletLocked`) before reading disk storage, reject empty or unchanged (`old_password == new_password`) passphrases, and flush `wallet.store_persistent_data()` after `set_password` alongside atomic `seed_vault.json` re-sealing.
- **FFI Regression Coverage & Version Bump (`crates/sdk-ffi/src/lib.rs`, `Cargo.toml`):**
  - Added `test_ffi_restore_over_existing_locked_keystore_with_new_password` verifying recovery from a 24-word mnemonic with a different passphrase over an existing locked keystore (including legacy keystores without `seed_vault.json`) as well as locked/same/wrong-password rejections in `change_password`.
  - Bumped workspace version in `Cargo.toml` to `0.4.4`.

## [v0.4.3] - 2026-12-09

### Encrypted Recovery Phrase Vault & Backup Status (`export_mnemonic`, `set_seed_backed_up`)
- **Encrypted Seed Vault (`crates/sdk-engine/src/vault.rs`, `crates/sdk-engine/src/error.rs`):**
  - Added `SeedVault` (`seed_vault.json`) sealing BIP-39 recovery phrases under the user's master passphrase with Argon2id (64 MiB, 3 passes, 4 lanes; bounded KDF validation on load) + AES-256-GCM authenticated encryption (AAD `evice-wallet/seed-vault/v1`), atomic POSIX writes (`0o600` on Unix + `fsync` + temporary file cleanup on failure), and `Zeroizing` plaintext handling.
  - Added `SdkError::SeedVaultNotFound` to distinguish legacy pre-v0.4.3 keystores without `seed_vault.json`.
- **Owner & SDK Info Persistence (`crates/sdk-engine/src/store.rs`, `crates/sdk-engine/src/api/`):**
  - Extended `SdkPersistentState` (`sdk_state.json`) with `seed_backed_up: bool` (`#[serde(default)]`) and `SdkInfo` / `SdkInfoDto` with `has_seed_vault` and `seed_backed_up`.
  - Added `OwnerApi::export_mnemonic(password)` (requires unlocked wallet + AEAD passphrase verification against `seed_vault.json`) and `OwnerApi::set_seed_backed_up(backed_up)` (requires unlocked wallet).
  - Updated `create_wallet` (`seed_backed_up = false`) and `restore_wallet` (`seed_backed_up = true`) via shared `sync_seed_vault_on_write`, and updated `change_password` to decrypt `seed_vault.json` against `old_password` before mutating `wallet_storage.json`, then re-seal under `new_password`.
- **C-ABI FFI & Workspace Version Bump (`crates/sdk-ffi/`, `include/e_wallet_sdk.h`, `Cargo.toml`):**
  - Exported `e_wallet_export_mnemonic(engine, password)` and `e_wallet_set_seed_backed_up(engine, backed_up)`, added `test_ffi_seed_vault_backup_and_reveal_lifecycle`, regenerated `include/e_wallet_sdk.h` via `cbindgen`, and bumped workspace version to `0.4.3`.

## [v0.4.2] - 2026-12-07

### Arbitrary Multi-Actor Public Transactions (`propose_pub_tx`)
- **Engine Data Model & Dispatch (`crates/sdk-engine/src/request.rs`, `crates/sdk-engine/src/api/mod.rs`, `crates/sdk-engine/src/api/dapp.rs`, `crates/sdk-engine/src/approval.rs`):**
  - Added `PubTxIdentity` (`Public`, `PublicNoSign`, `PublicPda { pda_program, seed: [u8; 32] }`), `PubTxMention { identity, program_id, authorizes }`, and `RequestKind::MultiActorPubTx`.
  - Implemented `DAppApi::propose_pub_tx` forwarding per-actor `wallet::AccountMention` entries (including dual signer grants across distinct programs such as a dApp program + `NATIVE_TOKEN_PROGRAM_ID`, `PublicPda` admission evidence via `PdaSeed`, per-actor `without_authorization()`, custom `root_index`, and optional `payer_id`) to `send_pub_tx_paid_by`.
  - Enforced `GrantKind::Propose` across every signing account and fee payer, and enriched `ApprovalPrompt` with root program, signer grant targets, PDA count, and a multi-program `NATIVE_TOKEN_PROGRAM` signing warning.
- **C-ABI FFI & Header (`crates/sdk-ffi/src/dapp.rs`, `crates/sdk-ffi/src/dto.rs`, `crates/sdk-ffi/Cargo.toml`, `include/e_wallet_sdk.h`):**
  - Exported `e_wallet_propose_pub_tx(engine, session_id, mentions_json, root_index, payer_id, calldata_hex, description)` accepting `"native"` / `"NATIVE_TOKEN_PROGRAM_ID"` program aliases and `pda_program` fallback to `program_id`, with unit tests for dual-signer + PDA parsing.

## [v0.4.1] - 2026-12-06

### Deterministic L1 ➝ LEZ Bridge Deposit Settlement Status
- **Submission-Time `deposit_op_id` & Receipt PDA Derivation (`crates/sdk-engine/src/pow.rs`, `crates/sdk-engine/Cargo.toml`):**
  - Added `blake2 = "0.10"` (`Blake2b-256`) and implemented `compute_deposit_op_id` (`OPERATION_ID_V1` domain separator matching Logos L1 `DepositOp::op_id()`).
  - Extended `ChannelDepositResult` returned by `submit_l1_channel_deposit` with deterministic `deposit_op_id` and `receipt_account_id` (`bridge_core::deposit_receipt_account_id(bridge_core::bridge_account_id(), op_id)`) so clients can verify settlement on LEZ even after L1 prunes `/cryptarchia/transaction/:id` past LIB or when the local L1 node is offline.
- **Bridge Deposit Settlement Query (`crates/sdk-engine/src/pow.rs`, `crates/sdk-engine/src/api/`, `crates/sdk-ffi/src/pow.rs`, `include/e_wallet_sdk.h`):**
  - Added `BridgeDepositStatusView` (`"l1_submitted"`, `"l1_included"`, `"finalized"`, `"l1_offline"`), `parse_l1_deposit_op_id`, `query_bridge_deposit_status`, `OwnerApi::get_bridge_deposit_status`, and C-ABI binding `e_wallet_get_bridge_deposit_status(engine, tx_hash, deposit_op_id)` verifying LEZ bridge minting against `account.data.actor_state(bridge_core::bridge_account_id())`.

## [v0.4.0] - 2026-12-04

### LEZ v0.4.1 Protocol Alignment, Bridge Fee Reserve & Foreign Recipients
- **Upstream LEZ `v0.4.1` Upgrade (`Cargo.toml`, `crates/sdk-engine/src/client.rs`):**
  - Updated all 8 `logos-execution-zone` Git dependencies from `a255b42c0fc80d1cb219454a3a1f5ec3b5d92115` to release tag `0.4.1` (`rev 347821138182b9daf09b5a8472ef003d959f51b2`, pulling `logos-blockchain` `v0.4.0`).
  - Implemented `WalletSequencerClient::get_zone_id()` on `TestnetSequencerClient` delegating to `RpcClient::get_zone_id`, aligning `zone_id` transaction domain separation with the live Testnet v0.4 sequencer.
- **L1 ➝ LEZ Channel Bridge UTXO Fee-Reserve Protection (`crates/sdk-engine/src/pow.rs`):**
  - Added `MIN_L1_FEE_RESERVE_UNITS = 100_000` and `resolve_max_deposit_amount` so `channel_deposit` automatically reserves at least one unspent L1 UTXO note for the L1 `MantleTx` fee.
  - Added automatic self-transfer UTXO splitting via `/wallet/transactions/transfer-funds` when only a single unspent L1 note exists before submitting `/channel/deposit`.
- **External `PublicForeign` & `PrivateForeign` Recipient Compatibility (`crates/sdk-engine/src/api/`, `crates/sdk-ffi/src/`):**
  - Exported `public_key` (66-char hex `SigningKeyState` from `lee::signature::initial_key`) for public accounts and `private_receive_keys` (`<npk_hex>:<vpk_hex>`) for private accounts in `AccountView` / `AccountViewDto`.
  - Added native parsing in `parse_foreign_recipient` supporting initial public keys (`PublicForeign`, optional `PublicKey/` prefix) for first-time transfers to new external public wallets, and private receive keys (`<npk_hex>:<vpk_hex>`, `<npk_hex>\n<vpk_hex>`, `<npk_hex> <vpk_hex>`, optional `PrivateKeys/` prefix) mapped to `AccountIdentity::PrivateForeign`.
  - Exposed `"recipient_kind"` (`"public"`, `"private"`, `"public_foreign"`, `"private_foreign"`) in `ResolvedAccountInfo` and `e_wallet_resolve_account`.
- **Receipt-Backed Transaction Status (`crates/sdk-engine/src/api/mod.rs`, `crates/sdk-engine/src/api/owner.rs`):**
  - Extended `TransactionStatusView` with `fee_paid`, `gas_exec`, and `gas_stor`, and updated `get_transaction_status` to query `client.get_transaction_receipt` so reverted transactions report `"failed"` while preserving nonce-based `"dropped"` detection.
- **Testnet v0.4 Testimonial Program Deployment (`programs/bin/testimonial.elf`, `deployments.json`, `crates/evidence-tool/src/main.rs`, `docs/testnet-deployment-evidence.md`):**
  - Rebuilt `testimonial.elf` against LEZ `v0.4.1` and deployed to Testnet v0.4 at `Public/4VCQdNTLDSuex6EyVW7zGDo6EKN6C2FdA9wbYVWLWXak`.

## [v0.3.0] - 2026-11-27

### LEZ v0.4.0 & Testnet 0.4 Compatibility
- **Upstream LEZ v0.4.0 Upgrade:** Pinned `logos-execution-zone` crates (`wallet`, `lee`, `lee_core`, `common`, `sequencer_service_rpc`, `testnet_initial_state`, `bridge_core`, `program_loader_core`) to official release tag `v0.4.0` (`rev a255b42c0fc80d1cb219454a3a1f5ec3b5d92115`), aligned `risc0-binfmt = "3.0.6"` and `risc0-zkos-v1compat = "=2.2.3"`, and removed obsolete `keycard_wallet` and `libpcsclite` dependencies.
- **SDK Engine & Bridge Fixes (`crates/sdk-engine`):**
  - Migrated account/signing APIs to `PublicAccountSecret`/`pub_account_secret`, `wallet::DEFAULT_GAS_LIMIT` (`10,000,000`), `bridge_core::{DepositMetadata, DepositRecipient}`, `Authority::Signer`/`Authority::None`, and `WitnessSet::sign`.
  - Fixed dual-market (`exec` + `stor` `charged_bytes()`) `max_fee` sizing in `pow.rs::execute_on_chain_bridge_disbursement` verified against a live standalone v0.4.0 sequencer.
  - Updated `sdk_info().network` to `"testnet-0.4"`, removed pre-v0.4.0 RPC `-32601` workarounds, and deduplicated engine/client helpers.
- **C-ABI FFI (`crates/sdk-ffi`, `include/e_wallet_sdk.h`):**
  - Restored `#[unsafe(no_mangle)]` on `e_wallet_get_gas_limit` and regenerated `include/e_wallet_sdk.h` via `cbindgen` to include `e_wallet_get_gas_limit` and `e_wallet_get_transaction_status`.
- **CLI, Dispatcher, Dev-Env & CI:**
  - Derived standalone/dispatcher genesis Alice directly from `testnet_initial_state::initial_pub_accounts_private_keys()` and aligned `dev-env/sequencer_config.json`, `dev-env/genesis_accounts.json`, `Dockerfile` (`r0vm 3.1.0`, `--branch v0.4.0`), `Justfile` (`--tag v0.4.0`), and GitHub Actions workflows.
  - Added ignored live E2E test `test_live_sequencer_transfer_routes_and_bridge` covering PoW mining + `channel_deposit` and all four transfer routes (`Public -> Public`, `Public -> Private`, `Private -> Private`, `Private -> Public`).
- **Release Version Bump:** Promoted workspace SDK version from `0.3.0-rc1` to `0.3.0`.

## [v0.3.0-rc1] - 2026-11-26

### Modular Refactoring & Dependency Alignment (PR #24)
- **Workspace & Legacy Cleanup (`3d3cab3`):** Removed `crates/sdk-engine/src/v03_compat.rs`, updated `logos-execution-zone` pins, aligned `risc0` dependencies in `Cargo.toml`, and simplified `crates/sdk-engine/src/client.rs`, `crates/sdk-engine/src/pow.rs`, and `crates/cli/src/main.rs`.
- **Modular SDK Engine & Nonce-Drop Detection (`5792f01`):** Decomposed `crates/sdk-engine/src/api.rs` into domain modules (`api/mod.rs`, `api/dapp.rs`, `api/engine.rs`, `api/owner.rs`) and added `submitted_tx_nonces` tracking to report `"dropped"` transactions in `get_transaction_status`.
- **Modular C-ABI FFI (`bd20600`):** Split `crates/sdk-ffi/src/lib.rs` into domain modules (`approval.rs`, `dapp.rs`, `dto.rs`, `identity.rs`, `pow.rs`, `wallet.rs`).
- **Documentation (`e5c0f2f`):** Updated `README.md`, `docs/ARCHITECTURE.md`, and `docs/sdk-api-reference.md`.

## [v0.2.2] - 2026-11-11

### Features & Cross-Platform Compatibility
- **Windows Cross-Compilation Support (`x86_64-pc-windows-gnu`):**
  - Added conditional compilation attributes (`#[cfg(unix)]` / `#[cfg(not(unix))]`) across `crates/sdk-engine/src/client.rs` for IPC client and daemon communication routines, safely isolating Unix domain sockets from Windows targets.
  - Added `crates/sdk-ffi/build.rs` configuring linker search flags and system libraries for Windows (`ws2_32`, `userenv`, `ntdll`, `bcrypt`, `crypt32`, `secur32`, `winscard`).
  - Compiled and vendored 64-bit Windows dynamic and static C-ABI libraries (`e_wallet_sdk.dll`, `libe_wallet_sdk.dll.a`, `e_wallet_sdk.lib`).

### Workspace & Manifest Cleanup
- **Cargo Workspace Member Pruning:**
  - Streamlined `Cargo.toml` `workspace.members` to contain only active crates on `main` (`crates/sdk-engine` and `crates/sdk-ffi`), eliminating broken references to non-existent crate paths.
  - Bumped workspace version to `0.2.2` across `Cargo.toml`, child crates, and documentation.

## [v0.2.1] - 2026-11-10

### Features & Reliability
- **Protocol-Adaptive Sequencer Status Reconciliation:**
  - Implemented `OwnerApi::get_transaction_status` in `crates/sdk-engine/src/api.rs` querying sequencer JSON-RPC `getTransaction`.
  - Directly returns `TransactionStatusView { status: "confirmed", block_id: Some(block_id) }` upon block commitment and `status: "pending"` with `block_id: None` while in mempool.
  - Bypasses protobuf payload deserialization differences across protocol versions (v0.3 shard model vs v0.4 actor model).
- **C-ABI Export:**
  - Exported `e_wallet_get_transaction_status` in `crates/sdk-ffi/src/lib.rs` returning JSON status payload for host environments.

## [v0.2.0] - 2026-11-09

### Initial Stable Release
- Modular wallet engine (`sdk-engine`) and C-ABI bridge (`sdk-ffi`).
- Argon2id encrypted keystore with AES-256-GCM cipher suite.
- Public and Shielded zero-knowledge account derivation on LEZ.
- Client-side Logos Name Service (LNS) offline and on-chain resolver.
- Identity Accountability (master commitment, scoped nullifiers, BIP-340 Schnorr attestations).
