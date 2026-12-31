## Wallez NFT Wallet & Private Ownership Proof

> Documentation track for non-fungible assets (`nft_core`), public/private NFT transfers, and zero-trusted-setup private collection membership proofs.

## Contents

| Document | Scope |
|---|---|
| [membership-proof-spec.md](membership-proof-spec.md) | Cryptographic architecture (`GK-MultiTag` over Ristretto255), zero trusted setup, security assumptions, privacy guarantees, replay/expiry/supersession rules, Logos Storage payload limits, and canonical Testnet 0.4 program IDs. |
| [benchmarks.md](benchmarks.md) | Measured consumer desktop proving times, off-chain verification timings, RISC0 `riscv32im` guest cycle/CU costs vs `MAX_GAS_EXEC`, live Testnet 0.4 deployment fees, ELF/`ImageID` artifacts, and the 11-case cross-target equivalence suite. |
| [developer-integration-guide.md](developer-integration-guide.md) | End-to-end integration guide for `WallezKit v4.0.0` `ProofOnly` private token-gating (on-chain + off-chain), pure-Rust `nft-membership-verifier`, `lez-dispatcher`, CLI, and Basecamp GUI reference. |

## Architecture & Components

### 1. Native LEZ NFT Wallet Engine
- **Rust SDK Engine (`crates/sdk-engine/src/nft/mod.rs`, `decode/nft.rs`):**
  - Native Borsh support for `logos-blockchain/lez-programs` `programs/nft` (`nft_core`), deployed on LEZ testnet at `DCRRy1brERFcJyHeUXHi84MLrwBB2gxM53kuT9Wxmw6w`.
  - Panic-safe `try_from_slice` decoding for `NftState::{Definition, Master, Copy}`, `NftDefinition`, `NftMetadata::{Simple, Expanded}`, and `Message::{InitializeHolding, Transfer { to }, PrintNft, Burn}` (assets with missing or corrupt metadata always remain visible with collection + token identifiers and explicit `NftMetadataStatus`).
  - Public and Private (`shielded` via `WalletCore::send_tx_with_pre_check` + `seal_destination` / `receive_pending_message`) NFT ownership, transfer, holding initialization, pending private credit discovery & claiming (skipping `owned_pending_messages()` when no private accounts exist so public-only wallets avoid upstream block syncs), and collection grouping.
  - Program verification via `LezRegVerifier` (`lezreg-sdk`, with zero fallback) and shared recipient routing (`Base58`, `Public/`, `Private/`, `PublicKey/`, `npk:vpk`, `.lez`).
- **C-ABI FFI & CLI (`crates/sdk-ffi/src/nft.rs`, `crates/cli/src/main.rs`):**
  - 9 C-ABI exports (`e_wallet_*nft*`) covering program registration, collection/asset enumeration, detail queries, holding initialization, transfers, and private credit claiming.
  - CLI command group `evice-wallet nft {list, collections, inspect, init-holding, transfer, claim-pending, register-program}`.
- **Basecamp Core & Desktop UI (`e-wallet-core/src/wallet_nft.{h,cpp}`, `e-wallet-ui/qml/`):**
  - Core Domain 10 (`registerNftProgram`, `listNftPrograms`, `listNfts`, `listNftCollections`, `getNftDetail`, `transferNft`, `initializeNftHolding`, `listPendingNftCredits`, `claimPendingNftCredits`).
  - QML `NftStore.qml`, `NftGalleryView.qml` (grouped-by-collection pills, item counts, metadata status badges, pending credit claim), `NftDetailModal.qml`, and `NftSetupModal.qml`.

### 2. Logos Storage Media Pipeline & Privacy-First Metadata Resolver
- **Rust SDK Media Pipeline (`crates/sdk-engine/src/media.rs`, `store.rs`):**
  - Supports decentralized URIs (`logos://<cid>[/path]` and `cid:<cid>[/path]`) via `logos-storage-nim` REST (`POST /api/storage/v1/data`, `GET /api/storage/v1/data/{cid}/network/manifest`, `GET /api/storage/v1/data/{cid}/network/stream`) alongside Basecamp `storage_module` staging/ingestion (`prepare_media_staging_path`, `ingest_nft_media_file`).
  - Pictures stored on LEZ itself (`crates/sdk-engine/src/media/on_lez.rs`), as the Logos NFT mint programs do. Their `cid://` links carry their own codec, so they are told apart from Logos Storage links. The link is the picture, not a JSON document: it is read from the wallet's sequencer with `getTransaction`, checked against the link, and returned as `image_local_path` with `source_kind: "lez"`. Private accounts read it the same way, without Mix.
  - Parses both `Simple` and `Expanded` (`properties.files`) NFT JSON metadata documents with an isolated disk cache (`<data_dir>/media_cache/{metadata,assets,staging}`) keyed by canonical URI SHA-256 and magic-byte MIME allowlisting.
  - Enforces strict hard-capped payload limits (**`1 MiB` / `1,048,576` bytes** for JSON metadata; **`16 MiB` / `16,777,216` bytes** for artwork/media assets) before upload and during streaming download, surfacing `payload_too_large` without truncating or crashing.
  - **Privacy Enforcement:** Persisted `centralized_media_fetch_enabled` and `allow_centralized_media_for_private_accounts` (default `false`) in `SdkPersistentState`. Centralized HTTP/HTTPS hosts are strictly blocked with zero network requests for Private accounts unless explicitly opted in; decentralized Logos Storage fetches for Private accounts use `transport=mix&advertise=false`. When centralized fetching is disabled or blocked, NFTs always remain visible with collection name, token ID, and explicit status badges.
- **C-ABI FFI, CLI & Basecamp Integration:**
  - 6 C-ABI exports (`e_wallet_get_media_privacy_policy`, `e_wallet_set_media_privacy_policy`, `e_wallet_resolve_nft_metadata`, `e_wallet_upload_nft_media`, `e_wallet_prepare_media_staging_path`, `e_wallet_ingest_nft_media_file`) and CLI subcommands `evice-wallet nft media {policy, upload, fetch}`.
  - Core Domain 11 (`e-wallet-core/src/wallet_storage.{h,cpp}`) and QML `LogosStorageBridge.qml` (`storage_module` IPC), `SettingsModal.qml` privacy toggles + explicit disclosure, and `NftGalleryView.qml` / `NftDetailModal.qml` artwork rendering & fallback status placeholders.

### 3. Private Collection Membership Proof & Deterministic Verifiers
- **Shared Deterministic Verifier (`crates/nft-membership/verifier`, `#![no_std]`):**
  - Single-source-of-truth verifier compiled identically to native host verification libraries and on-chain RISC0 zkVM guest programs (`riscv32im-risc0-zkvm-elf`), dispatching SHA-256 to `risc0_zkvm::sha::rust_crypto` inside the guest and batched `curve25519-dalek` Ristretto255 `VartimeMultiscalarMul` verification.
  - Public off-chain entrypoints: `verify_offchain`, `verify_offchain_borsh`, `verify_membership_proof`, and `derive_context_id_from_label`.
- **Client Prover, Monotonic Epoch Store & Benchmark Harness (`crates/nft-membership/prover`, `crates/sdk-engine/src/nft/proof.rs`):**
  - Zeroized `MemberSecretKey` derivation (`LEZ_NFT_MEMBER_SK_V1`), logarithmic-size `GK-MultiTag` proof generation (`1.2–3.0 ms`), `OwnerApi` proof generation/verification (`derive_nft_membership_public_key`, `generate_collection_membership_proof`, `verify_nft_membership_proof`), atomic `nft_proof_epochs` / `nft_revoked_epoch_tags` persistence in `SdkPersistentState`, and 3 C-ABI FFI exports (`e_wallet_get_nft_membership_public_key`, `e_wallet_generate_nft_membership_proof`, `e_wallet_verify_nft_membership_proof`).
  - CLI subcommands: `evice-wallet nft member-key --collection <id>`, `evice-wallet nft prove --collection <id> --context <ctx>`, and `evice-wallet nft verify --proof <file> --context <ctx>` (supporting passwordless offline verification via `--current-block`).
  - Basecamp Core Domain 10 (`getNftMembershipPublicKey`, `generateNftMembershipProof`, `verifyNftMembershipProof`) and QML `NftProofModal.qml` (`Prove Ownership` + `Verify Off-Chain` tabs).
- **On-Chain Verifier Program (`programs/nft-gate-verifier`, `programs/nft-gate-verifier/guest`):**
  - Deployed on LEZ Testnet 0.4 at `Public/2F6F336P6Df1WUosDZFnH9kWRmR9U1748zPgSoBFUXrN` (registered in `lez-program-registry` `6yM4pBfzJfKFXGzrnUF4GPurGfCnVDYRJfdnCqDLGiCP`, deploy block `29791`, rev 2 block `34378`, IDL CID `zDvZRwzm2sDSvQQAuuGw5s3vzAuuiRmTEWLNLBezYXXmkZWxBDjh`).
  - Stateful LEZ actor program maintaining anchored ring roots, context nullifiers, and monotonically superseded epoch tags, while enforcing LEZ consensus `ValidityWindows` (`anchor_block_id..expires_at_block`).
  - Deployable via `lez-dispatcher deploy --bin ... --kind nft-gate --network <standalone|testnet>` (or `just deploy-nft-gate <network>`), recording `nft_gate_verifier_program_header` in `deployments.json`.
  - Gate administration helpers: `lez-dispatcher init-nft-gate`, `lez-dispatcher register-gate-members`, and `lez-dispatcher inspect-nft-gate`.
  - Worked pure-Rust off-chain verification example: `cargo run --example offchain_verify -p nft-membership-prover` ([`offchain_verify.rs`](../../crates/nft-membership/prover/examples/offchain_verify.rs)).

### 4. Standalone Proof-Only Capability, Granular NFT Grants & Unbundled Approvals
- **Strict Capability Isolation (`crates/sdk-engine/src/session.rs`, `api/dapp.rs`):**
  - `GrantKind::NftMembershipProof` operates as a standalone session-scoped `ProofOnly` capability allowing external dApps to invoke `DAppApi::dapp_request_membership_proof` without receiving `Read`/`Propose`/`NftRead`/`NftProposeTransfer`/`Identity*` privileges. Calls to `list_accounts`, `get_balance`, `list_token_holdings`, or `dapp_list_nfts` reject isolated proof-only sessions with `InsufficientGrant`.
  - Granular NFT grants (`GrantKind::NftRead`, `GrantKind::NftProposeTransfer`) decouple private/public NFT inventory inspection (`dapp_list_nfts`, `dapp_list_nft_collections`) from NFT transfer proposals (`propose_nft_transfer`, `propose_nft_initialize_holding`).
  - `OwnerApi::revoke_session_grant` selectively revokes a single capability or account grant from `SettingsModal.qml`, immediately blocking subsequent requests while leaving unrelated grants intact.
- **Unbundled Approval UX & FFI Exports (`crates/sdk-engine/src/{request.rs,approval.rs}`, `crates/sdk-ffi/src/{dapp.rs,lib.rs}`):**
  - `dapp_request_membership_proof` returns `pending_approval` (`RequestKind::NftMembershipProof`), triggers an explicit informed-consent prompt listing exact disclosed vs private fields and `grants_account_access: false`, and resolves cleanly to `RequestStatus::ProofReady { proof_json }` (`"proof_ready"`) upon user confirmation.
  - `DAppApi::dapp_get_nft_gate_state` reads initialized on-chain `GateState` without requiring account access or wallet unlock. `DAppApi::dapp_submit_nft_gate_proof` requires only `GrantKind::NftMembershipProof` (`ProofOnly`), runs deterministic pre-flight verification against live `GateState` before creating an approval prompt (`RequestKind::NftGateAction`, `grants_account_access: false`), and submits `GateMessage::VerifyAndGate` using an internal public fee payer without disclosing any wallet address to the requesting dApp.
  - `NftTransferScope::{SingleAsset, CollectionWide}` surfaces single-asset vs collection-wide authority scopes in approval prompts alongside full program verification status (`VerificationStatus`).
  - `RequestStatusDto` surfaces optional `block_id` on confirmed requests.
  - C-ABI session capability & dApp exports: `e_wallet_grant_session_capability`, `e_wallet_revoke_session_grant`, `e_wallet_dapp_list_nfts`, `e_wallet_dapp_list_nft_collections`, `e_wallet_dapp_request_membership_proof`, `e_wallet_get_nft_gate_state`, and `e_wallet_dapp_submit_nft_gate_proof`.
  - Adoption auditing: `evidence-tool --mode nft-gate` scans Borsh `GateVerifiedEvent` records matching the `nft` entry in `submissions.json` (default `c8e4d91a-7b32-4f68-9e14-2a5d8c3f7b01`), counts distinct `(context_id, context_nullifier)` pairs, and checks monthly dispersion.

## Off-Chain Verifier Parameters & State Snapshot Requirements

Third-party applications calling `nft_membership_verifier::verify_offchain` (or `verify_offchain_borsh`) without submitting an on-chain transaction must supply:

| Parameter / Snapshot Field | Source | Role & Validation |
|---|---|---|
| `proof` / `proof_borsh` | Wallet / prover output | `MembershipProof` (`GK-MultiTag`) bound to `PROTOCOL_VERSION = 1`; reveals only blinded ring commitments, `context_nullifier`, and epoch tags (never `AccountId`, token ID, or secret scalar). |
| `expected_nft_program_id` | Application config | Pinned `[u8; 32]` LEZ NFT program ID (defaults to `DCRRy1brERFcJyHeUXHi84MLrwBB2gxM53kuT9Wxmw6w`). |
| `expected_collection_id` | Application config | Pinned `[u8; 32]` collection `NftState::Definition` `AccountId`. |
| `expected_context_id` | Application domain | 32-byte replay-resistance domain identifier (e.g. `derive_context_id_from_label("my-app-action-1")`). Cross-context reuse fails with `CONTEXT_MISMATCH`. |
| `snapshot.anchor_block_id` | On-chain `GateState` or block header | LEZ block height where the anonymity ring was anchored; start of `[anchor_block_id, expires_at_block)`. |
| `snapshot.current_block` | LEZ `getLastBlockId` (or trusted clock) | Current chain tip; rejects `< anchor_block_id` (`ANCHOR_UNAVAILABLE`) or `>= expires_at_block` (`PROOF_EXPIRED`, max span `7,200` blocks). |
| `snapshot.ring_keys` | On-chain `GateState.member_keys` / anchored snapshot | Unique compressed Ristretto member keys (`1..=16` keys, `MAX_RING_SIZE = 16`). |
| `snapshot.expected_set_root` | On-chain `GateState.set_root` | Expected SHA-256 `compute_collection_set_root(...)` digest checked against recomputed ring digest. |
| `snapshot.used_context_nullifiers` | Application / `GateState` | Previously accepted `(context_id, context_nullifier)` pairs (`REPLAY_DETECTED`). |
| `snapshot.revoked_epoch_tags` | Application / `GateState` / local wallet store | Published `prior_revocation_tags` from newer epochs (`PROOF_SUPERSEDED`). |
