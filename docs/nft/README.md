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
  - QML `NftStore.qml` (per-copy artwork cache `copyMediaByKey` keyed by `(holding_account_id, definition_id)`, public-only gallery resolution preserving Shielded account privacy, and `awaitsPerCopyPicture` gating on `NftItemView.has_per_copy_picture` so collection covers never flash before per-copy artwork settles), `NftOverviewCard.qml`, `NftGalleryView.qml` (inline horizontal collection filter pills, metadata status badges, `• 2-SIDED` indicator, pending credit claim, full-height horizontal slider `Holdings` gallery with `‹` / `›` controls, `RasterCanvasImage.qml` RGBA8 `Canvas` rendering with first-open repaint, `LoadingSpinner.qml` scope switching), `NftDetailModal.qml` (live `onCopyMediaByKeyChanged` and `onCopyInfoSettledChanged` updates, transparent flush full-width aspect-matched interactive 3D flip viewer for 2-sided NFTs + edition/prompt/game copy metadata), and `NftSetupModal.qml` (3-tab `Claim` / `Initialize` / `Program` modal).
- **LNS Jef NFT SDK Integration (`crates/lez-nft-sdk`, `crates/zombie-art`, `sdk-engine/src/nft/minted.rs`):**
  - Pure zero-network/zero-key crate for collections deployed via the **LNS Jef NFT SDK** mint programs (v1–v5): verified config/definition checks (`Collection::check`), hash-verified on-chain ChunkTech `cid://` picture fetching (`FileFetch`, up to `8` concurrent `getTransaction` calls via `JoinSet`, capped at `256` tx fetches, `15s` timeout + `image_mime` magic-byte check + `DecodedImagePreview`), sanitized `CopyInfo` decoding (edition number, v5 prompt, game note rows), and approval-gated public self-claim via `propose_pub_tx`.
  - Built-in Testnet 0.4 **Wallez Pioneer Edition** collection (Mint V3, free open self-claim, `111` numbered copies, 2-sided Logos Storage metadata `logos://zDvZRwzm4vSfWQ4tvHcqc2PKPF68mARvh5K6WsUKb5VPFHHkJTAQ`): `CONFIG_ID` `BKvXYBmZhrGegEkU5g8nyg6vHVwgNaT4XQQzvrnheUjU`, `DEFINITION_ID` `BJYkfhU5ECH3myGBSP1nR3S3GcXeiC5ZMnmYgBZ8hoNK`, deployed in block `38677` (`tx c3cd82ab1ef01a02492cc07a5f5c9894205b29e565d78fb362aa79096d17ace1`). Deployable/inspectable via `lez-dispatcher create-mint-collection` and passwordless `lez-dispatcher mint-stats`.
  - Deterministic Zombies prompt-drawn artwork (`crates/zombie-art`): for `ZOMBIES_CONFIG` (`8BarYWtk4qp7bnenJspmy6vKbXTeNaf5PFpRuFQArvx8`), `has_per_copy_picture` marks `NftItemView` items so clients know each copy carries its own picture without hardcoding collection IDs. `load_minted_copy_info` emits `preferred_picture_uri = "lez-drawn:zombies/<tidy+words>"` with `is_drawn_from_prompt: true`, `get_minted_copy_info` atomically caches immutable copy info for **public** holdings at `<data_dir>/media_cache/copy_info/<sha256>.json` (`<= 16 KiB`, allowlisted `lez-drawn:zombies/` and `cid://` URIs, never written for private accounts), and `resolve_drawn_picture` scales the `80×80` RGB output `6×` nearest-neighbor to a `480×480` RGBA8 `DecodedImagePreview` (`source_kind: "drawn"`, zero network, zero disk cache).
  - 4 C-ABI exports (`e_wallet_list_known_mint_collections`, `e_wallet_inspect_mint_collection`, `e_wallet_get_minted_copy_info`, `e_wallet_propose_claim_minted_nft`).

### 2. Logos Storage Media Pipeline & Privacy-First Metadata Resolver
- **Rust SDK Media Pipeline (`crates/sdk-engine/src/media.rs`, `store.rs`):**
  - Supports decentralized URIs (`logos://<cid>[/path]` and `cid:<cid>[/path]`) via `logos-storage-nim` REST (`POST /api/storage/v1/data`, `GET /api/storage/v1/data/{cid}/network/manifest`, `GET /api/storage/v1/data/{cid}/network/stream`) alongside Basecamp `storage_module` staging/ingestion (`prepare_media_staging_path`, `ingest_nft_media_file`).
  - Parses both `Simple` and `Expanded` (`properties.files`) NFT JSON metadata documents—including optional 2-sided `back_image` (`back_image`/`back_image_url` or `properties.files` entries with `role`/`side`/`label` = `"back"` or `"reverse"`)—with an isolated disk cache (`<data_dir>/media_cache/{metadata,assets,staging}`) keyed by canonical URI SHA-256 and magic-byte MIME allowlisting, decoding validated raster images into bounded RGBA8 `DecodedImagePreview` buffers (`<= 512px` max edge via the `image` crate using `FilterType::Lanczos3`) for sandbox-safe Basecamp `ui_qml` `Canvas` rendering. Automatically routes `PictureSource::OnChain` ChunkTech `cid://` URIs via **LNS Jef NFT SDK** and resolves `lez-drawn:zombies/...` URIs deterministically via `zombie-art` with zero network or disk I/O.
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

## NFT Creation Fields & Metadata Schema

When launching a new NFT collection, three independent layers define what wallets display in detail modals and galleries. Fill only the optional fields you need; Wallez hides empty fields and never fabricates missing traits.

### 1. On-Chain `nft_core::NftDefinition` (Required for Every Collection)

| Field | Limit | Required | How Wallez Renders It |
|---|---|---|---|
| `name` | `<= 64` UTF-8 bytes | Yes | Collection title in gallery filter pills, card headers, and modal title. |
| `printable_supply` | `u128` | Yes | Used for master print tracking (`copies + 1` on **LNS Jef NFT SDK** mint collections because the Master PDA retains `1` unit). |
| `metadata.standard` | `simple` \| `expanded` | Yes | Controls JSON `properties.files` image lookup; shown in `Standard: ...`. |
| `metadata.uri` | `<= 256` UTF-8 bytes | Recommended | `logos://<cid>[/path]`, `cid:<cid>[/path]`, on-chain ChunkTech `cid://<cid>`, or controlled `https://`/`http://`. Pointing to a JSON document enables `name`, `description`, `back_image`, and `attributes`; pointing directly to an image leaves `parsed_metadata` empty. |
| `metadata.creators` | `<= 256` UTF-8 bytes | Optional | Shown in `Creators: ...` when non-empty. |

### 2. On-Chain **LNS Jef NFT SDK** Mint Fields (Optional — Mint V1–V5)

| Field | Scope / Limit | How Wallez Renders It |
|---|---|---|
| `description` | `MintStateV3`, `<= 280` UTF-8 bytes | Fallback description in `NftDetailModal` when JSON `description` is absent (e.g., ChunkTech image-only collections). |
| `copies` | `MintStateV3`, `u128` | Shown alongside copy numbers as `Edition #<N> of <copies>`. |
| `price`, `treasury`, `minter` | `MintStateV3` | Controls free/paid claim price and open vs gated minting (`Claim` tab). |
| `CopyRecordV2.number` | Mint V2–V5 | Shown as `Edition #<N>` (stays with the claiming account; absent after transfers or on V1). |
| `Note::Prompt` | Mint V5 (ASCII, `<= 1024` bytes) | Shown as `Prompt: ...` (and drawn deterministically for `ZOMBIES_CONFIG` via `zombie-art`). |
| `Note::Game` | Mint V2–V4 (`<= 1024` bytes JSON) | Optional `game` (beside `Edition #N`), `picture` (`cid://...`), and `rows` (up to `6` trait chips: label `<= 24` chars, value `<= 48` chars). |

### 3. Off-Chain JSON Metadata Schema (`<= 1 MiB` JSON; `<= 16 MiB` Media Assets)

For rich cards, 2-sided flip coins, descriptions, and trait chips, upload a JSON document (e.g., to Logos Storage via `logos://`) and put its URI in `metadata.uri`:

| JSON Field | Optionality | Wallez Support |
|---|---|---|
| `name` | Optional | Rendered as `Asset Name: ...` **only** when different from on-chain `collection_name` (case-insensitive) to avoid duplicate headers. |
| `description` | Optional | Primary description text (falls back to on-chain `MintStateV3.description` when omitted). |
| `image` (alias `image_url`) | Recommended | Front artwork (`<= 512px` RGBA8 preview via `Lanczos3`). For `expanded`, falls back to the first `image/*` entry in `properties.files`. |
| `back_image` (alias `back_image_url`) | Optional | Back artwork enabling the `• 2-SIDED` badge and interactive 3D flip viewer. Also recognized on `properties.files` entries with `role`/`side`/`label` set to `"back"` or `"reverse"`. |
| `attributes` | Optional | Array of `{ "trait_type": "...", "value": ..., "display_type": "..." }` (`trait_type` alias `"name"`). Rendered as unified `label: value` chips alongside any Mint V2–V4 `GameNote.rows`. |
| `animation_url`, `external_url`, `properties`, `attributes[].display_type` | Optional | Parsed by `parse_nft_metadata_json`; **not yet rendered** in `NftDetailModal`. |

Example 2-sided metadata JSON (keep on-chain `collection_name` in `NftDefinition.name`, e.g. `"Wallez Pioneer Edition"`, put the distinct asset name in JSON `name`, and use `attributes` only for unique traits — avoid duplicating `Edition`/`Supply` that the chain already tracks):

```json
{
  "name": "2-Sided Wallez Pioneer Edition Coin",
  "description": "For the sailors voyaging together, trusting the vessel that bears us, with the sun overhead lighting the course we steer by.",
  "image": "logos://<FRONT_IMAGE_CID>",
  "back_image": "logos://<BACK_IMAGE_CID>"
}
```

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
