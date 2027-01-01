## Evice Wallet SDK

> **Evice Wallet & Provider SDK for Logos Execution Zone** — A modular, high-performance wallet engine and dApp integration SDK for the Logos Execution Zone (LEZ).

## Overview

Provides the foundational wallet infrastructure, developer SDK, and integration tooling for the Logos Execution Zone (LEZ).

### Documentation Map (Global & By Domain)

| Scope | Entry Documentation |
|---|---|
| **Global Documentation** | [ARCHITECTURE.md](docs/ARCHITECTURE.md), [sdk-api-reference.md](docs/sdk-api-reference.md) |
| **LEZ Wallet & Provider SDK** | [docs/wallet/README.md](docs/wallet/README.md) |
| **NFT Wallet & Private Ownership Proof** | [docs/nft/README.md](docs/nft/README.md), [membership-proof-spec.md](docs/nft/membership-proof-spec.md), [benchmarks.md](docs/nft/benchmarks.md), [developer-integration-guide.md](docs/nft/developer-integration-guide.md) |
| **Blockchain & Multi-Zone Wallet** | Planned. Reserved `docs/blockchain/` |

For comprehensive technical details on the underlying engine, security models, and subsystems, refer to [ARCHITECTURE.md](docs/ARCHITECTURE.md).

It solves the core challenges of asset custody, dApp communication, and transaction security on LEZ:

- **Full LEZ Asset & Account Management:** Unified handling of native and token-program assets across both public and private (shielded) accounts.
- **Wallet Provider SDK:** Robust, asynchronous dApp-facing API enabling external applications to connect, request account access, read balances, and propose transactions.
- **Informed Consent & Approval UX:** Every transaction proposal produces human-readable instruction summaries, simulated balance/state diffs, and bytecode source verification status before signing.
- **Privacy-Preserving Name Resolution:** Built-in clean-room resolver for human-readable `.lez` names (Logos Name Service, SPEC.md) using off-chain Argon2id key derivation, live on-chain sequencer PDA lookups, and AES-256-GCM sealed profile decryption.
- **Client-Side Identity Accountability:** Native accountable pseudonymity featuring master identity commitments, cross-dApp unlinkable scoped nullifiers, BIP-340 Schnorr attestations, and Two-Tier Shamir Secret Sharing (SSS).
- **Decoupled Three-Layer Architecture:** Pure Rust core logic (`sdk-engine`) with zero GUI dependencies, accessible via C-ABI (`sdk-ffi`) for Logos Basecamp modules and via CLI.

## Workspace Structure

The workspace is structured into specialized, decoupled crates under `crates/`:

```
e-wallet-sdk/
├── Cargo.toml                  # Workspace manifest and pinned dependencies
├── submissions.json            # Unified submission/attribution IDs (`wallet`, `nft`, `blockchain`)
├── Dockerfile                  # Multi-stage container build for standalone LEZ sequencer
├── docker-compose.yml          # Container orchestration runner for local dev-env
├── Justfile                    # Declarative task runner (just dev-start, dev-health, dev-fund)
├── LICENSE-MIT / LICENSE-APACHE
├── crates/
│   ├── sdk-engine/                 # Core wallet engine (pure Rust, no Qt)
│   ├── sdk-ffi/                    # C-ABI FFI layer for Basecamp module binding
│   ├── cli/                        # Command-line interface (`evice-wallet`)
│   ├── lez-nft-sdk/                # LNS Jef NFT SDK (zero-network, zero-key mint verification, ChunkTech & claims)
│   ├── zombie-art/                 # Deterministic Zombies NFT prompt painter (80x80 -> 480x480 RGBA8, no network/files/keys)
│   ├── evidence-tool/              # Adoption verification tool for testimonials & NFT token-gating
│   └── nft-membership/             # Private NFT collection membership proof crates
│       ├── verifier/               # Pure `#![no_std]` GK-MultiTag collection proof verifier
│       └── prover/                 # Client prover, RISC0 zkVM bench (`membership_bench`) & `examples/offchain_verify.rs`
├── programs/
│   ├── testimonial-program/        # On-chain testimonial smart contract (RISC-V zkVM guest)
│   └── nft-gate-verifier/          # On-chain NFT collection membership verifier actor & guest
├── tools/
│   └── dispatcher/             # Program deployment and on-chain dispatch CLI (`lez-dispatcher`)
├── deployments.json            # On-chain program deployment registry (testnet & dev-env)
├── dev-env/                    # Standalone development environment & genesis fixtures
│   ├── genesis_accounts.json   # Pre-funded Alice, Bob, and shielded circuit accounts
│   ├── sequencer_config.json   # Standalone genesis parameters and mock channel config
│   ├── wallet_config.json      # SDK & CLI RPC connection settings (http://127.0.0.1:3040)
│   └── README.md               # Standalone development environment guide
├── integration-tests/          # End-to-end integration test suites
├── docs/                       # Global & domain-specific technical documentation
│   ├── ARCHITECTURE.md         # Global system architecture & technical specification
│   ├── sdk-api-reference.md    # Global SDK API reference & JSON wire format (Wallet, Identity, LNS, NFT, Proof, Media)
│   ├── wallet/                 # LEZ Wallet & Provider SDK domain guide
│   └── nft/                    # NFT wallet, membership proof spec, benchmarks & integration guide
└── .github/workflows/          # Multi-platform CI workflows (Linux & macOS)
```

## Implemented Architecture & Features

#### 1. Granular Session & Permission Management (`session.rs`)

- Connections from external dApps open an isolated, ephemeral in-memory `Session`.
- Grants are assigned per-account and per-capability with specific privileges:
  - `GrantKind::Read`: Permission to inspect balances and program states.
  - `GrantKind::Propose`: Permission to submit transaction proposals for user approval.
  - `GrantKind::NftRead`: Permission to enumerate owned NFTs and collections without granting fungible or transaction authority.
  - `GrantKind::NftProposeTransfer`: Permission to propose NFT transfers and holding initialization for user approval.
  - `GrantKind::NftMembershipProof`: Session-scoped capability (`ProofOnly` mode) permitting `dapp_request_membership_proof` and `dapp_submit_nft_gate_proof` with zero access to accounts, balances, token holdings, or arbitrary transactions (alongside read-only `dapp_get_nft_gate_state`).
  - `GrantKind::IdentityRead`: Permission to read public identity commitments and derive scoped nullifiers.
  - `GrantKind::IdentityPropose`: Permission to sign cryptographic attestations and construct threshold registration payloads.
- Individual grants and session-scoped capabilities can be revoked selectively via `OwnerApi::revoke_session_grant` without dropping unrelated grants, and sessions include automatic timestamped expiration (`DEFAULT_SESSION_DURATION`).

#### 2. Immutable Requests & Intent Hashing (`request.rs`)

- Propose calls (`proposeNativeTransfer`, `proposeTokenTransfer`, `proposeTransaction`) immediately return a `RequestId`.
- The engine computes a deterministic 32-byte SHA-256 intent hash (`evice-wallet-sdk/intent/v1/`) binding the request ID, session ID, and serialised parameters.
- The hash is verified before execution, eliminating Time-of-Check to Time-of-Use (TOCTOU) tampering.

#### 3. Asynchronous Non-Blocking Approvals (`approval.rs`)

- The pluggable `ApprovalHandler` trait allows user authorization without blocking UI or async runtimes:
  - `CliApprovalHandler`: Formatted terminal modal prompt reading interactive user input.
  - `UiApprovalHandler`: Bridge routing prompts to Basecamp desktop QML modals.
  - `PolicyApprovalHandler`: Auto-approval policy feature-gated behind `dev-auto-approve` (audited by CI to ensure absence from release builds).

#### 4. Instruction Decoders & Effect Simulation (`decode/`, `effects.rs`)

- The `DecoderRegistry` automatically inspects program calldata and converts raw bytes into human-readable operations:
  - Native token transfers.
  - Token program operations (holding creation, mint, burn, transfer).
  - Associated Token Accounts (ATA).
  - Testimonial program submissions.
- `EffectSimulator` pre-calculates balance changes and state mutations (`EffectSource::Simulation`), preventing blind signing.

#### 5. Program Source Verification (`verifier.rs`)

- Abstracted behind `ProgramVerifier` and implemented by `LezRegVerifier` using `lezreg-sdk` (`jefdiesel/lez-program-registry`) directly against the user's configured LEZ sequencer (default Testnet 0.4 registry `6yM4pBfzJfKFXGzrnUF4GPurGfCnVDYRJfdnCqDLGiCP`, configurable via `program_registry_id` or `LEZ_PROGRAM_REGISTRY_ID`, with no `BuiltinVerifier` or `deployments.json` fallback).
- Evaluates live program headers against deployer and community entries, reporting `VerificationStatus::Verified` (for intrinsic LEZ protocol system programs), `VerifiedExternal`, `Stale`, `Community`, `Unverified`, `NotChecked`, or `Unavailable`.

#### 6. Clean-Room LNS Resolver (`resolve/lns.rs`)

- Full, independent implementation of [SPEC.md](https://github.com/jefdiesel/logos-names/blob/main/SPEC.md) for `.lez` domain resolution.
- Normalises names (`[a-z0-9-]{1,32}`), derives master keys via Argon2id (64 MiB, 3 passes, salt `"logos-names/v5"`), and computes on-chain PDA account addresses (`SHA-256(pad32("/LEE/v0.2/AccountId/PDA/") || program || seed)`).
- Live on-chain resolution via LEZ Sequencer JSON-RPC (`getAccount`), decoding Borsh `NameRecord` state and validating millisecond timestamps against 30-day grace periods.
- AES-256-GCM sealed profile decryption bound to associated data `logos-names/v5/record`, deserializing Borsh `Profile` records (with zero-padding tolerance) and verifying `profile.name == input_name`.
- In-memory cache with 5-minute TTL, cleared automatically upon wallet lock.
- User-controllable toggle (`lns_enabled`) with graceful fallback to raw 32-byte account IDs.

#### 7. Resilient Storage, Passphrase Rotation & Cold-Start Encrypted Keystore (`store.rs`, `api/`)

- Atomic persistence using write-then-rename (`.tmp` → target file) preventing state corruption during unexpected crashes or power loss.
- Automatic `.bak` backup retention and fallback recovery.
- Durable account alias mapping (`account_labels`) ensuring account renames overwrite prior aliases and survive restarts.
- Master vault passphrase rotation (`OwnerApi::change_password`) verifying current credentials before re-encrypting both `wallet_storage.json` and `seed_vault.json`.
- **Encrypted Recovery Phrase Vault & Backup Tracking (`vault.rs`, `seed_vault.json`, `sdk_state.json`):** Creates/restores a companion `seed_vault.json` sealed with Argon2id (64 MiB, 3 iterations, 4 lanes) + AES-256-GCM (`0o600` atomic writes + `Zeroizing` plaintext buffers), tracks `seed_backed_up` in `SdkPersistentState` and `has_seed_vault` / `seed_backed_up` in `SdkInfo`, exposes password-gated `OwnerApi::export_mnemonic` and `OwnerApi::set_seed_backed_up`, and distinguishes legacy keystores via `SdkError::SeedVaultNotFound`.
- **Graceful Encrypted Keystore Cold-Start:** When `wallet_storage.json` is encrypted on disk and the host initializes the engine with an empty passphrase at cold start, `SdkEngine::open_or_init` boots into an in-memory placeholder state with `store.state().locked = true` rather than failing with a null handle. Calling `OwnerApi::unlock(password)` decrypts and instantiates the full `WalletCore` and restores the root identity accountability secret.
- **Automated Post-Transaction Key-Chain Tracking:** Privacy-preserving transactions awaiting block inclusion poll the sequencer (`poller().poll_tx`) and invoke `key_chain.follow_transaction` to advance unspent note commitments and nullifiers in `wallet_storage.json`.
- **Chain Tip Synchronization for Refund Sweeping:** Creating or restoring wallets fast-forwards the sync cursor via `start_at_chain_tip()`, ensuring the wallet stays within `MAX_SWEEP_SCAN_BLOCKS = 64` to claim asynchronous fee refund notes automatically.

#### 8. Identity Accountability & Accountable Pseudonymity (`identity/`)

- Pure client-side zero-knowledge accountable pseudonymity derived from the master BIP-39 root seed (`lez/identity/v1/secret`).
- Public identity commitments (`SHA-256("lez/identity/v1/commitment" || secret)`) for on-chain governance and community registry membership.
- Cross-dApp unlinkable scoped nullifiers (`SHA-256("lez/identity/v1/scoped_nullifier" || secret || scope_id)`).
- BIP-340 Schnorr attestations (`k256::schnorr`) producing 64-byte signatures over arbitrary message payloads.
- Two-Tier Shamir Secret Sharing (SSS) over GF(2^8) via `sharks` crate, encrypting threshold shares to designated accountability trustees using secp256k1 ECDH with XOR keystream encryption.
- Memory protection via `ZeroizeOnDrop` and automatic clearing upon wallet lock.

#### 9. Comprehensive C-ABI FFI & Basecamp Interop Layer (`crates/sdk-ffi`, `include/e_wallet_sdk.h`)

- Native C-ABI surface (`extern "C"`) exporting opaque engine handles (`FfiSdkEngine`), built as `cdylib`, `staticlib`, and `rlib`.
- Panic-safe execution boundary wrapping operations in `catch_unwind` and returning ABI-safe JSON payloads (`{"ok": true, ...}` / `{"ok": false, "error": "..."}`).
- Non-blocking approval bridge (`FfiApprovalCallback`) supporting synchronous decisions and asynchronous deferred decision submission (`e_wallet_submit_approval_decision`) for Qt/QML modals.
- Complete coverage of `OwnerApi` (including `e_wallet_change_password`, `e_wallet_export_mnemonic`, `e_wallet_set_seed_backed_up`, and `e_wallet_set_account_label`), `DAppApi`, and Identity Accountability APIs.
- Header generation via `cbindgen` producing [`include/e_wallet_sdk.h`](include/e_wallet_sdk.h) with strict C/C++ linkage guards.

#### 10. Comprehensive Command-Line Interface (`crates/cli`, `evice-wallet`)

- Standalone, zero-dependency terminal binary dispatching directly to the headless `SdkEngine` core.
- **Robust Terminal Security:** Zero-echo password prompting via `rpassword::prompt_password` preventing shoulder surfing and terminal scrollback leaks (CWE-522), mandatory password confirmation on wallet creation/restoration to eliminate typo lockouts, and explicit storage overwrite protection requiring `--force`.
- **4-Direction Asset Transfers & LNS:** Supports `public`, `shield`, `unshield`, and `private` transfers with non-zero amount validation, account privacy verification, and transparent `.lez` domain resolution.
- **Interactive Informed Consent:** Terminal approval modal (`CliApprovalHandler`) displaying human-readable operation summaries, simulated balance diffs, and verification status with `--yes` auto-approval support for scripts.
- **Token Management:** Full support for fungible token definitions, holding initialization, minting, burning, and transfers.
- **Human-Centric Presentation:** Mnemonic recovery phrases displayed in a clean, numbered 3-column grid (`1. word   2. word   3. word`), preventing line-wrapping across 12- and 24-word phrases.

#### 11. Standalone Development Environment (`dev-env`, Docker, Justfile)

- **Containerized LEZ Sequencer:** Multi-stage `Dockerfile` packaging an authentic `sequencer_service` (`v0.4.1`) running in `--features standalone` mode with an in-memory mocked Bedrock L1 layer.
- **Real Proving by Default:** Leaves `RISC0_DEV_MODE` unset (`0`) so real STARK proving runs by default via `r0vm`; pass `RISC0_DEV_MODE=1` explicitly only when fast mock proving is desired during rapid local iteration.
- **Zero Faucet Dependency:** Pre-funded genesis accounts ([`genesis_accounts.json`](dev-env/genesis_accounts.json)) with Alice (dispenser, 10T units) and Bob (counterparty, 20T units), plus shielded pools, insulating local development from external network conditions.
- **Task Runner Orchestration:** Unified commands in root [`Justfile`](Justfile) (`just dev-start`, `just dev-stop`, `just dev-health`, `just dev-logs`, `just dev-fund`, `just dev-clean`) and root [`docker-compose.yml`](docker-compose.yml).
- **Comprehensive Documentation:** Full setup, account tables, and operational workflows documented in [`dev-env/README.md`](dev-env/README.md).

#### 12. On-Chain Smart Contract, Program Deployment & Dispatcher (`programs/`, `tools/`, `deployments.json`)

- **zkVM Testimonial Smart Contract (`programs/testimonial-program`):** Embeds the `wallet` entry from `submissions.json` into submitter PDA records with strict invariant checks ($\le 280$ byte text, $\le 64$ byte moniker, submitter deduplication per submission ID).
- **On-Chain Dispatcher Tool (`tools/dispatcher`, `lez-dispatcher`):** CLI tool for chunked program bytecode deployment via `ProgramLoader`, sending on-chain testimonial transactions, initializing/updating/inspecting NFT gate actors (`init-nft-gate`, `register-gate-members`, `inspect-nft-gate`), creating Mint V3 NFT collections (`create-mint-collection`), reading passwordless live claim stats for v1–v5 (`mint-stats`), checking registry status, and dispatching raw instructions.
- **Unified Deployment Registry (`deployments.json`):** Tracks deployed program header accounts across `standalone` (local) and `testnet` (public) environments, dynamically linked with `TestimonialDecoder`.
- **Adoption Evidence Auditing (`crates/evidence-tool`):** Supports `--mode testimonial` (default, `submissions.json` → `wallet`) and `--mode nft-gate` (`submissions.json` → `nft`, Borsh `GateVerifiedEvent` scanning, distinct nullifiers, and monthly dispersion).

#### 13. Native 4-Way Transfers & Smart Contract Dispatch (`api/`, `sdk-ffi`)

- **Native 4-Way Transfer Execution:** Resolves sender and recipient account privacy via `AccountIdentity::PrivateOwned` and `AccountIdentity::Public`, supporting all four transfer vectors: Public ➝ Public, Public ➝ Private (Shielding), Private ➝ Public (Deshielding), and Private ➝ Private (Shielded).
- **Strict Guard Clauses:** Prohibits zero-amount transfers (`"Transfer amount must be greater than zero"`) and validates self-transfers to reject identical-account transfers within the same privacy boundary while allowing cross-privacy shielding/unshielding.
- **Idiomatic Smart Contract Invocations (`propose_contract_call`):** Dedicated API accepting `program_id`, `payer_id`, `mentions`, and instruction `calldata`, properly binding program actor states for signers and non-signing accounts.
- **Token Program Holdings Registry:** Facades `list_token_holdings`, `register_token_holding`, and `list_all_token_holdings` backed by atomic disk persistence (`token_holdings: Vec<TokenHoldingEntry>`).
- **Account Selection & Consent:** Resolves connecting dApp account selection prompts via `ApprovalHandler::request_account_selection`, granting `GrantKind::Read` and `GrantKind::Propose` to authorized accounts while filtering internal identity accounts from account listings.
- **Logos DAO Governance Reference Mini-App:** Demonstrates end-to-end integration of Wallet Provider SDK and Identity Accountability (Domain 6) for anonymous, Sybil-resistant voting via scoped nullifiers and BIP-340 Schnorr ballot attestations.

#### 14. LEZ Sequencer Client & Error Preservation (`client.rs`, `api/`)

- **LEZ Actor-Model Engine:** Targets `logos-execution-zone` (`v0.4.1`, rev `347821138182b9daf09b5a8472ef003d959f51b2`) directly via `TestnetSequencerClient` (including `get_zone_id()` for zone-scoped transaction authentication).
- **Full RPC Error Preservation:** Preserves `code`, `message`, and `data` in JSON-RPC errors (preventing upstream error masking), allowing granular diagnosis of on-chain sequencer rejections.
- **Universal Account Identifier Resolution (`resolve_account` / `e_wallet_resolve_account`):** Unified resolution accepting raw Base58, prefixed `Public/...`, `Private/...`, `*.lez` domain names, initial public keys (66-char hex `SigningKeyState`), and private receive keys (`<npk_hex>:<vpk_hex>`), returning canonical address, privacy type, `recipient_kind`, label, and local keystore ownership.
- **Shielded + Public Balance Aggregation:** Aggregates zero-knowledge circuit shielded pool and public pool balances for private accounts with formatted thousand-separator presentation.

#### 15. Dynamic Fee Quoting & Gas Baseline Calibration (`api/`, `store.rs`)

- **Calibrated Gas Limit Baseline (`DEFAULT_WALLET_GAS_LIMIT` = `wallet::DEFAULT_GAS_LIMIT` = 10,000,000):** Establishes the default execution gas baseline aligned with `fee_core::market::MAX_GAS_EXEC`; public transactions are metered by dry-run and refunded for excess gas, paired with dynamic on-chain fee calculation (`get_fee_state`) to prevent underfunded reserves.
- **Idiomatic Upstream Config Overrides:** Injects the effective gas limit into upstream `WalletCore` via `WalletConfigOverrides` during `open_or_init` and `create_wallet`, ensuring active in-memory transactions match on-chain fee requirements.
- **Dynamic Configuration & C-ABI FFI:** Exposes `get_gas_limit()` and `set_gas_limit(limit: u64)` across SDK Engine and C FFI (`e_wallet_get_gas_limit`, `e_wallet_set_gas_limit`) with persistent override storage in `sdk_state.json`.

#### 16. Sequencer Transaction Reconciliation (`api/`, `sdk-ffi`)

- **Direct Inclusion & Receipt Querying (`get_transaction_status` / `e_wallet_get_transaction_status`):** Queries sequencer block inclusion via `client.get_transaction`, execution status and fee telemetry via `client.get_transaction_receipt`, and sender nonce progression via `get_accounts_nonces`.
- **Accurate Lifecycle States:** Distinguishes between transactions pending in the mempool (`status: "pending"`, `block_id: null`), dropped transactions (`status: "dropped"` when on-chain nonce advances past submitted nonce), committed transactions (`status: "confirmed"`, `block_id: <u64>`, returning actual `fee_paid`, `gas_exec`, `gas_stor`), and reverted on-chain transactions (`status: "failed"`, `block_id: <u64>` according to the execution receipt).
- **Unified Engine Single Source of Truth:** Powers consistent status determination across all on-chain actions (transfers, L1 $\to$ LEZ channel bridge deposits, contract interactions) with zero mock fallbacks.

#### 17. Native NFT Wallet & Private Membership Proofs (`nft/`, `nft-membership/`, `nft-gate-verifier`)

- **Native `nft_core` Engine (`sdk-engine/src/nft/mod.rs`, `decode/nft.rs`, `cli`):** Safe non-panicking Borsh state decoding (`NftState::{Definition, Master, Copy}`), collection grouping, public & unlinkable private-to-private transfers (`WalletCore::send_tx_with_pre_check` + `seal_destination` / `receive_pending_message`), holding initialization, 18 NFT/proof/claim C-ABI FFI functions (`e_wallet_*nft*` / `e_wallet_*mint*`, including `e_wallet_get_nft_gate_state`, `e_wallet_dapp_submit_nft_gate_proof`, and the 4 LNS Jef NFT SDK collection/copy/claim exports — 82 total `e_wallet_*` exports), the worked Rust example `crates/nft-membership/prover/examples/offchain_verify.rs`, and `evice-wallet nft {list, collections, inspect, init-holding, transfer, claim-pending, register-program, member-key, prove, verify}` CLI subcommands. See [docs/nft/README.md](docs/nft/README.md).
- **LNS Jef NFT SDK Integration (`crates/lez-nft-sdk`, `crates/zombie-art`, `sdk-engine/src/nft/minted.rs`):** Zero-network/zero-key collection verification (`Collection::check`), bounded parallel on-chain ChunkTech `cid://` picture fetching (`FileFetch`, `8` concurrent tx reads via `JoinSet`, capped at `256` tx fetches, `15s` timeout + `image_mime` magic-byte check), sanitized copy records (edition number, v5 prompt, game note rows), deterministic Zombies prompt-drawn artwork (`crates/zombie-art`, `ZOMBIES_CONFIG`, `lez-drawn:zombies/...` → `480×480` RGBA8 `DecodedImagePreview` with `source_kind: "drawn"`, zero network & zero disk cache), and approval-gated public self-claim via `propose_pub_tx` (requiring an owned Public payer, live balance `>= price`, v5 prompt availability check, and an empty Public holding slot or auto-created persisted Public slot).
- **Zero-Trusted-Setup Private Membership Proofs (`nft-membership/verifier`, `nft-membership/prover`, `sdk-engine/src/nft/proof.rs`, `programs/nft-gate-verifier`):** `GK-MultiTag` over Ristretto255 with hardware RISC0 SHA-256 precompile dispatch, single batched MSM verification (`7,243,349` cycles / `72.43%` of `MAX_GAS_EXEC` at `MAX_RING_SIZE = 16`, `1.878 ms` desktop proving), context nullifier replay resistance, consensus `ValidityWindows`, monotonic epoch supersession in `SdkPersistentState`, and off-chain verification verified 1:1 across native and RISC0 guest targets. See [membership-proof-spec.md](docs/nft/membership-proof-spec.md) and [benchmarks.md](docs/nft/benchmarks.md).
- **Logos Storage Media Pipeline & Privacy-First Metadata Resolver (`sdk-engine/src/media.rs`, `store.rs`):** Supports `logos://` and `cid:` URIs via `logos-storage-nim` REST (`transport=mix&advertise=false` on Private accounts) and Basecamp `storage_module` staging/ingestion; automatic `PictureSource::OnChain` routing to ChunkTech via LNS Jef NFT SDK and deterministic `lez-drawn:zombies/...` prompt-drawn rendering via `zombie-art` (zero network/disk I/O); `Simple`/`Expanded` metadata JSON parsing including optional 2-sided `back_image` (`back_image`/`back_image_url` or `properties.files` entries with `role`/`side`/`label` = `"back"` or `"reverse"`); isolated local cache (`metadata/`, `assets/`, `staging/`); `1 MiB` metadata JSON and `16 MiB` media asset caps; persisted `centralized_media_fetch_enabled` and `allow_centralized_media_for_private_accounts` (default `false`, blocking centralized HTTP with zero network requests on Private accounts unless explicitly opted in); 6 C-ABI FFI exports (`e_wallet_*media*` / `e_wallet_resolve_nft_metadata`); and `evice-wallet nft media {policy, upload, fetch}`.

## Quick Start

### Prerequisites

- **Rust Toolchain:** Pinned to Rust 1.98.1+ via `rust-toolchain.toml`.
- **LEZ Monorepo:** Pinned directly via Cargo Git dependencies tracking `https://github.com/logos-blockchain/logos-execution-zone` (`v0.4.1`, rev `347821138182b9daf09b5a8472ef003d959f51b2`), making the SDK completely standalone without requiring local sibling checkouts.

### Building & Checking

Commands can be run via the [`Justfile`](Justfile) task runner or directly with `cargo`:

```bash
# Clone the repository
git clone https://github.com/evice-labs/e-wallet-sdk.git
cd e-wallet-sdk

# Using Just task runner
just build            # Compile all workspace crates
just test             # Run full workspace unit and integration test suite
just lint             # Check clippy lints with warnings as errors
just header           # Generate C/C++ FFI header via cbindgen

# Or using standard Cargo directly
cargo build
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

### Standalone Development Environment (Local Sequencer)

Run an authentic LEZ sequencer locally with zero external network dependency and pre-funded genesis accounts:

```bash
# Start standalone sequencer in background via Docker Compose
just dev-start        # or: docker compose up -d

# Verify JSON-RPC health probe (http://127.0.0.1:3040)
just dev-health

# Stream live sequencer container logs
just dev-logs

# Disburse initial funds from Genesis Alice to an account address or .lez name
just dev-fund Public/6AtC7ekAeMXh9QgiBoUnsb69SVEnCy9DMhCy4nmJDbkh 10000000

# Stop the local sequencer
just dev-stop         # or: docker compose down

# Wipe sequencer data to reset genesis state
just dev-clean
```

For developer workstations without a Docker daemon, launch directly via native Cargo:

```bash
just dev-native-start
```

See [`dev-env/README.md`](dev-env/README.md) for full architectural details, pre-funded key tables, and configuration options.

### Running the CLI

```bash
# Display full CLI help and list of all available commands
cargo run --bin evice-wallet -- --help

# Display SDK version, API version, and network diagnostics
cargo run --bin evice-wallet -- info

# Initialize a new wallet with zero-echo password and 24-word recovery phrase
cargo run --bin evice-wallet -- wallet create

# Derive transparent public and shielded private accounts
cargo run --bin evice-wallet -- account create-public --label "Alice Public"
cargo run --bin evice-wallet -- account create-private --label "Bob Shielded"

# List all accounts with privacy types, labels, and balances
cargo run --bin evice-wallet -- account list

# Propose a transfer (accepts raw account addresses or human-readable .lez names)
cargo run --bin evice-wallet -- transfer public --from <FROM_ADDR> --to alice.lez --amount 100

# Perform offline clean-room .lez name resolution (Argon2id 64 MiB, 3 passes + PDA calculation)
cargo run --bin evice-wallet -- resolve alice.lez

# Identity Accountability: Inspect master public commitment
cargo run --bin evice-wallet -- identity commitment

# Identity Accountability: Derive cross-dApp unlinkable scoped nullifier
cargo run --bin evice-wallet -- identity nullifier --scope "dao_voting_room"

# Identity Accountability: Sign verifiable BIP-340 Schnorr attestation
cargo run --bin evice-wallet -- identity attest --scope "dao_voting_room" --message "Vote YES on Proposal 42"

# Private NFT Ownership Proofs: derive member key, generate GK-MultiTag proof, and verify off-chain
cargo run --bin evice-wallet -- nft member-key --collection <DEFINITION_ID>
cargo run --bin evice-wallet -- nft prove --collection <DEFINITION_ID> --context "community-gate" --output proof.json
cargo run --bin evice-wallet -- nft verify --proof proof.json --context "community-gate" --collection <DEFINITION_ID> --current-block 120
```

### Prover Worker Daemon (`e-prover-daemon`)

The standalone Zero-Knowledge background worker daemon offloads and decouples heavy RISC Zero zkVM proving from the wallet application, eliminating UI freezes and IPC timeouts (`callRemoteMethod timed out`):

```bash
# Launch the Prover Worker Daemon (Dual-Core friendly with cooperative execution)
cargo run -p sdk-engine --bin e-prover-daemon -- --socket /tmp/lez_prover.sock --threads 1

# Check worker daemon health / ping
cargo run -p sdk-engine --bin e-prover-daemon -- --ping

# Query worker daemon queue, active proving jobs, and resource status
cargo run -p sdk-engine --bin e-prover-daemon -- --status
```

### On-Chain Program Deployment & Testimonials (`lez-dispatcher`)

Deploy smart contracts and submit testimonials attributed to `submissions.json` (`wallet`) using `Justfile` tasks or `lez-dispatcher`:

```bash
# Check current deployment registry status
just status
# or: cargo run -p lez-dispatcher -- status

# Deploy program binary to standalone local sequencer via ProgramLoader
just deploy-program <path-to-bin> standalone
# or: cargo run -p lez-dispatcher -- deploy --bin <path-to-bin> --network standalone

# Submit an on-chain testimonial attributed to submissions.json (wallet)
just submit-testimonial "Built with Evice Wallet SDK! Fast, private, and developer-friendly." "alice"
# or: cargo run -p lez-dispatcher -- submit-testimonial --text "..." --username "alice"

# Run adoption criteria audit across sequencer records
just audit-evidence
# or: cargo run -p evidence-tool
```

### Self-Contained Demo

Execute the reproducible demo script (`RISC0_DEV_MODE` unset) covering CLI build/info, offline `.lez` resolution, real `GK-MultiTag` proof generation & off-chain verification, media privacy policy checks, and — when a standalone LEZ `v0.4.1` sequencer and guest ELFs are available — the full real-proving end-to-end suite (`integration-tests/tests/real_proving_e2e.rs`):

```bash
./demo.sh
# Require the live standalone sequencer + real proving stage:
# DEMO_REQUIRE_LIVE_SEQUENCER=1 NFT_PROGRAM_ELF=/path/to/nft ./demo.sh
```

## Continuous Integration & Quality Assurance

Automated GitHub Actions workflows are configured in `.github/workflows/`:

- **`ci-linux.yml`:** Runs on `ubuntu-latest` validating `cargo check`, `cargo test`, `cargo clippy`, and verifies the complete absence of test auto-approval symbols (`PolicyApprovalHandler`) in release binaries.
- **`cli-e2e.yml`:** Builds workspace binaries, executes the complete end-to-end CLI validation suite in an isolated runner environment, and validates `./demo.sh`.
- **`real-proving-e2e.yml`:** Runs on `ubuntu-24.04` against a freshly launched standalone LEZ `v0.4.1` sequencer (`34782113`) and real Logos Storage `v0.5.3` node with **real proving enabled** (`RISC0_DEV_MODE` unset), executing `./demo.sh` (`DEMO_REQUIRE_LIVE_SEQUENCER=1`) and `membership_bench`'s 11-case cross-target equivalence suite.
- **`ci-macos.yml`:** Runs on `macos-latest` ensuring full macOS compilation and test suite compatibility.
- **`testnet-smoke.yml`:** Periodic weekly and on-demand workflow running live integration smoke tests verifying Wallet CLI info, LNS offline derivation, multi-network deployment registry, and testnet adoption evidence auditing.

## Security & Privacy Guarantees

- **No Telemetry:** Zero analytics, metrics, or telemetry are collected or transmitted.
- **No Mandatory External Services:** All core wallet functions, key management, and transactions communicate solely with the user's configured LEZ sequencer node.
- **Client-Side Cryptography:** All private key derivations, Argon2id computations, and transaction signings occur exclusively on the local machine.
- **Explicit User Consent:** A dApp cannot sign transactions, read private balances, or mutate state without explicit, per-account user authorization.
- **Privacy-Gated NFT Media Resolution:** Optional centralized HTTP/HTTPS NFT media fetches are policy-gated (blocked by default on Private accounts with zero network requests unless explicitly opted in), while decentralized Logos Storage fetches for Private accounts use `mix` transport without network advertising.

## Acknowledgments & Attribution

- **Logos Name Service (LNS):** We gratefully acknowledge **Jef** ([@jefdiesel](https://github.com/jefdiesel)) for designing and publishing the open protocol specification for the Logos Name Service ([SPEC.md](https://github.com/jefdiesel/logos-names/blob/main/SPEC.md)) on the Logos Execution Zone. This SDK includes an independent, clean-room Rust implementation of the client-side name resolution protocol.
- **Identity Accountability Architecture:** The accountable pseudonymity model, deterministic identity commitments, and threshold accountability primitives are designed by **Evice Labs**, adapted from the [`e-identity-stack`](https://github.com/evice-labs/e-identity-stack) repository for native integration into the Logos Execution Zone.

## License

Dual-licensed under either:

- **MIT License** ([LICENSE-MIT](LICENSE-MIT))
- **Apache License, Version 2.0** ([LICENSE-APACHE](LICENSE-APACHE))

at your option.
