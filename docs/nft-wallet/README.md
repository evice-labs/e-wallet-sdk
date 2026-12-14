# Wallez NFT Wallet & Private Ownership Proof

> Documentation track for non-fungible assets (`nft_core`), public/private NFT transfers, and zero-trusted-setup private collection membership proofs.

## Contents

| Document | Scope |
|---|---|
| [membership-proof-spec.md](membership-proof-spec.md) | Cryptographic architecture (`GK-MultiTag` over Ristretto255), zero trusted setup, security assumptions, privacy guarantees, replay/expiry/supersession rules, and limitations. |
| [benchmarks.md](benchmarks.md) | Measured consumer desktop proving times, off-chain verification timings, RISC0 `riscv32im` guest cycle/CU costs vs `MAX_GAS_EXEC`, ELF/`ImageID` artifacts, and the 11-case cross-target equivalence suite. |

## Architecture & Components

### 1. Native LEZ NFT Wallet Engine
- **Rust SDK Engine (`crates/sdk-engine/src/nft/mod.rs`, `decode/nft.rs`):**
  - Native Borsh support for `logos-blockchain/lez-programs` `programs/nft` (`nft_core`), deployed on LEZ testnet at `DCRRy1brERFcJyHeUXHi84MLrwBB2gxM53kuT9Wxmw6w`.
  - Panic-safe `try_from_slice` decoding for `NftState::{Definition, Master, Copy}`, `NftDefinition`, `NftMetadata::{Simple, Expanded}`, and `Message::{InitializeHolding, Transfer { to }, PrintNft, Burn}` (assets with missing or corrupt metadata always remain visible with collection + token identifiers and explicit `NftMetadataStatus`).
  - Public and Private (`shielded` via `WalletCore::send_tx_with_pre_check` + `seal_destination` / `receive_pending_message`) NFT ownership, transfer, holding initialization, pending private credit discovery & claiming, and collection grouping.
  - Program verification via `LezRegVerifier` (`lezreg-sdk`, with zero fallback) and shared recipient routing (`Base58`, `Public/`, `Private/`, `PublicKey/`, `npk:vpk`, `.lez`).
- **C-ABI FFI & CLI (`crates/sdk-ffi/src/nft.rs`, `crates/cli/src/main.rs`):**
  - 9 C-ABI exports (`e_wallet_*nft*`) covering program registration, collection/asset enumeration, detail queries, holding initialization, transfers, and private credit claiming.
  - CLI command group `evice-wallet nft {list, collections, inspect, init-holding, transfer, claim-pending, register-program}`.
- **Basecamp Core & Desktop UI (`e-wallet-core/src/wallet_nft.{h,cpp}`, `e-wallet-ui/qml/`):**
  - Core Domain 10 (`registerNftProgram`, `listNftPrograms`, `listNfts`, `listNftCollections`, `getNftDetail`, `transferNft`, `initializeNftHolding`, `listPendingNftCredits`, `claimPendingNftCredits`).
  - QML `NftStore.qml`, `NftGalleryView.qml` (grouped-by-collection pills, item counts, metadata status badges, pending credit claim), `NftDetailModal.qml`, and `NftSetupModal.qml`.

### 2. Private Collection Membership Proof & Deterministic Verifiers
- **Shared Deterministic Verifier (`crates/nft-membership/verifier`, `#![no_std]`):**
  - Single-source-of-truth verifier compiled identically to native host verification libraries and on-chain RISC0 zkVM guest programs (`riscv32im-risc0-zkvm-elf`), dispatching SHA-256 to `risc0_zkvm::sha::rust_crypto` inside the guest and batched `curve25519-dalek` Ristretto255 `VartimeMultiscalarMul` verification.
- **Client Prover & Benchmark Harness (`crates/nft-membership/prover`, `membership_bench`):**
  - Zeroized `MemberSecretKey` derivation, logarithmic-size `GK-MultiTag` proof generation (`1.2–3.0 ms`), and cross-target equivalence suite.
- **On-Chain Verifier Program (`programs/nft-gate-verifier`, `programs/nft-gate-verifier/guest`):**
  - Stateful LEZ actor program maintaining anchored ring roots, context nullifiers, and monotonically superseded epoch tags, while enforcing LEZ consensus `ValidityWindows` (`anchor_block_id..expires_at_block`).
