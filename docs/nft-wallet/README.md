# Wallez NFT Wallet

> Documentation track for non-fungible assets (`nft_core`), collection grouping, public transfers, and unlinkable private-to-private NFT transfers.

## Native LEZ NFT Wallet Engine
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
