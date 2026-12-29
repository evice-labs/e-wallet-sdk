## LEZ Wallet & Provider SDK

> Domain entry guide for the core wallet engine, 4-way native & token transfers, dApp provider sessions, LNS (`.lez`) name resolution, accountable pseudonymity, EmPoWer PoW / L1 → LEZ bridging, and on-chain testimonials.

For cross-domain technical design and unified API contracts, see the global documentation:

- [ARCHITECTURE.md](../ARCHITECTURE.md) — system architecture, security boundaries, storage, verifier, and FFI design.
- [sdk-api-reference.md](../sdk-api-reference.md) — global Rust (`DAppApi` / `OwnerApi`), C-ABI FFI (`include/e_wallet_sdk.h`), and JSON wire-format reference.
- [dev-env/README.md](../../dev-env/README.md) — standalone local LEZ `v0.4.1` sequencer fixtures and pre-funded genesis accounts.

## Domain Capabilities

| Subsystem | Implementation | Summary |
|---|---|---|
| **Encrypted Keystore & Seed Vault** | `crates/sdk-engine/src/{store.rs,vault.rs}` | Atomic `.tmp` → rename persistence with `.bak` recovery, Argon2id (64 MiB, 3 iterations, 4 lanes) + AES-256-GCM encrypted `seed_vault.json`, cold-start locked boot, passphrase rotation (`change_password`), and backup tracking (`has_seed_vault`, `seed_backed_up`). |
| **Multi-Account & 4-Way Transfers** | `crates/sdk-engine/src/api/`, `resolve/` | Public and shielded private account derivation, `Public → Public`, `Public → Private`, `Private → Public`, and `Private → Private` transfers, universal recipient resolution (`Base58`, `Public/`, `Private/`, `*.lez`, 66-char hex initial key, `npk:vpk`), and pool-aware self-transfer checks. |
| **Gas Baseline & Reconciliation** | `crates/sdk-engine/src/api/`, `client.rs` | `DEFAULT_WALLET_GAS_LIMIT = 10,000,000` (`wallet::DEFAULT_GAS_LIMIT`), dynamic `get_fee_state` quoting, full JSON-RPC error preservation, and receipt-backed `get_transaction_status` (`pending`, `confirmed`, `failed`, `dropped` with `fee_paid`, `gas_exec`, `gas_stor`). |
| **Provider SDK & Informed Consent** | `crates/sdk-engine/src/{session.rs,request.rs,approval.rs,effects.rs}` | Ephemeral timestamped `Session`s, per-account `GrantKind`s, SHA-256 intent hashing (`evice-wallet-sdk/intent/v1/`), non-blocking `ApprovalHandler`, `DecoderRegistry`, and pre-sign `EffectSimulator`. |
| **Program Source Verification** | `crates/sdk-engine/src/verifier.rs` | Read-only `LezRegVerifier` (`lezreg-sdk`, `jefdiesel/lez-program-registry`) querying the configured LEZ sequencer directly (default Testnet 0.4 registry `6yM4pBfzJfKFXGzrnUF4GPurGfCnVDYRJfdnCqDLGiCP`, zero fallback). |
| **Logos Name Service (`.lez`)** | `crates/sdk-engine/src/resolve/lns.rs` | Clean-room implementation of LNS (`[a-z0-9-]{1,32}`, Argon2id `"logos-names/v5"`, on-chain PDA lookup, AES-256-GCM sealed `Profile` decryption, 5-minute TTL cache cleared on lock). |
| **Identity Accountability** | `crates/sdk-engine/src/identity/` | Master identity commitment (`lez/identity/v1/secret`), cross-dApp unlinkable scoped nullifiers, BIP-340 Schnorr attestations (`k256::schnorr`), and Two-Tier Shamir Secret Sharing over GF(2^8) with `ZeroizeOnDrop`. |
| **EmPoWer PoW & L1 → LEZ Bridge** | `crates/sdk-engine/src/api/` | Host-side mining controls (`PUT /pow/mining/{start,stop}`, `GET /pow/status`), UTXO fee-reserve checks, `POST /channel/deposit`, and deterministic receipt-PDA settlement polling (`get_bridge_deposit_status`). |
| **On-Chain Testimonials & Auditing** | `programs/testimonial-program/`, `tools/dispatcher/`, `crates/evidence-tool/` | zkVM testimonial program deployed on Testnet 0.4 at `Public/4VCQdNTLDSuex6EyVW7zGDo6EKN6C2FdA9wbYVWLWXak` (registry entry `HKtAFUqrftDZQmuVPqZVQeAsWQCnYMNWVZ3tbJLp9681`, rev 2 block `34381`, IDL CID `zDvZRwzmCZLdgB8qHhdYNCtLrGVkqjSnTxQbo8EEfrBpxB6uu9fB`), attributed to `submissions.json#wallet`. |

## Quick Commands (`evice-wallet` CLI)

```bash
# Diagnostics & offline LNS derivation
cargo run --bin evice-wallet -- info
cargo run --bin evice-wallet -- resolve alice.lez

# Wallet & accounts
cargo run --bin evice-wallet -- wallet create
cargo run --bin evice-wallet -- account create-public --label "Main Public"
cargo run --bin evice-wallet -- account create-private --label "Private Vault"
cargo run --bin evice-wallet -- account list

# Transfers & identity accountability
cargo run --bin evice-wallet -- transfer public --from <FROM_ADDR> --to alice.lez --amount 100
cargo run --bin evice-wallet -- identity commitment
cargo run --bin evice-wallet -- identity nullifier --scope "dao_voting_room"
cargo run --bin evice-wallet -- identity attest --scope "dao_voting_room" --message "Vote YES"

# Local standalone dev-env & testimonial dispatch
just dev-start          # or: just dev-native-start (LEZ v0.4.1, real proving by default)
just dev-health
just status
just audit-evidence
```

## Related Tracks

- **NFT Wallet & Private Ownership Proof:** [docs/nft/README.md](../nft/README.md)
- **Blockchain & Multi-Zone Wallet:** Planned (`docs/blockchain/` reserved)
