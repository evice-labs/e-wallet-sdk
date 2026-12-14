# Private Membership Proof Benchmarks & Cross-Target Equivalence

> **Measured Hardware Benchmark Report, RISC0 zkVM Guest CU / Cycle Consumption & Cross-Target Equivalence Verification.**

## 1. Test Environment & Artifact Provenance

| Parameter | Measured Value |
|---|---|
| **CPU** | Intel(R) Core(TM) i7-6600U CPU @ 2.60GHz (2 cores / 4 threads) |
| **RAM** | 19 GiB total (`13 GiB` available) |
| **OS / Kernel** | Linux x86_64 (`7.3.8-arch1-1`) |
| **Host Rust Toolchain** | `1.98.1` (`--release`) |
| **Guest RISC0 Toolchain** | `rustc 1.97.0-dev (e638c6cfe 2026-07-15)`, target `riscv32im-risc0-zkvm-elf` |
| **zkVM & Curve Stack** | `risc0-zkvm 3.1.0`, `risc0-binfmt 3.0.6`, `curve25519-dalek 4.1.3` (`385adda`, `sys_bigint2`), RISC0 SHA-256 precompile |
| **Guest User ELF Size** | `269,144` bytes (`programs/nft-gate-verifier/guest`) |
| **LEZ `ProgramBinary` Size** | `301,568` bytes (with `risc0-zkos-v1compat 2.2.3`) |
| **Guest `ImageID`** | `4e74367dc1f5f62c09eb5d9a37db9a621643e66ca1ec98c4c65edcb76bcebeab` |
| **LEZ `MAX_GAS_EXEC` Cap** | `10,000,000` user cycles (`lez/programs/fee/core/src/market.rs`) |

## 2. Measured Performance & Compute Unit (CU) Gate Results

Measured using `target/release/membership_bench` (`Epoch = 0`, 10 prove iterations after warmup, 50 native off-chain verify iterations after warmup, and real `risc0_zkvm::default_executor()` execution on the compiled `riscv32im-risc0-zkvm-elf` guest ELF).

### Active Production Configuration (`MAX_RING_SIZE = 16`)

| Ring Size ($N$) | Proof Bytes (Borsh) | Desktop Prove Median (ms) | Off-Chain Verify Median (ms) | RISC0 Guest Cycles | Segments | % of `MAX_GAS_EXEC` (`10M`) | Executor Wall Time (ms) |
|---:|---:|---:|---:|---:|---:|---:|---:|
| **4** | 729 | 1.247 ms | 0.377 ms | 3,729,369 | 4 | **37.29%** | 255.66 ms |
| **8** | 953 | 1.744 ms | 0.473 ms | 5,094,603 | 6 | **50.95%** | 358.10 ms |
| **16** | 1,177 | 3.035 ms | 0.745 ms | 7,243,349 | 8 | **72.43%** | 443.08 ms |

### Architectural Comparison Sweep

Before locking `MAX_RING_SIZE = 16`, we evaluated larger rings and the initial linear-ring prototype (`bLSAG-MultiTag` without SHA-256 precompile):

- **Initial `bLSAG-MultiTag` (`sha2` software):** `N = 4` consumed `8,233,935` cycles (`82.34%`); `N = 8` exceeded `MAX_GAS_EXEC` at `14,484,289` cycles (`144.84%`).
- **`GK-MultiTag` + RISC0 SHA-256 Precompile (`N = 32` / `N = 64`):** `N = 32` consumed `10,753,317` cycles (`107.53%`); `N = 64` consumed `17,159,915` cycles (`171.60%`).
- **Locked Production Cap (`MAX_RING_SIZE = 16`):** `N = 16` uses `7,243,349` cycles (**`2,756,651` cycles / `27.57%` headroom below `MAX_GAS_EXEC`**), proves in **`3.035 ms`** on a dual-core laptop CPU, and verifies off-chain in **`0.745 ms`**.

## 3. Cross-Target Equivalence Verification Matrix (`Native` vs `RISC0 Guest`)

All 11 scenarios were executed side-by-side against `nft_membership_verifier::verify_membership_proof` (native x86_64) and `nft-gate-verifier` (compiled `riscv32im-risc0-zkvm-elf` guest inside `default_executor()`):

| Scenario | Expected Outcome | Native Output | RISC0 Guest Output | Consensus `ValidityWindow` Check | Status |
|---|---|---|---|---|---|
| Valid membership proof | Accept (`OK`) | `OK` | `OK` | `Some(100)..Some(500)` | **PASS** |
| Empty ring set | Reject | `NOT_A_MEMBER` | `NOT_A_MEMBER` | Abort | **PASS** |
| Non-canonical scalar (`zd = 0xff..ff`) | Reject | `MALFORMED_PROOF` | `MALFORMED_PROOF` | Abort | **PASS** |
| Empty / negative validity window | Reject | `INVALID_VALIDITY_WINDOW` | `INVALID_VALIDITY_WINDOW` | Abort | **PASS** |
| Wrong `collection_id` | Reject | `COLLECTION_MISMATCH` | `COLLECTION_MISMATCH` | Abort | **PASS** |
| Wrong `context_id` | Reject | `CONTEXT_MISMATCH` | `CONTEXT_MISMATCH` | Abort | **PASS** |
| Mismatched `anchor_block_id` | Reject | `ANCHOR_UNAVAILABLE` | `ANCHOR_UNAVAILABLE` | Abort | **PASS** |
| Block `>= expires_at_block` | Reject | `PROOF_EXPIRED` | `PROOF_EXPIRED` | Abort | **PASS** |
| Prior epoch proof after newer epoch tag | Reject | `PROOF_SUPERSEDED` | `PROOF_SUPERSEDED` | Abort | **PASS** |
| Same `(context_id, context_nullifier)` | Reject | `REPLAY_DETECTED` | `REPLAY_DETECTED` | Abort | **PASS** |
| Bit flip in proof scalar `zd` | Reject | `INVALID_PROOF` | `INVALID_PROOF` | Abort | **PASS** |

## 4. Reproduce Locally

```bash
# 1. Build the RISC0 riscv32im guest ELF (requires risc0 toolchain installed via rzup)
just build-nft-gate

# 2. Run membership proof unit tests (prover, verifier, gate actor)
cargo test -p nft-membership-verifier -p nft-membership-prover -p nft-gate-verifier

# 3. Execute benchmark sweep & 11-case cross-target equivalence suite
cargo run --release -p nft-membership-prover --bin membership_bench -- \
    programs/nft-gate-verifier/guest/target/riscv32im-risc0-zkvm-elf/release/nft-gate-verifier
```
