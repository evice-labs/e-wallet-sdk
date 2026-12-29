## Private Membership Proof Benchmarks & Cross-Target Equivalence

> **Measured Hardware Benchmark Report, RISC0 zkVM Guest CU / Cycle Consumption & Cross-Target Equivalence Verification.**

## 1. Test Environment & Artifact Provenance

| Parameter | Measured Value |
|---|---|
| **CPU** | Intel(R) Core(TM) i7-6600U CPU @ 2.60GHz (2 cores / 4 threads) |
| **RAM** | 19 GiB total (`13 GiB` available) |
| **OS / Kernel** | Linux x86_64 (`7.3.9-arch1-1`) |
| **Host Rust Toolchain** | `1.98.1` (`--release`) |
| **Guest RISC0 Toolchain** | `rustc 1.97.0-dev (e638c6cfe 2026-07-15)`, target `riscv32im-risc0-zkvm-elf` |
| **zkVM & Curve Stack** | `risc0-zkvm 3.1.0`, `risc0-binfmt 3.0.6`, `curve25519-dalek 4.1.3` (`385adda`, `sys_bigint2`), RISC0 SHA-256 precompile |
| **Guest User ELF Size** | `269,072` bytes (`programs/nft-gate-verifier/guest`) |
| **LEZ `ProgramBinary` Size** | `301,496` bytes (`R0BF`, with `risc0-zkos-v1compat 2.2.3`) |
| **Guest `ImageID`** | `65312df4a396a695c3dc3edd2ea5b839ee3cd91d7f43b5eabc1e951dc958678d` |
| **LEZ `MAX_GAS_EXEC` Cap** | `10,000,000` user cycles (`lez/programs/fee/core/src/market.rs`) |

## 2. Measured Performance & Compute Unit (CU) Gate Results

Measured using `target/release/membership_bench` (`Epoch = 0`, 10 prove iterations after warmup, 50 native off-chain verify iterations after warmup, and real `risc0_zkvm::default_executor()` execution on the compiled `riscv32im-risc0-zkvm-elf` guest ELF with `RISC0_DEV_MODE` unset).

### Active Production Configuration (`MAX_RING_SIZE = 16`)

| Ring Size ($N$) | Proof Bytes (Borsh) | Desktop Prove Median (ms) | Off-Chain Verify Median (ms) | RISC0 Guest Cycles | Segments | % of `MAX_GAS_EXEC` (`10M`) | Executor Wall Time (ms) |
|---:|---:|---:|---:|---:|---:|---:|---:|
| **4** | 729 | 0.867 ms | 0.314 ms | 3,729,369 | 4 | **37.29%** | 232.53 ms |
| **8** | 953 | 2.085 ms | 0.433 ms | 5,094,603 | 6 | **50.95%** | 286.43 ms |
| **16** | 1,177 | 1.878 ms | 0.587 ms | 7,243,349 | 8 | **72.43%** | 350.07 ms |

> **Historical Baseline Note:** Previous sweep before packaging `R0BF` (`ImageID 4e74367d...`) measured identical RISC0 guest cycle counts (`3,729,369` / `5,094,603` / `7,243,349`) and proving medians of `1.247 ms` / `1.744 ms` / `3.035 ms`.

### Architectural Comparison Sweep

Before locking `MAX_RING_SIZE = 16`, we evaluated larger rings and the initial linear-ring prototype (`bLSAG-MultiTag` without SHA-256 precompile):

- **Initial `bLSAG-MultiTag` (`sha2` software):** `N = 4` consumed `8,233,935` cycles (`82.34%`); `N = 8` exceeded `MAX_GAS_EXEC` at `14,484,289` cycles (`144.84%`).
- **`GK-MultiTag` + RISC0 SHA-256 Precompile (`N = 32` / `N = 64`):** `N = 32` consumed `10,753,317` cycles (`107.53%`); `N = 64` consumed `17,159,915` cycles (`171.60%`).
- **Locked Production Cap (`MAX_RING_SIZE = 16`):** `N = 16` uses `7,243,349` cycles (**`2,756,651` cycles / `27.57%` headroom below `MAX_GAS_EXEC`**), proves in **`1.878 ms`** on a dual-core laptop CPU, and verifies off-chain in **`0.587 ms`**.

## 3. On-Chain Compute Unit (CU) & Fee Measurements (LEZ Testnet 0.4)

Observed directly via `lezreg --network testnet deploy` against live LEZ Testnet 0.4 (`https://testnet.lez.logos.co`, registry `6yM4pBfzJfKFXGzrnUF4GPurGfCnVDYRJfdnCqDLGiCP`):

| Operation | Program / Entry | Block | Tx Hash | Simulated Cycles | Gas Limit | Fee Paid (raw / LGO) | Size / Segments |
|---|---|---:|---|---:|---:|---:|---|
| **`DeployAndRegister` (`nft-gate-verifier`)** | `Public/2F6F336P6Df1WUosDZFnH9kWRmR9U1748zPgSoBFUXrN` | `29791` | `35fc972e06e7461a5bf3bbee222e0ed85208db4ade14b54c80416748cdd259f6` | `483,824` | `725,736` | `3,884,624` (`0.003884624` LGO) | `301,496` B (`3` segs, `1,753` B tx) |
| **`Update` rev 2 (`nft-gate-verifier` IDL CID)** | `Public/2F6F336P6Df1WUosDZFnH9kWRmR9U1748zPgSoBFUXrN` | `34378` | `ddc706c978d2d37053a4ceded344ffb3faf45039eb159c594dc1a2c92d7b2500` | `99,096` | `148,644` | `798,648` (`0.000798648` LGO) | `734` B tx (`3,419` B canonical IDL) |
| **`RegisterThirdParty` (`testimonial-program`)** | `Public/4VCQdNTLDSuex6EyVW7zGDo6EKN6C2FdA9wbYVWLWXak` (`HKtAFUqr...p9681`) | `29804` | `3fb23a83ee44e5b86d8d96f12f3ecbd44332aa752569603f3b22d8c21d821f89` | `261,647` | `392,471` | `2,104,912` (`0.002104912` LGO) | `1,466` B tx |
| **`Update` rev 2 (`testimonial-program` IDL CID)** | `Public/4VCQdNTLDSuex6EyVW7zGDo6EKN6C2FdA9wbYVWLWXak` (`HKtAFUqr...p9681`) | `34381` | `d1b5aae21bb75eeda868fe9b03c6df7dfba92bb64365a74e353c8bd3f4ac1754` | `100,639` | `150,959` | `810,992` (`0.000810992` LGO) | `734` B tx (`770` B canonical IDL) |

Both entries use Logos Storage IDL CIDs computed via `lezreg --idl-cid local` (`zDvZRwzm2sDSvQQAuuGw5s3vzAuuiRmTEWLNLBezYXXmkZWxBDjh` for `idl/nft_gate_verifier.json`, `zDvZRwzmCZLdgB8qHhdYNCtLrGVkqjSnTxQbo8EEfrBpxB6uu9fB` for `idl/testimonial_program.json`).

### Live Standalone LEZ v0.4.1 E2E Receipts (`Real Proving E2E` CI Run `52537727121`)

Measured directly via `getTransactionReceipt` against the standalone LEZ `v0.4.1` (`34782113`) sequencer in [CI run `52537727121`](https://github.com/evice-labs/e-wallet-sdk/actions/runs/52537727121) (`integration-tests/tests/real_proving_e2e.rs`):

| Operation | Mode | `gas_exec` | `gas_stor` | `fee_base` (raw / LGO) | `refund` | Success |
|---|---|---:|---:|---:|---:|---|
| **`nft_pub_to_pub`** (`Public -> Public` copy transfer) | `RISC0_DEV_MODE` unset | `25,786` | `538` | `210,592` (`0.000210592` LGO) | `51,576` | `true` |
| **`InitializeGate`** (`nft-gate-verifier`, 4-member ring) | `RISC0_DEV_MODE` unset | `168,216` | `891` | `1,352,856` (`0.001352856` LGO) | `336,432` | `true` |
| **`VerifyAndGate`** (real `GK-MultiTag` proof, `r0vm 3.1.0`) | `RISC0_DEV_MODE` unset | `3,725,327` (`37.25%` of `10M`) | `1,275` | `29,812,816` (`0.029812816` LGO) | `7,450,656` | `true` |
| **`nft_priv_to_priv`** (`Private -> Private` shielded transfer) | `RISC0_DEV_MODE=1` | `409,764` | `237,367` | `5,177,048` (`0.005177048` LGO) | `3,235,655` | `true` |

`Standalone LEZ Real-Proving E2E & Demo` completed in `55.73s` (test runtime), verifying live `logos-storage-nim v0.5.3` upload/direct-fetch/Mix-policy enforcement, private centralized HTTP blocking, `ProofOnly` isolation, on-chain `REPLAY_DETECTED` rejection, and the off-chain negative matrix (`REPLAY_DETECTED`, `CONTEXT_MISMATCH`, `PROOF_EXPIRED`, `PROOF_SUPERSEDED`). `Shielded Private NFT Transfer E2E` completed in `48.01s` (test runtime), verifying `Public -> Private` and `Private -> Private` shielded NFT transfers (using `RISC0_DEV_MODE=1` in PR CI, matching upstream LEZ's CI split).

## 4. Cross-Target Equivalence Verification Matrix (`Native` vs `RISC0 Guest`)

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

## 5. Reproduce Locally

```bash
# 1. Build the RISC0 riscv32im guest ELF (requires risc0 toolchain installed via rzup)
just build-nft-gate

# 2. Run membership proof unit tests (prover, verifier, gate actor)
cargo test -p nft-membership-verifier -p nft-membership-prover -p nft-gate-verifier

# 3. Execute benchmark sweep & 11-case cross-target equivalence suite (RISC0_DEV_MODE unset)
env -u RISC0_DEV_MODE cargo run --release -p nft-membership-prover --bin membership_bench -- \
    programs/nft-gate-verifier/guest/target/riscv32im-risc0-zkvm-elf/release/nft-gate-verifier

# 4. Run reproducible demo script (plus live standalone LEZ v0.4.1 real-proving E2E when configured)
./demo.sh
# DEMO_REQUIRE_LIVE_SEQUENCER=1 NFT_PROGRAM_ELF=/path/to/nft ./demo.sh
```
