# Private NFT Collection Membership Proof Specification

> **Cryptographic Architecture, Security Assumptions, Privacy Properties & Limitations (`GK-MultiTag`).**

## 1. Design Selection & Rationale on LEZ

Public programs executed by the Logos Execution Zone (LEZ) run inside the RISC0 `r0vm` zkVM via `default_executor().execute(env, elf)` under a strict per-transaction action compute budget:

- **`MAX_GAS_EXEC`:** `10,000,000` user cycles (`lez/programs/fee/core/src/market.rs`)
- **`MAX_GAS_STOR`:** `1,000,000` bytes (`lez/programs/fee/core/src/market.rs`)

Verifying an inner recursive RISC0 STARK receipt (`223,047` bytes) purely in Rust inside a public guest exceeds both gas caps, and public transactions do not attach host assumption receipts for `risc0_zkvm::guest::env::verify`. Meanwhile, Groth16 over BN254 requires a structured reference string (SRS) ceremony, conflicting with a **zero trusted setup** design.

Therefore, **Wallez NFT Membership** implements **`GK-MultiTag` (Groth-Kohlweiss One-Out-of-Many + Multi-Tag DLEQ)** over the prime-order **Ristretto255** group (`curve25519-dalek` 4.1.3 with RISC0's `sys_bigint2` backend) paired with domain-separated **SHA-256** (using RISC0's hardware SHA-256 syscall precompile in guest builds):

1. **Zero Trusted Setup:** Uses only the standard Ristretto255 basepoint $G$ and hash-to-group generators derived deterministically from ASCII domain strings via `RistrettoPoint::from_uniform_bytes`.
2. **Logarithmic Proof Size $O(\log_2 N)$:** Proof size grows with $m = \max(1, \lceil \log_2 N \rceil)$ rather than $N$ (`729 B` at $N=4$, `953 B` at $N=8$, `1,177 B` at $N=16$), far below `MAX_GAS_STOR`.
3. **Single-MSM Constant-Round-Time Verification:** The verifier folds all $(2m + 1)$ equations (ring membership, DLEQ tag consistency, and $2m$ bit-commitment checks) into **one** `RistrettoPoint::vartime_multiscalar_mul` call with zero point-compression modular inversions inside the loop — fitting comfortably within `MAX_GAS_EXEC` (`7,243,349` cycles at `MAX_RING_SIZE = 16`, leaving `27.57%` headroom).
4. **Identical Cross-Target Execution:** A single `#![no_std]` crate (`crates/nft-membership/verifier`) is compiled unchanged into both the RISC0 guest (`programs/nft-gate-verifier/guest`) and native host verifiers (`verify_offchain`).

## 2. Protocol Constants & Parameters

| Constant | Value | Purpose |
|---|---|---|
| `PROTOCOL_VERSION` | `1` | Proof schema version committed in transcript |
| `MAX_RING_SIZE` | `16` | Maximum anonymity set size per proof (`72.43%` of `MAX_GAS_EXEC` at `N=16`) |
| `MAX_VALIDITY_WINDOW_BLOCKS` | `7_200` | Maximum `[anchor_block_id, expires_at_block)` lifetime per proof |
| `MAX_REVOCATION_CHAIN` | `8` | Maximum prior-epoch revocation tags bundled in one proof |

## 3. Cryptographic Construction (`GK-MultiTag`)

Let $\mathbb{G}$ be the prime-order $\ell$ Ristretto255 group with canonical generator $G$. All hash-to-point evaluations `H_G(chunks)` compute `SHA256(chunks || 0x00) || SHA256(chunks || 0x01)` and map via `RistrettoPoint::from_uniform_bytes`.

### 3.1 Generators & Membership Key Binding

- Blinding generator: $U = H_G(\text{"LEZ\_NFT\_GK\_U\_V1"})$
- Padding member point (for $N < 2^m$): $D_{\text{pad}} = H_G(\text{"LEZ\_NFT\_GK\_PAD\_V1"})$
- Holder secret key for an NFT holding: canonical non-zero scalar $x \in \mathbb{Z}_\ell^*$, derived via:
  $$x = H_s(\text{"LEZ\_NFT\_MEMBER\_SK\_V1"} \parallel \text{root\_secret} \parallel \text{nft\_program\_id} \parallel \text{collection\_id} \parallel \text{holding\_salt} \parallel \text{ctr})$$
  with public membership key $P = x \cdot G$.
- Collection set commitment over ordered ring $[P_0, \dots, P_{N-1}]$ at `anchor_block_id`:
  $$\text{set\_root} = \text{SHA256}(\text{"LEZ\_NFT\_SET\_V1"} \parallel \text{nft\_program\_id} \parallel \text{collection\_id} \parallel \text{anchor\_block\_id}_{\text{le}} \parallel N_{\text{le}} \parallel P_0 \parallel \dots \parallel P_{N-1})$$

> **Public & Private LEZ Account Compatibility:** Both public holders and shielded (`Private`) LEZ NFT holders participate symmetrically by registering their blinded membership key $P = x \cdot G$ into the collection ring (with shielded holders able to submit registration via LEZ's native unlinkable `PrivacyPreservingTransaction`). Neither `AccountId` nor holding PDA is exposed inside `MembershipProof`.

### 3.2 Domain-Separated Tags (Replay Resistance & Monotonic Revocation)

For `context_id` and `epoch`:

- **Context Generator:** $H_{\text{ctx}} = H_G(\text{"LEZ\_NFT\_CTX\_GEN\_V1"} \parallel \text{nft\_program\_id} \parallel \text{collection\_id} \parallel \text{context\_id})$
- **Context Nullifier (Replay Resistance):** $T_{\text{ctx}} = x \cdot H_{\text{ctx}}$. Deterministic for `(x, context_id)` and computationally unlinkable across distinct `context_id`s under DDH.
- **Epoch Generator:** $H_{\text{ep}}(k) = H_G(\text{"LEZ\_NFT\_EPOCH\_GEN\_V1"} \parallel \text{nft\_program\_id} \parallel \text{collection\_id} \parallel k_{\text{le}})$
- **Current Epoch Tag:** $T_{\text{cur}} = x \cdot H_{\text{ep}}(\text{epoch})$
- **Prior Revocation Tags (when `epoch > 0`):** $[T_{\text{prev},1}, \dots, T_{\text{prev},d}]$ for $d \in [1, \min(\text{epoch}, \text{MAX\_REVOCATION\_CHAIN})]$, where $T_{\text{prev},j} = x \cdot H_{\text{ep}}(\text{epoch} - j)$.

Submitting or registering a proof at epoch $k$ publishes tags for previous epoch(s) $k - j$, causing verifiers maintaining `revoked_epoch_tags` to deterministically reject older proofs (`ProofSuperseded`) for the exact same member secret without revealing which member key produced them.

### 3.3 Batched Multi-Tag DLEQ Aggregation & Groth-Kohlweiss Argument

1. **Transcript & Aggregation Challenges:**
   After fixing `public_inputs`, $T_{\text{ctx}}$, $T_{\text{cur}}$, and `prior_revocation_tags`, compute non-zero scalars:
   - $\mu_0, \dots, \mu_{1+d}$ (`LEZ_NFT_AGG_V1`)
   - $\gamma$ (`LEZ_NFT_DLEQ_CHAL_V1`)
   - `transcript_base` (`LEZ_NFT_GK_TRANSCRIPT_V1`)

   Let $B_0 = H_{\text{ctx}}, B_1 = H_{\text{ep}}(\text{epoch}), B_{1+j} = H_{\text{ep}}(\text{epoch}-j)$, and $T_0 = T_{\text{ctx}}, T_1 = T_{\text{cur}}, T_{1+j} = T_{\text{prev},j}$.
   Define aggregated basepoint $H_{\text{agg}} = \sum_r \mu_r B_r$ and aggregated tag $I_{\text{agg}} = \sum_r \mu_r T_r$.

2. **Ring & Bit Commitments (`m = max(1, ceil(log2(N)))`):**
   Let $\pi \in [0, N)$ have binary bits $l_0, \dots, l_{m-1}$. For each $j \in [0, m)$:
   $$C_{l,j} = l_j G + r_j U, \quad C_{a,j} = a_j G + s_j U, \quad C_{b,j} = (l_j a_j) G + t_j U$$
   Construct polynomials $P_i(X) = \prod_{j=0}^{m-1} f_{j, i_j}(X) = \delta_{i,\pi} X^m + \sum_{k=0}^{m-1} p_{i,k} X^k$, where $f_{j,1}(X) = l_j X + a_j$ and $f_{j,0}(X) = (1 - l_j) X - a_j$.
   With $B_{\text{comb}} = G + \gamma H_{\text{agg}}$ and $Q_i = P_i + \gamma I_{\text{agg}}$ ($i < N$) or $Q_i = D_{\text{pad}}$ ($i \ge N$), commit:
   $$C_{d,k} = \left(\sum_{i=0}^{2^m - 1} p_{i,k} Q_i\right) + \rho_k B_{\text{comb}} \quad (k = 0 \dots m-1)$$

3. **Fiat-Shamir Challenge & Openings:**
   Derive $e$ (`LEZ_NFT_GK_CHAL_V1`) over `(transcript_base, cl, ca, cb, cd)`, then respond:
   $$f_j = l_j e + a_j, \quad z_{a,j} = r_j e + s_j, \quad z_{b,j} = r_j (e - f_j) + t_j, \quad z_d = x e^m - \sum_{k=0}^{m-1} \rho_k e^k$$

4. **Single-MSM Verification & Consensus Block Window:**
   Verifier derives batching scalar $w$ (`LEZ_NFT_GK_BATCH_V1`), reconstructs $p[i] = \prod_{j=0}^{m-1} f'_{j, i_j}$ in $O(2^m)$ field multiplications, and evaluates **one** `VartimeMultiscalarMul` combining:
   - Ring + DLEQ identity: $\sum_{i=0}^{N-1} p[i] P_i + \left(\sum_{i=N}^{2^m-1} p[i]\right) D_{\text{pad}} - \sum_{k=0}^{m-1} e^k C_{d,k} - (z_d \gamma) H_{\text{agg}} + \left(\sum_{i=0}^{N-1} p[i] \cdot \gamma\right) I_{\text{agg}} - z_d G = 0$
   - Bit checks weighted by $w^{1+2j}$ and $w^{2+2j}$: $e C_{l,j} + C_{a,j} - f_j G - z_{a,j} U = 0$ and $(e - f_j) C_{l,j} + C_{b,j} - z_{b,j} U = 0$

   On-chain `programs/nft-gate-verifier` also attaches `Response::try_block_window(anchor_block_id..expires_at_block)` so LEZ consensus (`ValidityWindows::is_valid_at`) enforces expiry regardless of `current_block_hint`.

## 4. Deterministic Error Precedence

Both on-chain and off-chain verifiers validate in exact order and return identical `VerifyError::code()` strings:

1. `MALFORMED_PROOF`: unsupported `protocol_version`, `ring_keys.len() > MAX_RING_SIZE`, mismatched `cl/ca/cb/cd/f/za/zb` lengths, invalid `prior_revocation_tags` length for `epoch`, duplicate/non-canonical/identity ring keys, or invalid points / non-canonical scalars.
2. `INVALID_VALIDITY_WINDOW`: `expires_at_block <= anchor_block_id` or `expires_at_block - anchor_block_id > MAX_VALIDITY_WINDOW_BLOCKS`.
3. `COLLECTION_MISMATCH`: `nft_program_id` or `collection_id` does not match request.
4. `CONTEXT_MISMATCH`: `context_id` does not match request.
5. `NOT_A_MEMBER`: `snapshot.ring_keys` is empty.
6. `ANCHOR_UNAVAILABLE`: `anchor_block_id` mismatch, `set_root` mismatch with `snapshot.expected_set_root` or recomputed root, or `current_block < anchor_block_id`.
7. `PROOF_EXPIRED`: `current_block >= expires_at_block`.
8. `PROOF_SUPERSEDED`: `snapshot.revoked_epoch_tags` contains `current_epoch_tag`.
9. `REPLAY_DETECTED`: `snapshot.used_context_nullifiers` contains `(context_id, context_nullifier)`.
10. `INVALID_PROOF`: batched MSM fails (`!check.is_identity()`).

## 5. Security Assumptions & Privacy Properties

- **Zero Trusted Setup:** Security relies solely on the hardness of Discrete Logarithm / Decisional Diffie-Hellman (DDH) in prime-order Ristretto255 and the Random Oracle Model (ROM) for domain-separated SHA-256.
- **Holder & Asset Privacy:** Against the verifier, chain observer, and requesting dApp, a valid proof reveals only `(nft_program_id, collection_id, anchor_block_id, expires_at_block, context_id, context_nullifier, epoch, current_epoch_tag, prior_revocation_tags)` — never the LEZ `AccountId`, token ID, holding account, or index $\pi$ in the ring.
- **Cross-Context Unlinkability:** Under DDH, $(G, H_{\text{ctx},A}, xG, xH_{\text{ctx},A}, H_{\text{ctx},B}, xH_{\text{ctx},B})$ is indistinguishable from random triples when `context_id_A != context_id_B`, preventing third parties from correlating a holder across gating contexts (unless the holder reuses the exact same `context_id` or submits overlapping `epoch` revocation tags to the same state tracker).

## 6. Known Limitations

1. **Anonymity Ring Cap (`MAX_RING_SIZE = 16` per single-tx proof):** Bound by LEZ v0.4.1 `MAX_GAS_EXEC = 10,000,000`. Collections with more than 16 holders partition or sample deterministic 16-member anchored rings (`set_root` per subset), meaning single-proof anonymity is bounded to $k$-anonymity ($k \le 16$) rather than full collection-wide $k$ unless multi-tx aggregation or a higher LEZ gas cap is introduced in future protocol releases.
2. **Revocation Chain Horizon (`MAX_REVOCATION_CHAIN = 8`):** Skipping more than 8 unsubmitted epochs at once is rejected by default unless intermediate epoch revocation tags are published or synced cleanly via `SdkPersistentState`.
3. **Transfer Freshness Model:** Because shielded LEZ NFT transfers (`PrivacyPreservingTransaction`) are unlinkable on-chain, membership proofs do not track real-time private transfers instantly; instead, freshness is bounded cryptographically via `[anchor_block_id, expires_at_block)` (LEZ `ValidityWindows`) and monotonic epoch supersession (`current_epoch_tag` + `prior_revocation_tags`).

## 7. Logos Storage Media Pipeline, Privacy Boundaries & Payload Limits

Off-chain NFT metadata and artwork resolution (`crates/sdk-engine/src/media.rs`) enforces strict privacy boundaries and hard resource caps:

| Parameter | Limit / Default | Enforcement |
|---|---|---|
| **Metadata JSON Limit (`MAX_METADATA_JSON_BYTES`)** | `1 MiB` (`1,048,576` bytes) | Checked before upload and during streaming download; rejects oversize payloads with `payload_too_large`. |
| **Artwork / Media Asset Limit (`MAX_MEDIA_ASSET_BYTES`)** | `16 MiB` (`16,777,216` bytes) | Checked before upload and during streaming download; magic-byte MIME allowlisting enforced on ingest. |
| **HTTP Timeout & Redirects** | `15 s` / max `3` redirects | Applied to optional centralized HTTP/HTTPS metadata and media fetches. |
| **Decentralized URIs** | `logos://<cid>[/path]`, `cid:<cid>[/path]` | Resolved via `logos-storage-nim` REST (`POST /api/storage/v1/data`, `GET /api/storage/v1/data/{cid}/network/{manifest,stream}`) or Basecamp `storage_module` IPC staging. |
| **Private Account Centralized Fetch** | `false` (default) | `allow_centralized_media_for_private_accounts = false` blocks centralized HTTP/HTTPS fetches with **zero network requests** (`centralized_blocked_private`). |
| **Private Account Decentralized Fetch** | `transport=mix&advertise=false` | Logos Storage requests for Private accounts route over Mix transport with DHT advertising disabled. |

Assets with disabled, blocked, oversized, missing, or corrupt metadata always remain visible in wallet queries and UI views with explicit `NftMetadataStatus` badges and identifiers.

### Canonical LEZ Testnet 0.4 Program IDs

| Program | Account ID | Notes |
|---|---|---|
| **`nft_core`** | `DCRRy1brERFcJyHeUXHi84MLrwBB2gxM53kuT9Wxmw6w` | Deployed LEZ NFT program |
| **`nft-gate-verifier`** | `Public/2F6F336P6Df1WUosDZFnH9kWRmR9U1748zPgSoBFUXrN` | Deployed & registered via `DeployAndRegister` (block `29791`), rev 2 IDL CID `zDvZRwzm2sDSvQQAuuGw5s3vzAuuiRmTEWLNLBezYXXmkZWxBDjh` (block `34378`) |
| **`lez-program-registry`** | `6yM4pBfzJfKFXGzrnUF4GPurGfCnVDYRJfdnCqDLGiCP` | Default source verification registry (`LezRegVerifier`) |
