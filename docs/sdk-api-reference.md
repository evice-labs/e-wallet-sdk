## Evice Wallet SDK — API Reference Manual

> **Global API Reference (Wallet, Identity, LNS, NFT, Logos Storage Media & Private Membership Proofs).**
> **Target Audience:** dApp Developers, Core Module (`e_wallet_core`) Integrators, and Native Client Engineers.
> For domain entry guides, see [docs/wallet/README.md](wallet/README.md) and [docs/nft/README.md](nft/README.md).

## 1. Architectural Overview & API Surfaces

The Evice Wallet SDK exposes two distinct high-level interfaces on top of the headless `SdkEngine`:

1. **`DAppApi` (Untrusted External Surface):**  
   Session-scoped interface accessed by dApps or external consumers. All methods require a valid `SessionId` and enforce granular, per-account privilege checks (`GrantKind`).
2. **`OwnerApi` (Privileged Wallet Controller Surface):**  
   Privileged management interface intended for the wallet host environment (CLI, Desktop QML UI, or Core Module). Governs key generation, storage locking, account derivation, and access grant issuance.
3. **`C-ABI FFI Layer` (`crates/sdk-ffi`, `include/e_wallet_sdk.h`):**  
   C-compatible linkage layer with opaque engine handles, ABI-stable JSON serialization, panic boundaries (`catch_unwind`), and non-blocking approval callback dispatch.

```
┌────────────────────────────────────────────────────────────────────────┐
│                        CONSUMER APPLICATIONS                           │
│   ┌───────────────────────────┐      ┌─────────────────────────────┐   │
│   │   External LEZ dApp       │      │   Logos Basecamp / Desktop  │   │
│   └─────────────┬─────────────┘      └──────────────┬──────────────┘   │
└─────────────────┼───────────────────────────────────┼──────────────────┘
                  │ Session-Scoped IPC                │ Privileged Host
                  ▼                                   ▼
┌────────────────────────────────────────────────────────────────────────┐
│                      C-ABI INTEROPERABILITY LAYER                      │
│   `crates/sdk-ffi` (Header: `include/e_wallet_sdk.h`)                 │
│   • Opaque Pointer: `*mut FfiSdkEngine`                                │
│   • Memory Lifecycle: `e_wallet_free_string(char*)`                  │
│   • Non-Blocking Bridge: `FfiApprovalCallback` + Deferred Submission   │
└──────────────────────────────────┬─────────────────────────────────────┘
                                   ▼
┌────────────────────────────────────────────────────────────────────────┐
│                          CORE SDK ENGINE                               │
│   `crates/sdk-engine`                                                  │
│   ┌────────────────────────────────────────────────────────────────┐   │
│   │                      DAppApi (Session Guard)                   │   │
│   ├────────────────────────────────────────────────────────────────┤   │
│   │                      OwnerApi (Privileged)                     │   │
│   ├────────────────────────────────────────────────────────────────┤   │
│   │ Subsystems: Decoders | Verifiers | LNS Resolver | SSS Identity │   │
│   └────────────────────────────────────────────────────────────────┘   │
└────────────────────────────────────────────────────────────────────────┘
```

## 2. Wire Format & Response Envelope

All structured data across the C-ABI FFI boundary is formatted as UTF-8 encoded JSON. Responses follow a standardized envelope:

### Success Response
```json
{
  "ok": true,
  "...": "<method-specific payload>"
}
```

### Error Response
```json
{
  "ok": false,
  "error": "Descriptive error message string"
}
```

### Memory Management Rule
Any `*mut c_char` returned by `e_wallet_*` functions is allocated by Rust using standard heap allocators. The caller **must** deallocate it by passing the pointer to `e_wallet_free_string(ptr)`. Passing a null pointer is safe (no-op).

## 3. `DAppApi` Reference Specification

### 3.1 `sdk_info`
Retrieves engine metadata, API compatibility version, and runtime status.
- **FFI Signature:** `e_wallet_sdk_info(engine: *mut FfiSdkEngine) -> *mut c_char`
- **Session Required:** No.
- **Response Format:**
```json
{
  "ok": true,
  "sdk_version": "0.5.2",
  "api_version": 1,
  "network": "testnet-0.4",
  "wallet_initialized": true,
  "wallet_locked": false,
  "has_seed_vault": true,
  "seed_backed_up": true
}
```

### 3.2 `connect`
Initializes an isolated, timestamped dApp session with protocol version handshake.
- **FFI Signature:** `e_wallet_connect(engine: *mut FfiSdkEngine, caller_identity: *const c_char, api_version: u32) -> *mut c_char`
- **Parameters:**
  - `caller_identity`: Human-readable identifier of the calling dApp (e.g. `"uniswap.lez"` or `"portal-app"`).
  - `api_version`: Expected protocol version (currently `1`).
- **Response Format:**
```json
{
  "ok": true,
  "session_id": "sess_01J98X..."
}
```

### 3.3 `disconnect`
Explicitly closes an active session, invalidating all associated ephemeral grants.
- **FFI Signature:** `e_wallet_disconnect(engine: *mut FfiSdkEngine, session_id: *const c_char) -> *mut c_char`
- **Response Format:** `{"ok": true}`

### 3.4 `request_accounts` & `list_accounts`
Returns accounts authorized for the given session.
- **FFI Signatures:**
  - `e_wallet_request_accounts(engine: *mut FfiSdkEngine, session_id: *const c_char) -> *mut c_char`
  - `e_wallet_list_accounts(engine: *mut FfiSdkEngine, session_id: *const c_char) -> *mut c_char`
  - `e_wallet_list_all_accounts(engine: *mut FfiSdkEngine) -> *mut c_char` *(Privileged Owner API)*
- **Privilege Required:** `request_accounts` & `list_accounts` require active session grants (`GrantKind::Read` / `Propose`; isolated `ProofOnly` sessions holding only `GrantKind::NftMembershipProof` fail with `InsufficientGrant`). `list_all_accounts` is an owner call querying all derived accounts. All three require an unlocked vault (`WalletLocked` is returned when `SdkEngine` is locked).
- **Response Format (AccountViewDto):**
```json
{
  "ok": true,
  "accounts": [
    {
      "account_id": "44KVvzvh2ephQU9aR5snboGUXKgS1FnPYh1W4KZKwmhm",
      "canonical_address": "Public/44KVvzvh2ephQU9aR5snboGUXKgS1FnPYh1W4KZKwmhm",
      "privacy": "public",
      "is_private": false,
      "label": "Primary Treasury",
      "balance": "10000000000",
      "formatted_balance": "10,000,000,000",
      "unit": "LGO",
      "public_key": "00...",
      "private_receive_keys": null
    },
    {
      "account_id": "87MNwzvh2ephQU9aR5snboGUXKgS1FnPYh1W4KZKzxyz",
      "canonical_address": "Private/87MNwzvh2ephQU9aR5snboGUXKgS1FnPYh1W4KZKzxyz",
      "privacy": "private",
      "is_private": true,
      "label": "Shielded Vault",
      "balance": "5000000000",
      "formatted_balance": "5,000,000,000",
      "unit": "LGO",
      "public_key": null,
      "private_receive_keys": "<npk_hex>:<vpk_hex>"
    }
  ]
}
```

### 3.5 `get_balance`
Fetches the balance of an authorized account in native atomic units.
- **FFI Signature:** `e_wallet_get_balance(engine: *mut FfiSdkEngine, session_id: *const c_char, account_id: *const c_char) -> *mut c_char`
- **Privilege Required:** `GrantKind::Read`.
- **Factual Balance Semantics:**
  - For **Transparent/Public** accounts: Queries live sequencer account state and returns on-chain native balance.
  - For **Private/Shielded** accounts: Factual shielded balance representing zero-knowledge circuit note commitments decryptable by the account's viewing key.
- **Response Format:**
```json
{
  "ok": true,
  "balance": 500000000
}
```

### 3.6 `propose_native_transfer`
Proposes a native token transfer. Computes an immutable intent hash and dispatches for user approval.
- **FFI Signature:**
  ```c
  char* e_wallet_propose_native_transfer(
      FfiSdkEngine* engine,
      const char* session_id,
      const char* from_account,
      const char* to_account_or_name,
      const char* amount_str
  );
  ```
- **Privilege Required:** `GrantKind::Propose` on `from_account`.
- **Destination Support:** Accepts Base58 `AccountId` (with optional `Public/` or `Private/` prefix for local accounts), human-readable `.lez` names (e.g. `"alice.lez"`), 66-char hex initial public keys (`PublicForeign`, optional `PublicKey/` prefix) for first-time transfers to new external public accounts, and private receive keys (`<npk_hex>:<vpk_hex>` or LEZ `.keys` `<npk_hex>\n<vpk_hex>`, optional `PrivateKeys/` prefix) for external private recipients (`PrivateForeign`).
- **Response Format:**
```json
{
  "ok": true,
  "request_id": "req_01J98Y...",
  "status": "pending_approval"
}
```

### 3.7 `propose_token_transfer`
Proposes a transfer of custom fungible tokens defined under the LEZ token program.
- **FFI Signature:**
  ```c
  char* e_wallet_propose_token_transfer(
      FfiSdkEngine* engine,
      const char* session_id,
      const char* from_account,
      const char* to_account_or_name,
      const char* token_id,
      const char* amount_str
  );
  ```
- **Privilege Required:** `GrantKind::Propose` on `from_account`.
- **Response Format:**
```json
{
  "ok": true,
  "request_id": "req_01J98Z...",
  "status": "pending_approval"
}
```

### 3.8 `get_request_status` & `cancel_request`
Monitors or cancels the lifecycle of an immutable request proposal.
- **FFI Signatures:**
  - `e_wallet_get_request_status(engine: *mut FfiSdkEngine, request_id: *const c_char) -> *mut c_char`
  - `e_wallet_cancel_request(engine: *mut FfiSdkEngine, request_id: *const c_char) -> *mut c_char`
- **Possible Statuses:**
  - `pending_approval`: Waiting for user confirmation.
  - `approved`: Confirmed by user, preparing on-chain submission.
  - `submitted`: Dispatched to sequencer with `tx_hash`.
  - `rejected`: Explicitly rejected by user or expired via timeout.
  - `failed`: On-chain execution failure with error reason.
- **Response Format:**
```json
{
  "ok": true,
  "status": "submitted",
  "tx_hash": "a1b2c3d4..."
}
```

### 3.8a `propose_contract_call`
Proposes an explicit smart contract execution specifying target program ID, payer account ID, account mentions, calldata, and human-readable description.
- **FFI Signature:** `e_wallet_propose_contract_call(engine: *mut FfiSdkEngine, session_id: *const c_char, program_id: *const c_char, payer_id: *const c_char, mentions_json: *const c_char, calldata_hex: *const c_char, description: *const c_char) -> *mut c_char`
- **Parameters:**
  - `session_id`: Active session identifier.
  - `program_id`: Target smart contract Base58 AccountId.
  - `payer_id`: Account authorizing transaction execution and paying fees.
  - `mentions_json`: JSON array of string AccountIds mentioned in transaction calldata.
  - `calldata_hex`: Hex-encoded instruction calldata bytes.
  - `description`: Optional human-readable transaction summary.
- **Behavior:**
  - Validates that `payer_id` has been granted `GrantKind::Propose`.
  - Configures target program actor states for signers (`AccountIdentity::Public` or `AccountIdentity::PrivateOwned`) and non-signing mentions (`AccountIdentity::PublicNoSign`).
  - Routes through approval handler and dispatches via `send_pub_tx_paid_by`.
- **Response Format:**
```json
{
  "ok": true,
  "request_id": "e4b1fc9a-728b-4c9c-9e45-f290eac667ee",
  "status": "pending_approval"
}
```

### 3.8b `propose_pub_tx`
Proposes an arbitrary multi-actor public transaction (`send_pub_tx_paid_by`) with per-actor `program_id` selection, dual signer grants (e.g. a dApp program + `NATIVE_TOKEN_PROGRAM_ID` in one tx), and `PublicPda` admission seeds (`PdaSeed`).
- **FFI Signature:** `e_wallet_propose_pub_tx(engine: *mut FfiSdkEngine, session_id: *const c_char, mentions_json: *const c_char, root_index: u32, payer_id: *const c_char, calldata_hex: *const c_char, description: *const c_char) -> *mut c_char`
- **Parameters:**
  - `session_id`: Active session identifier.
  - `mentions_json`: JSON array of per-actor mention objects:
    - `{"kind": "public", "account_id": "<id>", "program_id": "<prog|native>", "authorizes": true}`
    - `{"kind": "public_no_sign", "account_id": "<id>", "program_id": "<prog|native>", "authorizes": false}`
    - `{"kind": "public_pda", "program_id": "<prog>", "pda_program": "<optional>", "seed_hex": "<64-char hex>"}`
    - `program_id` accepts Base58/hex `AccountId` or `"native"` / `"NATIVE_TOKEN_PROGRAM_ID"`. `pda_program` defaults to `program_id` when omitted. `authorizes` defaults to `true`.
  - `root_index`: Index into `mentions_json` identifying the root actor receiving `calldata_hex`.
  - `payer_id`: Optional fee payer `AccountId` (`NULL` or `""` lets the wallet pick).
  - `calldata_hex`: Hex-encoded instruction calldata bytes (e.g. custom Borsh message).
  - `description`: Optional human-readable summary for the approval prompt.
- **Behavior:**
  - Enforces `GrantKind::Propose` on every `public` signing mention and on `payer_id` (if set).
  - Constructs per-actor `wallet::AccountMention` entries (`Public`, `PublicNoSign`, `PublicPda { program, seed }`) and dispatches via `send_pub_tx_paid_by` after user approval.
- **Response Format:**
```json
{
  "ok": true,
  "request_id": "e4b1fc9a-728b-4c9c-9e45-f290eac667ee",
  "status": "pending_approval"
}
```

### 3.8c Token Program Holdings API
Queries and registers fungible token program asset holdings across sessions (fetching live balances from sequencer actor state for public holdings or local shielded state for private holdings):
- **`list_token_holdings(session_id)`:**
  Lists tracked token holdings accessible to the session with live on-chain/shielded balances.
  - **FFI Signature:** `e_wallet_list_token_holdings(engine, session_id) -> *mut c_char`
  - **Response:** `{"ok": true, "tokens": [{"holding_id": "...", "definition_id": "...", "symbol": "LUSD", "name": "Logos Testnet Stablecoin", "is_shielded": false, "balance": "0", "formatted_balance": "0"}]}`
- **`list_all_token_holdings()`:**
  Privileged Owner API returning all token holdings tracked by the engine keystore along with live `balance` and `formatted_balance`.
  - **FFI Signature:** `e_wallet_list_all_token_holdings(engine) -> *mut c_char`
- **`register_token_holding(holding_id, definition_id, symbol, name, is_shielded)`:**
  Privileged Owner API registering a new token holding, persisting it atomically to disk (`token_holdings: Vec<TokenHoldingEntry>`).
  - **FFI Signature:** `e_wallet_register_token_holding(engine, holding_id, definition_id, symbol, name, is_shielded) -> *mut c_char`

### 3.8d NFT & Private Membership Proof DApp API
Provides capability-gated NFT inventory enumeration and approval-gated zero-knowledge collection membership proof generation for external dApp sessions:
- **`dapp_list_nfts(session_id)`:**
  Enumerates held NFTs across session accounts granted `GrantKind::NftRead`. Fails with `InsufficientGrant` on `ProofOnly` or account-only sessions lacking `nft_read`.
  - **FFI Signature:** `e_wallet_dapp_list_nfts(engine: *mut FfiSdkEngine, session_id: *const c_char) -> *mut c_char`
- **`dapp_list_nft_collections(session_id)`:**
  Groups held NFTs by `(nft_program_id, definition_id)` across accounts granted `GrantKind::NftRead`.
  - **FFI Signature:** `e_wallet_dapp_list_nft_collections(engine: *mut FfiSdkEngine, session_id: *const c_char) -> *mut c_char`
- **`dapp_request_membership_proof(session_id, collection_id, context, validity_blocks, options_json_opt)`:**
  Requires session-scoped `GrantKind::NftMembershipProof`. Immediately queues an approval-gated `RequestKind::NftMembershipProof` returning `{"ok": true, "request_id": "...", "status": "pending_approval"}`. Once approved via the host modal, `get_request_status` resolves with `status: "proof_ready"` (`RequestStatus::ProofReady`) and the serialized `proof_json` bundle without exposing owner account IDs or token IDs.
  - **FFI Signature:** `e_wallet_dapp_request_membership_proof(engine: *mut FfiSdkEngine, session_id: *const c_char, collection_id: *const c_char, context: *const c_char, validity_blocks: u64, options_json_opt: *const c_char) -> *mut c_char`
- **`dapp_get_nft_gate_state(gate_account_id, gate_program_id_opt)`:**
  Reads an initialized on-chain `nft-gate-verifier` actor state (`collection_id`, `nft_program_id`, `anchor_block_id`, `ring_size`, `member_keys_hex`, `set_root_hex`, `verified_action_count`, `used_nullifier_count`, `revoked_epoch_tag_count`) without requiring account access or wallet unlock.
  - **FFI Signature:** `e_wallet_get_nft_gate_state(engine: *mut FfiSdkEngine, gate_account_id: *const c_char, gate_program_id_opt: *const c_char) -> *mut c_char`
- **`dapp_submit_nft_gate_proof(session_id, gate_account_id, gate_program_id_opt, expected_context, submission_id, proof_payload)`:**
  Requires only session-scoped `GrantKind::NftMembershipProof` (`ProofOnly`). Runs deterministic pre-flight verification against live on-chain `GateState` before creating an approval-gated `RequestKind::NftGateAction` (`grants_account_access: false`). On approval, broadcasts `GateMessage::VerifyAndGate` using an internal public fee payer without disclosing any wallet account address to the requesting dApp; `get_request_status` returns `tx_hash` and optional `block_id` once confirmed.
  - **FFI Signature:** `e_wallet_dapp_submit_nft_gate_proof(engine: *mut FfiSdkEngine, session_id: *const c_char, gate_account_id: *const c_char, gate_program_id_opt: *const c_char, expected_context: *const c_char, submission_id: *const c_char, proof_payload: *const c_char) -> *mut c_char`
- **`propose_nft_transfer(session_id, from_account, to_account_or_keys, nft_program_id_opt, definition_id_opt)`:**
  Requires `GrantKind::NftProposeTransfer` on `from_account`. Validates ownership pre-flight and queues a single-asset `RequestKind::NftTransfer` approval prompt (`nft_core::Message::Transfer`). Accepts Base58, `Public/...`, `Private/...`, `PublicKey/...`, `npk:vpk`, or `.lez` destinations.
  - **FFI Signature:** `e_wallet_propose_nft_transfer(engine: *mut FfiSdkEngine, session_id: *const c_char, from_account: *const c_char, to_account_or_keys: *const c_char, nft_program_id_opt: *const c_char, definition_id_opt: *const c_char) -> *mut c_char`
- **`propose_nft_initialize_holding(session_id, account_id, definition_id, nft_program_id_opt)`:**
  Requires `GrantKind::NftProposeTransfer` on `account_id`. Queues an approval-gated `RequestKind::NftInitializeHolding` prompt (`nft_core::Message::InitializeHolding`) so the account can receive NFTs for `definition_id`.
  - **FFI Signature:** `e_wallet_propose_nft_initialize_holding(engine: *mut FfiSdkEngine, session_id: *const c_char, account_id: *const c_char, definition_id: *const c_char, nft_program_id_opt: *const c_char) -> *mut c_char`

### 3.9 `resolve_name`
Resolves a human-readable `.lez` domain name using the clean-room Logos Name Service (LNS) client against live on-chain registry state.
- **FFI Signature:** `e_wallet_resolve_name(engine: *mut FfiSdkEngine, session_id: *const c_char, name: *const c_char) -> *mut c_char`
- **Parameters:**
  - `session_id`: Active authorized session identifier.
  - `name`: Target `.lez` domain name (e.g. `"alice.lez"` or `"jef.lez"`).
- **Resolution Protocol (SPEC.md):**
  1. **Normalisation:** Trims whitespace, lowers ASCII case, verifies `[a-z0-9-]{1,32}` without leading/trailing hyphens.
  2. **Key Derivation:** Computes `Argon2id(name, "logos-names/v5", 64MiB, 3, 1)` -> `id` (`SHA-256("logos-names/v5/id" || master)`) and `key` (`SHA-256("logos-names/v5/key" || master)`).
  3. **PDA Calculation:** Derives `seed = SHA-256("logos-names/v5/name/" || id)` and public PDA `SHA-256(pad32("/LEE/v0.2/AccountId/PDA/") || registry || seed)`.
  4. **State Query:** Fetches on-chain account state from LEZ Sequencer JSON-RPC (`getAccount`), extracting the registry shard.
  5. **Borsh Decoding & Expiry:** Decodes `NameRecord` and checks expiration (epoch ms; deposit v5 never lapses, active terms checked against 30-day grace period of 2,592,000,000 ms).
  6. **AES-256-GCM Decryption:** Opens sealed profile payload with 12-byte nonce, 16-byte authentication tag, and Associated Data `b"logos-names/v5/record"`.
  7. **Profile Deserialization:** Decodes Borsh `Profile` (ignoring zero-padding bytes) and verifies `profile.name == input_name`.
- **Response Format:**
```json
{
  "ok": true,
  "name": "alice",
  "account": "44KVvzvh2ephQU9aR5snboGUXKgS1FnPYh1W4KZKwmhm",
  "npk": null,
  "vpk": null,
  "expires": 1893456000000,
  "texts": [
    ["chat", "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"]
  ]
}
```

### 3.10 Identity Accountability API
Client-side primitives for accountable pseudonymity:
- **`request_identity_access`:** Requests `IdentityRead` or `IdentityPropose` grants for a session.
- **`get_identity_commitment`:** Generates deterministic master identity commitment `SHA-256("lez/identity/v1/commitment" || secret)`.
- **`derive_scoped_nullifier`:** Computes cross-dApp unlinkable nullifier `SHA-256("lez/identity/v1/scoped_nullifier" || secret || scope_id)`.
- **`sign_identity_attestation`:** Produces a 64-byte BIP-340 Schnorr signature over custom payloads.
- **`prepare_identity_registration`:** Prepares Two-Tier Shamir Secret Sharing (SSS) threshold encrypted recovery shares over GF(2^8).

### 3.11 `resolve_account`
Resolves an arbitrary account identifier string into structured metadata:
- **FFI Signature:** `e_wallet_resolve_account(engine: *mut FfiSdkEngine, input: *const c_char) -> *mut c_char`
- **Supported Formats:**
  1. **Initial Public Keys (`PublicForeign`):** 66-char hex `SigningKeyState` (optionally `0x`- or `PublicKey/`-prefixed), deriving the canonical `AccountId`.
  2. **Private Receive Keys (`PrivateForeign`):** `<npk_hex>:<vpk_hex>`, `<npk_hex>\n<vpk_hex>`, or `<npk_hex> <vpk_hex>` (optionally `PrivateKeys/`-prefixed), deriving the canonical `AccountId`.
  3. **LNS Domain Names:** `*.lez` (e.g. `"alice.lez"`) via live on-chain name resolution.
  4. **Prefixed Public Addresses:** `"Public/<base58_address>"` or `"public/<base58_address>"`.
  5. **Prefixed Private Addresses:** `"Private/<base58_address>"` or `"private/<base58_address>"` (must exist in local keystore).
  6. **Raw Base58 Addresses:** Identifies local keystore privacy type or defaults to transparent public.
- **Response Format:**
```json
{
  "ok": true,
  "account_id": "44KVvzvh2ephQU9aR5snboGUXKgS1FnPYh1W4KZKwmhm",
  "privacy": "public",
  "canonical_address": "Public/44KVvzvh2ephQU9aR5snboGUXKgS1FnPYh1W4KZKwmhm",
  "label": "alice.lez",
  "is_local": false,
  "recipient_kind": "public"
}
```

## 4. `OwnerApi` Reference Specification

Privileged interface restricted to the wallet owner / host environment:

| Method Signature (C-ABI) | Description | Parameters |
|---|---|---|
| `e_wallet_create_wallet(engine, password)` | Generates a new master BIP-39 mnemonic phrase and initializes encrypted storage. | `password`: Non-empty master passphrase. |
| `e_wallet_restore_wallet(engine, mnemonic, password)` | Restores an existing wallet from a 12- or 24-word recovery phrase. | `mnemonic`: Normalized space-delimited phrase; `password`: New passphrase. |
| `e_wallet_lock(engine)` | Immediately zeroes key material in memory and clears cached session states. | None. |
| `e_wallet_unlock(engine, password)` | Re-derives encryption keys and unlocks local storage. | `password`: Master passphrase. |
| `e_wallet_change_password(engine, old_password, new_password)` | Re-encrypts keystore and seed vault storage and updates the master passphrase. | `old_password`: Current passphrase; `new_password`: New passphrase. |
| `e_wallet_export_mnemonic(engine, password)` | Decrypts and returns the stored BIP-39 recovery phrase (`{"ok": true, "mnemonic": "..."}`) while unlocked after verifying `password` against `seed_vault.json`. | `password`: Master passphrase. |
| `e_wallet_set_seed_backed_up(engine, backed_up)` | Persists whether the owner has confirmed backing up the recovery phrase in `sdk_state.json`. | `backed_up`: Boolean backup flag. |
| `e_wallet_create_account_public(engine, label)` | Derives a new transparent public account (`Public/...`). | `label`: Optional UTF-8 display alias. |
| `e_wallet_create_account_private(engine, label)` | Derives a new shielded zero-knowledge private account. | `label`: Optional UTF-8 display alias. |
| `e_wallet_list_all_accounts(engine)` | Lists all registered accounts with labels, types, and balances. | None. |
| `e_wallet_grant_account(engine, session_id, account_id, grant_kind)` | Issues an explicit account-scoped privilege grant to an active dApp session. | `grant_kind`: `"read"`, `"propose"`, `"nft_read"`, or `"nft_propose_transfer"`. |
| `e_wallet_grant_session_capability(engine, session_id, grant_kind)` | Issues a session-scoped standalone capability without granting account access (`ProofOnly` mode). | `grant_kind`: `"nft_membership_proof"`. |
| `e_wallet_revoke_session_grant(engine, session_id, grant_kind, account_id_opt)` | Selectively revokes a single capability or per-account grant from an active session while preserving unrelated permissions. | `grant_kind`: grant identifier; `account_id_opt`: target account or `NULL`/`""` for session-scoped capabilities. |
| `e_wallet_revoke_session(engine, session_id)` | Immediately revokes an authorized session and all its grants. | `session_id`: Target session identifier. |
| `e_wallet_set_account_label(engine, account_id, label)` | Renames or sets a human-readable alias on an account, persisting it atomically to override old aliases. | `account_id`: Target account; `label`: New alias string. |
| `e_wallet_pow_start_mining(engine)` | Starts EmPoWer Proof-of-Work mining and L1 auto-claim on the connected L1 Bedrock node (`PUT /pow/mining/start`, `PUT /pow/auto-claim/start`). | None. |
| `e_wallet_pow_stop_mining(engine)` | Stops EmPoWer Proof-of-Work mining on the connected L1 Bedrock node (`PUT /pow/mining/stop`). | None. |
| `e_wallet_pow_status(engine)` | Queries live EmPoWer mining telemetry (`GET /pow/status`, `GET /pow/rewards/claimable`, `GET /wallet/{pk}/balance`) from the L1 Bedrock node. | None. |
| `e_wallet_channel_deposit(engine, recipient_account, amount_str)` | Bridges spendable L1 rewards to a **Transparent/Public** LEZ account via L1 `/pow/claim` + `/channel/deposit` (`bridge_core::DepositMetadata`) while preserving a `MIN_L1_FEE_RESERVE_UNITS` UTXO fee reserve (splitting single UTXOs automatically via `/wallet/transactions/transfer-funds`), and returns `tx_hash`, `amount_deposited`, `recipient_account_id`, `channel_id`, canonical `deposit_op_id`, and `receipt_account_id`. Enforces the Asymmetric Deposit Trap guardrail (rejects `Private` destinations). | `recipient_account`: Destination Public AccountId; `amount_str`: Raw atomic units string. |
| `e_wallet_get_bridge_deposit_status(engine, tx_hash, deposit_op_id)` | Queries deterministic settlement status (`"l1_submitted"`, `"l1_included"`, `"finalized"`, `"l1_offline"`) of an L1 ➝ LEZ bridge deposit by checking the LEZ receipt PDA (`bridge_core::deposit_receipt_account_id`) via cached `deposit_op_id` or L1 `/cryptarchia/transaction/:id` (`DepositOp::op_id()`). | `tx_hash`: L1 32-byte hex hash; `deposit_op_id`: Optional 32-byte hex `DepositOp` ID (pass `""` or `NULL` if unknown). |
| `e_wallet_get_transaction_status(engine, tx_hash)` | Queries on-chain inclusion status of a transaction (`pending`, `confirmed`, `failed` with `block_id`, `fee_paid`, `gas_exec`, `gas_stor`, or `dropped`) via native sequencer RPCs `getTransaction`, `getTransactionReceipt`, and nonce tracking. | `tx_hash`: 32-byte hex string (with or without `0x` prefix). |
| `e_wallet_get_nft_membership_public_key(engine, collection_id, nft_program_id_opt)` | Derives the blinded Ristretto collection membership public key (`P = x * G`) and current monotonic epoch counter without exposing any `AccountId` or holding ID (`OwnerApi::derive_nft_membership_public_key`). | `collection_id`: Base58 collection definition ID; `nft_program_id_opt`: Optional Base58 program ID (`NULL` for canonical `nft_core`). |
| `e_wallet_generate_nft_membership_proof(engine, collection_id, context, validity_blocks, options_json_opt)` | Generates a zero-trusted-setup `GK-MultiTag` private collection membership proof (`OwnerApi::generate_collection_membership_proof`) and atomically advances `nft_proof_epochs` so older epoch proofs become superseded. | `collection_id`: Collection definition ID; `context`: Label or 32-byte hex `context_id`; `validity_blocks`: `1..=7200` (`0` uses default `1200`); `options_json_opt`: Optional JSON (`nft_program_id`, `gate_account_id`, `gate_program_id`, `ring_keys_hex`, `anchor_block_id`). |
| `e_wallet_verify_nft_membership_proof(engine, proof_payload, expected_collection_id, expected_context, options_json_opt)` | Deterministically verifies a membership proof off-chain or against an anchored on-chain gate snapshot (`OwnerApi::verify_nft_membership_proof` / `nft_membership_verifier::verify_offchain`), returning `valid` and machine-readable `code` (`VALID`, `NOT_A_MEMBER`, `MALFORMED_PROOF`, `CONTEXT_MISMATCH`, `PROOF_EXPIRED`, `PROOF_SUPERSEDED`, `REPLAY_DETECTED`, `INVALID_PROOF`). | `proof_payload`: Bundle JSON, raw proof JSON, or Borsh hex; `expected_collection_id`, `expected_context`, optional JSON (`nft_program_id`, `gate_account_id`, `gate_program_id`, `current_block`, `anchor_block_id`, `ring_keys_hex`, `expected_set_root_hex`, `used_context_nullifiers_hex`, `revoked_epoch_tags_hex`, `include_local_revocations`). |
| `e_wallet_register_nft_program(engine, program_id)` | Registers an additional LEZ v0.4 NFT program ID to track across wallet accounts alongside the canonical `nft_core` program. | `program_id`: Base58 NFT program AccountId. |
| `e_wallet_list_nft_programs(engine)` | Lists all NFT program IDs tracked by the wallet (includes canonical `DCRRy1brERFcJyHeUXHi84MLrwBB2gxM53kuT9Wxmw6w`). | None. |
| `e_wallet_list_all_nfts(engine, account_id_opt, include_empty)` | Lists all NFTs held by the wallet (or filtered to `account_id_opt`), keeping assets with missing/corrupt metadata visible with explicit `NftMetadataStatus` and including `has_per_copy_picture` (`true` when individual copies render their own artwork rather than the shared collection cover). | `account_id_opt`: Optional account filter (`NULL` for all); `include_empty`: Include initialized-but-empty holding slots. |
| `e_wallet_list_all_nft_collections(engine, account_id_opt)` | Lists owned NFT holdings grouped by collection (`(nft_program_id, definition_id)`). | `account_id_opt`: Optional account filter (`NULL` for all). |
| `e_wallet_get_nft_detail(engine, account_id, nft_program_id_opt)` | Inspects a single NFT holding account and resolves its collection definition and metadata header. | `account_id`: Holding AccountId; `nft_program_id_opt`: Optional program ID (`NULL` for canonical `nft_core`). |
| `e_wallet_list_pending_nft_credits(engine)` | Discovers incoming unclaimed private NFT credits waiting in the publication mailbox (skipped when no private accounts exist). | None. |
| `e_wallet_claim_pending_nft_credits(engine)` | Claims all pending private NFT credits via `receive_pending_message`. | None. |
| `e_wallet_get_media_privacy_policy(engine)` | Reads persisted NFT media privacy policy (`centralized_media_fetch_enabled`, `allow_centralized_media_for_private_accounts`), Logos Storage REST URL, and payload limits (`1 MiB` / `16 MiB`). | None. |
| `e_wallet_set_media_privacy_policy(engine, centralized_enabled, allow_for_private, logos_storage_url_opt)` | Updates and persists NFT media privacy settings and optional Logos Storage REST API URL override. | `centralized_enabled`: Public HTTP toggle; `allow_for_private`: Private account HTTP opt-in (default `false`); `logos_storage_url_opt`: Optional URL. |
| `e_wallet_resolve_nft_metadata(engine, uri, standard_opt, is_private_account)` | Resolves NFT metadata JSON and primary/optional 2-sided `back_image` artwork under the active privacy policy (`logos://`, `cid:`, `https://`, `http://`), returning bounded RGBA8 `DecodedImagePreview` buffers (`image_preview`, `back_image_preview`, `<= 512px` max edge via `Lanczos3` downscaling) for sandbox-safe Basecamp `ui_qml` `Canvas` rendering, automatically routing `PictureSource::OnChain` ChunkTech `cid://` URIs via **LNS Jef NFT SDK** (`FileFetch`), and resolving `lez-drawn:zombies/...` deterministically as `480×480` RGBA8 previews (`source_kind: "drawn"`, zero network/disk cache via `zombie-art`). When `uri` points directly to an image (`cid://` ChunkTech or `lez-drawn:`), `parsed_metadata` is omitted. See [NFT Creation Fields & Metadata Schema](nft/README.md#nft-creation-fields--metadata-schema) for all optional on-chain and off-chain JSON fields (`name`, `description`, `image`, `back_image`, `attributes`). | `uri`: Metadata, on-chain image, or `lez-drawn:` URI; `standard_opt`: `"simple"` / `"expanded"`; `is_private_account`: Enforces private-account blocking and `transport=mix&advertise=false`. |
| `e_wallet_list_known_mint_collections(engine)` | Lists verified built-in **LNS Jef NFT SDK** mint-program collections (v1–v5) on testnet (including **Wallez Pioneer Edition**, Mint V3). | None. |
| `e_wallet_inspect_mint_collection(engine, config_or_def_id)` | Inspects and cryptographically verifies an **LNS Jef NFT SDK** mint collection by config or known definition ID. | `config_or_def_id`: Base58 collection config or known definition AccountId. |
| `e_wallet_get_minted_copy_info(engine, holding_account_id, definition_id, config_id_opt)` | Reads and sanitizes the on-chain **LNS Jef NFT SDK** copy record (edition number, v5 prompt, or game note rows) and returns `preferred_picture_uri` (including `lez-drawn:zombies/...` with `is_drawn_from_prompt: true` for Zombies prompt-drawn copies, or per-copy `PictureList` / `cid://` URIs). Public holdings atomically cache immutable copy info with a per-copy picture URI at `<data_dir>/media_cache/copy_info/<sha256>.json` (`<= 16 KiB`, URI allowlist `lez-drawn:zombies/` and `cid://`); private holdings never read or write this cache. | `holding_account_id`, `definition_id`: Base58 AccountIds; `config_id_opt`: Optional config AccountId (`NULL` for built-in lookup). |
| `e_wallet_propose_claim_minted_nft(engine, session_id, config_id, payer_account_id, holding_account_id_opt, prompt_opt)` | Validates Public payer ownership, balance `>= price`, v5 prompt availability, and holding slot, then queues an approval-gated `propose_pub_tx` mint claim (**never auto-signed**). | `session_id`, `config_id`, `payer_account_id`; `holding_account_id_opt`: Empty/`NULL` to auto-create and persist a fresh Public holding slot; `prompt_opt`: Required only for v5 collections. |
| `e_wallet_upload_nft_media(engine, file_path, mime_type_opt, advertise)` | Uploads a local metadata JSON or artwork file (`<= 16 MiB`) to the configured Logos Storage REST endpoint. | `file_path`: Local path; `mime_type_opt`: Optional MIME override; `advertise`: DHT advertise flag. |
| `e_wallet_prepare_media_staging_path(engine, uri, media_kind)` | Prepares a deterministic local staging file path under `<data_dir>/media_cache/staging` for Basecamp `storage_module.downloadToUrl`. | `uri`: Source URI; `media_kind`: `"metadata"` or `"asset"`. |
| `e_wallet_ingest_nft_media_file(engine, uri, media_kind, staged_file_path, mime_type_opt, standard_opt, is_private_account)` | Validates file size (`<= 1 MiB` metadata / `<= 16 MiB` asset), parses metadata JSON, atomically ingests a staged file into `<data_dir>/media_cache`, and returns bounded RGBA8 `DecodedImagePreview` buffers (`preview`, `image_preview`, `back_image_preview`, `<= 512px` max edge). | `uri`, `media_kind`, `staged_file_path`, optional `mime_type_opt`/`standard_opt`, `is_private_account`. |

### 4.1 Vault Passphrase Rotation (`change_password`)
Allows the wallet owner to change the master encryption passphrase protecting local keystore storage:
- **FFI Signature:** `e_wallet_change_password(engine: *mut FfiSdkEngine, old_password: *const c_char, new_password: *const c_char) -> *mut c_char`
- **Authentication:** Validates `old_password` against current storage and seed vault credentials before re-encrypting both `wallet_storage.json` and `seed_vault.json`.
- **Success Response:** `{"ok": true}`
- **Error Response:** `{"ok": false, "error": "InvalidPassword"}` when `old_password` fails validation.

### 4.2 Recovery Phrase Export & Backup Tracking (`export_mnemonic`, `set_seed_backed_up`)
Enables the wallet owner to inspect the encrypted BIP-39 recovery phrase stored in `seed_vault.json` (when created or restored with a non-empty password) and update persistent backup state:
- **FFI Signatures:**
  - `e_wallet_export_mnemonic(engine: *mut FfiSdkEngine, password: *const c_char) -> *mut c_char`
  - `e_wallet_set_seed_backed_up(engine: *mut FfiSdkEngine, backed_up: bool) -> *mut c_char`
- **Security & Legacy Behavior:** Requires an unlocked wallet; returns `InvalidPassword` if AES-256-GCM authentication fails, or `SeedVaultNotFound` for legacy keystores created before `seed_vault.json` existed.

### 4.3 Account Alias & Label Management (`set_account_label`)
Associates a friendly display name with an account:
- **FFI Signature:** `e_wallet_set_account_label(engine: *mut FfiSdkEngine, account_id: *const c_char, label: *const c_char) -> *mut c_char`
- **Persistence:** Saved atomically into `SdkPersistentState` (`account_labels`), ensuring that renaming an account replaces previously bound labels and survives process restarts.
- **Success Response:** `{"ok": true}`

### 4.4 On-Chain Transaction Status Query (`get_transaction_status`)
Queries the current lifecycle / inclusion status of a transaction directly from the LEZ sequencer:
- **FFI Signature:** `e_wallet_get_transaction_status(engine: *mut FfiSdkEngine, tx_hash: *const c_char) -> *mut c_char`
- **Parameters:** `tx_hash`: 32-byte transaction hash (64 hex characters, optional `0x` prefix).
- **Inclusion Semantics:**
  - When the sequencer includes the transaction in a block, the SDK also queries `client.get_transaction_receipt`: it returns `"status": "confirmed"` when the receipt indicates execution success, or `"status": "failed"` when the receipt indicates execution failure/revert, along with `"block_id": <u64>` and optional `"fee_paid"`, `"gas_exec"`, and `"gas_stor"` telemetry when available.
  - When the transaction is in mempool or pending sequencer batching, returns `"status": "pending"` and `"block_id": null`.
  - When the transaction is not in a block and the sender's on-chain nonce (`get_accounts_nonces`) has already advanced past the submitted `tx_nonce` (tracked in `submitted_tx_nonces`), returns `"status": "dropped"` and `"block_id": null`.
  - Uses native LEZ v0.4 typed RPC queries (`client.get_transaction` and `client.get_transaction_receipt`).
- **Response Format (Confirmed):**
```json
{
  "ok": true,
  "tx_hash": "0x5a1b...",
  "status": "confirmed",
  "block_id": 142,
  "fee_paid": "2968",
  "gas_exec": 2968,
  "gas_stor": 0
}
```
- **Response Format (Pending):**
```json
{
  "ok": true,
  "tx_hash": "0x5a1b...",
  "status": "pending",
  "block_id": null
}
```

### 4.5 Off-Chain Membership Proof Library (`nft-membership-verifier`)
Pure `#![no_std]` crate (`crates/nft-membership/verifier`) shared bit-for-bit between `programs/nft-gate-verifier` and off-chain application code without any server or transaction intermediary:
- `verify_offchain(proof, expected_nft_program_id, expected_collection_id, expected_context_id, &snapshot) -> Result<VerifiedMembership, VerifyError>`
- `verify_offchain_borsh(proof_borsh, expected_nft_program_id, expected_collection_id, expected_context_id, &snapshot) -> Result<VerifiedMembership, VerifyError>`
- `derive_context_id_from_label(label: &str) -> [u8; 32]`

See [docs/nft/README.md](nft/README.md) for the complete public parameter and chain state snapshot table.

## 5. Non-Blocking Approval Modal Bridge

To eliminate UI freezes and support asynchronous desktop dialogs (e.g. Qt/QML modals in Basecamp), the SDK implements a callback bridge:

### Step 1: Register Callback
```c
int on_approval_prompt(const char* prompt_json, void* user_data);

e_wallet_set_approval_callback(engine, on_approval_prompt, host_context);
```

### Step 2: Callback Return Semantics
When an action requiring user consent occurs (e.g. `propose_native_transfer`):
- Return `1`: **Synchronous Approve** (immediate confirmation).
- Return `0`: **Synchronous Reject** (immediate denial).
- Return `-1`: **Asynchronous / Deferred** (host opens a modal dialog; resolution occurs later via `e_wallet_submit_approval_decision`).

### Step 3: Deferred Resolution
Once the user confirms or dismisses the UI dialog:
```c
// decision: 1 for Approve, 0 for Reject
e_wallet_submit_approval_decision(engine, request_id, 1);
```

## 6. Error Codes & Diagnostics

Errors returned inside `{"ok": false, "error": "..."}` adhere to the following categories:

| Error Category | Identifier / Prefix | Description | Remediation |
|---|---|---|---|
| **Authentication** | `WalletLocked` | Operation attempted while wallet core is locked. | Call `unlock(password)` before invoking the method. |
| **Seed Vault** | `SeedVaultNotFound` | Keystore was created before encrypted recovery phrase storage or with an empty password. | Back up `wallet_storage.json` directly or restore from your saved seed phrase. |
| **Session** | `SessionNotFound` / `SessionExpired` | The supplied `session_id` does not exist or has exceeded its TTL. | Re-authenticate via `connect()`. |
| **Authorization** | `PermissionDenied` | The session lacks required `GrantKind` for the account. | User must authorize access via `grant_account()`. |
| **Validation** | `InvalidArgument` | Invalid account address, malformed Base58 string, or zero amount. | Correct input parameter format. |
| **Name Resolution** | `NameResolutionError` | `.lez` domain is unregistered or expired. | Verify domain registration status on LNS. |
| **TOCTOU Guard** | `IntentHashMismatch` | Transaction parameters were mutated between proposal and signing. | Reject request; regenerate fresh proposal. |
| **Sequencer** | `SequencerRpcError` | Upstream LEZ sequencer node is unreachable or returned RPC error. | Verify local container via `just dev-health`. |
| **Media / Storage** | `MediaError` | Invalid media URI, blocked centralized media policy, oversized payload (`>1 MiB` metadata / `>16 MiB` asset), or Logos Storage / HTTP fetch error. | Verify URI scheme, media privacy settings, payload size limits, or Logos Storage endpoint availability. |
