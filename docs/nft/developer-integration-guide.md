## Developer Integration Guide: Private NFT Token-Gating & WallezKit

> Practical guide for adding **zero-account-exposure private NFT collection membership verification** to Logos Basecamp dApps, Rust backends, CLI workflows, and on-chain LEZ actor gates.

## 1. Live LEZ Testnet 0.4 Addresses & Packages

| Component | Identifier / Pin | Notes |
|---|---|---|
| **NFT Program (`nft_core`)** | `DCRRy1brERFcJyHeUXHi84MLrwBB2gxM53kuT9Wxmw6w` | Canonical LEZ `nft_core` program on Testnet 0.4 |
| **On-Chain Gate Verifier (`nft-gate-verifier`)** | `Public/2F6F336P6Df1WUosDZFnH9kWRmR9U1748zPgSoBFUXrN` | Deployed & registered via `lez-program-registry` (deploy block `29791`, rev 2 block `34378`, IDL CID `zDvZRwzm2sDSvQQAuuGw5s3vzAuuiRmTEWLNLBezYXXmkZWxBDjh`) |
| **LEZ Program Registry (`lezreg`)** | `6yM4pBfzJfKFXGzrnUF4GPurGfCnVDYRJfdnCqDLGiCP` | Default source verification registry for `LezRegVerifier` |
| **WallezKit (`e-wallet-kit`)** | `github:evice-labs/e-wallet-kit/v4.0.0` | QML drop-in `Provider`, `ConnectModal`, `ConnectButton` |
| **Wallez Core (`e-wallet-core`)** | `github:evice-labs/e-wallet-core/v0.5.0` | Universal Basecamp Core Module (`78` C-ABI exports) |
| **Reference Gating App (`e-nft-gate`)** | `github:evice-labs/e-nft-gate/v0.1.0` | Standalone Basecamp UI reference app demonstrating `ProofOnly` gating |
| **Attribution ID (`submissions.json#nft`)** | `c8e4d91a-7b32-4f68-9e14-2a5d8c3f7b01` | Passed to `submitGateProof` for `evidence-tool --mode nft-gate` auditing |

## 2. Privacy & Capability Model

Wallez separates **membership proof generation** from **account access** and **transaction signing**:

| Capability | Mode | Permits | Blocks |
|---|---|---|---|
| `NftMembershipProof` | **`ProofOnly`** | `dapp_request_membership_proof`, `dapp_submit_nft_gate_proof` (plus read-only `dapp_get_nft_gate_state`) | `list_accounts`, `get_balance`, `list_token_holdings`, `dapp_list_nfts`, transfers |
| `NftRead` | Standard / Custom | `dapp_list_nfts`, `dapp_list_nft_collections` | Balances, fungible transfers, NFT transfers |
| `NftProposeTransfer` | Standard / Custom | `propose_nft_transfer`, `propose_nft_initialize_holding` (always approval-gated) | Unapproved mutations, collection-wide authority |
| `Read` / `Propose` | Standard / Custom | Account balances & transaction proposals | Unapproved mutations |
| `IdentityRead` / `IdentityPropose` | Standard / Custom | Scoped nullifiers & BIP-340 Schnorr attestations | Raw keys / root secrets |

Every `ProofOnly` prompt displays explicitly:
- **Reveals:** collection membership proof bound to a specific `context_id`, `[anchor_block_id, expires_at_block)` window, `context_nullifier`, and monotonic epoch tag (plus on-chain `submission_id` for gate submissions).
- **Hidden:** wallet `AccountId`s, public/private keys, balances, NFT inventory, token IDs, and the prover's ring index.
- Users can revoke any individual capability from **Settings → Connected dApps** (`revokeSessionGrant`) without tearing down unrelated permissions.

## 3. Adding Private Token-Gating to a Basecamp dApp (`WallezKit v4.0.0`)

### 3.1 Pin `wallez-kit` and `e_wallet_core` in `flake.nix`

```nix
{
  inputs = {
    logos-module-builder.url = "github:logos-co/logos-module-builder";
    e_wallet_core.url = "github:evice-labs/e-wallet-core/v0.5.0";
    wallez-kit = {
      url = "github:evice-labs/e-wallet-kit/v4.0.0";
      flake = false;
    };
  };

  outputs = inputs@{ logos-module-builder, wallez-kit, ... }:
    logos-module-builder.lib.mkLogosQmlModule {
      src = ./.;
      configFile = ./metadata.json;
      flakeInputs = inputs;
    };
}
```

Bundle `${wallez-kit}` into `$out/lib/qml/WallezKit/` inside your package derivation (see [`e-nft-gate`](https://github.com/evice-labs/e-nft-gate) for the complete `flake.nix` example).

### 3.2 Connect in Standalone `ProofOnly` Mode

```qml
import QtQuick
import QtQuick.Layouts
import "WallezKit"

Item {
    id: root

    readonly property string nftProgramId: "DCRRy1brERFcJyHeUXHi84MLrwBB2gxM53kuT9Wxmw6w"
    readonly property string gateProgramId: "Public/2F6F336P6Df1WUosDZFnH9kWRmR9U1748zPgSoBFUXrN"
    readonly property string gateAccountId: "Public/<YOUR_INITIALIZED_GATE_ACTOR>"
    readonly property string collectionId: "<YOUR_COLLECTION_DEFINITION_ID>"
    readonly property string contextLabel: "my-dapp:members-lounge:v1"
    readonly property string submissionId: "c8e4d91a-7b32-4f68-9e14-2a5d8c3f7b01"

    property var localUsedNullifiers: [] // [[context_id_hex, context_nullifier_hex], ...]
    property string latestProofJson: ""

    Provider {
        id: wallet
        dappName: "My Gated dApp"
        connectionMode: "proof_only"
        requestedCapabilities: ["NftMembershipProof"]
    }

    ConnectModal {
        id: connectModal
        provider: wallet
    }

    ConnectButton {
        provider: wallet
        connectModal: connectModal
    }
}
```

`ConnectModal` automatically renders `"Requested Permissions"` with a clean `✓` checklist and skips `loadAvailableAccounts()`, so the dApp never sees any wallet address.

### 3.3 Request a Membership Proof Without Account Access

```qml
function requestMembershipProof() {
    wallet.requestProofOnly(root.collectionId, root.contextLabel, {
        nftProgramId: root.nftProgramId,
        gateProgramId: root.gateProgramId,
        gateAccountId: root.gateAccountId,
        validityBlocks: 1200
    }, function (res) {
        if (!res.ok) {
            console.warn("Proof request failed:", res.error);
            return;
        }
        // Poll until the user approves in Wallez's ApprovalModal:
        pollRequest(res.request_id, function (statusRes) {
            if (statusRes.status === "proof_ready") {
                root.latestProofJson = statusRes.proof || statusRes.bundle_json;
            }
        });
    });
}
```

### 3.4 Option A — Off-Chain Verification (Zero Transaction, Zero Server)

```qml
function verifyOffChain(proofJson) {
    wallet.verifyMembershipProof(
        proofJson,
        root.collectionId,
        root.contextLabel,
        {
            expected_nft_program_id: root.nftProgramId,
            gate_program_id: root.gateProgramId,
            gate_account_id: root.gateAccountId,
            used_context_nullifiers_hex: root.localUsedNullifiers
        },
        function (outcome) {
            if (outcome.valid) {
                // Record [context_id_hex, context_nullifier_hex] to reject replays locally
                root.localUsedNullifiers = root.localUsedNullifiers.concat([
                    [outcome.context_id_hex, outcome.context_nullifier_hex]
                ]);
                console.log("ACCESS GRANTED (off-chain)", outcome.discloses);
            } else {
                // Deterministic code: REPLAY_DETECTED, CONTEXT_MISMATCH, PROOF_EXPIRED, etc.
                console.warn("REJECTED:", outcome.code, outcome.message);
            }
        }
    );
}
```

### 3.5 Option B — On-Chain Gate Verification (`ProofOnly`)

```qml
function submitOnChain(proofJson) {
    wallet.submitGateProof(
        root.gateAccountId,
        root.contextLabel,
        root.submissionId,
        proofJson,
        {
            gateProgramId: root.gateProgramId,
            collectionId: root.collectionId
        },
        function (res) {
            if (!res.ok) {
                console.warn("Gate submission rejected:", res.code || res.error);
                return;
            }
            // Wallez pays network gas with an internal public account without exposing it to this dApp.
            pollRequest(res.request_id, function (statusRes) {
                if (statusRes.status === "submitted" || statusRes.status === "confirmed") {
                    console.log("Gate tx:", statusRes.tx_hash, "block:", statusRes.block_id);
                }
            });
        }
    );
}
```

Read live gate state anytime (even without connecting an account):

```qml
wallet.getNftGateState(root.gateAccountId, root.gateProgramId, function (state) {
    if (state.ok && state.initialized) {
        console.log("ring_size:", state.ring_size, "actions:", state.verified_action_count);
    }
});
```

## 4. Pure-Rust Off-Chain Verification (`nft-membership-verifier`)

Backends, bots, or desktop tools can verify proofs directly using the exact `#![no_std]` crate compiled into the on-chain RISC0 guest:

```rust
use nft_membership_verifier::{
    VerificationSnapshot, compute_collection_set_root, derive_context_id_from_label,
    verify_offchain_borsh,
};

let context_id = derive_context_id_from_label("my-dapp:members-lounge:v1");
let expected_set_root =
    compute_collection_set_root(&nft_program_id, &collection_id, anchor_block_id, &ring_keys);

let snapshot = VerificationSnapshot {
    anchor_block_id,
    current_block,
    ring_keys: &ring_keys,
    expected_set_root,
    used_context_nullifiers: &used_nullifiers, // &[(context_id, context_nullifier)]
    revoked_epoch_tags: &revoked_tags,         // &[[u8; 32]]
};

let verified = verify_offchain_borsh(
    &proof_borsh_bytes,
    nft_program_id,
    collection_id,
    context_id,
    &snapshot,
)?;
// Access granted. Persist (verified.context_id, verified.context_nullifier) to block replays.
```

Run the self-contained worked example:

```bash
cargo run --example offchain_verify -p nft-membership-prover
```

Deterministic `VerifyError::code()` precedence (identical on-chain and off-chain):
`MALFORMED_PROOF` → `INVALID_VALIDITY_WINDOW` → `COLLECTION_MISMATCH` → `CONTEXT_MISMATCH` → `NOT_A_MEMBER` → `ANCHOR_UNAVAILABLE` → `PROOF_EXPIRED` → `PROOF_SUPERSEDED` → `REPLAY_DETECTED` → `INVALID_PROOF`.

## 5. Initializing & Auditing an On-Chain Gate (`lez-dispatcher` & `evidence-tool`)

Using the deployed Testnet 0.4 verifier (`Public/2F6F336P6Df1WUosDZFnH9kWRmR9U1748zPgSoBFUXrN`):

```bash
# 1. Initialize a gate actor for your collection (1..=16 blinded Ristretto member keys)
cargo run -p lez-dispatcher -- init-nft-gate \
  --network testnet \
  --nft-program DCRRy1brERFcJyHeUXHi84MLrwBB2gxM53kuT9Wxmw6w \
  --collection-id <COLLECTION_DEFINITION_ID> \
  --members <MEMBER_PK_HEX_1> <MEMBER_PK_HEX_2> ...

# 2. Register additional blinded member keys into an existing gate (max 16 per gate)
cargo run -p lez-dispatcher -- register-gate-members \
  --network testnet \
  --gate-account <GATE_ACTOR_ACCOUNT_ID> \
  --members <NEW_MEMBER_PK_HEX>

# 3. Inspect live gate state
cargo run -p lez-dispatcher -- inspect-nft-gate \
  --network testnet \
  --gate-account <GATE_ACTOR_ACCOUNT_ID>

# 4. Audit GateVerified events attributed to submissions.json#nft
cargo run -p evidence-tool -- --mode nft-gate --format json
```

## 6. CLI (`evice-wallet`) & Basecamp GUI (`Wallez`) Reference

### CLI Commands

```bash
# Wallet & accounts
evice-wallet info
evice-wallet wallet create
evice-wallet account create-public --label "Main Public"
evice-wallet account create-private --label "Private Vault"
evice-wallet account list

# NFT holdings, collections, transfers & private credits
evice-wallet nft list
evice-wallet nft collections
evice-wallet nft inspect --account <HOLDING_ACCOUNT_ID>
evice-wallet nft init-holding --account <ACCOUNT_ID> --definition <DEFINITION_ID>
evice-wallet nft transfer --from <FROM_ACCOUNT> --to <PUBLIC_OR_PRIVATE_OR_NPK_VPK_OR_LEZ>
evice-wallet nft claim-pending
evice-wallet nft register-program --program <CUSTOM_NFT_PROGRAM_ID>

# Logos Storage media & privacy policy controls
evice-wallet nft media policy
evice-wallet nft media policy --centralized true --allow-private false --storage-url http://127.0.0.1:8080
evice-wallet nft media upload ./artwork.png --mime-type image/png
evice-wallet nft media fetch logos://<CID> --standard simple --private --output ./meta.json

# Private membership keys, proofs & passwordless off-chain verification
evice-wallet nft member-key --collection <DEFINITION_ID>
evice-wallet nft prove --collection <DEFINITION_ID> --context "my-dapp:members-lounge:v1" --output proof.json
evice-wallet nft verify --proof proof.json --context "my-dapp:members-lounge:v1" --collection <DEFINITION_ID> --current-block 120
```

### Basecamp GUI (`Wallez`)

- **`NFTs` tab (`DashboardNavCard.qml`):** View owned NFTs grouped by collection, inspect `NftMetadataStatus` badges (assets with missing/corrupt/blocked metadata stay visible with identifiers), initialize holding slots (`NftSetupModal.qml`), claim incoming shielded private NFT credits, and propose transfers (`NftDetailModal.qml`).
- **`Prove Ownership` (`NftProofModal.qml`):** Generate `GK-MultiTag` proofs for any owned collection, copy proof JSON/Borsh, and run deterministic off-chain verification directly inside Wallez.
- **`Settings → NFT Media & Privacy` (`SettingsModal.qml`):** Toggle centralized HTTP/HTTPS fetching separately for Public vs Private accounts (default `false` for Private), review IP/timing disclosure, configure the local Logos Storage REST URL, and inspect hard payload limits (`1 MiB` metadata JSON, `16 MiB` media assets).
- **`Settings → Connected dApps`:** Inspect active `PROOF ONLY` / `NFT` / `ACCOUNT` / `IDENTITY` grants and revoke individual capabilities per session.
- **Approval Prompts (`ApprovalModal.qml`):** Separate consent dialogs for `ProofOnly` proof requests, `On-Chain Token-Gate Proof` (`nft_gate_action`), and single-asset NFT transfers alongside live `LezRegVerifier` program verification status.
