#!/usr/bin/env bash
set -euo pipefail

# Evice Wallet SDK — Reproducible End-to-End Demo Script
#
# Runs unmodified from a clean clone on Linux and macOS.
# Explicitly disables dev/mock proving so real GK-MultiTag (Ristretto255) and
# real RISC0 STARK proving execute whenever a live standalone LEZ sequencer is
# available (or required via DEMO_REQUIRE_LIVE_SEQUENCER=1).
#
# Environment overrides (all optional unless DEMO_REQUIRE_LIVE_SEQUENCER=1):
#   LEZ_SEQUENCER_URL             Default: http://127.0.0.1:3040
#   LOGOS_STORAGE_API_URL         Optional live Logos Storage REST URL (e.g. http://127.0.0.1:8090)
#   REQUIRE_REAL_LOGOS_STORAGE    Set to 1 to fail if LOGOS_STORAGE_API_URL is unset
#   NFT_PROGRAM_ELF               Path to compiled lez-programs/programs/nft guest ELF
#   NFT_GATE_VERIFIER_ELF         Path to compiled programs/nft-gate-verifier guest ELF
#   SEQUENCER_BIN                 Path to standalone sequencer_service binary (auto-started if needed)
#   DEMO_REQUIRE_LIVE_SEQUENCER   Set to 1 to fail if live sequencer E2E cannot run

unset RISC0_DEV_MODE

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$SCRIPT_DIR"

SEQUENCER_URL="${LEZ_SEQUENCER_URL:-http://127.0.0.1:3040}"
DEFAULT_GATE_ELF="$SCRIPT_DIR/programs/nft-gate-verifier/guest/target/riscv32im-risc0-zkvm-elf/release/nft-gate-verifier"
GATE_ELF="${NFT_GATE_VERIFIER_ELF:-$DEFAULT_GATE_ELF}"
case "$GATE_ELF" in
    /*) ;;
    *) GATE_ELF="$SCRIPT_DIR/$GATE_ELF" ;;
esac
if [ -n "${NFT_PROGRAM_ELF:-}" ]; then
    case "$NFT_PROGRAM_ELF" in
        /*) ;;
        *) NFT_PROGRAM_ELF="$SCRIPT_DIR/$NFT_PROGRAM_ELF" ;;
    esac
    export NFT_PROGRAM_ELF
fi

TMP_DIRS=()
SEQ_PID=""

cleanup() {
    if [ -n "$SEQ_PID" ] && kill -0 "$SEQ_PID" 2>/dev/null; then
        kill "$SEQ_PID" 2>/dev/null || true
        wait "$SEQ_PID" 2>/dev/null || true
    fi
    for d in "${TMP_DIRS[@]:-}"; do
        if [ -n "$d" ] && [ -d "$d" ]; then
            rm -rf "$d"
        fi
    done
}
trap cleanup EXIT

sequencer_healthy() {
    curl -sf --max-time 2 -X POST "$SEQUENCER_URL" \
        -H "Content-Type: application/json" \
        -d '{"jsonrpc":"2.0","id":1,"method":"getLastBlockId","params":[]}' >/dev/null 2>&1
}

echo "═════════════════════════════════════════════════════════════════"
echo "  EVICE WALLET SDK — END-TO-END DEMO"
echo "  Proving Mode: REAL PROVING ENABLED (RISC0_DEV_MODE unset)"
echo "═════════════════════════════════════════════════════════════════"
echo ""

# Phase 1: Build, Diagnostics, LNS Derivation & Submission IDs

echo "[1/5] Building evice-wallet CLI..."
cargo build --bin evice-wallet 2>&1 | tail -n 3

echo "[2/5] SDK info & submission IDs:"
cargo run --quiet --bin evice-wallet -- info
cat submissions.json

echo "[3/5] Offline .lez name resolution (Argon2id + PDA derivation):"
cargo run --quiet --bin evice-wallet -- resolve alice.lez
echo ""

# Phase 2: Real GK-MultiTag Proof Generation, Off-Chain Verify &
#          Private Media Privacy Policy (Isolated Temp Wallet)

echo "[4/5] Running real GK-MultiTag proof generation & off-chain verification..."
cargo run --quiet --example offchain_verify -p nft-membership-prover

WALLET_TMP="$(mktemp -d)"
TMP_DIRS+=("$WALLET_TMP")
echo ""
echo "Creating isolated demo wallet (public + private accounts) and checking media privacy policy..."
export e_wallet_PASSWORD="demo_local_passphrase"
cargo run --quiet --bin evice-wallet -- --data-dir "$WALLET_TMP" wallet create >/dev/null
cargo run --quiet --bin evice-wallet -- --data-dir "$WALLET_TMP" account create-public --label "Demo Public" >/dev/null
cargo run --quiet --bin evice-wallet -- --data-dir "$WALLET_TMP" account create-private --label "Demo Shielded" >/dev/null
cargo run --quiet --bin evice-wallet -- --data-dir "$WALLET_TMP" nft media policy
unset e_wallet_PASSWORD
echo ""

# Phase 3: Full Standalone LEZ v0.4.1 Sequencer + Real STARK Proving
#          (NFT ownership -> public & private transfers -> Logos
#           Storage media -> ProofOnly SDK proof -> on-chain gate
#           verification -> deterministic off-chain verification)

echo "[5/5] Live standalone LEZ sequencer E2E (real proving):"

# Locate sequencer_service if not already running
SEQ_BIN="${SEQUENCER_BIN:-}"
if [ -z "$SEQ_BIN" ]; then
    if command -v sequencer_service >/dev/null 2>&1; then
        SEQ_BIN="$(command -v sequencer_service)"
    elif [ -x "$HOME/lez-seq/sequencer_service" ]; then
        SEQ_BIN="$HOME/lez-seq/sequencer_service"
    fi
fi

if ! sequencer_healthy && [ -n "$SEQ_BIN" ] && [ -n "${NFT_PROGRAM_ELF:-}" ] && [ -f "${NFT_PROGRAM_ELF:-}" ] && [ -f "$GATE_ELF" ]; then
    SEQ_HOME="$(mktemp -d)"
    TMP_DIRS+=("$SEQ_HOME")
    SEQ_LOG="$SEQ_HOME/sequencer.log"
    SEQ_HOST_PORT="${SEQUENCER_URL#http://}"
    SEQ_HOST_PORT="${SEQ_HOST_PORT#https://}"
    SEQ_HOST_PORT="${SEQ_HOST_PORT%%/*}"

    echo "Starting temporary standalone sequencer_service ($SEQ_BIN) at $SEQ_HOST_PORT with real proving..."
    "$SEQ_BIN" setup "$SEQ_HOME/data" \
        --config "$SCRIPT_DIR/dev-env/sequencer_config.json" \
        --funding-public-key 2e03b2eff5a45478e7e79668d2a146cf2c5c7925bce927f2b1c67f2ab4fc0d26 \
        --create-channel >/dev/null 2>&1
    RUST_LOG=warn "$SEQ_BIN" start "$SEQ_HOME/data" \
        --rpc-listen-address "$SEQ_HOST_PORT" >"$SEQ_LOG" 2>&1 &
    SEQ_PID="$!"

    READY=0
    for _ in $(seq 1 60); do
        if sequencer_healthy; then
            READY=1
            break
        fi
        sleep 1
    done
    if [ "$READY" -ne 1 ]; then
        echo "ERROR: standalone sequencer did not become healthy at $SEQUENCER_URL"
        tail -n 40 "$SEQ_LOG" || true
        exit 1
    fi
fi

CAN_RUN_LIVE=0
if sequencer_healthy && [ -n "${NFT_PROGRAM_ELF:-}" ] && [ -f "${NFT_PROGRAM_ELF:-}" ] && [ -f "$GATE_ELF" ]; then
    CAN_RUN_LIVE=1
fi

if [ "$CAN_RUN_LIVE" -eq 1 ]; then
    echo "Executing real-proving end-to-end suite against $SEQUENCER_URL (RISC0_DEV_MODE unset)..."
    export LEZ_SEQUENCER_URL="$SEQUENCER_URL"
    export NFT_GATE_VERIFIER_ELF="$GATE_ELF"
    env -u RISC0_DEV_MODE cargo test -p integration-tests --test real_proving_e2e test_real_proving_nft_wallet_end_to_end -- --ignored --nocapture
    echo ""
    echo "[DEMO COMPLETE — REAL PROVING E2E VERIFIED!]"
else
    if [ "${DEMO_REQUIRE_LIVE_SEQUENCER:-0}" = "1" ]; then
        echo "ERROR: DEMO_REQUIRE_LIVE_SEQUENCER=1, but prerequisites are missing:"
        echo "  sequencer healthy ($SEQUENCER_URL): $(sequencer_healthy && echo yes || echo no)"
        echo "  NFT_PROGRAM_ELF: ${NFT_PROGRAM_ELF:-<unset>}"
        echo "  NFT_GATE_VERIFIER_ELF: $GATE_ELF ($([ -f "$GATE_ELF" ] && echo exists || echo missing))"
        exit 1
    fi
    echo "Skipped live sequencer stage (no running sequencer or guest ELF provided)."
    echo "To execute the full live standalone real-proving pipeline locally:"
    echo "  1. Start standalone LEZ v0.4.1 sequencer (without RISC0_DEV_MODE=1): just dev-native-start"
    echo "  2. Build nft-gate-verifier guest ELF: just build-nft-gate"
    echo "  3. Build lez-programs nft guest ELF and export NFT_PROGRAM_ELF=/path/to/nft"
    echo "  4. Re-run: DEMO_REQUIRE_LIVE_SEQUENCER=1 ./demo.sh"
    echo ""
    echo "[DEMO COMPLETE — OFFLINE PHASES VERIFIED!]"
fi
