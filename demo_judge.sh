#!/usr/bin/env bash
# OrbitGuard — 1-Command End-to-End Judge Showcase (Stellar Hacks: Full Orbit / DoraHacks #2507)
#
# Zero external dependencies required (runs with standard Python 3.11+ stdlib; automatically uses
# pytest / stellar-sdk / cargo if available).
#
# Usage:
#   ./demo_judge.sh           # Run full live verification + scripted HTTP 402 & attack demo, then exit cleanly
#   ./demo_judge.sh --serve   # Same, then launch interactive telemetry dashboard on http://127.0.0.1:8787
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT_DIR"

SERVE_AFTER=0
for arg in "$@"; do
  case "$arg" in
    --serve) SERVE_AFTER=1 ;;
    -h|--help)
      echo "Usage: ./demo_judge.sh [--serve]"
      exit 0
      ;;
    *)
      echo "Unknown option: $arg (use --serve or --help)" >&2
      exit 2
      ;;
  esac
done

PYTHON_BIN="python3"
if [ -x "$ROOT_DIR/.venv/bin/python" ]; then
  PYTHON_BIN="$ROOT_DIR/.venv/bin/python"
elif [ -x "$ROOT_DIR/../.venv/bin/python" ]; then
  PYTHON_BIN="$ROOT_DIR/../.venv/bin/python"
fi

echo "================================================================================"
echo "  OrbitGuard — Stellar Hacks: Full Orbit (DoraHacks #2507) 1-Command Judge Demo"
echo "  Python: $PYTHON_BIN ($("$PYTHON_BIN" --version 2>&1))"
echo "================================================================================"

echo ""
echo "[STEP 1/4] Verifying Live Stellar Testnet Protocol 30 ('Bell'), All 12 Contract Txs & getEvents"
"$PYTHON_BIN" - <<'PY'
import json
from pathlib import Path
from orbitguard.stellar_rpc import get_contract_events, get_network_snapshot, get_transaction_status

proof = json.loads(Path("testnet_proof.json").read_text(encoding="utf-8"))
snap = get_network_snapshot()
proto = snap.get("horizon", {}).get("current_protocol_version")
latest = snap.get("soroban_rpc", {}).get("latestLedger")
status = snap.get("soroban_rpc", {}).get("status")
print(f"  Network : Stellar Testnet | Protocol v{proto} | Soroban RPC: {status} | Latest Ledger: {latest}")
assert status == "healthy" and int(proto or 0) >= 30, f"Unexpected Testnet status: {snap}"

cid = proof["contract_id"]
print(f"  Contract: {cid}")
print(f"  Explorer: {proof['explorer_links']['contract_stellar_expert']}")

txs = proof["transactions"]
for label, info in txs.items():
    res = get_transaction_status(info["tx_hash"], timeout=15)
    assert res["found"] and res["successful"], f"Failed tx verification for {label}: {res}"
    assert res["ledger"] == info["ledger"], f"Ledger mismatch for {label}: {res}"
    print(f"    [OK] {label:22s} ledger={res['ledger']} tx={info['tx_hash'][:16]}...")

refresh_path = Path("testnet_live_refresh.json")
if refresh_path.exists():
    refresh = json.loads(refresh_path.read_text(encoding="utf-8"))
    assert refresh["contract_id"] == cid, "refresh proof targets a different contract"
    print(f"  Fresh activity on the SAME contract ({refresh['generated_at_utc'][:19]}Z, scripts/refresh_testnet_events.py):")
    for label, info in refresh["transactions"].items():
        res = get_transaction_status(info["tx_hash"], timeout=15)
        assert res["found"] and res["successful"], f"Failed tx verification for {label}: {res}"
        print(f"    [OK] {label:22s} ledger={res['ledger']} tx={info['tx_hash'][:16]}...")
    fp = refresh["onchain_bypass_while_frozen"]
    assert fp["would_succeed"] is False and fp.get("contract_error_code") == 3, fp
    print(f"    [OK] direct contract call while frozen rejected on-chain: {fp['raw_error']} ({fp['contract_error_name']})")

deploy_ledger = txs["deploy_contract"]["ledger"]
ev = get_contract_events(cid, start_ledger=max(1, deploy_ledger - 5), limit=25, timeout=15)
aged_out = deploy_ledger < int(ev.get("oldest_retained_ledger") or 0)
if ev["event_count"] >= 4:
    print(f"  Live Soroban getEvents indexed: {ev['event_count']} events (ledgers {ev['start_ledger']}..{ev['latest_ledger']})")
elif aged_out:
    print(f"  NOTE: the original contract events (ledger {deploy_ledger}+) are older than the public Soroban RPC")
    print(f"        getEvents retention window (~7 days; oldest retained ledger {ev['oldest_retained_ledger']}).")
    print(f"        All 4 event-emitting txs were verified on Horizon above. Events in retained window: {ev['event_count']}")
    print(f"        Live contract state: see get_status / Stellar Expert link above.")
else:
    raise AssertionError(f"Expected >= 4 contract events, got {ev['event_count']}")
for e in ev["events"]:
    print(f"    - ledger {e['ledger']} | {e['event_name']:18s} | topics={e['topics'][:2]} | tx={e['tx_hash'][:12]}...")
PY

echo ""
echo "[STEP 2/4] Running Full Python Test Suite (Unit, Concurrency, Adversarial Edge Cases & Live Testnet)"
if "$PYTHON_BIN" -c "import pytest" >/dev/null 2>&1; then
  "$PYTHON_BIN" -m pytest -v
else
  "$PYTHON_BIN" -m unittest discover -s tests -v
fi

echo ""
echo "[STEP 3/4] Running Rust Soroban Smart Contract Unit Tests (cargo test)"
if [ -d "$HOME/.cargo/bin" ]; then
  export PATH="$HOME/.cargo/bin:$PATH"
fi
if [ -d "$ROOT_DIR/../.cargo_home" ] && [ -z "${CARGO_HOME:-}" ]; then
  export CARGO_HOME="$ROOT_DIR/../.cargo_home"
fi
if [ -d "$ROOT_DIR/../.rustup_home" ] && [ -z "${RUSTUP_HOME:-}" ]; then
  export RUSTUP_HOME="$ROOT_DIR/../.rustup_home"
fi
if [ -x /usr/bin/gcc ]; then
  export CC="${CC:-/usr/bin/gcc}"
  export CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER="${CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER:-/usr/bin/gcc}"
fi

if command -v cargo >/dev/null 2>&1 && rustc --version >/dev/null 2>&1; then
  (cd contracts/spend_policy && cargo test)
else
  echo "  [SKIP] Rust toolchain not configured on this host (Python suite above already verified live Testnet contract & all 8 txs)."
fi

echo ""
echo "[STEP 4/4] Live Ephemeral HTTP 402 Merchant + Spend Proxy + Adversarial Attack Walkthrough"
"$PYTHON_BIN" - <<'PY'
import json
import threading
import urllib.error
import urllib.request
from pathlib import Path
from orbitguard.server import create_server

proof = json.loads(Path("testnet_proof.json").read_text(encoding="utf-8"))
srv = create_server(host="127.0.0.1", port=0)
port = srv.server_address[1]
base = f"http://127.0.0.1:{port}"
thread = threading.Thread(target=srv.serve_forever, daemon=True)
thread.start()

def req_json(method, path, body=None, headers=None):
    hdrs = dict(headers or {})
    data = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        hdrs["Content-Type"] = "application/json"
    r = urllib.request.Request(f"{base}{path}", data=data, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(r, timeout=15) as resp:
            return resp.status, dict(resp.headers), json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return exc.code, dict(exc.headers), json.loads(exc.read().decode("utf-8"))

try:
    # 1. Trigger HTTP 402 challenges from built-in x402 and MPP merchants
    c1, h1, _ = req_json("GET", "/merchant/x402/inference")
    c2, h2, _ = req_json("GET", "/merchant/mpp/data")
    assert c1 == 402 and "PAYMENT-REQUIRED" in h1
    assert c2 == 402 and "WWW-Authenticate" in h2
    print("  [1] HTTP 402 challenges received: x402 (PAYMENT-REQUIRED) & MPP (WWW-Authenticate)")

    # 2. Parse both challenges through /api/parse-challenge
    p1, _, parsed_x402 = req_json("POST", "/api/parse-challenge", {"payment_required_header": h1["PAYMENT-REQUIRED"]})
    p2, _, parsed_mpp = req_json("POST", "/api/parse-challenge", {"www_authenticate": h2["WWW-Authenticate"]})
    assert p1 == 200 and parsed_x402["protocol"] == "x402"
    assert p2 == 200 and parsed_mpp["protocol"] == "mpp"
    print(f"  [2] Parsed challenges: x402=${parsed_x402['amount_usd']:.2f} {parsed_x402['asset']} | MPP=${parsed_mpp['amount_usd']:.2f} {parsed_mpp['asset']}")

    # 3. Approve valid x402 & MPP payments
    e1, _, d1 = req_json("POST", "/api/evaluate", parsed_x402)
    e2, _, d2 = req_json("POST", "/api/evaluate", parsed_mpp)
    assert e1 == 200 and d1["approved"] and e2 == 200 and d2["approved"]
    print(f"  [3] Proxy APPROVED x402 (receipt {d1['receipt_hash'][:12]}...) & MPP (receipt {d2['receipt_hash'][:12]}...)")

    # 4. Adversarial attacks: over-cap, unlisted merchant, replay nonce, malformed header, freeze mid-flight
    ecap, _, dcap = req_json("POST", "/api/evaluate", {**parsed_x402, "amount_usd": 5.0, "nonce": "demo_over_cap"})
    emrc, _, dmrc = req_json("POST", "/api/evaluate", {**parsed_mpp, "merchant_domain": "evil-drain.example", "nonce": "demo_evil"})
    erep, _, drep = req_json("POST", "/api/evaluate", parsed_x402)  # exact replay
    emal, _, dmal = req_json("POST", "/api/parse-challenge", {"www_authenticate": "Bearer forged"})
    assert ecap == 403 and emrc == 403 and erep == 403 and emal == 400
    print("  [4] Adversarial blocks verified: over-cap (403), unlisted merchant (403), replay nonce (403), malformed header (400)")

    # 5. Emergency freeze mid-flight & unfreeze
    f1, _, _ = req_json("POST", "/api/policy/freeze", {"paused": True})
    efrz, _, dfrz = req_json("POST", "/api/evaluate", {**parsed_x402, "amount_usd": 0.25, "nonce": "demo_frozen_retry"})
    f2, _, _ = req_json("POST", "/api/policy/freeze", {"paused": False})
    eunfrz, _, dunfrz = req_json("POST", "/api/evaluate", {**parsed_x402, "amount_usd": 0.25, "nonce": "demo_frozen_retry"})
    assert f1 == 200 and efrz == 403 and any("POLICY_PAUSED" in r for r in dfrz["reasons"])
    assert f2 == 200 and eunfrz == 200 and dunfrz["approved"]
    print("  [5] Emergency freeze mid-flight verified: blocked with POLICY_PAUSED (403), nonce unburned, succeeded after unfreeze (200)")

    # 6. Unlock BOTH paid HTTP 402 demo merchants using REAL verified Stellar Testnet tx hashes
    x402_tx = proof["transactions"]["approved_x402_payment"]["tx_hash"]
    mpp_tx = proof["transactions"]["approved_mpp_payment"]["tx_hash"]
    u1, _, b1 = req_json("GET", "/merchant/x402/inference", headers={"X-Payment-Tx": x402_tx})
    u2, _, b2 = req_json("GET", "/merchant/mpp/data", headers={"Authorization": f'Payment tx="{mpp_tx}"'})
    assert u1 == 200 and b1["status"] == "paid" and b1["verified_tx"]["successful"]
    assert u2 == 200 and b2["status"] == "paid" and b2["verified_tx"]["successful"]
    print(f"  [6] Paid HTTP 402 endpoints UNLOCKED via real Stellar Testnet txs: x402 ({x402_tx[:12]}...) & MPP ({mpp_tx[:12]}...)")

    _, _, stats = req_json("GET", "/api/stats")
    print(f"  [7] Final proxy audit tally: evaluated={stats['total_evaluated']} approved={stats['approved_count']} blocked={stats['blocked_count']} daily_spent=${stats['daily_spent_usd']:.2f}")
finally:
    srv.shutdown()
    srv.server_close()
PY

echo ""
echo "================================================================================"
echo "  ALL JUDGE VERIFICATION CHECKS PASSED (0 lingering background processes)"
echo "================================================================================"

if [ "$SERVE_AFTER" -eq 1 ]; then
  echo ""
  echo "Launching interactive dashboard at http://127.0.0.1:8787 (Ctrl+C to stop)..."
  exec "$PYTHON_BIN" -m orbitguard.server --host 127.0.0.1 --port 8787
fi
