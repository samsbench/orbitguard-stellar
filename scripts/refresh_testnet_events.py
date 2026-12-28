#!/usr/bin/env python3
"""
Re-exercise the ALREADY-DEPLOYED OrbitGuardPolicy contract on Stellar Testnet and record a fresh,
public-only proof (`testnet_live_refresh.json`).

Sequence (all real Testnet transactions against the same contract ID as testnet_proof.json):
  1. agent-signed x402 payment      -> emits PaymentExecuted(x402)
  2. agent-signed MPP payment       -> emits PaymentExecuted(mpp)
  3. owner set_paused(true)         -> emits FreezeUpdated(true)
  4. direct on-chain bypass probe while frozen -> Error(Contract, #3) PolicyPaused (simulation, no fee)
  5. owner set_paused(false)        -> emits FreezeUpdated(false)
  6. read-only get_status + live getEvents indexing of the fresh events

Why: the public Soroban RPC only retains ~7 days of events, so this keeps the dashboard's live
event feed populated during judging. Secrets are read from the gitignored env file and are never
printed or written anywhere.

Usage:
  .venv/bin/python scripts/refresh_testnet_events.py [--env .env.testnet.local]
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from stellar_sdk import Keypair  # noqa: E402

from orbitguard.settlement import (  # noqa: E402
    StellarSorobanGuard,
    load_local_testnet_context,
    xlm_to_stroops,
)
from orbitguard.stellar_rpc import get_contract_events  # noqa: E402

OUT_PATH = ROOT / "testnet_live_refresh.json"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--env", default=str(ROOT / ".env.testnet.local"), help="gitignored Testnet env file")
    ap.add_argument("--amount", type=float, default=0.5, help="XLM per demo payment (default 0.5)")
    args = ap.parse_args()

    cfg = load_local_testnet_context(args.env)
    needed = ["ORBITGUARD_CONTRACT_ID", "ORBITGUARD_OWNER_SECRET", "ORBITGUARD_AGENT_SECRET",
              "ORBITGUARD_MERCHANT_PUBLIC"]
    missing = [k for k in needed if not cfg.get(k)]
    if missing:
        print(f"Missing Testnet settings: {missing}. Run scripts/deploy_and_run_testnet.py first.")
        return 2

    proof = json.loads((ROOT / "testnet_proof.json").read_text(encoding="utf-8"))
    contract_id = cfg["ORBITGUARD_CONTRACT_ID"]
    if contract_id != proof["contract_id"]:
        print("Env contract ID differs from testnet_proof.json; refusing to mix deployments.")
        return 2

    owner_kp = Keypair.from_secret(cfg["ORBITGUARD_OWNER_SECRET"])
    agent_kp = Keypair.from_secret(cfg["ORBITGUARD_AGENT_SECRET"])
    merchant = cfg["ORBITGUARD_MERCHANT_PUBLIC"]
    guard = StellarSorobanGuard()
    stamp = datetime.now(timezone.utc).strftime("%m%d%H%M%S")
    amount = xlm_to_stroops(args.amount)

    txs: dict[str, dict] = {}
    print(f"Contract {contract_id} (Stellar Testnet)")

    txs["x402_payment"] = guard.execute_payment(agent_kp, contract_id, merchant, amount, f"rx{stamp}", "x402")
    print(f"  [OK] x402 payment {args.amount} XLM  ledger={txs['x402_payment']['ledger']} tx={txs['x402_payment']['tx_hash']}")

    txs["mpp_payment"] = guard.execute_payment(agent_kp, contract_id, merchant, amount, f"rm{stamp}", "mpp")
    print(f"  [OK] MPP payment {args.amount} XLM   ledger={txs['mpp_payment']['ledger']} tx={txs['mpp_payment']['tx_hash']}")

    txs["owner_freeze"] = guard.set_paused(owner_kp, contract_id, True)
    print(f"  [OK] owner set_paused(true)   ledger={txs['owner_freeze']['ledger']} tx={txs['owner_freeze']['tx_hash']}")

    frozen_probe = guard.probe_payment_simulation(agent_kp.public_key, contract_id, merchant, amount,
                                                  f"rf{stamp}", "x402")
    print(f"  [OK] direct bypass while frozen -> would_succeed={frozen_probe['would_succeed']} "
          f"{frozen_probe.get('contract_error_name', '')} {frozen_probe.get('raw_error', '')}")

    txs["owner_unfreeze"] = guard.set_paused(owner_kp, contract_id, False)
    print(f"  [OK] owner set_paused(false)  ledger={txs['owner_unfreeze']['ledger']} tx={txs['owner_unfreeze']['tx_hash']}")

    status = guard.get_status(contract_id, agent_kp.public_key)

    first_ledger = txs["x402_payment"]["ledger"]
    events = {"event_count": 0, "events": []}
    for _ in range(6):
        events = get_contract_events(contract_id, start_ledger=max(1, first_ledger - 2), limit=25, timeout=15)
        if events.get("event_count", 0) >= 4:
            break
        time.sleep(3)
    print(f"  [OK] live getEvents indexed {events.get('event_count', 0)} fresh events")

    out = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "network": "Stellar Testnet",
        "contract_id": contract_id,
        "note": "Fresh activity on the same deployed contract as testnet_proof.json. Public data only.",
        "transactions": txs,
        "onchain_bypass_while_frozen": frozen_probe,
        "onchain_status_after": status.get("status"),
        "indexed_contract_events": events.get("events", []),
    }
    OUT_PATH.write_text(json.dumps(out, indent=2, default=str) + "\n", encoding="utf-8")
    print(f"Wrote {OUT_PATH.name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
