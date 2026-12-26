#!/usr/bin/env python3
"""
deploy_and_run_testnet.py - Full Live Stellar Testnet (Protocol 30 "Bell") Proof Script.

Performs end-to-end verifiable on-chain execution:
  1. Generates fresh ephemeral Stellar Testnet keypairs (owner, agent, merchant, unlisted_merchant)
     and writes secrets ONLY to gitignored `.env.testnet.local` (chmod 600).
  2. Funds accounts via Stellar Friendbot.
  3. Uploads compiled Rust Soroban WASM (`orbitguard_spend_policy.wasm`) and deploys the contract.
  4. Initializes on-chain policy (max_per_tx=2.0 XLM, daily_limit=5.0 XLM, merchant allowlisted)
     and deposits 20.0 XLM into the Soroban vault (Native XLM SAC).
  5. Executes REAL on-chain approved x402 (1.0 XLM) and MPP (1.5 XLM) payments via agent signer.
  6. Proves on-chain bypass rejection directly via Soroban RPC simulation for:
       - Per-tx limit exceeded (3.0 XLM > 2.0 XLM -> PolicyError#5 PerTxLimitExceeded)
       - Unlisted merchant -> PolicyError#7 MerchantNotAllowed
       - Replay nonce -> PolicyError#8 ReplayNonce
  7. Executes REAL on-chain owner emergency freeze (`set_paused(true)`), proves agent is blocked
     on-chain (`PolicyError#3 PolicyPaused`), then unfreezes (`set_paused(false)`).
  8. Indexes live on-chain Soroban contract events via `getEvents` and writes a public-only
     (ZERO secrets!) verification manifest to `testnet_proof.json`.
"""

from __future__ import annotations

import json
import os
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from stellar_sdk import Keypair

from orbitguard.policy import (
    PaymentRequest,
    PolicyEngine,
    SpendPolicy,
    parse_mpp_challenge,
    parse_x402_quote,
)
from orbitguard.settlement import (
    StellarSorobanGuard,
    fund_via_friendbot,
    get_native_xlm_sac_address,
    stroops_to_xlm,
    xlm_to_stroops,
)
from orbitguard.stellar_rpc import (
    get_contract_events,
    get_network_snapshot,
    get_transaction_status,
)

WASM_PATH = ROOT / "contracts/spend_policy/target/wasm32v1-none/release/orbitguard_spend_policy.wasm"
ENV_LOCAL_PATH = ROOT / ".env.testnet.local"
PROOF_PATH = ROOT / "testnet_proof.json"


def main() -> int:
    if not WASM_PATH.exists():
        raise SystemExit(
            f"Compiled WASM not found at {WASM_PATH}. Run ./scripts/build_contract.sh first."
        )

    print("=== [1/8] Checking live Stellar Testnet Protocol 30 ('Bell') ===")
    snapshot = get_network_snapshot()
    proto_ver = snapshot.get("horizon", {}).get("current_protocol_version")
    latest_ledger = snapshot.get("soroban_rpc", {}).get("latestLedger")
    print(f"Network: Stellar Testnet | Protocol v{proto_ver} | Latest Ledger: {latest_ledger}")

    print("\n=== [2/8] Generating fresh ephemeral Testnet keypairs & funding via Friendbot ===")
    owner_kp = Keypair.random()
    agent_kp = Keypair.random()
    merchant_kp = Keypair.random()
    unlisted_kp = Keypair.random()
    token_sac = get_native_xlm_sac_address()

    for label, kp in (
        ("owner", owner_kp),
        ("agent", agent_kp),
        ("merchant", merchant_kp),
        ("unlisted_merchant", unlisted_kp),
    ):
        res = fund_via_friendbot(kp.public_key)
        print(f"  Funded {label:18s} {kp.public_key} (ledger {res.get('ledger')})")

    guard = StellarSorobanGuard()

    print("\n=== [3/8] Uploading Soroban WASM & Deploying OrbitGuardPolicy Contract ===")
    upload = guard.upload_wasm(owner_kp, WASM_PATH)
    print(f"  WASM uploaded: {upload['wasm_hash']} ({upload['wasm_bytes']} bytes) tx={upload['tx_hash']}")

    deploy = guard.deploy_contract(owner_kp, upload["wasm_hash"])
    contract_id = deploy["contract_id"]
    print(f"  Contract deployed: {contract_id}")
    print(f"  Stellar Expert: {deploy['stellar_expert_contract_url']}")

    # Persist secrets ONLY to gitignored .env.testnet.local with 0600 perms
    env_content = "\n".join(
        [
            "# EPHEMERAL STELLAR TESTNET CREDENTIALS ONLY - NEVER COMMIT THIS FILE",
            f"ORBITGUARD_CONTRACT_ID={contract_id}",
            f"ORBITGUARD_TOKEN_SAC={token_sac}",
            f"ORBITGUARD_OWNER_PUBLIC={owner_kp.public_key}",
            f"ORBITGUARD_OWNER_SECRET={owner_kp.secret}",
            f"ORBITGUARD_AGENT_PUBLIC={agent_kp.public_key}",
            f"ORBITGUARD_AGENT_SECRET={agent_kp.secret}",
            f"ORBITGUARD_MERCHANT_PUBLIC={merchant_kp.public_key}",
            f"ORBITGUARD_UNLISTED_MERCHANT_PUBLIC={unlisted_kp.public_key}",
            "",
        ]
    )
    ENV_LOCAL_PATH.write_text(env_content, encoding="utf-8")
    os.chmod(ENV_LOCAL_PATH, 0o600)
    print(f"  Saved ephemeral Testnet secrets (0600, gitignored) -> {ENV_LOCAL_PATH.name}")

    print("\n=== [4/8] Initializing On-Chain Spend Policy & Depositing 20 XLM into Vault ===")
    max_per_tx_xlm = 2.0
    daily_limit_xlm = 5.0
    init_res = guard.init_policy(
        owner_kp=owner_kp,
        contract_id=contract_id,
        agent_public_key=agent_kp.public_key,
        token_contract_id=token_sac,
        max_per_tx_stroops=xlm_to_stroops(max_per_tx_xlm),
        daily_limit_stroops=xlm_to_stroops(daily_limit_xlm),
        allowed_merchants=[merchant_kp.public_key],
    )
    print(f"  init() tx={init_res['tx_hash']} (ledger {init_res['ledger']})")

    deposit_res = guard.deposit(owner_kp, contract_id, xlm_to_stroops(20.0))
    print(
        f"  deposit(20 XLM) tx={deposit_res['tx_hash']} "
        f"vault_balance={deposit_res['vault_balance_xlm']} XLM"
    )

    # Matching off-chain PolicyEngine pre-flight guard
    engine = PolicyEngine(
        SpendPolicy(
            policy_id=f"soroban-{contract_id[:8]}",
            max_per_tx_usd=max_per_tx_xlm,
            daily_budget_usd=daily_limit_xlm,
            allowed_assets=("XLM", "USDC", "EURC", "USDT0"),
            allowed_merchants=("x402.stellar.org", "mpp.stellar-demo.local"),
            allowed_destinations=(merchant_kp.public_key,),
        )
    )

    print("\n=== [5/8] Executing REAL Policy-Approved x402 & MPP Payments on Stellar Testnet ===")
    # 5a. x402 payment (1.0 XLM)
    x402_req = parse_x402_quote(
        {
            "payTo": merchant_kp.public_key,
            "asset": "XLM",
            "maxAmountRequired": 1.0,
            "nonce": "x402_demo_001",
            "scheme": "exact",
        },
        merchant_domain="x402.stellar.org",
        endpoint="/merchant/x402/inference",
    )
    x402_decision = engine.evaluate(x402_req)
    assert x402_decision.approved, f"Expected x402 approval: {x402_decision.reasons}"
    x402_tx = guard.execute_payment(
        agent_kp=agent_kp,
        contract_id=contract_id,
        merchant_public_key=merchant_kp.public_key,
        amount_stroops=xlm_to_stroops(1.0),
        nonce="x402_demo_001",
        protocol="x402",
    )
    print(f"  [x402 APPROVED & SETTLED] 1.0 XLM tx={x402_tx['tx_hash']} rem={x402_tx['daily_remaining_xlm']} XLM")

    # 5b. MPP payment (1.5 XLM)
    mpp_header = (
        f'Payment realm="mpp.stellar-demo.local", intent="charge", asset="XLM", '
        f'amount="1.50", destination="{merchant_kp.public_key}", nonce="mpp_demo_002"'
    )
    mpp_req = parse_mpp_challenge(mpp_header, merchant_domain="mpp.stellar-demo.local", endpoint="/merchant/mpp/data")
    mpp_decision = engine.evaluate(mpp_req)
    assert mpp_decision.approved, f"Expected MPP approval: {mpp_decision.reasons}"
    mpp_tx = guard.execute_payment(
        agent_kp=agent_kp,
        contract_id=contract_id,
        merchant_public_key=merchant_kp.public_key,
        amount_stroops=xlm_to_stroops(1.5),
        nonce="mpp_demo_002",
        protocol="mpp",
    )
    print(f"  [MPP  APPROVED & SETTLED] 1.5 XLM tx={mpp_tx['tx_hash']} rem={mpp_tx['daily_remaining_xlm']} XLM")

    print("\n=== [6/8] Proving Dual-Layer (Proxy + On-Chain Soroban) Attack/Bypass Blocking ===")
    # 6a. Over per-tx cap (3.0 XLM > 2.0 XLM)
    over_proxy = engine.evaluate(
        PaymentRequest("x402", "x402.stellar.org", merchant_kp.public_key, "XLM", 3.0, "over_cap_003")
    )
    over_onchain = guard.probe_payment_simulation(
        agent_kp.public_key, contract_id, merchant_kp.public_key, xlm_to_stroops(3.0), "over_cap_003", "x402"
    )
    print(f"  [OVER PER-TX CAP]   proxy={over_proxy.decision} | on-chain={over_onchain['contract_error_name']}")
    assert not over_proxy.approved and not over_onchain["would_succeed"]
    assert over_onchain["contract_error_name"] == "PerTxLimitExceeded"

    # 6b. Unlisted merchant
    unlisted_proxy = engine.evaluate(
        PaymentRequest("mpp", "evil-drain.example", unlisted_kp.public_key, "XLM", 0.5, "evil_merch_004")
    )
    unlisted_onchain = guard.probe_payment_simulation(
        agent_kp.public_key, contract_id, unlisted_kp.public_key, xlm_to_stroops(0.5), "evil_merch_004", "mpp"
    )
    print(f"  [UNLISTED MERCHANT] proxy={unlisted_proxy.decision} | on-chain={unlisted_onchain['contract_error_name']}")
    assert not unlisted_proxy.approved and not unlisted_onchain["would_succeed"]
    assert unlisted_onchain["contract_error_name"] == "MerchantNotAllowed"

    # 6c. Replay nonce (reusing x402_demo_001)
    replay_proxy = engine.evaluate(x402_req)
    replay_onchain = guard.probe_payment_simulation(
        agent_kp.public_key, contract_id, merchant_kp.public_key, xlm_to_stroops(1.0), "x402_demo_001", "x402"
    )
    print(f"  [REPLAY NONCE]      proxy={replay_proxy.decision} | on-chain={replay_onchain['contract_error_name']}")
    assert not replay_proxy.approved and not replay_onchain["would_succeed"]
    assert replay_onchain["contract_error_name"] == "ReplayNonce"

    print("\n=== [7/8] Executing Owner Emergency Freeze & Unfreeze On-Chain ===")
    freeze_tx = guard.set_paused(owner_kp, contract_id, True)
    print(f"  set_paused(true)  tx={freeze_tx['tx_hash']} (ledger {freeze_tx['ledger']})")
    frozen_probe = guard.probe_payment_simulation(
        agent_kp.public_key, contract_id, merchant_kp.public_key, xlm_to_stroops(0.5), "while_frozen_005", "x402"
    )
    print(f"  [WHILE FROZEN]      on-chain={frozen_probe['contract_error_name']}")
    assert not frozen_probe["would_succeed"] and frozen_probe["contract_error_name"] == "PolicyPaused"

    unfreeze_tx = guard.set_paused(owner_kp, contract_id, False)
    print(f"  set_paused(false) tx={unfreeze_tx['tx_hash']} (ledger {unfreeze_tx['ledger']})")

    print("\n=== [8/8] Indexing Live On-Chain Soroban Events & Reading Vault Status ===")
    time.sleep(2)
    status = guard.get_status(contract_id, owner_kp.public_key)
    events = get_contract_events(contract_id, start_ledger=max(1, (deploy["ledger"] or 1) - 5), limit=25)
    print(f"  Indexed {events['event_count']} live Soroban contract events on Testnet!")
    for ev in events["events"]:
        print(f"    - ledger {ev['ledger']} | {ev['event_name']} | tx={ev['tx_hash']}")

    # Confirm tx visibility on Horizon
    horizon_x402 = get_transaction_status(x402_tx["tx_hash"])
    horizon_mpp = get_transaction_status(mpp_tx["tx_hash"])

    proof = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "network": "Stellar Testnet",
        "network_passphrase": "Test SDF Network ; September 2015",
        "protocol_version": proto_ver,
        "contract_id": contract_id,
        "wasm_hash": upload["wasm_hash"],
        "token_sac_xlm": token_sac,
        "accounts_public_only": {
            "owner": owner_kp.public_key,
            "agent": agent_kp.public_key,
            "allowlisted_merchant": merchant_kp.public_key,
            "unlisted_merchant": unlisted_kp.public_key,
        },
        "explorer_links": {
            "contract_stellar_expert": deploy["stellar_expert_contract_url"],
            "contract_stellar_lab": deploy["stellar_lab_contract_url"],
        },
        "policy_config": {
            "max_per_tx_xlm": max_per_tx_xlm,
            "daily_limit_xlm": daily_limit_xlm,
            "window_seconds": 86400,
            "initial_vault_deposit_xlm": 20.0,
        },
        "transactions": {
            "upload_wasm": upload,
            "deploy_contract": deploy,
            "init_policy": init_res,
            "deposit_vault": deposit_res,
            "approved_x402_payment": {
                **x402_tx,
                "proxy_receipt_hash": x402_decision.receipt_hash,
                "horizon_verified": horizon_x402.get("successful"),
            },
            "approved_mpp_payment": {
                **mpp_tx,
                "proxy_receipt_hash": mpp_decision.receipt_hash,
                "horizon_verified": horizon_mpp.get("successful"),
            },
            "emergency_freeze": freeze_tx,
            "emergency_unfreeze": unfreeze_tx,
        },
        "onchain_bypass_blocks_verified": {
            "per_tx_cap_exceeded": {
                "proxy_reasons": list(over_proxy.reasons),
                "onchain_simulation": over_onchain,
            },
            "unlisted_merchant": {
                "proxy_reasons": list(unlisted_proxy.reasons),
                "onchain_simulation": unlisted_onchain,
            },
            "replay_nonce": {
                "proxy_reasons": list(replay_proxy.reasons),
                "onchain_simulation": replay_onchain,
            },
            "emergency_freeze_active": {
                "onchain_simulation": frozen_probe,
            },
        },
        "onchain_status_snapshot": status["status"],
        "indexed_contract_events": events["events"],
    }

    PROOF_PATH.write_text(json.dumps(proof, indent=2), encoding="utf-8")
    print(f"\nSUCCESS! Public-only verification manifest written to {PROOF_PATH}")
    print(f"Vault balance: {stroops_to_xlm(status['status']['vault_balance'])} XLM")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
