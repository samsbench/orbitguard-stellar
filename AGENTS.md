# AGENTS.md — Judge & Autonomous Agent Verification Guide

This file provides exact, deterministic commands for human judges or automated coding agents to clone, verify, and inspect **OrbitGuard** in under 2 minutes.

## 1. One-Command Verification (No API Keys, No Secrets Required)

```bash
# Single command: verifies live Protocol 30 Testnet (all 8 txs + getEvents), runs all Python & Rust tests,
# and walks through live HTTP 402 challenge -> parse -> approve/block/freeze -> real Testnet tx unlock:
./demo_judge.sh

# Or run tests & start the interactive dashboard separately:
python3 -m unittest discover -s tests -v
python3 -m orbitguard.server --host 127.0.0.1 --port 8787
```

Optional full-SDK test run (uses `pytest` + `stellar-sdk` full XDR event decoding):
```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
.venv/bin/pytest -v
```

## 2. Live Stellar Testnet (Protocol 30 "Bell") Verification

- **Deployed Contract ID**: `CCJYH6JZRR3EXL2PSRPSPG2DCUVMRRFSTFK43YYQ6L252J2AVP552HA5`
- **Explorer**: `https://stellar.expert/explorer/testnet/contract/CCJYH6JZRR3EXL2PSRPSPG2DCUVMRRFSTFK43YYQ6L252J2AVP552HA5`
- **Public Proof Manifest**: `testnet_proof.json` (contains all 8 Testnet tx hashes, 4 on-chain Soroban bypass rejections, and 4 live indexed `getEvents` records; zero secrets).
- **Quick Live Merchant Unlock Check** (while server is running on port `8787`):
  ```bash
  # Trigger HTTP 402 challenge:
  curl -i http://127.0.0.1:8787/merchant/x402/inference

  # Unlock with real verified Stellar Testnet x402 payment tx hash:
  curl -s -H "X-Payment-Tx: f3c460db94e5f8dca12db6f7a0b40d666ecfcae46b14f1d3c6712cfcbf21decc" \
    http://127.0.0.1:8787/merchant/x402/inference
  ```

## 3. Soroban Smart Contract Build & Rust Unit Tests (Optional)

Requires Rust with `wasm32v1-none` target and `stellar-cli` v30+:
```bash
./scripts/build_contract.sh
```
Contract source: `contracts/spend_policy/src/lib.rs` (`soroban-sdk = "30.1.0"`).

## 4. Safety & Secret Rules

- Never commit `.env.testnet.local` or any `S...` Stellar secret seed.
- `tests/test_orbitguard.py::TestLiveStellarTestnetVerification::test_verified_testnet_deployment_and_onchain_events` asserts via regex that no Stellar secret key exists in `testnet_proof.json`.
- All live chain operations target **Stellar Testnet** (`Test SDF Network ; September 2015`) exclusively.
