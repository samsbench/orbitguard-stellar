# OrbitGuard — Policy-Bounded Stellar Agent Spend Vault & x402/MPP Telemetry Indexer

> Built for **Stellar Hacks: Full Orbit** ([DoraHacks #2507](https://dorahacks.io/hackathon/2507)) on **Stellar Protocol 30 ("Bell") Testnet**.

**OrbitGuard** solves two core gaps in Stellar's 2026 autonomous agent payments stack in a single, judge-runnable system:
1. **Agent Wallet with Real On-Chain Limits**: An autonomous AI agent should never hold an unbounded signing key. OrbitGuard separates **Owner treasury custody** from **Agent spend authority** using a **Soroban smart contract vault (`OrbitGuardPolicy`)** paired with a deterministic **x402 & MPP pre-flight policy proxy**. Even if an AI agent is prompt-injected or its signing key is compromised, **Soroban itself enforces** per-transaction caps, rolling 24-hour budgets, merchant allowlists, replay-nonce protection, and an instant owner emergency kill-switch (`set_paused`).
2. **Agent Payments Dashboard & Indexer**: Public block explorers do not separate `x402` and `MPP` agent payment flows. OrbitGuard emits structured Soroban `PaymentExecuted` and `FreezeUpdated` events tagged with protocol (`x402` / `mpp`), indexes them live via Soroban RPC `getEvents`, and serves a zero-build interactive telemetry dashboard alongside built-in paid HTTP `402` merchant demo endpoints.

---

## Live Stellar Testnet (Protocol 30 "Bell") Proof

All contract deployments, vault funding, payments, bypass checks, emergency freezes, and event indexing below were executed live on **Stellar Testnet (`Test SDF Network ; September 2015`, Protocol v30)** and recorded in [`testnet_proof.json`](testnet_proof.json) (public data only — zero private keys).

| Artifact | Value / Verifiable Explorer Link |
|---|---|
| **Soroban Policy Contract ID** | [`CCJYH6JZRR3EXL2PSRPSPG2DCUVMRRFSTFK43YYQ6L252J2AVP552HA5`](https://stellar.expert/explorer/testnet/contract/CCJYH6JZRR3EXL2PSRPSPG2DCUVMRRFSTFK43YYQ6L252J2AVP552HA5) ([Stellar Lab](https://lab.stellar.org/r/testnet/contract/CCJYH6JZRR3EXL2PSRPSPG2DCUVMRRFSTFK43YYQ6L252J2AVP552HA5)) |
| **WASM Hash (`wasm32v1-none`, 10,908 bytes)** | `2e111ce29b2e03af054f6d177064dd912e4aac49cd9799700da5ca34bfbd7da2` |
| **Vault Asset (Native XLM SAC)** | `CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC` |
| **Upload WASM (Ledger `6446286`)** | [`c622bd908539...60a92cbf`](https://stellar.expert/explorer/testnet/tx/c622bd908539f14ba1395b6c6dae6aac3c1c3d0670e482e8c3ecc15c60a92cbf) |
| **Deploy Contract (Ledger `6446287`)** | [`76cdc8b5b7ca...75265cd3`](https://stellar.expert/explorer/testnet/tx/76cdc8b5b7cac1e0a68e39d971eb93b4c3eb5066318b2070e8d0047d75265cd3) |
| **Init Policy (`2 XLM/tx`, `5 XLM/24h`, Ledger `6446288`)** | [`cc3db995c2d4...06d07fe2`](https://stellar.expert/explorer/testnet/tx/cc3db995c2d406589e2729b372a58246194e743536974d5cdbe9163806d07fe2) |
| **Deposit `20.0 XLM` into Vault (Ledger `6446289`)** | [`607cc73419a5...74b4378`](https://stellar.expert/explorer/testnet/tx/607cc73419a5985dce0ce20e0beae979d35ba68b1330977b3daf76a0e74b4378) |
| **Approved `x402` Payment (`1.0 XLM`, Ledger `6446290`)** | [`f3c460db94e5...bf21decc`](https://stellar.expert/explorer/testnet/tx/f3c460db94e5f8dca12db6f7a0b40d666ecfcae46b14f1d3c6712cfcbf21decc) ([Lab](https://lab.stellar.org/r/testnet/transaction/f3c460db94e5f8dca12db6f7a0b40d666ecfcae46b14f1d3c6712cfcbf21decc)) |
| **Approved `MPP` Payment (`1.5 XLM`, Ledger `6446291`)** | [`d520fb27e496...825e1852`](https://stellar.expert/explorer/testnet/tx/d520fb27e496085980fde7e448128b24a275d8dd9de60438990f7adb825e1852) ([Lab](https://lab.stellar.org/r/testnet/transaction/d520fb27e496085980fde7e448128b24a275d8dd9de60438990f7adb825e1852)) |
| **Owner Emergency Freeze (`set_paused(true)`, Ledger `6446292`)** | [`5a5db6486e79...bfdf5c22`](https://stellar.expert/explorer/testnet/tx/5a5db6486e7949368a7b0a0101baae59679e077faeefd329fb7ce57abfdf5c22) |
| **Owner Unfreeze (`set_paused(false)`, Ledger `6446293`)** | [`172eb42db59f...5b464fbe`](https://stellar.expert/explorer/testnet/tx/172eb42db59fd6ce858d2d69bf553eb121debec5f5667e4d5476ea885b464fbe) |

### Verified Dual-Layer Attack & Bypass Blocking (Proxy + Direct On-Chain Soroban)
| Attack / Bypass Vector | Off-Chain Proxy Decision | Direct On-Chain Soroban Contract Result |
|---|---|---|
| Per-Tx Cap Exceeded (`3.0 XLM > 2.0 XLM`) | `BLOCKED` (`PER_TX_CAP_EXCEEDED`) | `HostError: Error(Contract, #5)` (`PerTxLimitExceeded`) |
| Unlisted Merchant Drain Attempt | `BLOCKED` (`MERCHANT_NOT_ALLOWLISTED`, `DESTINATION_NOT_ALLOWLISTED`) | `HostError: Error(Contract, #7)` (`MerchantNotAllowed`) |
| Replay Nonce Reuse (`x402_demo_001`) | `BLOCKED` (`REPLAY_NONCE_DETECTED`) | `HostError: Error(Contract, #8)` (`ReplayNonce`) |
| Payment While Emergency Freeze Active | `BLOCKED` (`POLICY_PAUSED`) | `HostError: Error(Contract, #3)` (`PolicyPaused`) |

---

## Architecture

```text
+-----------------------+       HTTP 402 (x402 / MPP Challenge)       +-------------------------+
|   Autonomous AI Agent | <-----------------------------------------> | Paid x402 / MPP API     |
| (CLI / MCP / Script)  |                                             | (/merchant/x402 & /mpp) |
+-----------+-----------+                                             +------------+------------+
            | 1. Parse challenge & pre-flight evaluate                             ^
            v                                                                      | 4. Verify Testnet
+-------------------------------------------------------------------+              |    tx on Horizon
|              OrbitGuard Spend Proxy & Telemetry Server            |              |
|  - orbitguard/policy.py     : Thread-safe rolling 24h cap,        |              |
|                               merchant/dest/asset allowlists,     |              |
|                               x402 (JSON/base64) + MPP parser,    |              |
|                               NaN/Inf/replay/freeze guards        |              |
|  - orbitguard/stellar_rpc.py: Live Protocol 30 Soroban RPC +      |<---+         |
|                               Horizon client & getEvents indexer  |    |         |
|  - orbitguard/server.py     : Web Dashboard + Proxy API +         |    |         |
|                               HTTP 402 Demo Merchant Endpoints    |    |         |
+-----------+-------------------------------------------------------+    |         |
            | 2. Agent-signed Soroban invocation                         | 3. Live |
            v                                                            | Events  |
+-------------------------------------------------------------------+    |         |
|       Soroban Smart Contract Vault (contracts/spend_policy/)      |----+---------+
|  - Rust / soroban-sdk 30.1.0 / wasm32v1-none (Spec Shaking v2)    |
|  - Holds vault XLM/USDC SAC balance (Owner custody != Agent key)  |
|  - On-chain: max_per_tx, 24h daily_limit, merchant allowlist,     |
|              replay nonces, owner emergency set_paused()          |
|  - Publishes typed PaymentExecuted & FreezeUpdated events         |
+-------------------------------------------------------------------+
```

---

## Quick Start (2 Commands — Zero Required Dependencies to Verify!)

### 1. Run the Automated Test Suite (Unit + HTTP 402 + Live Stellar Testnet Verification)
Works out of the box with standard Python 3.11+ (no `pip install` needed), or with `pytest` + `stellar-sdk`:

```bash
# Zero-dependency verification (uses stdlib only):
python3 -m unittest discover -s tests -v

# Or with pytest + full stellar-sdk XDR decoding:
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
.venv/bin/pytest -v
```

### 2. Launch the Live Spend Proxy, HTTP 402 Merchant Demo & Telemetry Dashboard
```bash
python3 -m orbitguard.server --host 127.0.0.1 --port 8787
```
Open `http://127.0.0.1:8787` to view:
- Live Stellar Protocol 30 ("Bell") Testnet health & latest ledger
- Live indexed Soroban contract events (`payment_executed`, `freeze_updated`) pulled from `CCJYH6JZRR3EXL2PSRPSPG2DCUVMRRFSTFK43YYQ6L252J2AVP552HA5`
- Interactive simulation controls (Approve x402, Approve MPP, Block Unlisted Merchant, Block Over-Cap, Block Replay, Emergency Freeze)

#### Key HTTP API Endpoints
- `GET  /` — Interactive Telemetry & Soroban Event Indexer Dashboard
- `GET  /api/health` — Service health & active contract ID
- `GET  /api/stats` — Rolling 24h spend metrics, protocol breakdown, SHA-256 audit receipts
- `GET  /api/ledger` — Live Stellar Testnet Protocol 30 Soroban RPC + Horizon snapshot
- `GET  /api/contract` — Live Soroban `getEvents` feed for the deployed policy vault
- `GET  /api/proof` — Full public Testnet deployment manifest (`testnet_proof.json`)
- `POST /api/evaluate` — Evaluate an `x402` or `mpp` payment request (`200 APPROVED` / `403 BLOCKED`)
- `POST /api/parse-challenge` — Parse raw `WWW-Authenticate` (MPP) or `PAYMENT-REQUIRED` (x402) headers
- `POST /api/policy/freeze` — Toggle emergency kill-switch (`{"paused": true|false}`)
- `GET  /merchant/x402/inference` — Returns HTTP `402` with base64 `PAYMENT-REQUIRED`; unlocks `200 OK` when sent with `X-Payment-Tx: <confirmed_testnet_tx_hash>`
- `GET  /merchant/mpp/data` — Returns HTTP `402` with `WWW-Authenticate: Payment ...`; unlocks `200 OK` when sent with `Authorization: Payment tx="<confirmed_testnet_tx_hash>"`

---

## Rebuilding & Re-Deploying the Soroban Contract Yourself (Optional)

Requires Rust (`wasm32v1-none` target), `stellar-cli` v30+, and `pip install -r requirements.txt`:

```bash
# 1. Run Rust Soroban unit tests & compile Protocol 30 WASM
./scripts/build_contract.sh

# 2. Generate fresh ephemeral Testnet accounts (stored only in gitignored .env.testnet.local),
#    fund via Friendbot, deploy contract, execute real x402/MPP payments & verify on-chain blocks
.venv/bin/python scripts/deploy_and_run_testnet.py
```

---

## Repository Layout
```text
├── contracts/spend_policy/        # Rust Soroban smart contract (soroban-sdk 30.1.0, Protocol 30)
│   ├── Cargo.toml
│   └── src/lib.rs                 # OrbitGuardPolicy vault + unit tests (cargo test)
├── orbitguard/
│   ├── policy.py                  # Deterministic x402/MPP parser & thread-safe spend policy engine
│   ├── stellar_rpc.py             # Live Stellar Testnet Protocol 30 RPC, Horizon & getEvents indexer
│   ├── settlement.py              # Stellar Testnet deploy/invoke/probe client (stellar-sdk v17+)
│   └── server.py                  # Web Dashboard + Spend Proxy API + HTTP 402 demo merchants
├── scripts/
│   ├── build_contract.sh          # cargo test + stellar contract build (wasm32v1-none)
│   ├── deploy_and_run_testnet.py  # End-to-end live Testnet deployment & proof generator
│   └── run_e2e_demo.sh            # One-command test + dashboard launcher
├── tests/test_orbitguard.py       # 10 unit, concurrency, HTTP 402 & live Testnet tests
├── testnet_proof.json             # Public-only verified Testnet Contract ID, tx hashes & events
├── AGENTS.md                      # Quick verification guide for AI & human judges
├── .env.example                   # Template (real ephemeral keys live only in gitignored .env.testnet.local)
└── pyproject.toml / requirements.txt
```

## Security Hygiene
- **Zero private keys or seeds** are committed anywhere in this repository (enforced by `.gitignore` and verified by automated StrKey regex check in `tests/test_orbitguard.py`).
- All on-chain demos run strictly on **Stellar Testnet** using disposable Friendbot-funded accounts.
