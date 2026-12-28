# OrbitGuard — Policy-Bounded Stellar Agent Spend Vault & x402/MPP Telemetry Indexer

> Built for **Stellar Hacks: Full Orbit** ([DoraHacks #2507](https://dorahacks.io/hackathon/2507)) on **Stellar Protocol 30 ("Bell") Testnet**.

**OrbitGuard** solves two core gaps in Stellar's 2026 autonomous agent payments stack in a single, judge-runnable system:
1. **Agent Wallet with Real On-Chain Limits**: An autonomous AI agent should never hold an unbounded signing key. OrbitGuard separates **Owner treasury custody** from **Agent spend authority** using a **Soroban smart contract vault (`OrbitGuardPolicy`)** paired with a deterministic **x402 & MPP pre-flight policy proxy**. Even if an AI agent is prompt-injected or its signing key is compromised, **Soroban itself enforces** per-transaction caps, rolling 24-hour budgets, merchant allowlists, replay-nonce protection, and an instant owner emergency kill-switch (`set_paused`).
2. **Agent Payments Dashboard & Indexer**: Public block explorers do not separate `x402` and `MPP` agent payment flows. OrbitGuard emits structured Soroban `PaymentExecuted` and `FreezeUpdated` events tagged with protocol (`x402` / `mpp`), indexes them live via Soroban RPC `getEvents`, and serves a zero-build interactive telemetry dashboard alongside built-in paid HTTP `402` merchant demo endpoints.

---

## Watch: 2-Minute Demo

**Video:** [https://youtu.be/v9Xdgkvum0Q](https://youtu.be/v9Xdgkvum0Q) (1:39) — the live dashboard, an x402 + MPP payment, attacks blocked, an emergency freeze, and the real Testnet transactions on Stellar Expert.

---

## Judge Path (60 seconds, one command)

```bash
git clone https://github.com/samsbench/orbitguard-stellar.git && cd orbitguard-stellar
./demo_judge.sh            # add --serve to open the live dashboard on http://127.0.0.1:8787 afterwards
```

It needs nothing but Python 3.11+ (it uses pytest, stellar-sdk and cargo if they happen to be installed). Here is what you will see, in order:

| Step | What it proves | What prints |
|---|---|---|
| 1. Live Testnet check | The contract is really deployed and used on Stellar Testnet (Protocol 30) | `[OK]` for each of the 12 contract transactions, checked live on Horizon, plus `direct contract call while frozen rejected on-chain: Error(Contract, #3)` and the live `getEvents` feed |
| 2. Python tests | Policy engine, x402/MPP parsing, concurrency, replay and freeze edge cases | `17 passed` |
| 3. Rust tests | Soroban contract: owner/agent auth split, caps, 24h window, freeze, events | `test result: ok. 10 passed` |
| 4. HTTP 402 walkthrough | A real paid-API flow: 402 challenge → parse → approve → attacks blocked → freeze → unlock using real Testnet tx hashes | `[1]` to `[7]`, then `ALL JUDGE VERIFICATION CHECKS PASSED` |

Prefer clicking? Open the [contract on Stellar Expert](https://stellar.expert/explorer/testnet/contract/CCJYH6JZRR3EXL2PSRPSPG2DCUVMRRFSTFK43YYQ6L252J2AVP552HA5): its history shows the agent payments and owner freezes listed below.

---

## Why This Matters

AI agents are starting to pay for things themselves: API calls over **x402**, data and compute over **MPP**, in USDC or XLM on Stellar. Today that usually means handing the agent a hot key and a funded wallet. One prompt injection, one bad tool, or one leaked key, and the whole wallet is gone. Nobody would hand a new employee the company bank login; agents get the equivalent every day.

OrbitGuard gives the agent a **company card instead of the bank account**:

- **The owner keeps the money.** Funds sit in a Soroban vault. The agent key can only call `execute_payment`; it cannot withdraw, change limits, add merchants or unfreeze.
- **The chain enforces the limits, not the agent's code.** Per-transaction cap, 24h budget, merchant allowlist and replay nonces are checked inside the contract. Even if the agent skips our proxy and calls the contract directly, the payment fails (`Error(Contract, #5/#7/#8)`, shown live in step 1).
- **One button stops everything.** `set_paused(true)` from the owner freezes all agent spending in the next ledger (~5 s) without moving funds or rotating keys.
- **Every payment is visible and labelled.** Contract events carry the protocol (`x402` / `mpp`) and merchant, so a finance team or a dashboard can see what agents spent, where and through which protocol. Generic explorers cannot split these flows.

Who needs this: anyone letting agents spend with the Stellar CLI, x402 facilitators or `@stellar/mpp` — agent platforms, API marketplaces, and wallets that want to offer "agent sub-accounts" with hard limits.

## Innovation

1. **Two layers that agree.** The off-chain proxy rejects a bad payment before it is signed (fast, with a SHA-256 audit receipt); the on-chain contract rejects the same payment if the proxy is bypassed. Each proxy reason maps to a contract error (`PER_TX_CAP_EXCEEDED` ↔ `PerTxLimitExceeded #5`, `MERCHANT_NOT_ALLOWLISTED` ↔ `#7`, `REPLAY_NONCE_DETECTED` ↔ `#8`, `POLICY_PAUSED` ↔ `#3`), and `testnet_proof.json` records both results side by side for each attack.
2. **One guard for both agent payment protocols.** The same policy reads x402 `PAYMENT-REQUIRED` headers and MPP `WWW-Authenticate: Payment` challenges, so a team does not need two sets of rules.
3. **Protocol-tagged Soroban events.** `PaymentExecuted(protocol, merchant)` and `FreezeUpdated(owner)` make agent spending indexable through plain `getEvents`; the bundled indexer follows the RPC cursor across the whole retention window.
4. **Freeze that keeps nonces.** A payment rejected while frozen does not burn its nonce, so the same request goes through after unfreeze. Agents do not have to re-quote, and nothing can be paid twice.
5. **Built on Protocol 30.** `soroban-sdk 30.1.0`, `wasm32v1-none`, deployed and exercised on the current Testnet.

---

## Fresh On-Chain Activity (2026-12-28, same contract)

Produced with `scripts/refresh_testnet_events.py` against the contract deployed on 12-26 (public data in [`testnet_live_refresh.json`](testnet_live_refresh.json)). The public RPC keeps events for about 7 days, so this keeps the live event feed full while judging runs.

| Action | Ledger | Transaction |
|---|---|---|
| Agent `x402` payment, 0.5 XLM | `6486266` | [`f32b98ed5dcc...7b7e0d8b`](https://stellar.expert/explorer/testnet/tx/f32b98ed5dccfeac63b623a750862790e89d3faeab4bdb81460d04557b7e0d8b) |
| Agent `MPP` payment, 0.5 XLM | `6486267` | [`ab32703e7296...4f483b30`](https://stellar.expert/explorer/testnet/tx/ab32703e7296a3b339d54e3f7a3ae6bb59cb34fea23e13902996113d4f483b30) |
| Owner freeze `set_paused(true)` | `6486268` | [`23c673f53ef5...1d429452`](https://stellar.expert/explorer/testnet/tx/23c673f53ef51f363b66e6355e6f85a7c529b74e825530a0fe7461421d429452) |
| Agent pays directly while frozen | — | rejected on-chain: `HostError: Error(Contract, #3)` (`PolicyPaused`) |
| Owner unfreeze `set_paused(false)` | `6486269` | [`cef3995f1129...9622a35`](https://stellar.expert/explorer/testnet/tx/cef3995f1129b54c1c537a4a87c557e8a03d271716152b20838a65bcd9622a35) |

---

## Judge Scorecard Mapping (DoraHacks #2507 Rubric)

| Rubric Criterion | Weight | What OrbitGuard Ships | How to Verify in < 60 Seconds |
|---|---|---|---|
| **Working Product** *(Tie-breaker)* | **30%** | Live deployed Soroban Protocol 30 contract (`CCJYH6...52HA5`), 12 confirmed Testnet txs (8 on 12-26, 4 fresh on 12-28), 8 indexed `getEvents` records, paid HTTP 402 `x402` + `MPP` demo merchants unlocking on real Testnet tx hashes, zero-dep dashboard. | Run `./demo_judge.sh` or inspect [`testnet_proof.json`](testnet_proof.json) & [Stellar Expert](https://stellar.expert/explorer/testnet/contract/CCJYH6JZRR3EXL2PSRPSPG2DCUVMRRFSTFK43YYQ6L252J2AVP552HA5). |
| **Innovation** | **25%** | Solves **two** SDF-identified 2026 agent stack gaps simultaneously: dual-layer (proxy + on-chain Soroban) x402/MPP spend guardrails **and** protocol-tagged Soroban event indexing (`x402` vs `mpp`). | Inspect `contracts/spend_policy/src/lib.rs` (`PaymentExecuted` topic tagging) + `orbitguard/policy.py` (`parse_x402_header`, `parse_mpp_challenge`). |
| **Market Fit** | **25%** | Any team deploying autonomous AI agents with Stellar CLI / x402 / `@stellar/mpp` needs hard blast-radius caps, allowlists, emergency freeze, and SHA-256 audit trails before giving agents USDC/EURC/XLM budgets. | Test `POST /api/evaluate`, `POST /api/policy/freeze`, and on-chain `set_paused()` / `set_merchant()` / `update_limits()`. |
| **Code Quality** | **20%** | Clean zero-bloat Python + Rust `no_std` Soroban (`soroban-sdk 30.1.0`), strict input validation, XSS-escaped dashboard, collision-resistant Soroban nonce normalization, **17 Python + 10 Rust automated tests**, zero leaked secrets. | Run `python3 -m unittest discover -s tests -v` and `cargo test --manifest-path contracts/spend_policy/Cargo.toml`. |

---

## Architecture (Dual-Layer Defense-in-Depth)

```mermaid
flowchart TB
    Agent["Autonomous AI Agent\n(CLI / MCP / Script)"]
    Merchant["Paid HTTP 402 Merchant\n/merchant/x402/inference & /merchant/mpp/data"]

    subgraph Proxy["Layer 1: Off-Chain OrbitGuard Proxy & Indexer (orbitguard/)"]
        Parser["x402 & MPP Header Parser\n(PAYMENT-REQUIRED / WWW-Authenticate)"]
        Engine["Thread-Safe PolicyEngine\n(Per-Tx Cap, Sliding 24h Window,\nAllowlists, Nonce Dedup, Freeze)"]
        Indexer["Protocol 30 Telemetry Indexer\n(Soroban getEvents + Horizon + Dashboard)"]
    end

    subgraph Chain["Layer 2: On-Chain Stellar Protocol 30 ('Bell') Testnet"]
        Vault["Soroban Contract: OrbitGuardPolicy\nCCJYH6...52HA5 (soroban-sdk 30.1.0)\n• Owner Custody != Agent Signer\n• On-Chain Caps, Allowlist, Nonce, Kill-Switch"]
        SAC["Native XLM / USDC SAC Vault\nCDLZFC...GCYSC"]
        Events["Typed Soroban Contract Events\nPaymentExecuted(x402|mpp) & FreezeUpdated"]
    end

    Owner["Treasury Owner\n(Cold / Multisig Key)"]

    Agent -->|"1. Request paid resource"| Merchant
    Merchant -->|"2. HTTP 402 Challenge"| Agent
    Agent -->|"3. Pre-flight check"| Parser
    Parser --> Engine
    Engine -->|"4a. BLOCKED (403 + SHA-256 receipt)"| Agent
    Engine -->|"4b. APPROVED -> Agent-signed invoke"| Vault
    Owner -.->|"deposit / withdraw / set_paused /\nset_merchant / update_limits"| Vault
    Vault -->|"5. Verified SAC transfer"| SAC
    SAC -->|"6. Settle to allowlisted merchant"| Merchant
    Vault -->|"7. Publish events"| Events
    Events -->|"8. Live getEvents indexing"| Indexer
    Merchant -->|"9. Verify tx on Horizon -> 200 OK"| Agent
```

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
| **Approved `x402` Payment (`1.0 XLM`, Ledger `6446290`)** | [`f3c460db94e5...bf21decc`](https://stellar.expert/explorer/testnet/tx/f3c460db94e5f8dca12db6f7a0b40d666ecfcae46b14f1d3c6712cfcbf21decc) ([Lab](https://lab.stellar.org/transaction/dashboard?network=testnet&tx=f3c460db94e5f8dca12db6f7a0b40d666ecfcae46b14f1d3c6712cfcbf21decc)) |
| **Approved `MPP` Payment (`1.5 XLM`, Ledger `6446291`)** | [`d520fb27e496...825e1852`](https://stellar.expert/explorer/testnet/tx/d520fb27e496085980fde7e448128b24a275d8dd9de60438990f7adb825e1852) ([Lab](https://lab.stellar.org/transaction/dashboard?network=testnet&tx=d520fb27e496085980fde7e448128b24a275d8dd9de60438990f7adb825e1852)) |
| **Owner Emergency Freeze (`set_paused(true)`, Ledger `6446292`)** | [`5a5db6486e79...bfdf5c22`](https://stellar.expert/explorer/testnet/tx/5a5db6486e7949368a7b0a0101baae59679e077faeefd329fb7ce57abfdf5c22) |
| **Owner Unfreeze (`set_paused(false)`, Ledger `6446293`)** | [`172eb42db59f...5b464fbe`](https://stellar.expert/explorer/testnet/tx/172eb42db59fd6ce858d2d69bf553eb121debec5f5667e4d5476ea885b464fbe) |

### Verified Dual-Layer Attack & Bypass Blocking (Proxy + Direct On-Chain Soroban)
| Attack / Bypass Vector | Off-Chain Proxy Decision | Direct On-Chain Soroban Contract Result |
|---|---|---|
| Per-Tx Cap Exceeded (`3.0 XLM > 2.0 XLM`) | `BLOCKED` (`PER_TX_CAP_EXCEEDED`) | `HostError: Error(Contract, #5)` (`PerTxLimitExceeded`) |
| Unlisted Merchant Drain Attempt | `BLOCKED` (`MERCHANT_NOT_ALLOWLISTED`, `DESTINATION_NOT_ALLOWLISTED`) | `HostError: Error(Contract, #7)` (`MerchantNotAllowed`) |
| Replay Nonce Reuse (`x402_demo_001` / cross-proto / post-24h) | `BLOCKED` (`REPLAY_NONCE_DETECTED`) | `HostError: Error(Contract, #8)` (`ReplayNonce`) |
| Payment While Emergency Freeze Active | `BLOCKED` (`POLICY_PAUSED`, nonce unburned) | `HostError: Error(Contract, #3)` (`PolicyPaused`, nonce unburned) |
| Malformed x402/MPP Headers, Bool/NaN/Inf Amounts, Path Injection | `400 Bad Request` / `BLOCKED` (`INVALID_AMOUNT`) | Strict typed Soroban XDR + `InvalidAmount (#4)` |
| Compromised Agent Key Calling Admin Ops (`set_paused`, `withdraw`, `update_limits`, `set_merchant`) | Isolated off-chain admin endpoint | Rejected by `cfg.owner.require_auth()` (verified in Rust auth tests) |

---

## Threat Model & Defense-in-Depth Notes

- **Sliding vs. Tumbling 24h Window**: The off-chain `PolicyEngine` enforces a true **sliding 24-hour window** (`ts > now - 86400.0`), preventing cross-boundary double-bursts, while the on-chain `OrbitGuardPolicy` enforces a gas-efficient **tumbling 24-hour window** (`now - window_start >= 86400`) as a hard custody ceiling. Mainnet v0.2 roadmap: add hourly ring-bucket accounting on-chain + explicit Soroban `extend_ttl()` archival bumps on instance/persistent storage entries.
- **Collision-Resistant Soroban Nonces**: Off-chain nonces exceeding Soroban's 32-char `Symbol` limit or containing hyphens (e.g., UUIDs) are deterministically hashed via `normalize_soroban_nonce()` (`n_<sha256[:30]>`) so distinct nonces sharing a 32-char prefix cannot collide on-chain.
- **Zero Secrets in Repo**: Enforced by `.gitignore` and verified by automated StrKey regex assertions in `tests/test_orbitguard.py`. All live operations target **Stellar Testnet** exclusively.

---

## Quick Start (Individual Commands)

### 1. Run the Automated Test Suites
Works out of the box with standard Python 3.11+ (no `pip install` needed), or with `pytest` + `stellar-sdk`:

```bash
# Zero-dependency Python verification (17 tests — unit, concurrency, adversarial edge cases & live 8-tx Testnet check):
python3 -m unittest discover -s tests -v

# Or with pytest + full stellar-sdk XDR decoding:
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
.venv/bin/pytest -v

# Rust Soroban smart contract unit tests (10 tests — auth separation, 24h boundary, freeze-mid-flight, events):
cargo test --manifest-path contracts/spend_policy/Cargo.toml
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
- `GET  /` — Interactive Telemetry & Soroban Event Indexer Dashboard (XSS-escaped)
- `GET  /api/health` — Service health & active contract ID
- `GET  /api/stats` — Rolling 24h spend metrics, protocol breakdown, SHA-256 audit receipts
- `GET  /api/ledger` — Live Stellar Testnet Protocol 30 Soroban RPC + Horizon snapshot
- `GET  /api/contract` — Live Soroban `getEvents` feed for the deployed policy vault
- `GET  /api/proof` — Full public Testnet deployment manifest (`testnet_proof.json`)
- `POST /api/evaluate` — Evaluate an `x402` or `mpp` payment request (`200 APPROVED` / `403 BLOCKED` / `400` malformed)
- `POST /api/parse-challenge` — Parse raw `WWW-Authenticate` (MPP) or `PAYMENT-REQUIRED` (x402) headers (`400` on malformed)
- `POST /api/policy/freeze` — Toggle emergency kill-switch (`{"paused": true|false}`, strict JSON boolean)
- `GET  /merchant/x402/inference` — Returns HTTP `402` with base64 `PAYMENT-REQUIRED`; unlocks `200 OK` when sent with valid 64-hex `X-Payment-Tx`
- `GET  /merchant/mpp/data` — Returns HTTP `402` with `WWW-Authenticate: Payment ...`; unlocks `200 OK` when sent with valid `Authorization: Payment tx="<64-hex>"`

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
├── demo_judge.sh                  # 1-command end-to-end judge showcase (Testnet + tests + live HTTP 402 demo)
├── contracts/spend_policy/        # Rust Soroban smart contract (soroban-sdk 30.1.0, Protocol 30)
│   ├── Cargo.toml
│   └── src/lib.rs                 # OrbitGuardPolicy vault + 10 adversarial Rust unit tests (cargo test)
├── orbitguard/
│   ├── policy.py                  # Deterministic x402/MPP parser, nonce normalizer & thread-safe policy engine
│   ├── stellar_rpc.py             # Live Stellar Testnet Protocol 30 RPC, Horizon & getEvents indexer
│   ├── settlement.py              # Stellar Testnet deploy/invoke/probe client (stellar-sdk v17+)
│   └── server.py                  # XSS-hardened Web Dashboard + Spend Proxy API + HTTP 402 demo merchants
├── scripts/
│   ├── build_contract.sh          # cargo test + stellar contract build (wasm32v1-none)
│   ├── deploy_and_run_testnet.py  # End-to-end live Testnet deployment & proof generator
│   ├── refresh_testnet_events.py  # Fresh x402/MPP payments + freeze/unfreeze on the deployed contract
│   └── run_e2e_demo.sh            # Test + interactive dashboard launcher
├── tests/test_orbitguard.py       # 17 unit, concurrency, adversarial edge-case, HTTP 402 & live Testnet tests
├── testnet_proof.json             # Public-only verified Testnet Contract ID, 8 tx hashes & 4 indexed events
├── testnet_live_refresh.json      # Public-only fresh activity (4 txs + frozen bypass probe) on the same contract
├── AGENTS.md                      # Quick verification guide for AI & human judges
├── .env.example                   # Template (real ephemeral keys live only in gitignored .env.testnet.local)
└── pyproject.toml / requirements.txt
```
