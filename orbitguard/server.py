"""
server.py - OrbitGuard Spend Policy Proxy, Paid HTTP 402 Merchant Demo & Live Agent Telemetry Dashboard.

Run with:
  python3 -m orbitguard.server --host 127.0.0.1 --port 8787

Endpoints:
  GET  /                         Interactive single-page HTML telemetry & Soroban indexer dashboard
  GET  /api/health               Service health & configuration summary
  GET  /api/stats                Policy config, rolling 24h budget usage, and SHA-256 audit log
  GET  /api/ledger               Live Stellar Testnet Protocol 30 ("Bell") Soroban RPC + Horizon snapshot
  GET  /api/contract             Live deployed Soroban contract status & indexed `getEvents` feed
  GET  /api/proof                Public Testnet deployment & verification proof (`testnet_proof.json`)
  POST /api/evaluate             Evaluate an x402 or MPP payment request (optional live settlement)
  POST /api/parse-challenge      Parse raw HTTP 402 `WWW-Authenticate` (MPP) or `PAYMENT-REQUIRED` (x402)
  POST /api/policy/freeze        Toggle emergency kill-switch (`{"paused": true|false}`)
  GET  /merchant/x402/inference  Built-in HTTP 402 x402 paid demo endpoint (accepts `X-Payment-Tx`)
  GET  /merchant/mpp/data        Built-in HTTP 402 MPP paid demo endpoint (accepts `Authorization: Payment tx=...`)
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import re
import time
from dataclasses import asdict
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from orbitguard.policy import (
    PaymentRequest,
    PolicyEngine,
    SpendPolicy,
    parse_mpp_challenge,
    parse_x402_header,
    parse_x402_quote,
)
from orbitguard.stellar_rpc import (
    get_contract_events,
    get_network_snapshot,
    get_transaction_status,
    stellar_expert_contract_url,
    stellar_lab_contract_url,
)

ROOT_DIR = Path(__file__).resolve().parent.parent
DEFAULT_PROOF_PATH = ROOT_DIR / "testnet_proof.json"
MAX_REQUEST_BODY_BYTES = 65_536
TX_HASH_RE = re.compile(r"^[0-9a-fA-F]{64}$")

DASHBOARD_HTML = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>OrbitGuard — Stellar Agent Spend Vault &amp; x402/MPP Telemetry Indexer</title>
  <style>
    :root { --bg:#0b0f17; --card:#141b26; --border:#263244; --text:#e6edf3; --muted:#8b949e; --green:#3fb950; --red:#f85149; --blue:#58a6ff; --amber:#d29922; }
    * { box-sizing: border-box; }
    body { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; background: var(--bg); color: var(--text); max-width: 1120px; margin: 22px auto; padding: 0 16px 40px; }
    a { color: var(--blue); text-decoration: none; }
    a:hover { text-decoration: underline; }
    header { display: flex; justify-content: space-between; align-items: flex-start; flex-wrap: wrap; gap: 12px; margin-bottom: 16px; }
    h1 { color: var(--blue); margin: 0 0 4px; font-size: 1.7rem; }
    .sub { color: var(--muted); margin: 0; font-size: 0.9rem; }
    .badge { display: inline-block; padding: 4px 10px; border-radius: 999px; font-size: 0.78rem; font-weight: 700; border: 1px solid var(--border); background: var(--card); }
    .badge.ok { color: var(--green); border-color: #238636; }
    .badge.frozen { color: var(--red); border-color: #da3633; background: #2a1215; }
    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 12px; margin: 14px 0; }
    .card { background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 14px; }
    .label { color: var(--muted); font-size: 0.8rem; margin-bottom: 6px; }
    .val { font-size: 1.35rem; font-weight: 700; color: var(--green); }
    .val.bad { color: var(--red); }
    .val.info { color: var(--blue); }
    .bar-wrap { width: 100%; height: 8px; background: #1f2937; border-radius: 4px; margin-top: 8px; overflow: hidden; }
    .bar { height: 100%; background: var(--green); transition: width 0.25s; }
    .bar.warn { background: var(--amber); }
    .bar.full { background: var(--red); }
    .actions { display: flex; flex-wrap: wrap; gap: 8px; margin-top: 10px; }
    button { background: #238636; color: #fff; border: 0; padding: 8px 12px; border-radius: 6px; cursor: pointer; font-family: inherit; font-size: 0.82rem; }
    button:hover { filter: brightness(1.1); }
    button.warn { background: #da3633; }
    button.alt { background: #1f6feb; }
    button.amber { background: #9e6a03; }
    table { width: 100%; border-collapse: collapse; margin-top: 10px; font-size: 0.83rem; }
    th, td { border-bottom: 1px solid var(--border); text-align: left; padding: 8px 6px; vertical-align: top; }
    th { color: var(--muted); font-weight: 600; }
    .pill { display: inline-block; padding: 2px 7px; border-radius: 4px; font-size: 0.75rem; font-weight: 700; }
    .pill.ok { background: #132e1d; color: var(--green); }
    .pill.bad { background: #361418; color: var(--red); }
    .pill.proto { background: #17263d; color: var(--blue); }
    pre { background: #0f1520; border: 1px solid var(--border); padding: 12px; border-radius: 8px; overflow-x: auto; font-size: 0.78rem; max-height: 280px; }
    h3 { margin: 20px 0 8px; font-size: 1rem; color: #c9d1d9; }
    .row2 { display: grid; grid-template-columns: 1fr 1fr; gap: 14px; }
    @media (max-width: 820px) { .row2 { grid-template-columns: 1fr; } }
  </style>
</head>
<body>
  <header>
    <div>
      <h1>OrbitGuard</h1>
      <p class="sub">Policy-Bounded Stellar Agent Spend Vault &amp; x402 / MPP Telemetry Indexer (Protocol 30 "Bell")</p>
    </div>
    <div>
      <span id="status-badge" class="badge ok">ACTIVE</span>
      <span id="proto-badge" class="badge">Testnet Protocol ...</span>
    </div>
  </header>

  <div class="grid">
    <div class="card">
      <div class="label">Proxy Daily Budget Used</div>
      <div class="val" id="budget">$- / $-</div>
      <div class="bar-wrap"><div id="budget-bar" class="bar" style="width:0%"></div></div>
    </div>
    <div class="card">
      <div class="label">Approved / Blocked Requests</div>
      <div class="val" id="counts">0 / 0</div>
      <div class="label" id="proto-split" style="margin-top:6px;">x402: 0 | MPP: 0</div>
    </div>
    <div class="card">
      <div class="label">Latest Testnet Ledger</div>
      <div class="val info" id="ledger">Loading...</div>
      <div class="label" id="soroban-ver" style="margin-top:6px;">Soroban RPC ...</div>
    </div>
    <div class="card">
      <div class="label">On-Chain Soroban Vault</div>
      <div class="val info" id="vault-bal">Loading...</div>
      <div class="label" id="contract-link" style="margin-top:6px;">Contract: —</div>
    </div>
  </div>

  <div class="card">
    <strong>Interactive Agent Payment Guardrails &amp; Attack Simulation:</strong>
    <div class="actions">
      <button onclick="sim('x402', 'x402.stellar.org', 0.50)">Approve Valid x402 ($0.50)</button>
      <button class="alt" onclick="sim('mpp', 'mpp.stellar-demo.local', 0.75)">Approve Valid MPP ($0.75)</button>
      <button class="warn" onclick="sim('mpp', 'evil-drain.example', 0.50)">Block Unlisted Merchant</button>
      <button class="warn" onclick="sim('x402', 'x402.stellar.org', 5.00)">Block Per-Tx Cap ($5.00)</button>
      <button class="warn" onclick="simReplay()">Block Replay Nonce</button>
      <button class="amber" id="freeze-btn" onclick="toggleFreeze()">Emergency Freeze</button>
    </div>
  </div>

  <h3>Live On-Chain Soroban Events (Stellar Testnet <code>getEvents</code>)</h3>
  <div class="card">
    <table>
      <thead><tr><th>Ledger</th><th>Event</th><th>Topics / Details</th><th>Testnet Transaction</th></tr></thead>
      <tbody id="chain-events"><tr><td colspan="4" style="color:#8b949e;">Loading live Soroban events from Stellar Testnet...</td></tr></tbody>
    </table>
  </div>

  <h3>Local Proxy Audit Receipts (SHA-256)</h3>
  <div class="card">
    <table>
      <thead><tr><th>Decision</th><th>Protocol</th><th>Merchant</th><th>Amount</th><th>Reasons</th><th>Receipt SHA-256</th></tr></thead>
      <tbody id="rows"></tbody>
    </table>
  </div>

  <div class="row2">
    <div>
      <h3>Deployed Testnet Contract &amp; Proof</h3>
      <pre id="raw-contract">Loading...</pre>
    </div>
    <div>
      <h3>Live Stellar Testnet Protocol 30 Snapshot</h3>
      <pre id="raw-ledger">Loading...</pre>
    </div>
  </div>

<script>
let lastNonce = null;
let isPaused = false;

function escapeHtml(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

async function refresh() {
  const stats = await (await fetch('/api/stats')).json();
  isPaused = Boolean(stats.policy.paused);
  const badge = document.getElementById('status-badge');
  badge.textContent = isPaused ? 'FROZEN (KILL-SWITCH)' : 'ACTIVE';
  badge.className = 'badge ' + (isPaused ? 'frozen' : 'ok');
  document.getElementById('freeze-btn').textContent = isPaused ? 'Unfreeze Agent' : 'Emergency Freeze';

  const spent = stats.daily_spent_usd;
  const cap = stats.policy.daily_budget_usd;
  document.getElementById('budget').textContent = `$${spent.toFixed(2)} / $${cap.toFixed(2)}`;
  const pct = Math.min(100, cap > 0 ? (spent / cap) * 100 : 0);
  const bar = document.getElementById('budget-bar');
  bar.style.width = pct.toFixed(1) + '%';
  bar.className = 'bar ' + (pct >= 95 ? 'full' : pct >= 70 ? 'warn' : '');

  document.getElementById('counts').textContent = `${stats.approved_count} / ${stats.blocked_count}`;
  document.getElementById('proto-split').textContent = `x402: ${stats.by_protocol.x402 || 0} | MPP: ${stats.by_protocol.mpp || 0}`;

  const tbody = document.getElementById('rows');
  if (!stats.recent_decisions.length) {
    tbody.innerHTML = '<tr><td colspan="6" style="color:#8b949e;">No proxy decisions yet — click a simulation button above or POST /api/evaluate.</td></tr>';
  } else {
    tbody.innerHTML = stats.recent_decisions.map(d => `
      <tr>
        <td><span class="pill ${d.approved ? 'ok' : 'bad'}">${escapeHtml(d.decision)}</span></td>
        <td><span class="pill proto">${escapeHtml(d.request.protocol)}</span></td>
        <td>${escapeHtml(d.request.merchant_domain)}</td>
        <td>$${Number(d.request.amount_usd).toFixed(2)} ${escapeHtml(d.request.asset)}</td>
        <td>${escapeHtml((d.reasons || []).join('; ') || 'OK')}</td>
        <td><code>${escapeHtml(String(d.receipt_hash || '').slice(0, 14))}...</code></td>
      </tr>
    `).join('');
  }
}

async function loadLedger() {
  const led = await (await fetch('/api/ledger')).json();
  const pv = led.horizon?.current_protocol_version ?? '?';
  document.getElementById('proto-badge').textContent = 'Testnet Protocol v' + pv;
  document.getElementById('ledger').textContent = led.soroban_rpc?.latestLedger ?? '?';
  document.getElementById('soroban-ver').textContent = 'RPC ' + (led.soroban_version?.version?.split('-')[0] || 'healthy');
  document.getElementById('raw-ledger').textContent = JSON.stringify(led, null, 2);
}

async function loadContract() {
  const data = await (await fetch('/api/contract')).json();
  document.getElementById('raw-contract').textContent = JSON.stringify(data, null, 2);
  if (data.contract_id) {
    const shortId = data.contract_id.slice(0, 10) + '...' + data.contract_id.slice(-6);
    document.getElementById('contract-link').innerHTML =
      `<a href="${escapeHtml(data.stellar_expert_contract_url)}" target="_blank" rel="noopener">${escapeHtml(shortId)}</a>`;
    if (data.onchain_status && data.onchain_status.vault_balance !== undefined) {
      document.getElementById('vault-bal').textContent = (Number(data.onchain_status.vault_balance) / 1e7).toFixed(2) + ' XLM';
    } else {
      document.getElementById('vault-bal').textContent = 'Deployed';
    }
    const evs = data.events || [];
    const tbody = document.getElementById('chain-events');
    if (!evs.length) {
      tbody.innerHTML = '<tr><td colspan="4" style="color:#8b949e;">No recent contract events in retention window.</td></tr>';
    } else {
      tbody.innerHTML = evs.map(ev => `
        <tr>
          <td>${escapeHtml(ev.ledger)}</td>
          <td><span class="pill proto">${escapeHtml(ev.event_name)}</span></td>
          <td><code>${escapeHtml(JSON.stringify(ev.value).slice(0, 120))}</code></td>
          <td>${ev.tx_hash ? `<a href="${escapeHtml(ev.stellar_expert_url)}" target="_blank" rel="noopener">${escapeHtml(ev.tx_hash.slice(0, 12))}...</a>` : '—'}</td>
        </tr>
      `).join('');
    }
  } else {
    document.getElementById('vault-bal').textContent = 'Not deployed';
    document.getElementById('chain-events').innerHTML =
      '<tr><td colspan="4" style="color:#8b949e;">Run scripts/deploy_and_run_testnet.py to deploy &amp; index on-chain Soroban events.</td></tr>';
  }
}

async function sim(protocol, merchant, amount) {
  const nonce = 'demo-' + Date.now() + '-' + Math.random().toString(36).slice(2, 6);
  lastNonce = nonce;
  const body = {
    protocol,
    merchant_domain: merchant,
    destination: 'GDEMOAGENTDESTINATIONADDRESS000000000000000000000000000000',
    asset: 'USDC',
    amount_usd: amount,
    nonce,
    endpoint: protocol === 'x402' ? '/merchant/x402/inference' : '/merchant/mpp/data'
  };
  await fetch('/api/evaluate', { method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(body) });
  await refresh();
}

async function simReplay() {
  if (!lastNonce) {
    await sim('x402', 'x402.stellar.org', 0.25);
  }
  const body = {
    protocol: 'x402',
    merchant_domain: 'x402.stellar.org',
    destination: 'GDEMOAGENTDESTINATIONADDRESS000000000000000000000000000000',
    asset: 'USDC',
    amount_usd: 0.25,
    nonce: lastNonce,
    endpoint: '/merchant/x402/inference'
  };
  await fetch('/api/evaluate', { method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(body) });
  await refresh();
}

async function toggleFreeze() {
  await fetch('/api/policy/freeze', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({ paused: !isPaused })
  });
  await refresh();
}

refresh();
loadLedger();
loadContract();
</script>
</body>
</html>
"""


def _load_proof_manifest(proof_path: Path = DEFAULT_PROOF_PATH) -> dict[str, Any]:
    if not proof_path.exists():
        return {}
    try:
        return json.loads(proof_path.read_text(encoding="utf-8"))
    except Exception:
        return {}


def make_handler(
    engine: PolicyEngine,
    proof_path: Path = DEFAULT_PROOF_PATH,
    merchant_destination: str | None = None,
) -> type[BaseHTTPRequestHandler]:
    proof_data = _load_proof_manifest(proof_path)
    default_merchant_addr = (
        merchant_destination
        or proof_data.get("accounts_public_only", {}).get("allowlisted_merchant")
        or "GDEMOAGENTDESTINATIONADDRESS000000000000000000000000000000"
    )

    class OrbitGuardHandler(BaseHTTPRequestHandler):
        def _send_json(self, code: int, payload: Any, extra_headers: dict[str, str] | None = None) -> None:
            raw = json.dumps(payload, indent=2).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)
            self.end_headers()
            self.wfile.write(raw)

        def _read_json_body(self) -> dict[str, Any]:
            raw_len = self.headers.get("Content-Length", "0")
            length = int(raw_len)
            if length < 0 or length > MAX_REQUEST_BODY_BYTES:
                raise ValueError(f"Request body exceeds {MAX_REQUEST_BODY_BYTES} byte limit")
            raw = self.rfile.read(length) if length > 0 else b"{}"
            parsed = json.loads(raw.decode("utf-8"))
            if not isinstance(parsed, dict):
                raise ValueError("JSON request body must be an object")
            return parsed

        def do_GET(self) -> None:  # noqa: N802
            path = self.path.split("?", 1)[0]
            if path == "/":
                raw = DASHBOARD_HTML.encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
                return
            if path == "/api/health":
                proof = _load_proof_manifest(proof_path)
                self._send_json(
                    200,
                    {
                        "status": "ok",
                        "service": "orbitguard",
                        "contract_id": proof.get("contract_id") or os.environ.get("ORBITGUARD_CONTRACT_ID"),
                        "paused": engine.policy.paused,
                    },
                )
                return
            if path == "/api/stats":
                self._send_json(200, engine.stats())
                return
            if path == "/api/ledger":
                self._send_json(200, get_network_snapshot())
                return
            if path == "/api/proof":
                proof = _load_proof_manifest(proof_path)
                if not proof:
                    self._send_json(404, {"error": "testnet_proof.json not found"})
                    return
                self._send_json(200, proof)
                return
            if path == "/api/contract":
                proof = _load_proof_manifest(proof_path)
                contract_id = os.environ.get("ORBITGUARD_CONTRACT_ID") or proof.get("contract_id")
                if not contract_id:
                    self._send_json(200, {"contract_id": None, "events": []})
                    return
                deploy_ledger = proof.get("transactions", {}).get("deploy_contract", {}).get("ledger")
                start_ledger = max(1, int(deploy_ledger) - 5) if deploy_ledger else None
                try:
                    ev_data = get_contract_events(contract_id, start_ledger=start_ledger, limit=25)
                    ev_data["source"] = "live_rpc"
                except Exception as exc:
                    ev_data = {
                        "contract_id": contract_id,
                        "events": proof.get("indexed_contract_events", []),
                        "source": "proof_fallback",
                        "rpc_warning": str(exc),
                        "stellar_expert_contract_url": stellar_expert_contract_url(contract_id),
                        "stellar_lab_contract_url": stellar_lab_contract_url(contract_id),
                    }
                ev_data["onchain_status"] = proof.get("onchain_status_snapshot")
                self._send_json(200, ev_data)
                return
            if path == "/merchant/x402/inference":
                tx_hash = (self.headers.get("X-Payment-Tx") or "").strip()
                if tx_hash:
                    if not TX_HASH_RE.match(tx_hash):
                        self._send_json(
                            400,
                            {"error": "invalid_tx_hash", "detail": "X-Payment-Tx must be a 64-char hex Stellar tx hash"},
                        )
                        return
                    try:
                        tx_info = get_transaction_status(tx_hash)
                    except Exception as exc:
                        self._send_json(502, {"error": f"tx_verification_failed: {exc}"})
                        return
                    if tx_info.get("successful"):
                        self._send_json(
                            200,
                            {
                                "status": "paid",
                                "protocol": "x402",
                                "verified_tx": tx_info,
                                "result": {"model": "orbit-demo-v1", "output": "Policy-verified Stellar agent inference."},
                            },
                        )
                        return
                    self._send_json(402, {"error": "payment_tx_not_confirmed", "tx_info": tx_info})
                    return
                quote = {
                    "x402Version": 1,
                    "accepts": [
                        {
                            "scheme": "exact",
                            "network": "stellar-testnet",
                            "asset": "XLM",
                            "maxAmountRequired": "1.00",
                            "payTo": default_merchant_addr,
                            "merchant": "x402.stellar.org",
                            "nonce": f"x402_{int(time.time())}",
                            "resource": "/merchant/x402/inference",
                        }
                    ],
                }
                encoded_hdr = base64.b64encode(json.dumps(quote).encode("utf-8")).decode("ascii")
                self._send_json(402, quote, extra_headers={"PAYMENT-REQUIRED": encoded_hdr})
                return
            if path == "/merchant/mpp/data":
                auth = (self.headers.get("Authorization") or "").strip()
                if auth:
                    m = re.match(r'^Payment\s+.*tx="([^"]+)"', auth, flags=re.IGNORECASE)
                    if not m or not TX_HASH_RE.match(m.group(1)):
                        self._send_json(
                            400,
                            {
                                "error": "invalid_authorization_header",
                                "detail": 'Expected Authorization: Payment tx="<64-char hex tx hash>"',
                            },
                        )
                        return
                    tx_hash = m.group(1)
                    try:
                        tx_info = get_transaction_status(tx_hash)
                    except Exception as exc:
                        self._send_json(502, {"error": f"tx_verification_failed: {exc}"})
                        return
                    if tx_info.get("successful"):
                        self._send_json(
                            200,
                            {
                                "status": "paid",
                                "protocol": "mpp",
                                "verified_tx": tx_info,
                                "data": {"feed": "stellar-protocol-30-metrics", "active": True},
                            },
                        )
                        return
                    self._send_json(402, {"error": "payment_tx_not_confirmed", "tx_info": tx_info})
                    return
                challenge = (
                    f'Payment realm="mpp.stellar-demo.local", intent="charge", asset="XLM", '
                    f'amount="1.50", destination="{default_merchant_addr}", nonce="mpp_{int(time.time())}"'
                )
                self._send_json(
                    402,
                    {"error": "payment_required", "protocol": "mpp", "challenge": challenge},
                    extra_headers={"WWW-Authenticate": challenge},
                )
                return

            self._send_json(404, {"error": "not_found"})

        def do_POST(self) -> None:  # noqa: N802
            path = self.path.split("?", 1)[0]
            if path == "/api/policy/freeze":
                try:
                    body = self._read_json_body()
                    raw_paused = body.get("paused", True)
                    if not isinstance(raw_paused, bool):
                        raise ValueError("'paused' must be a JSON boolean (true or false)")
                    paused = raw_paused
                except Exception as exc:
                    self._send_json(400, {"error": f"invalid_payload: {exc}"})
                    return
                updated = engine.set_paused(paused)
                self._send_json(200, {"paused": updated.paused, "policy": asdict(updated)})
                return

            if path == "/api/parse-challenge":
                try:
                    body = self._read_json_body()
                    domain = str(body.get("merchant_domain", "x402.stellar.org"))
                    endpoint = str(body.get("endpoint", "/"))
                    if "www_authenticate" in body:
                        req = parse_mpp_challenge(str(body["www_authenticate"]), merchant_domain=domain, endpoint=endpoint)
                    elif "payment_required_header" in body:
                        req = parse_x402_header(str(body["payment_required_header"]), merchant_domain=domain, endpoint=endpoint)
                    elif "x402_quote" in body and isinstance(body["x402_quote"], dict):
                        req = parse_x402_quote(body["x402_quote"], merchant_domain=domain, endpoint=endpoint)
                    else:
                        raise ValueError("Provide www_authenticate, payment_required_header, or x402_quote")
                except Exception as exc:
                    self._send_json(400, {"error": f"parse_error: {exc}"})
                    return
                self._send_json(200, asdict(req))
                return

            if path == "/api/evaluate":
                try:
                    body = self._read_json_body()
                    raw_amt = body.get("amount_usd", 0.0)
                    if isinstance(raw_amt, bool):
                        raise ValueError("'amount_usd' must be numeric, not boolean")
                    req = PaymentRequest(
                        protocol=str(body.get("protocol", "x402")),
                        merchant_domain=str(body.get("merchant_domain", "")),
                        destination=str(body.get("destination", "")),
                        asset=str(body.get("asset", "USDC")),
                        amount_usd=float(raw_amt),
                        nonce=str(body.get("nonce", "")),
                        endpoint=str(body.get("endpoint", "/")),
                        intent=str(body.get("intent", "charge")),
                    )
                except Exception as exc:
                    self._send_json(400, {"error": f"invalid_payload: {exc}"})
                    return

                decision = engine.evaluate(req)
                code = 200 if decision.approved else 403
                self._send_json(code, asdict(decision))
                return

            self._send_json(404, {"error": "not_found"})

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

    return OrbitGuardHandler


def create_server(
    host: str = "127.0.0.1",
    port: int = 8787,
    policy: SpendPolicy | None = None,
    proof_path: Path = DEFAULT_PROOF_PATH,
) -> ThreadingHTTPServer:
    engine = PolicyEngine(policy=policy)
    return ThreadingHTTPServer((host, port), make_handler(engine, proof_path=proof_path))


def main() -> int:
    parser = argparse.ArgumentParser(description="OrbitGuard Stellar Agent Spend Proxy & Telemetry Server")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8787)
    parser.add_argument("--max-tx", type=float, default=2.0, help="Max USD/XLM per transaction")
    parser.add_argument("--daily-budget", type=float, default=10.0, help="Rolling 24h budget cap")
    args = parser.parse_args()

    policy = SpendPolicy(max_per_tx_usd=args.max_tx, daily_budget_usd=args.daily_budget)
    srv = create_server(host=args.host, port=args.port, policy=policy)
    print(f"OrbitGuard listening on http://{args.host}:{args.port} (max_tx={args.max_tx}, daily={args.daily_budget})")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
