"""
stellar_rpc.py - Read-only live Stellar Protocol 30 ("Bell") Testnet RPC, Horizon & Soroban Event Indexer.

Connects to public Stellar Testnet endpoints:
  - Soroban RPC: https://soroban-testnet.stellar.org
  - Horizon API: https://horizon-testnet.stellar.org

Zero private keys or paid transactions required for read-only ledger/health/event indexing.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from typing import Any

SOROBAN_TESTNET_RPC = "https://soroban-testnet.stellar.org"
HORIZON_TESTNET_URL = "https://horizon-testnet.stellar.org"
USER_AGENT = "OrbitGuard-StellarClient/0.2"


def stellar_expert_tx_url(tx_hash: str) -> str:
    return f"https://stellar.expert/explorer/testnet/tx/{tx_hash}"


def stellar_expert_contract_url(contract_id: str) -> str:
    return f"https://stellar.expert/explorer/testnet/contract/{contract_id}"


def stellar_lab_tx_url(tx_hash: str) -> str:
    return f"https://lab.stellar.org/transaction/dashboard?network=testnet&tx={tx_hash}"


def stellar_lab_contract_url(contract_id: str) -> str:
    return f"https://lab.stellar.org/r/testnet/contract/{contract_id}"


def _rpc_call(
    method: str,
    params: dict[str, Any] | None = None,
    rpc_url: str = SOROBAN_TESTNET_RPC,
    timeout: int = 12,
) -> dict[str, Any]:
    body: dict[str, Any] = {"jsonrpc": "2.0", "id": 1, "method": method}
    if params is not None:
        body["params"] = params
    payload = json.dumps(body).encode("utf-8")
    req = urllib.request.Request(
        rpc_url,
        data=payload,
        headers={"Content-Type": "application/json", "User-Agent": USER_AGENT},
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    if "error" in data:
        raise RuntimeError(f"Soroban RPC {method} error: {data['error']}")
    return data.get("result", {})


def get_soroban_health(rpc_url: str = SOROBAN_TESTNET_RPC, timeout: int = 10) -> dict[str, Any]:
    """Call Soroban RPC `getHealth` on Stellar Testnet."""
    return _rpc_call("getHealth", rpc_url=rpc_url, timeout=timeout)


def get_soroban_version(rpc_url: str = SOROBAN_TESTNET_RPC, timeout: int = 10) -> dict[str, Any]:
    """Call Soroban RPC `getVersionInfo` to inspect live Protocol 30 ("Bell") metadata."""
    return _rpc_call("getVersionInfo", rpc_url=rpc_url, timeout=timeout)


def get_horizon_root(horizon_url: str = HORIZON_TESTNET_URL, timeout: int = 10) -> dict[str, Any]:
    """Fetch Stellar Testnet Horizon root metadata (core_version, protocol_version, latest_ledger)."""
    req = urllib.request.Request(horizon_url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    return {
        "network_passphrase": data.get("network_passphrase"),
        "horizon_version": data.get("horizon_version"),
        "core_version": data.get("core_version"),
        "current_protocol_version": data.get("current_protocol_version"),
        "history_latest_ledger": data.get("history_latest_ledger"),
        "history_latest_ledger_closed_at": data.get("history_latest_ledger_closed_at"),
    }


def get_transaction_status(
    tx_hash: str,
    horizon_url: str = HORIZON_TESTNET_URL,
    rpc_url: str = SOROBAN_TESTNET_RPC,
    timeout: int = 10,
) -> dict[str, Any]:
    """Verify a Stellar Testnet transaction hash via Horizon (with Soroban RPC enrichment)."""
    url = f"{horizon_url.rstrip('/')}/transactions/{tx_hash}"
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            tx = json.loads(resp.read().decode("utf-8"))
        return {
            "found": True,
            "successful": bool(tx.get("successful")),
            "hash": tx.get("hash", tx_hash),
            "ledger": tx.get("ledger"),
            "created_at": tx.get("created_at"),
            "source_account": tx.get("source_account"),
            "fee_charged": tx.get("fee_charged"),
            "operation_count": tx.get("operation_count"),
            "stellar_expert_url": stellar_expert_tx_url(tx_hash),
            "stellar_lab_url": stellar_lab_tx_url(tx_hash),
        }
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            # Fallback check against Soroban RPC (recent ledger)
            rpc_res = _rpc_call("getTransaction", {"hash": tx_hash}, rpc_url=rpc_url, timeout=timeout)
            return {
                "found": rpc_res.get("status") != "NOT_FOUND",
                "successful": rpc_res.get("status") == "SUCCESS",
                "status": rpc_res.get("status"),
                "hash": tx_hash,
                "ledger": rpc_res.get("ledger"),
                "stellar_expert_url": stellar_expert_tx_url(tx_hash),
                "stellar_lab_url": stellar_lab_tx_url(tx_hash),
            }
        raise


def get_account_recent_payments(
    account_id: str,
    limit: int = 10,
    horizon_url: str = HORIZON_TESTNET_URL,
    timeout: int = 10,
) -> list[dict[str, Any]]:
    """Fetch recent on-chain payments for a Stellar Testnet account (read-only indexer)."""
    url = f"{horizon_url.rstrip('/')}/accounts/{account_id}/payments?order=desc&limit={limit}"
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    records = data.get("_embedded", {}).get("records", [])
    return [
        {
            "id": r.get("id"),
            "type": r.get("type"),
            "created_at": r.get("created_at"),
            "transaction_hash": r.get("transaction_hash"),
            "from": r.get("from"),
            "to": r.get("to"),
            "amount": r.get("amount"),
            "asset_code": r.get("asset_code") or ("XLM" if r.get("asset_type") == "native" else r.get("asset_type")),
            "stellar_expert_url": stellar_expert_tx_url(r["transaction_hash"]) if r.get("transaction_hash") else None,
        }
        for r in records
    ]


def _decode_scval_xdr(b64_xdr: str) -> Any:
    """Decode a base64 Soroban SCVal into JSON-friendly Python primitives (with stdlib fallback)."""
    try:
        from stellar_sdk import Address, scval, xdr as stellar_xdr  # type: ignore

        val = stellar_xdr.SCVal.from_xdr(b64_xdr)
        return _scval_to_python(val, scval, Address)
    except Exception:
        pass
    # Lightweight pure-stdlib XDR fallback for common SCVal primitives (Symbol, String, Bool, U64/I64)
    try:
        import base64
        import struct

        raw = base64.b64decode(b64_xdr)
        if len(raw) >= 4:
            tag = struct.unpack(">I", raw[:4])[0]
            if tag == 0 and len(raw) >= 8:  # SCV_BOOL
                return bool(struct.unpack(">I", raw[4:8])[0])
            if tag in (14, 15) and len(raw) >= 8:  # SCV_STRING / SCV_SYMBOL
                n = struct.unpack(">I", raw[4:8])[0]
                return raw[8 : 8 + n].decode("utf-8", errors="replace")
            if tag == 5 and len(raw) >= 12:  # SCV_U64
                return struct.unpack(">Q", raw[4:12])[0]
            if tag == 6 and len(raw) >= 12:  # SCV_I64
                return struct.unpack(">q", raw[4:12])[0]
    except Exception:
        pass
    return b64_xdr


def _scval_to_python(val: Any, scval_mod: Any, address_cls: Any) -> Any:
    from stellar_sdk import xdr as stellar_xdr  # type: ignore

    t = val.type
    if t == stellar_xdr.SCValType.SCV_BOOL:
        return scval_mod.from_bool(val)
    if t == stellar_xdr.SCValType.SCV_U32:
        return scval_mod.from_uint32(val)
    if t == stellar_xdr.SCValType.SCV_I32:
        return scval_mod.from_int32(val)
    if t == stellar_xdr.SCValType.SCV_U64:
        return scval_mod.from_uint64(val)
    if t == stellar_xdr.SCValType.SCV_I64:
        return scval_mod.from_int64(val)
    if t == stellar_xdr.SCValType.SCV_U128:
        return scval_mod.from_uint128(val)
    if t == stellar_xdr.SCValType.SCV_I128:
        return scval_mod.from_int128(val)
    if t == stellar_xdr.SCValType.SCV_SYMBOL:
        return scval_mod.from_symbol(val)
    if t == stellar_xdr.SCValType.SCV_STRING:
        return scval_mod.from_string(val)
    if t == stellar_xdr.SCValType.SCV_ADDRESS:
        return scval_mod.from_address(val).address
    if t == stellar_xdr.SCValType.SCV_VEC:
        return [_scval_to_python(item, scval_mod, address_cls) for item in scval_mod.from_vec(val)]
    if t == stellar_xdr.SCValType.SCV_MAP:
        out: dict[str, Any] = {}
        for k, v in scval_mod.from_map(val).items():
            key_py = _scval_to_python(k, scval_mod, address_cls)
            out[str(key_py)] = _scval_to_python(v, scval_mod, address_cls)
        return out
    return val.to_xdr()


def get_contract_events(
    contract_id: str,
    start_ledger: int | None = None,
    limit: int = 25,
    rpc_url: str = SOROBAN_TESTNET_RPC,
    timeout: int = 12,
    max_pages: int = 16,
) -> dict[str, Any]:
    """
    Index live Soroban contract events (`PaymentExecuted`, `FreezeUpdated`) from Stellar Testnet
    via Soroban RPC `getEvents`.
    """
    health = get_soroban_health(rpc_url=rpc_url, timeout=timeout)
    latest = int(health.get("latestLedger", 0))
    oldest = int(health.get("oldestLedger", max(1, latest - 10000)))
    if start_ledger is None:
        effective_start = max(oldest, latest - 5000)
    elif start_ledger < oldest:
        # Requested range starts before the public RPC's ~7-day getEvents retention window:
        # scan the whole retained window instead of only the last ~7 hours.
        effective_start = oldest
    else:
        effective_start = start_ledger

    # Soroban RPC scans a bounded ledger range per getEvents call (~10k ledgers on the public
    # Testnet RPC) and hands back a cursor. Follow the cursor so events emitted days after the
    # start ledger are still found, and keep the most recent `limit` events.
    filters = [{"type": "contract", "contractIds": [contract_id]}]
    params: dict[str, Any] = {
        "startLedger": effective_start,
        "filters": filters,
        "pagination": {"limit": limit},
    }
    raw_events: list[dict[str, Any]] = []
    res: dict[str, Any] = {}
    for _ in range(max_pages):
        res = _rpc_call("getEvents", params=params, rpc_url=rpc_url, timeout=timeout)
        raw_events.extend(res.get("events") or [])
        cursor = res.get("cursor")
        page_latest = int(res.get("latestLedger") or latest)
        if not cursor:
            break
        try:
            cursor_ledger = int(str(cursor).split("-")[0]) >> 32
        except ValueError:
            break
        if cursor_ledger >= page_latest:
            break
        params = {"filters": filters, "pagination": {"cursor": cursor, "limit": limit}}
    raw_events = raw_events[-limit:]
    decoded_events: list[dict[str, Any]] = []
    for ev in raw_events:
        topics = [_decode_scval_xdr(t) for t in (ev.get("topic") or [])]
        val = _decode_scval_xdr(ev.get("value", ""))
        tx_hash = ev.get("txHash")
        decoded_events.append(
            {
                "id": ev.get("id"),
                "ledger": ev.get("ledger"),
                "ledger_closed_at": ev.get("ledgerClosedAt"),
                "tx_hash": tx_hash,
                "contract_id": ev.get("contractId", contract_id),
                "event_name": topics[0] if topics else "unknown",
                "topics": topics,
                "value": val,
                "stellar_expert_url": stellar_expert_tx_url(tx_hash) if tx_hash else None,
                "stellar_lab_url": stellar_lab_tx_url(tx_hash) if tx_hash else None,
            }
        )

    return {
        "contract_id": contract_id,
        "start_ledger": effective_start,
        "oldest_retained_ledger": oldest,
        "latest_ledger": res.get("latestLedger", latest),
        "event_count": len(decoded_events),
        "events": decoded_events,
        "stellar_expert_contract_url": stellar_expert_contract_url(contract_id),
        "stellar_lab_contract_url": stellar_lab_contract_url(contract_id),
    }


def get_network_snapshot() -> dict[str, Any]:
    """Combined live Stellar Testnet Protocol 30 health snapshot."""
    out: dict[str, Any] = {"network": "Stellar Testnet"}
    try:
        out["soroban_rpc"] = get_soroban_health()
    except Exception as exc:
        out["soroban_rpc"] = {"error": str(exc)}
    try:
        out["soroban_version"] = get_soroban_version()
    except Exception as exc:
        out["soroban_version"] = {"error": str(exc)}
    try:
        out["horizon"] = get_horizon_root()
    except Exception as exc:
        out["horizon"] = {"error": str(exc)}
    return out
