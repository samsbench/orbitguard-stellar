"""
policy.py - Deterministic spending policy engine for Stellar x402 & MPP AI agent payments.

Enforces:
  - Per-request max spend cap
  - Rolling 24-hour budget limit (thread-safe)
  - Approved merchant domain allowlist (strict normalized exact match)
  - Approved Stellar destination address allowlist (optional when configured)
  - Approved asset allowlist (e.g., USDC, EURC, XLM, USDT0)
  - Replay-nonce protection
  - Emergency kill-switch (paused mode)
  - NaN / Inf / negative / zero amount guards

Also parses standard HTTP 402 Payment Required challenges for both x402 (JSON or
base64 PAYMENT-REQUIRED header) and MPP (`WWW-Authenticate: Payment ...`).
"""

from __future__ import annotations

import base64
import hashlib
import json
import math
import re
import threading
import time
from dataclasses import asdict, dataclass, field, replace
from typing import Any


@dataclass(frozen=True)
class SpendPolicy:
    policy_id: str = "orbitguard-policy-v1"
    max_per_tx_usd: float = 2.00
    daily_budget_usd: float = 10.00
    allowed_assets: tuple[str, ...] = ("USDC", "EURC", "XLM", "USDT0")
    allowed_merchants: tuple[str, ...] = (
        "api.stellar-demo.local",
        "x402.stellar.org",
        "mpp.stellar-demo.local",
    )
    allowed_destinations: tuple[str, ...] = ()
    paused: bool = False


@dataclass(frozen=True)
class PaymentRequest:
    protocol: str  # "x402" or "mpp"
    merchant_domain: str
    destination: str
    asset: str
    amount_usd: float
    nonce: str
    endpoint: str = "/"
    intent: str = "charge"  # MPP: "charge" | "session"; x402: "exact"
    timestamp: float = field(default_factory=time.time)


@dataclass(frozen=True)
class PolicyDecision:
    approved: bool
    decision: str  # "APPROVED" | "BLOCKED"
    reasons: tuple[str, ...]
    receipt_hash: str
    daily_spent_before_usd: float
    daily_spent_after_usd: float
    daily_remaining_usd: float
    request: dict[str, Any]
    evaluated_at: float
    settlement: dict[str, Any] | None = None


def _normalize_domain(domain: str) -> str:
    return domain.strip().lower().rstrip(".")


_SOROBAN_SYMBOL_RE = re.compile(r"^[A-Za-z0-9_]{1,32}$")


def normalize_soroban_nonce(nonce: str) -> str:
    """
    Map an arbitrary off-chain replay nonce into a valid, collision-resistant Soroban Symbol
    (1..32 ASCII `[A-Za-z0-9_]` characters).

    Preserves short Soroban-compatible nonces verbatim (e.g., `x402_demo_001`) while hashing
    long or non-alphanumeric nonces (e.g., 36-char UUIDs with hyphens) to `n_<30 hex chars>`
    so two distinct nonces sharing a 32-char prefix can NEVER collide on-chain.
    """
    cleaned = nonce.strip()
    if not cleaned:
        raise ValueError("Nonce must be a non-empty string")
    if _SOROBAN_SYMBOL_RE.match(cleaned):
        return cleaned
    digest = hashlib.sha256(cleaned.encode("utf-8")).hexdigest()[:30]
    return f"n_{digest}"


def _parse_strict_amount(raw: Any, field_name: str = "amount") -> float:
    """Parse a finite numeric payment amount, rejecting booleans and non-numeric strings."""
    if isinstance(raw, bool):
        raise ValueError(f"Invalid {field_name}: boolean values are not permitted")
    if isinstance(raw, (int, float)):
        val = float(raw)
    elif isinstance(raw, str):
        s = raw.strip()
        if not s:
            raise ValueError(f"Invalid {field_name}: empty string")
        try:
            val = float(s)
        except ValueError as exc:
            raise ValueError(f"Invalid {field_name}: {raw!r}") from exc
    else:
        raise ValueError(f"Invalid {field_name}: unsupported type {type(raw).__name__}")
    if not math.isfinite(val):
        raise ValueError(f"Invalid {field_name}: must be finite (got {raw!r})")
    return val


def parse_mpp_challenge(
    www_authenticate: str,
    merchant_domain: str,
    endpoint: str = "/",
) -> PaymentRequest:
    """
    Parse an MPP HTTP 402 `WWW-Authenticate: Payment ...` header into a PaymentRequest.
    Example:
      Payment realm="mpp.stellar-demo.local", intent="charge", asset="XLM",
              amount="0.50", destination="GABC...", nonce="req-001"
    """
    if not isinstance(www_authenticate, str) or not www_authenticate.strip():
        raise ValueError("Empty WWW-Authenticate header")
    stripped = www_authenticate.strip()
    scheme_match = re.match(r"^Payment(?:\s+(.*))?$", stripped, flags=re.IGNORECASE | re.DOTALL)
    if not scheme_match or not (scheme_match.group(1) or "").strip():
        raise ValueError("Malformed MPP challenge: expected 'Payment <params>' auth scheme")

    param_str = scheme_match.group(1).strip()
    matches = re.findall(r'([a-zA-Z0-9_-]+)\s*=\s*"([^"]*)"', param_str)
    if not matches:
        raise ValueError("Malformed MPP challenge: no quoted key=\"value\" parameters found")

    pairs: dict[str, str] = {}
    for k, v in matches:
        key = k.strip()
        if key in pairs:
            raise ValueError(f"Malformed MPP challenge: duplicate parameter '{key}'")
        pairs[key] = v

    if "amount" not in pairs:
        raise ValueError("Malformed MPP challenge: missing required 'amount' parameter")
    amount = _parse_strict_amount(pairs["amount"], field_name="amount")

    return PaymentRequest(
        protocol="mpp",
        merchant_domain=_normalize_domain(pairs.get("realm") or merchant_domain),
        destination=(pairs.get("destination") or pairs.get("payTo") or "").strip(),
        asset=(pairs.get("asset") or "USDC").strip().upper(),
        amount_usd=amount,
        nonce=(pairs.get("nonce") or pairs.get("id") or "").strip(),
        endpoint=endpoint,
        intent=(pairs.get("intent") or "charge").strip(),
    )


def parse_x402_quote(
    payload: dict[str, Any],
    merchant_domain: str,
    endpoint: str = "/",
) -> PaymentRequest:
    """
    Parse an x402 payment requirement JSON object (or top-level `accepts[0]` envelope)
    into a PaymentRequest.
    """
    if not isinstance(payload, dict):
        raise ValueError("Malformed x402 quote: expected JSON object")
    item: Any = payload
    if "accepts" in payload:
        accepts = payload.get("accepts")
        if not isinstance(accepts, list) or not accepts:
            raise ValueError("Malformed x402 quote: 'accepts' must be a non-empty list")
        item = accepts[0]
        if not isinstance(item, dict):
            raise ValueError("Malformed x402 quote: 'accepts[0]' must be a JSON object")

    raw_amount = item.get("maxAmountRequired")
    if raw_amount is None:
        raw_amount = item.get("amount")
    if raw_amount is None:
        raise ValueError("Malformed x402 quote: missing 'maxAmountRequired' or 'amount'")
    amount = _parse_strict_amount(raw_amount, field_name="maxAmountRequired")

    return PaymentRequest(
        protocol="x402",
        merchant_domain=_normalize_domain(str(item.get("merchant") or merchant_domain)),
        destination=str(item.get("payTo") or item.get("destination") or "").strip(),
        asset=str(item.get("asset") or "USDC").strip().upper(),
        amount_usd=amount,
        nonce=str(item.get("nonce") or item.get("resource") or "").strip(),
        endpoint=endpoint,
        intent=str(item.get("scheme") or "exact").strip(),
    )


def parse_x402_header(
    header_value: str,
    merchant_domain: str,
    endpoint: str = "/",
) -> PaymentRequest:
    """
    Parse an HTTP `PAYMENT-REQUIRED` header (either raw JSON or standard/URL-safe base64 JSON).
    """
    if not isinstance(header_value, str) or not header_value.strip():
        raise ValueError("Empty PAYMENT-REQUIRED header")
    raw = header_value.strip()
    if raw.startswith("{"):
        try:
            payload = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise ValueError(f"Malformed x402 JSON header: {exc}") from exc
    else:
        padded = raw + "=" * (-len(raw) % 4)
        try:
            if "-" in padded or "_" in padded:
                decoded_bytes = base64.urlsafe_b64decode(padded.encode("ascii"))
            else:
                decoded_bytes = base64.b64decode(padded.encode("ascii"), validate=True)
            decoded = decoded_bytes.decode("utf-8")
            payload = json.loads(decoded)
        except Exception as exc:
            raise ValueError(f"Malformed base64 PAYMENT-REQUIRED header: {exc}") from exc
    if not isinstance(payload, dict):
        raise ValueError("Malformed PAYMENT-REQUIRED header: decoded payload must be a JSON object")
    return parse_x402_quote(payload, merchant_domain=merchant_domain, endpoint=endpoint)


class PolicyEngine:
    """Thread-safe stateful rolling-window policy evaluator and audit ledger."""

    WINDOW_SECONDS = 86400.0

    def __init__(self, policy: SpendPolicy | None = None) -> None:
        self.policy = policy or SpendPolicy()
        self._lock = threading.RLock()
        self._approved_spends: list[tuple[float, float]] = []  # (timestamp, amount_usd)
        self._seen_nonces: set[str] = set()
        self._history: list[PolicyDecision] = []

    def _prune_window(self, now: float) -> None:
        cutoff = now - self.WINDOW_SECONDS
        # Strict `>` aligns exact 86400s boundary expiry with Soroban `now - start >= DAY_SECONDS`
        self._approved_spends = [(ts, amt) for ts, amt in self._approved_spends if ts > cutoff]

    def set_paused(self, paused: bool) -> SpendPolicy:
        with self._lock:
            self.policy = replace(self.policy, paused=bool(paused))
            return self.policy

    def update_limits(self, max_per_tx_usd: float, daily_budget_usd: float) -> SpendPolicy:
        if (
            not math.isfinite(max_per_tx_usd)
            or not math.isfinite(daily_budget_usd)
            or max_per_tx_usd <= 0
            or daily_budget_usd <= 0
            or max_per_tx_usd > daily_budget_usd
        ):
            raise ValueError("Invalid spend limits: require 0 < max_per_tx_usd <= daily_budget_usd")
        with self._lock:
            self.policy = replace(
                self.policy,
                max_per_tx_usd=float(max_per_tx_usd),
                daily_budget_usd=float(daily_budget_usd),
            )
            return self.policy

    def current_daily_spend(self, now: float | None = None) -> float:
        with self._lock:
            ts = now if now is not None else time.time()
            self._prune_window(ts)
            return round(sum(amt for _, amt in self._approved_spends), 6)

    def evaluate(self, req: PaymentRequest, now: float | None = None) -> PolicyDecision:
        with self._lock:
            ts = now if now is not None else req.timestamp
            self._prune_window(ts)
            spent_before = round(sum(amt for _, amt in self._approved_spends), 6)
            reasons: list[str] = []

            if self.policy.paused:
                reasons.append("POLICY_PAUSED: Emergency kill-switch is active.")

            protocol = req.protocol.strip().lower()
            if protocol not in ("x402", "mpp"):
                reasons.append(f"UNSUPPORTED_PROTOCOL: {req.protocol}")

            amount_valid = (
                not isinstance(req.amount_usd, bool)
                and isinstance(req.amount_usd, (int, float))
                and math.isfinite(req.amount_usd)
                and req.amount_usd > 0
            )
            if not amount_valid:
                reasons.append(f"INVALID_AMOUNT: {req.amount_usd}")
            else:
                if req.amount_usd > self.policy.max_per_tx_usd + 1e-12:
                    reasons.append(
                        f"PER_TX_CAP_EXCEEDED: ${req.amount_usd:.4f} > max ${self.policy.max_per_tx_usd:.4f}"
                    )
                if spent_before + req.amount_usd > self.policy.daily_budget_usd + 1e-9:
                    reasons.append(
                        f"DAILY_BUDGET_EXCEEDED: ${spent_before:.4f} + ${req.amount_usd:.4f} > ${self.policy.daily_budget_usd:.4f}"
                    )

            merchant_norm = _normalize_domain(req.merchant_domain)
            allowed_merchants = {_normalize_domain(m) for m in self.policy.allowed_merchants}
            if not merchant_norm or merchant_norm not in allowed_merchants:
                reasons.append(f"MERCHANT_NOT_ALLOWLISTED: {req.merchant_domain}")

            destination = req.destination.strip()
            if self.policy.allowed_destinations and destination not in self.policy.allowed_destinations:
                reasons.append(f"DESTINATION_NOT_ALLOWLISTED: {destination}")

            asset = req.asset.strip().upper()
            allowed_assets = {a.strip().upper() for a in self.policy.allowed_assets}
            if asset not in allowed_assets:
                reasons.append(f"ASSET_NOT_ALLOWLISTED: {req.asset}")

            nonce = req.nonce.strip()
            if not nonce:
                reasons.append("MISSING_NONCE: Nonce required for replay protection.")
            elif nonce in self._seen_nonces:
                reasons.append(f"REPLAY_NONCE_DETECTED: {nonce}")

            approved = len(reasons) == 0
            if approved:
                self._approved_spends.append((ts, float(req.amount_usd)))
                self._seen_nonces.add(nonce)
                spent_after = round(spent_before + float(req.amount_usd), 6)
            else:
                spent_after = spent_before

            remaining = round(max(0.0, self.policy.daily_budget_usd - spent_after), 6)
            req_dict = asdict(req)
            req_dict["protocol"] = protocol
            req_dict["merchant_domain"] = merchant_norm
            req_dict["destination"] = destination
            req_dict["asset"] = asset
            req_dict["nonce"] = nonce

            receipt_material = json.dumps(
                {
                    "policy_id": self.policy.policy_id,
                    "approved": approved,
                    "reasons": reasons,
                    "request": req_dict,
                    "evaluated_at": round(ts, 3),
                },
                sort_keys=True,
                allow_nan=True,
            ).encode("utf-8")
            receipt_hash = hashlib.sha256(receipt_material).hexdigest()

            decision = PolicyDecision(
                approved=approved,
                decision="APPROVED" if approved else "BLOCKED",
                reasons=tuple(reasons),
                receipt_hash=receipt_hash,
                daily_spent_before_usd=spent_before,
                daily_spent_after_usd=spent_after,
                daily_remaining_usd=remaining,
                request=req_dict,
                evaluated_at=ts,
            )
            self._history.append(decision)
            return decision

    def attach_settlement(self, receipt_hash: str, settlement: dict[str, Any]) -> PolicyDecision | None:
        """Attach verified Stellar Testnet settlement metadata to an existing receipt."""
        with self._lock:
            for idx in range(len(self._history) - 1, -1, -1):
                if self._history[idx].receipt_hash == receipt_hash:
                    updated = replace(self._history[idx], settlement=settlement)
                    self._history[idx] = updated
                    return updated
            return None

    def stats(self, now: float | None = None) -> dict[str, Any]:
        with self._lock:
            ts = now if now is not None else time.time()
            spent = self.current_daily_spend(ts)
            approved_cnt = sum(1 for d in self._history if d.approved)
            blocked_cnt = len(self._history) - approved_cnt
            settled_cnt = sum(1 for d in self._history if d.settlement and d.settlement.get("tx_hash"))
            by_protocol: dict[str, int] = {"x402": 0, "mpp": 0}
            by_merchant: dict[str, float] = {}
            by_reason: dict[str, int] = {}
            for d in self._history:
                proto = d.request.get("protocol", "other")
                by_protocol[proto] = by_protocol.get(proto, 0) + 1
                if d.approved:
                    m = d.request.get("merchant_domain", "unknown")
                    by_merchant[m] = round(by_merchant.get(m, 0.0) + float(d.request.get("amount_usd", 0.0)), 6)
                else:
                    for reason in d.reasons:
                        code = reason.split(":", 1)[0]
                        by_reason[code] = by_reason.get(code, 0) + 1

            return {
                "policy": asdict(self.policy),
                "daily_spent_usd": spent,
                "daily_remaining_usd": round(max(0.0, self.policy.daily_budget_usd - spent), 6),
                "total_evaluated": len(self._history),
                "approved_count": approved_cnt,
                "blocked_count": blocked_cnt,
                "settled_onchain_count": settled_cnt,
                "by_protocol": by_protocol,
                "approved_spend_by_merchant": by_merchant,
                "blocked_by_reason": by_reason,
                "recent_decisions": [asdict(d) for d in self._history[-25:]][::-1],
            }
