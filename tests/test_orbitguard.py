"""Comprehensive pytest/unittest suite for OrbitGuard:
- Deterministic PolicyEngine guardrails & bypass-attempt resistance
- Dual-protocol x402 (JSON + base64 PAYMENT-REQUIRED) & MPP (WWW-Authenticate) parsing
- Concurrency safety on rolling 24h budget caps
- HTTP Spend Proxy, Dashboard, Emergency Freeze API & Paid HTTP 402 Merchant endpoints
- Live Stellar Testnet Protocol 30 ("Bell") RPC, Horizon, deployed Soroban contract & event indexing
"""

from __future__ import annotations

import base64
import json
import math
import re
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from orbitguard.policy import (
    PaymentRequest,
    PolicyEngine,
    SpendPolicy,
    normalize_soroban_nonce,
    parse_mpp_challenge,
    parse_x402_header,
    parse_x402_quote,
)
from orbitguard.server import DASHBOARD_HTML, create_server
from orbitguard.stellar_rpc import (
    get_contract_events,
    get_horizon_root,
    get_soroban_health,
    get_soroban_version,
    get_transaction_status,
)

ROOT = Path(__file__).resolve().parent.parent
PROOF_PATH = ROOT / "testnet_proof.json"


class TestPolicyEngine(unittest.TestCase):
    def setUp(self) -> None:
        self.policy = SpendPolicy(
            max_per_tx_usd=2.0,
            daily_budget_usd=5.0,
            allowed_assets=("USDC", "EURC", "XLM"),
            allowed_merchants=("x402.stellar.org", "mpp.stellar-demo.local"),
            allowed_destinations=("GMERCHANTALLOWLISTED111111111111111111111111111111111111",),
        )
        self.engine = PolicyEngine(self.policy)
        self.dest = "GMERCHANTALLOWLISTED111111111111111111111111111111111111"

    def test_valid_x402_quote_and_base64_header_approved(self) -> None:
        quote = {
            "x402Version": 1,
            "accepts": [
                {
                    "payTo": self.dest,
                    "asset": "USDC",
                    "maxAmountRequired": "1.50",
                    "merchant": "x402.stellar.org",
                    "nonce": "n-x402-1",
                    "scheme": "exact",
                }
            ],
        }
        b64 = base64.b64encode(json.dumps(quote).encode("utf-8")).decode("ascii")
        req = parse_x402_header(b64, merchant_domain="fallback.local", endpoint="/v1/inference")
        res = self.engine.evaluate(req, now=1000.0)
        self.assertTrue(res.approved)
        self.assertEqual(res.decision, "APPROVED")
        self.assertEqual(res.daily_spent_after_usd, 1.5)
        self.assertEqual(res.daily_remaining_usd, 3.5)
        self.assertEqual(len(res.receipt_hash), 64)

    def test_mpp_header_parse_and_replay_block(self) -> None:
        hdr = (
            f'Payment realm="mpp.stellar-demo.local", intent="charge", asset="EURC", '
            f'amount="1.00", destination="{self.dest}", nonce="mpp-42"'
        )
        req = parse_mpp_challenge(hdr, merchant_domain="fallback.local")
        first = self.engine.evaluate(req, now=1000.0)
        self.assertTrue(first.approved)

        replay = self.engine.evaluate(req, now=1005.0)
        self.assertFalse(replay.approved)
        self.assertTrue(any("REPLAY_NONCE_DETECTED" in r for r in replay.reasons))

    def test_blocks_per_tx_cap_unapproved_merchant_destination_and_asset(self) -> None:
        bad = PaymentRequest(
            protocol="x402",
            merchant_domain="x402.stellar.org.evil.example",
            destination="GEVILDESTINATION",
            asset="SCAMCOIN",
            amount_usd=3.0,
            nonce="bad-1",
        )
        res = self.engine.evaluate(bad, now=1000.0)
        self.assertFalse(res.approved)
        joined = " ".join(res.reasons)
        self.assertIn("PER_TX_CAP_EXCEEDED", joined)
        self.assertIn("MERCHANT_NOT_ALLOWLISTED", joined)
        self.assertIn("DESTINATION_NOT_ALLOWLISTED", joined)
        self.assertIn("ASSET_NOT_ALLOWLISTED", joined)

    def test_blocks_bypass_attempts_nan_inf_negative_zero_missing_nonce_bad_proto(self) -> None:
        for bad_amt in (0.0, -0.5, math.nan, math.inf, -math.inf):
            r = self.engine.evaluate(
                PaymentRequest("x402", "x402.stellar.org", self.dest, "USDC", bad_amt, f"amt-{bad_amt}"),
                now=1000.0,
            )
            self.assertFalse(r.approved)
            self.assertTrue(any("INVALID_AMOUNT" in reason for reason in r.reasons))

        missing_nonce = self.engine.evaluate(
            PaymentRequest("x402", "x402.stellar.org", self.dest, "USDC", 0.5, "   "),
            now=1000.0,
        )
        self.assertFalse(missing_nonce.approved)
        self.assertTrue(any("MISSING_NONCE" in reason for reason in missing_nonce.reasons))

        bad_proto = self.engine.evaluate(
            PaymentRequest("raw-transfer", "x402.stellar.org", self.dest, "USDC", 0.5, "proto-1"),
            now=1000.0,
        )
        self.assertFalse(bad_proto.approved)
        self.assertTrue(any("UNSUPPORTED_PROTOCOL" in reason for reason in bad_proto.reasons))

    def test_daily_rolling_window_budget_resets_after_24h(self) -> None:
        for i in range(2):
            r = self.engine.evaluate(
                PaymentRequest("x402", "x402.stellar.org", self.dest, "USDC", 2.0, f"w-{i}"),
                now=1000.0 + i,
            )
            self.assertTrue(r.approved)

        # $4 spent, $1.50 exceeds $5 daily cap
        blocked = self.engine.evaluate(
            PaymentRequest("x402", "x402.stellar.org", self.dest, "USDC", 1.5, "w-over"),
            now=2000.0,
        )
        self.assertFalse(blocked.approved)
        self.assertTrue(any("DAILY_BUDGET_EXCEEDED" in x for x in blocked.reasons))

        # 24h + 10s later -> window rolled over
        after_reset = self.engine.evaluate(
            PaymentRequest("x402", "x402.stellar.org", self.dest, "USDC", 1.5, "w-reset"),
            now=1000.0 + 86410.0,
        )
        self.assertTrue(after_reset.approved)
        self.assertEqual(after_reset.daily_spent_after_usd, 1.5)

    def test_emergency_freeze_and_unfreeze(self) -> None:
        self.engine.set_paused(True)
        blocked = self.engine.evaluate(
            PaymentRequest("x402", "x402.stellar.org", self.dest, "USDC", 0.5, "frz-1"),
            now=1000.0,
        )
        self.assertFalse(blocked.approved)
        self.assertTrue(any("POLICY_PAUSED" in r for r in blocked.reasons))

        self.engine.set_paused(False)
        allowed = self.engine.evaluate(
            PaymentRequest("x402", "x402.stellar.org", self.dest, "USDC", 0.5, "frz-2"),
            now=1001.0,
        )
        self.assertTrue(allowed.approved)

    def test_concurrent_budget_enforcement_never_overspends(self) -> None:
        # 20 concurrent threads each attempting $1.00 against a $5.00 daily budget
        engine = PolicyEngine(
            SpendPolicy(
                max_per_tx_usd=1.0,
                daily_budget_usd=5.0,
                allowed_assets=("USDC",),
                allowed_merchants=("x402.stellar.org",),
            )
        )
        results: list[bool] = []
        lock = threading.Lock()

        def worker(idx: int) -> None:
            dec = engine.evaluate(
                PaymentRequest("x402", "x402.stellar.org", "GDEST", "USDC", 1.0, f"conc-{idx}"),
                now=5000.0,
            )
            with lock:
                results.append(dec.approved)

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(20)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        self.assertEqual(sum(results), 5)
        self.assertEqual(engine.current_daily_spend(now=5000.0), 5.0)

    def test_adversarial_replay_nonce_collisions_cross_protocol_whitespace_and_post_24h(self) -> None:
        # 1. Cross-protocol replay collision (x402 nonce replayed on mpp)
        first = self.engine.evaluate(
            PaymentRequest("x402", "x402.stellar.org", self.dest, "USDC", 1.0, "shared-nonce-1"),
            now=1000.0,
        )
        self.assertTrue(first.approved)

        cross_proto = self.engine.evaluate(
            PaymentRequest("mpp", "mpp.stellar-demo.local", self.dest, "USDC", 0.5, "shared-nonce-1"),
            now=1001.0,
        )
        self.assertFalse(cross_proto.approved)
        self.assertTrue(any("REPLAY_NONCE_DETECTED" in r for r in cross_proto.reasons))

        # 2. Whitespace-padded nonce collision ("shared-nonce-1" vs "  shared-nonce-1\t")
        padded = self.engine.evaluate(
            PaymentRequest("x402", "x402.stellar.org", self.dest, "USDC", 0.5, "  shared-nonce-1\t"),
            now=1002.0,
        )
        self.assertFalse(padded.approved)
        self.assertTrue(any("REPLAY_NONCE_DETECTED" in r for r in padded.reasons))

        # 3. Post-24h rollover replay MUST STILL be blocked even after daily budget resets
        post_rollover = self.engine.evaluate(
            PaymentRequest("x402", "x402.stellar.org", self.dest, "USDC", 0.5, "shared-nonce-1"),
            now=1000.0 + 90000.0,
        )
        self.assertFalse(post_rollover.approved)
        self.assertTrue(any("REPLAY_NONCE_DETECTED" in r for r in post_rollover.reasons))

    def test_adversarial_concurrent_identical_nonce_race(self) -> None:
        # 20 threads race with the EXACT SAME nonce; strictly 1 may succeed
        outcomes: list[tuple[bool, tuple[str, ...]]] = []
        lock = threading.Lock()
        barrier = threading.Barrier(20)

        def racer() -> None:
            barrier.wait()
            dec = self.engine.evaluate(
                PaymentRequest("x402", "x402.stellar.org", self.dest, "USDC", 0.5, "race-nonce-001"),
                now=2000.0,
            )
            with lock:
                outcomes.append((dec.approved, dec.reasons))

        threads = [threading.Thread(target=racer) for _ in range(20)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        approved = [o for o in outcomes if o[0]]
        blocked = [o for o in outcomes if not o[0]]
        self.assertEqual(len(approved), 1)
        self.assertEqual(len(blocked), 19)
        for _, reasons in blocked:
            self.assertTrue(any("REPLAY_NONCE_DETECTED" in r for r in reasons))

    def test_adversarial_soroban_nonce_32char_prefix_collision_prevention(self) -> None:
        # Short Soroban-safe nonces remain verbatim
        self.assertEqual(normalize_soroban_nonce("x402_demo_001"), "x402_demo_001")

        # Two distinct long UUID-style nonces sharing identical 32-char prefixes MUST NOT collide
        long_a = "agent_payment_2026_12_26_prefix_AAAA"
        long_b = "agent_payment_2026_12_26_prefix_BBBB"
        norm_a = normalize_soroban_nonce(long_a)
        norm_b = normalize_soroban_nonce(long_b)
        self.assertNotEqual(norm_a, norm_b)
        self.assertLessEqual(len(norm_a), 32)
        self.assertLessEqual(len(norm_b), 32)
        self.assertRegex(norm_a, r"^[A-Za-z0-9_]{1,32}$")
        self.assertRegex(norm_b, r"^[A-Za-z0-9_]{1,32}$")

        # Hyphenated nonces are hashed into valid Soroban Symbol characters
        hyphen_norm = normalize_soroban_nonce("n-x402-1")
        self.assertRegex(hyphen_norm, r"^[A-Za-z0-9_]{1,32}$")
        with self.assertRaises(ValueError):
            normalize_soroban_nonce("   ")

    def test_adversarial_rolling_24h_exact_boundary_and_staggered_expiry(self) -> None:
        # Spend $5.00 across 3 staggered timestamps: $2 at t=1000, $2 at t=4600 (+1h), $1 at t=8200 (+2h)
        self.assertTrue(
            self.engine.evaluate(
                PaymentRequest("x402", "x402.stellar.org", self.dest, "USDC", 2.0, "st-1"),
                now=1000.0,
            ).approved
        )
        self.assertTrue(
            self.engine.evaluate(
                PaymentRequest("mpp", "mpp.stellar-demo.local", self.dest, "USDC", 2.0, "st-2"),
                now=4600.0,
            ).approved
        )
        self.assertTrue(
            self.engine.evaluate(
                PaymentRequest("x402", "x402.stellar.org", self.dest, "USDC", 1.0, "st-3"),
                now=8200.0,
            ).approved
        )

        # 1 millisecond BEFORE first tx expires (1000 + 86399.999) -> still at $5.00, MUST block
        just_before = self.engine.evaluate(
            PaymentRequest("x402", "x402.stellar.org", self.dest, "USDC", 0.01, "st-before"),
            now=1000.0 + 86399.999,
        )
        self.assertFalse(just_before.approved)
        self.assertTrue(any("DAILY_BUDGET_EXCEEDED" in r for r in just_before.reasons))

        # Exact 24h boundary (1000 + 86400.0) -> ONLY the first $2.00 expires; $3.00 still active!
        self.assertEqual(self.engine.current_daily_spend(now=1000.0 + 86400.0), 3.0)

        # $2.01 would exceed $5.00 ($3.00 + $2.01), $2.00 succeeds cleanly
        too_much = self.engine.evaluate(
            PaymentRequest("x402", "x402.stellar.org", self.dest, "USDC", 2.01, "st-too-much"),
            now=1000.0 + 86400.0,
        )
        self.assertFalse(too_much.approved)

        exact_fit = self.engine.evaluate(
            PaymentRequest("x402", "x402.stellar.org", self.dest, "USDC", 2.0, "st-exact"),
            now=1000.0 + 86400.0,
        )
        self.assertTrue(exact_fit.approved)
        self.assertEqual(exact_fit.daily_spent_after_usd, 5.0)
        self.assertEqual(exact_fit.daily_remaining_usd, 0.0)

    def test_adversarial_freeze_mid_flight_does_not_burn_nonce_and_halts_concurrent_burst(self) -> None:
        # 1. Blocked-while-frozen nonce is NOT burned and succeeds after unfreeze
        self.engine.set_paused(True)
        during_freeze = self.engine.evaluate(
            PaymentRequest("x402", "x402.stellar.org", self.dest, "USDC", 1.0, "retry-after-freeze"),
            now=3000.0,
        )
        self.assertFalse(during_freeze.approved)
        self.assertTrue(any("POLICY_PAUSED" in r for r in during_freeze.reasons))

        self.engine.set_paused(False)
        retry_ok = self.engine.evaluate(
            PaymentRequest("x402", "x402.stellar.org", self.dest, "USDC", 1.0, "retry-after-freeze"),
            now=3001.0,
        )
        self.assertTrue(retry_ok.approved)

        # 2. Freeze mid-flight during a concurrent burst: once set_paused(True) returns,
        # zero subsequent requests may be approved.
        engine = PolicyEngine(
            SpendPolicy(
                max_per_tx_usd=1.0,
                daily_budget_usd=50.0,
                allowed_assets=("USDC",),
                allowed_merchants=("x402.stellar.org",),
            )
        )
        freeze_triggered = threading.Event()
        post_freeze_approvals: list[str] = []
        lock = threading.Lock()

        def spammer(tid: int) -> None:
            for j in range(15):
                was_frozen_before = freeze_triggered.is_set()
                dec = engine.evaluate(
                    PaymentRequest("x402", "x402.stellar.org", "GDEST", "USDC", 0.1, f"mf-{tid}-{j}"),
                    now=4000.0 + j,
                )
                if was_frozen_before and dec.approved:
                    with lock:
                        post_freeze_approvals.append(dec.receipt_hash)

        threads = [threading.Thread(target=spammer, args=(i,)) for i in range(6)]
        for t in threads:
            t.start()
        engine.set_paused(True)
        freeze_triggered.set()
        for t in threads:
            t.join()

        self.assertEqual(post_freeze_approvals, [], "Approved a payment after freeze completed!")
        self.assertTrue(engine.policy.paused)

    def test_adversarial_boolean_amount_bypass_blocked(self) -> None:
        # In Python, isinstance(True, int) is True; engine MUST reject boolean amounts
        for bad_bool in (True, False):
            dec = self.engine.evaluate(
                PaymentRequest("x402", "x402.stellar.org", self.dest, "USDC", bad_bool, f"bool-{bad_bool}"),  # type: ignore[arg-type]
                now=1000.0,
            )
            self.assertFalse(dec.approved)
            self.assertTrue(any("INVALID_AMOUNT" in r for r in dec.reasons))

    def test_adversarial_malformed_x402_and_mpp_headers_rejected_cleanly(self) -> None:
        # Malformed x402 PAYMENT-REQUIRED headers (all must raise ValueError, never AttributeError)
        bad_x402_headers = [
            "",
            "   ",
            "!!!not-valid-base64!!!",
            base64.b64encode(b"\xff\xfe\xfd").decode("ascii"),  # non-UTF8
            base64.b64encode(b"[]").decode("ascii"),  # JSON array, not object
            base64.b64encode(b'"just a string"').decode("ascii"),
            base64.b64encode(b'{"accepts": []}').decode("ascii"),
            base64.b64encode(b'{"accepts": ["not-an-object"]}').decode("ascii"),
            json.dumps({"accepts": [{"maxAmountRequired": "not-a-number", "asset": "USDC"}]}),
            json.dumps({"accepts": [{"maxAmountRequired": True, "asset": "USDC"}]}),
            json.dumps({"accepts": [{"maxAmountRequired": "NaN", "asset": "USDC"}]}),
            json.dumps({"accepts": [{"maxAmountRequired": "Infinity", "asset": "USDC"}]}),
            json.dumps({"accepts": [{"asset": "USDC"}]}),  # missing amount
        ]
        for hdr in bad_x402_headers:
            with self.assertRaises(ValueError, msg=f"Expected ValueError for x402 header: {hdr!r}"):
                parse_x402_header(hdr, merchant_domain="x402.stellar.org")

        # Valid URL-safe base64 x402 header MUST parse cleanly
        url_quote = {
            "x402Version": 1,
            "accepts": [
                {
                    "payTo": self.dest,
                    "asset": "XLM",
                    "maxAmountRequired": "0.75",
                    "merchant": "x402.stellar.org",
                    "nonce": "urlsafe_1",
                    "scheme": "exact",
                }
            ],
        }
        urlsafe_hdr = base64.urlsafe_b64encode(json.dumps(url_quote).encode("utf-8")).decode("ascii").rstrip("=")
        parsed_urlsafe = parse_x402_header(urlsafe_hdr, merchant_domain="fallback.local")
        self.assertEqual(parsed_urlsafe.amount_usd, 0.75)
        self.assertEqual(parsed_urlsafe.nonce, "urlsafe_1")

        # Malformed MPP WWW-Authenticate headers
        bad_mpp_headers = [
            "",
            "   ",
            "Basic dXNlcjpwYXNz",
            "Bearer eyJhbGciOiJIUzI1NiJ9",
            "Payment",
            'Payment realm="mpp.stellar-demo.local", asset="XLM"',  # missing amount
            'Payment realm="mpp.stellar-demo.local", amount="free", asset="XLM"',
            'Payment realm="mpp.stellar-demo.local", amount="NaN", asset="XLM"',
            'Payment realm="mpp.stellar-demo.local", amount="inf", asset="XLM"',
            'Payment realm="mpp.stellar-demo.local", amount="0.50", amount="99.00", asset="XLM"',  # duplicate key smuggling
        ]
        for hdr in bad_mpp_headers:
            with self.assertRaises(ValueError, msg=f"Expected ValueError for MPP header: {hdr!r}"):
                parse_mpp_challenge(hdr, merchant_domain="mpp.stellar-demo.local")


class TestHTTPServerAndMerchantEndpoints(unittest.TestCase):
    def test_server_endpoints_freeze_and_http_402_merchants(self) -> None:
        srv = create_server(host="127.0.0.1", port=0)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=5) as r:
                self.assertEqual(r.status, 200)
                self.assertIn(b"OrbitGuard", r.read())

            with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/health", timeout=5) as r:
                self.assertEqual(r.status, 200)
                self.assertEqual(json.loads(r.read())["status"], "ok")

            # Built-in x402 merchant returns HTTP 402 + PAYMENT-REQUIRED header
            with self.assertRaises(urllib.error.HTTPError) as x402_ctx:
                urllib.request.urlopen(f"http://127.0.0.1:{port}/merchant/x402/inference", timeout=5)
            self.assertEqual(x402_ctx.exception.code, 402)
            pr_hdr = x402_ctx.exception.headers.get("PAYMENT-REQUIRED")
            self.assertIsNotNone(pr_hdr)
            parsed_x402 = parse_x402_header(pr_hdr, merchant_domain="x402.stellar.org")
            self.assertEqual(parsed_x402.protocol, "x402")
            self.assertEqual(parsed_x402.amount_usd, 1.0)

            # Built-in MPP merchant returns HTTP 402 + WWW-Authenticate header
            with self.assertRaises(urllib.error.HTTPError) as mpp_ctx:
                urllib.request.urlopen(f"http://127.0.0.1:{port}/merchant/mpp/data", timeout=5)
            self.assertEqual(mpp_ctx.exception.code, 402)
            wa_hdr = mpp_ctx.exception.headers.get("WWW-Authenticate")
            self.assertIsNotNone(wa_hdr)
            parsed_mpp = parse_mpp_challenge(wa_hdr, merchant_domain="mpp.stellar-demo.local")
            self.assertEqual(parsed_mpp.protocol, "mpp")
            self.assertEqual(parsed_mpp.amount_usd, 1.5)

            # Approve valid evaluation
            req = urllib.request.Request(
                f"http://127.0.0.1:{port}/api/evaluate",
                data=json.dumps({
                    "protocol": "x402",
                    "merchant_domain": "x402.stellar.org",
                    "destination": "GDEST",
                    "asset": "USDC",
                    "amount_usd": 0.75,
                    "nonce": "http-1",
                }).encode("utf-8"),
                headers={"Content-Type": "application/json"},
            )
            with urllib.request.urlopen(req, timeout=5) as r:
                self.assertEqual(r.status, 200)
                self.assertTrue(json.loads(r.read())["approved"])

            # Emergency freeze via API blocks subsequent valid request with 403
            freeze_req = urllib.request.Request(
                f"http://127.0.0.1:{port}/api/policy/freeze",
                data=json.dumps({"paused": True}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
            )
            with urllib.request.urlopen(freeze_req, timeout=5) as r:
                self.assertTrue(json.loads(r.read())["paused"])

            blocked_req = urllib.request.Request(
                f"http://127.0.0.1:{port}/api/evaluate",
                data=json.dumps({
                    "protocol": "x402",
                    "merchant_domain": "x402.stellar.org",
                    "destination": "GDEST",
                    "asset": "USDC",
                    "amount_usd": 0.25,
                    "nonce": "http-while-frozen",
                }).encode("utf-8"),
                headers={"Content-Type": "application/json"},
            )
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(blocked_req, timeout=5)
            self.assertEqual(ctx.exception.code, 403)

            # Strict boolean check on /api/policy/freeze ("false" string MUST return 400, not freeze!)
            bad_freeze = urllib.request.Request(
                f"http://127.0.0.1:{port}/api/policy/freeze",
                data=json.dumps({"paused": "false"}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
            )
            with self.assertRaises(urllib.error.HTTPError) as fctx:
                urllib.request.urlopen(bad_freeze, timeout=5)
            self.assertEqual(fctx.exception.code, 400)

            # Boolean amount_usd in /api/evaluate MUST return 400
            bad_bool_eval = urllib.request.Request(
                f"http://127.0.0.1:{port}/api/evaluate",
                data=json.dumps({
                    "protocol": "x402",
                    "merchant_domain": "x402.stellar.org",
                    "destination": "GDEST",
                    "asset": "USDC",
                    "amount_usd": True,
                    "nonce": "bool-http",
                }).encode("utf-8"),
                headers={"Content-Type": "application/json"},
            )
            with self.assertRaises(urllib.error.HTTPError) as bctx:
                urllib.request.urlopen(bad_bool_eval, timeout=5)
            self.assertEqual(bctx.exception.code, 400)

            # Malformed headers sent to /api/parse-challenge return clean 400 (never 500)
            for payload in (
                {"www_authenticate": "Bearer spoofing"},
                {"payment_required_header": "!!!invalid-b64!!!"},
                {"x402_quote": {"accepts": []}},
            ):
                p_req = urllib.request.Request(
                    f"http://127.0.0.1:{port}/api/parse-challenge",
                    data=json.dumps(payload).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                )
                with self.assertRaises(urllib.error.HTTPError) as pctx:
                    urllib.request.urlopen(p_req, timeout=5)
                self.assertEqual(pctx.exception.code, 400)

            # Path-injection / malformed tx hash on paid merchant endpoints returns 400
            for url, hdrs in (
                (f"http://127.0.0.1:{port}/merchant/x402/inference", {"X-Payment-Tx": "../accounts"}),
                (f"http://127.0.0.1:{port}/merchant/mpp/data", {"Authorization": 'Payment tx="not-64-hex"'}),
            ):
                m_req = urllib.request.Request(url, headers=hdrs)
                with self.assertRaises(urllib.error.HTTPError) as mctx:
                    urllib.request.urlopen(m_req, timeout=5)
                self.assertEqual(mctx.exception.code, 400)

            # Dashboard HTML escapes untrusted dynamic values (XSS defense)
            self.assertIn("function escapeHtml", DASHBOARD_HTML)
            self.assertIn("escapeHtml(d.request.merchant_domain)", DASHBOARD_HTML)
        finally:
            srv.shutdown()
            srv.server_close()


class TestLiveStellarTestnetVerification(unittest.TestCase):
    def test_live_protocol_30_testnet_connectivity(self) -> None:
        soroban = get_soroban_health(timeout=15)
        self.assertEqual(soroban.get("status"), "healthy")
        self.assertGreater(int(soroban.get("latestLedger", 0)), 0)

        ver = get_soroban_version(timeout=15)
        self.assertGreaterEqual(int(ver.get("protocolVersion", 0)), 30)

        horizon = get_horizon_root(timeout=15)
        self.assertGreaterEqual(int(horizon.get("current_protocol_version", 0)), 30)
        self.assertIn("Test SDF Network", horizon.get("network_passphrase", ""))

    def test_verified_testnet_deployment_and_onchain_events(self) -> None:
        if not PROOF_PATH.exists():
            self.skipTest("testnet_proof.json not generated yet")

        raw_text = PROOF_PATH.read_text(encoding="utf-8")
        # Security invariant: NEVER any Stellar secret seed (S + 55 base32 chars) in public proof!
        self.assertIsNone(
            re.search(r"\bS[A-Z2-7]{55}\b", raw_text),
            "Secret key detected in testnet_proof.json!",
        )

        proof = json.loads(raw_text)
        contract_id = proof["contract_id"]
        self.assertTrue(contract_id.startswith("C") and len(contract_id) == 56)

        # Verify ALL 8 live Testnet transactions on Horizon/Soroban RPC
        expected_tx_keys = (
            "upload_wasm",
            "deploy_contract",
            "init_policy",
            "deposit_vault",
            "approved_x402_payment",
            "approved_mpp_payment",
            "emergency_freeze",
            "emergency_unfreeze",
        )
        for key in expected_tx_keys:
            tx_info = proof["transactions"][key]
            tx_hash = tx_info["tx_hash"]
            tx_status = get_transaction_status(tx_hash, timeout=15)
            self.assertTrue(tx_status["found"], f"{key} tx {tx_hash} not found on Testnet")
            self.assertTrue(tx_status["successful"], f"{key} tx {tx_hash} did not succeed")
            self.assertEqual(tx_status["ledger"], tx_info["ledger"], f"{key} ledger mismatch")

        # Verify live Soroban RPC getEvents indexes our contract events
        deploy_ledger = proof["transactions"]["deploy_contract"]["ledger"]
        ev_res = get_contract_events(contract_id, start_ledger=max(1, deploy_ledger - 5), limit=25, timeout=15)
        aged_out = deploy_ledger < int(ev_res.get("oldest_retained_ledger") or 0)
        if not (aged_out and ev_res["event_count"] < 4):
            # Original events are still inside the RPC retention window (or fresh events were emitted).
            self.assertGreaterEqual(ev_res["event_count"], 4)
            event_names = {e["event_name"] for e in ev_res["events"]}
            self.assertIn("payment_executed", event_names)
            self.assertIn("freeze_updated", event_names)
        # else: events aged out of the ~7-day getEvents window; the emitting txs were verified on Horizon above.

        # Verify built-in paid HTTP 402 endpoints unlock with our REAL verified Testnet tx hashes
        srv = create_server(host="127.0.0.1", port=0)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            x402_hash = proof["transactions"]["approved_x402_payment"]["tx_hash"]
            req1 = urllib.request.Request(
                f"http://127.0.0.1:{port}/merchant/x402/inference",
                headers={"X-Payment-Tx": x402_hash},
            )
            with urllib.request.urlopen(req1, timeout=15) as r1:
                self.assertEqual(r1.status, 200)
                body1 = json.loads(r1.read())
                self.assertEqual(body1["status"], "paid")
                self.assertTrue(body1["verified_tx"]["successful"])

            mpp_hash = proof["transactions"]["approved_mpp_payment"]["tx_hash"]
            req2 = urllib.request.Request(
                f"http://127.0.0.1:{port}/merchant/mpp/data",
                headers={"Authorization": f'Payment tx="{mpp_hash}"'},
            )
            with urllib.request.urlopen(req2, timeout=15) as r2:
                self.assertEqual(r2.status, 200)
                body2 = json.loads(r2.read())
                self.assertEqual(body2["status"], "paid")
                self.assertTrue(body2["verified_tx"]["successful"])
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
