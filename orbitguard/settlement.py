"""
settlement.py - Real Stellar Testnet Soroban Contract Lifecycle & Guarded Settlement Client.

Uses `stellar-sdk` (v17+, Protocol 30 "Bell") to:
  - Fund fresh ephemeral Testnet keypairs via Friendbot
  - Upload & deploy the Rust Soroban `OrbitGuardPolicy` contract on Stellar Testnet
  - Initialize on-chain spend policy (max_per_tx, daily_limit, merchant allowlist) & deposit XLM SAC
  - Execute real policy-bounded agent payments (`execute_payment`) with verifiable Testnet tx hashes
  - Run live Soroban RPC simulation probes proving on-chain rejection of bypass attempts
  - Trigger owner emergency freeze/unfreeze (`set_paused`) on-chain
  - Read live on-chain policy status (`get_status`) via zero-fee Soroban simulation

SECURITY: Secrets are ONLY read from environment variables or a gitignored `.env.testnet.local`
file and are NEVER logged or serialized into public artifacts.
"""

from __future__ import annotations

import os
import secrets
import urllib.request
from pathlib import Path
from typing import Any

from stellar_sdk import (
    Address,
    Asset,
    Keypair,
    Network,
    SorobanServer,
    TransactionBuilder,
    scval,
    xdr as stellar_xdr,
)
from stellar_sdk.soroban_rpc import GetTransactionStatus, SendTransactionStatus

from orbitguard.policy import normalize_soroban_nonce
from orbitguard.stellar_rpc import (
    SOROBAN_TESTNET_RPC,
    USER_AGENT,
    _scval_to_python,
    stellar_expert_contract_url,
    stellar_expert_tx_url,
    stellar_lab_contract_url,
    stellar_lab_tx_url,
)

FRIENDBOT_URL = "https://friendbot.stellar.org"
STROOPS_PER_XLM = 10_000_000

POLICY_ERROR_NAMES: dict[int, str] = {
    1: "AlreadyInitialized",
    2: "NotInitialized",
    3: "PolicyPaused",
    4: "InvalidAmount",
    5: "PerTxLimitExceeded",
    6: "DailyLimitExceeded",
    7: "MerchantNotAllowed",
    8: "ReplayNonce",
    9: "InvalidLimits",
}


def xlm_to_stroops(amount_xlm: float) -> int:
    return int(round(amount_xlm * STROOPS_PER_XLM))


def stroops_to_xlm(stroops: int) -> float:
    return round(stroops / STROOPS_PER_XLM, 7)


def get_native_xlm_sac_address(
    network_passphrase: str = Network.TESTNET_NETWORK_PASSPHRASE,
) -> str:
    """Return the canonical Stellar Asset Contract (SAC) address for Native XLM."""
    return Asset.native().contract_id(network_passphrase)


def load_env_file(path: str | Path) -> dict[str, str]:
    """Minimal `.env` loader (no extra dependencies)."""
    env: dict[str, str] = {}
    p = Path(path)
    if not p.exists():
        return env
    for raw_line in p.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        env[k.strip()] = v.strip().strip('"').strip("'")
    return env


def fund_via_friendbot(public_key: str, timeout: int = 30) -> dict[str, Any]:
    """Fund an ephemeral Stellar Testnet account with free Testnet XLM via Friendbot."""
    url = f"{FRIENDBOT_URL}/?addr={public_key}"
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        import json

        data = json.loads(resp.read().decode("utf-8"))
    return {
        "public_key": public_key,
        "funded": True,
        "tx_hash": data.get("hash"),
        "ledger": data.get("ledger"),
    }


def _extract_return_scval(result_meta_xdr: str | None) -> stellar_xdr.SCVal | None:
    if not result_meta_xdr:
        return None
    meta = stellar_xdr.TransactionMeta.from_xdr(result_meta_xdr)
    # Protocol 20-22 uses v3; Protocol 23-30 uses v4
    if meta.v == 4 and meta.v4 and meta.v4.soroban_meta:
        return meta.v4.soroban_meta.return_value
    if meta.v == 3 and meta.v3 and meta.v3.soroban_meta:
        return meta.v3.soroban_meta.return_value
    return None


def _decode_contract_error(error_msg: str) -> dict[str, Any]:
    """Parse Soroban `Error(Contract, #N)` into human-readable PolicyError metadata."""
    import re

    m = re.search(r"Error\(Contract,\s*#(\d+)\)", error_msg)
    if m:
        code = int(m.group(1))
        return {
            "contract_error_code": code,
            "contract_error_name": POLICY_ERROR_NAMES.get(code, f"ContractError#{code}"),
            "raw_error": error_msg,
        }
    return {
        "contract_error_code": None,
        "contract_error_name": "SimulationFailed",
        "raw_error": error_msg,
    }


class StellarSorobanGuard:
    """Client for deploying, invoking, and auditing OrbitGuardPolicy on Stellar Testnet."""

    def __init__(
        self,
        rpc_url: str = SOROBAN_TESTNET_RPC,
        network_passphrase: str = Network.TESTNET_NETWORK_PASSPHRASE,
    ) -> None:
        self.rpc_url = rpc_url
        self.network_passphrase = network_passphrase
        self.server = SorobanServer(rpc_url)

    def _submit_and_poll(
        self,
        tx_builder: TransactionBuilder,
        signers: list[Keypair],
    ) -> tuple[str, int | None, stellar_xdr.SCVal | None]:
        tx = tx_builder.set_timeout(60).build()
        prepared = self.server.prepare_transaction(tx)
        for kp in signers:
            prepared.sign(kp)

        send_resp = self.server.send_transaction(prepared)
        if send_resp.status == SendTransactionStatus.ERROR:
            raise RuntimeError(f"Soroban send_transaction error: {send_resp.error_result_xdr}")

        poll_resp = self.server.poll_transaction(send_resp.hash, max_attempts=35)
        if poll_resp.status != GetTransactionStatus.SUCCESS:
            raise RuntimeError(
                f"Soroban transaction {send_resp.hash} did not succeed: status={poll_resp.status}"
            )
        ret_val = _extract_return_scval(poll_resp.result_meta_xdr)
        return send_resp.hash, poll_resp.ledger, ret_val

    def upload_wasm(self, owner_kp: Keypair, wasm_path: str | Path) -> dict[str, Any]:
        wasm_bytes = Path(wasm_path).read_bytes()
        source = self.server.load_account(owner_kp.public_key)
        tb = TransactionBuilder(
            source_account=source,
            network_passphrase=self.network_passphrase,
            base_fee=100_000,
        ).append_upload_contract_wasm_op(contract=wasm_bytes)
        tx_hash, ledger, ret_val = self._submit_and_poll(tb, [owner_kp])
        wasm_hash_hex = scval.from_bytes(ret_val).hex() if ret_val is not None else ""
        return {
            "wasm_hash": wasm_hash_hex,
            "wasm_bytes": len(wasm_bytes),
            "tx_hash": tx_hash,
            "ledger": ledger,
            "stellar_expert_url": stellar_expert_tx_url(tx_hash),
            "stellar_lab_url": stellar_lab_tx_url(tx_hash),
        }

    def deploy_contract(self, owner_kp: Keypair, wasm_hash_hex: str) -> dict[str, Any]:
        source = self.server.load_account(owner_kp.public_key)
        salt = secrets.token_bytes(32)
        tb = TransactionBuilder(
            source_account=source,
            network_passphrase=self.network_passphrase,
            base_fee=100_000,
        ).append_create_contract_op(
            wasm_id=wasm_hash_hex,
            address=owner_kp.public_key,
            salt=salt,
        )
        tx_hash, ledger, ret_val = self._submit_and_poll(tb, [owner_kp])
        if ret_val is None:
            raise RuntimeError("Contract creation succeeded but return SCVal was missing")
        contract_id = scval.from_address(ret_val).address
        return {
            "contract_id": contract_id,
            "tx_hash": tx_hash,
            "ledger": ledger,
            "stellar_expert_contract_url": stellar_expert_contract_url(contract_id),
            "stellar_lab_contract_url": stellar_lab_contract_url(contract_id),
            "stellar_expert_url": stellar_expert_tx_url(tx_hash),
            "stellar_lab_url": stellar_lab_tx_url(tx_hash),
        }

    def init_policy(
        self,
        owner_kp: Keypair,
        contract_id: str,
        agent_public_key: str,
        token_contract_id: str,
        max_per_tx_stroops: int,
        daily_limit_stroops: int,
        allowed_merchants: list[str],
    ) -> dict[str, Any]:
        source = self.server.load_account(owner_kp.public_key)
        tb = TransactionBuilder(
            source_account=source,
            network_passphrase=self.network_passphrase,
            base_fee=100_000,
        ).append_invoke_contract_function_op(
            contract_id=contract_id,
            function_name="init",
            parameters=[
                scval.to_address(owner_kp.public_key),
                scval.to_address(agent_public_key),
                scval.to_address(token_contract_id),
                scval.to_int128(max_per_tx_stroops),
                scval.to_int128(daily_limit_stroops),
                scval.to_vec([scval.to_address(m) for m in allowed_merchants]),
            ],
        )
        tx_hash, ledger, _ = self._submit_and_poll(tb, [owner_kp])
        return {
            "tx_hash": tx_hash,
            "ledger": ledger,
            "stellar_expert_url": stellar_expert_tx_url(tx_hash),
            "stellar_lab_url": stellar_lab_tx_url(tx_hash),
        }

    def deposit(
        self,
        owner_kp: Keypair,
        contract_id: str,
        amount_stroops: int,
    ) -> dict[str, Any]:
        source = self.server.load_account(owner_kp.public_key)
        tb = TransactionBuilder(
            source_account=source,
            network_passphrase=self.network_passphrase,
            base_fee=100_000,
        ).append_invoke_contract_function_op(
            contract_id=contract_id,
            function_name="deposit",
            parameters=[
                scval.to_address(owner_kp.public_key),
                scval.to_int128(amount_stroops),
            ],
        )
        tx_hash, ledger, ret_val = self._submit_and_poll(tb, [owner_kp])
        vault_balance = scval.from_int128(ret_val) if ret_val is not None else None
        return {
            "tx_hash": tx_hash,
            "ledger": ledger,
            "deposited_stroops": amount_stroops,
            "deposited_xlm": stroops_to_xlm(amount_stroops),
            "vault_balance_stroops": vault_balance,
            "vault_balance_xlm": stroops_to_xlm(vault_balance) if vault_balance is not None else None,
            "stellar_expert_url": stellar_expert_tx_url(tx_hash),
            "stellar_lab_url": stellar_lab_tx_url(tx_hash),
        }

    def execute_payment(
        self,
        agent_kp: Keypair,
        contract_id: str,
        merchant_public_key: str,
        amount_stroops: int,
        nonce: str,
        protocol: str = "x402",
    ) -> dict[str, Any]:
        """Submit a real agent-signed `execute_payment` transaction on Stellar Testnet."""
        symbol_nonce = normalize_soroban_nonce(nonce)
        source = self.server.load_account(agent_kp.public_key)
        tb = TransactionBuilder(
            source_account=source,
            network_passphrase=self.network_passphrase,
            base_fee=100_000,
        ).append_invoke_contract_function_op(
            contract_id=contract_id,
            function_name="execute_payment",
            parameters=[
                scval.to_address(merchant_public_key),
                scval.to_int128(amount_stroops),
                scval.to_symbol(symbol_nonce),
                scval.to_symbol(protocol.lower()[:16]),
            ],
        )
        tx_hash, ledger, ret_val = self._submit_and_poll(tb, [agent_kp])
        remaining = scval.from_int128(ret_val) if ret_val is not None else None
        return {
            "approved": True,
            "protocol": protocol.lower(),
            "merchant": merchant_public_key,
            "amount_stroops": amount_stroops,
            "amount_xlm": stroops_to_xlm(amount_stroops),
            "nonce": symbol_nonce,
            "tx_hash": tx_hash,
            "ledger": ledger,
            "daily_remaining_stroops": remaining,
            "daily_remaining_xlm": stroops_to_xlm(remaining) if remaining is not None else None,
            "stellar_expert_url": stellar_expert_tx_url(tx_hash),
            "stellar_lab_url": stellar_lab_tx_url(tx_hash),
        }

    def probe_payment_simulation(
        self,
        agent_public_key: str,
        contract_id: str,
        merchant_public_key: str,
        amount_stroops: int,
        nonce: str,
        protocol: str = "x402",
    ) -> dict[str, Any]:
        """
        Simulate `execute_payment` directly against the live Stellar Testnet Soroban contract
        to verify on-chain enforcement (proves even direct contract calls bypassing the proxy fail).
        """
        symbol_nonce = normalize_soroban_nonce(nonce)
        source = self.server.load_account(agent_public_key)
        tx = (
            TransactionBuilder(
                source_account=source,
                network_passphrase=self.network_passphrase,
                base_fee=100_000,
            )
            .append_invoke_contract_function_op(
                contract_id=contract_id,
                function_name="execute_payment",
                parameters=[
                    scval.to_address(merchant_public_key),
                    scval.to_int128(amount_stroops),
                    scval.to_symbol(symbol_nonce),
                    scval.to_symbol(protocol.lower()[:16]),
                ],
            )
            .set_timeout(60)
            .build()
        )
        sim = self.server.simulate_transaction(tx)
        if sim.error:
            parsed = _decode_contract_error(sim.error)
            return {
                "would_succeed": False,
                "latest_ledger": sim.latest_ledger,
                **parsed,
            }
        return {
            "would_succeed": True,
            "latest_ledger": sim.latest_ledger,
            "min_resource_fee": sim.min_resource_fee,
        }

    def set_paused(
        self,
        owner_kp: Keypair,
        contract_id: str,
        paused: bool,
    ) -> dict[str, Any]:
        """Owner triggers on-chain emergency freeze/unfreeze."""
        source = self.server.load_account(owner_kp.public_key)
        tb = TransactionBuilder(
            source_account=source,
            network_passphrase=self.network_passphrase,
            base_fee=100_000,
        ).append_invoke_contract_function_op(
            contract_id=contract_id,
            function_name="set_paused",
            parameters=[scval.to_bool(paused)],
        )
        tx_hash, ledger, _ = self._submit_and_poll(tb, [owner_kp])
        return {
            "paused": paused,
            "tx_hash": tx_hash,
            "ledger": ledger,
            "stellar_expert_url": stellar_expert_tx_url(tx_hash),
            "stellar_lab_url": stellar_lab_tx_url(tx_hash),
        }

    def get_status(self, contract_id: str, source_public_key: str) -> dict[str, Any]:
        """Read-only zero-fee Soroban simulation of `get_status()` on Stellar Testnet."""
        source = self.server.load_account(source_public_key)
        tx = (
            TransactionBuilder(
                source_account=source,
                network_passphrase=self.network_passphrase,
                base_fee=100,
            )
            .append_invoke_contract_function_op(
                contract_id=contract_id,
                function_name="get_status",
                parameters=[],
            )
            .set_timeout(60)
            .build()
        )
        sim = self.server.simulate_transaction(tx)
        if sim.error:
            raise RuntimeError(f"get_status simulation error: {sim.error}")
        if not sim.results or not sim.results[0].xdr:
            raise RuntimeError("get_status returned empty simulation results")
        val = stellar_xdr.SCVal.from_xdr(sim.results[0].xdr)
        decoded = _scval_to_python(val, scval, Address)
        return {
            "contract_id": contract_id,
            "latest_ledger": sim.latest_ledger,
            "status": decoded,
            "stellar_expert_contract_url": stellar_expert_contract_url(contract_id),
            "stellar_lab_contract_url": stellar_lab_contract_url(contract_id),
        }


def load_local_testnet_context(env_path: str | Path = ".env.testnet.local") -> dict[str, str]:
    """Load non-empty Testnet settings from `.env.testnet.local` merged with process env."""
    cfg = load_env_file(env_path)
    for key in (
        "ORBITGUARD_CONTRACT_ID",
        "ORBITGUARD_OWNER_SECRET",
        "ORBITGUARD_AGENT_SECRET",
        "ORBITGUARD_OWNER_PUBLIC",
        "ORBITGUARD_AGENT_PUBLIC",
        "ORBITGUARD_MERCHANT_PUBLIC",
        "ORBITGUARD_UNLISTED_MERCHANT_PUBLIC",
        "ORBITGUARD_TOKEN_SAC",
    ):
        if os.environ.get(key):
            cfg[key] = os.environ[key]
    return cfg
