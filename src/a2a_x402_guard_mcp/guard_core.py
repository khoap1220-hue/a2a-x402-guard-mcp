"""Deterministic `x402` HTTP 402 & A2A `AP2` Payment Guard Core (`SPEC_CLASS_09` & `SPEC_CLASS_14`).

100% Python >= 3.10 standard library (`dependencies = []`):
- Zero IEEE-754 floating-point arithmetic for monetary amounts, fees, or slippage (`SPEC_CLASS_09`).
- Multi-chain CAIP-2 asset registry (`eip155:8453` Base USDC EIP-3009, `eip155:84532` Base Sepolia,
  `solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp` SPL USDC/SOL, `stacks:1` sBTC SIP-010).
- Thread-safe SQLite WAL (`BEGIN IMMEDIATE`) & stateless idempotency nonce / spend-cap enforcement.
- Pure-Python RFC 8032 Ed25519 + RFC 8785 JCS verification for AP2 mandates & A2A v1.0.1 AgentCards.
- Constant-time `hmac.compare_digest` / Ed25519 settlement webhook verification with DLP scrubbing.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import sqlite3
import threading
import time
from collections.abc import Mapping, Sequence
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any

from .ed25519_jcs import (
    audit_protojson_v1_keys,
    b64url_encode,
    decode_bytes_flexible,
    ed25519_public_key,
    ed25519_sign,
    ed25519_verify,
    jcs_canonicalize_bytes,
    parse_seed_input,
    sign_agent_card_ed25519,
    sign_jws_object_ed25519,
    verify_agent_card_jws,
    verify_jws_object_ed25519,
)

# ─── 1. Canonical CAIP-2 Networks & ISO-4217 / Crypto Minor-Unit Registry ─────

CURRENCY_EXPONENTS: dict[str, int] = {
    "JPY": 0,
    "VND": 0,
    "USD": 2,
    "EUR": 2,
    "KWD": 3,
    "USDC": 6,
    "sBTC": 8,
    "SOL": 9,
    "WEI": 18,
}

_CURRENCY_CANONICAL_LOOKUP: dict[str, str] = {
    "JPY": "JPY",
    "VND": "VND",
    "USD": "USD",
    "EUR": "EUR",
    "KWD": "KWD",
    "USDC": "USDC",
    "SBTC": "sBTC",
    "SOL": "SOL",
    "WEI": "WEI",
    "ETH": "WEI",
}

CAIP2_NETWORKS: dict[str, dict[str, Any]] = {
    "eip155:8453": {
        "name": "Base Mainnet",
        "family": "evm",
        "default_currency": "USDC",
        "decimals": 6,
        "settlement_scheme": "EIP-3009 TransferWithAuthorization",
        "trusted_assets": {
            "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913": {
                "symbol": "USDC",
                "checksum_address": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
                "decimals": 6,
                "eip712_name": "USD Coin",
                "eip712_version": "2",
            }
        },
    },
    "eip155:84532": {
        "name": "Base Sepolia Testnet",
        "family": "evm",
        "default_currency": "USDC",
        "decimals": 6,
        "settlement_scheme": "EIP-3009 TransferWithAuthorization",
        "trusted_assets": {
            "0x036cbd53842c5426634e7929541ec2318f3dcf7e": {
                "symbol": "USDC",
                "checksum_address": "0x036CbD53842c5426634e7929541eC2318f3dCF7e",
                "decimals": 6,
                "eip712_name": "USDC",
                "eip712_version": "2",
            }
        },
    },
    "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp": {
        "name": "Solana Mainnet-Beta",
        "family": "solana",
        "default_currency": "USDC",
        "decimals": 6,
        "settlement_scheme": "SPL Token TransferChecked",
        "trusted_assets": {
            "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v": {
                "symbol": "USDC",
                "checksum_address": "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v",
                "decimals": 6,
            },
            "So11111111111111111111111111111111111111112": {
                "symbol": "SOL",
                "checksum_address": "So11111111111111111111111111111111111111112",
                "decimals": 9,
            },
        },
    },
    "stacks:1": {
        "name": "Stacks Mainnet",
        "family": "stacks",
        "default_currency": "sBTC",
        "decimals": 8,
        "settlement_scheme": "SIP-010 sBTC Post-Condition Transfer",
        "trusted_assets": {
            "SM3VDXK3WZZSA84XXFKAFAF15NNZX32CTSG82JFQ4.sbtc-token": {
                "symbol": "sBTC",
                "checksum_address": "SM3VDXK3WZZSA84XXFKAFAF15NNZX32CTSG82JFQ4.sbtc-token",
                "decimals": 8,
            }
        },
    },
}

LEGACY_NETWORK_ALIASES: dict[str, str] = {
    "base": "eip155:8453",
    "base-mainnet": "eip155:8453",
    "base-sepolia": "eip155:84532",
    "solana": "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp",
    "solana-mainnet": "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp",
    "stacks": "stacks:1",
    "stacks-mainnet": "stacks:1",
}

DEFAULT_MAX_PER_TX_USDC_ATOMIC = 5_000_000  # 5.000000 USDC
DEFAULT_DAILY_CAP_USDC_ATOMIC = 50_000_000  # 50.000000 USDC

_LEDGER_LOCKS: dict[str, threading.Lock] = {}
_LEDGER_LOCKS_GUARD = threading.Lock()

_EIP3009_BYTES32_RE = re.compile(r"^0x[0-9a-fA-F]{64}$")
_DIGITS_ONLY_RE = re.compile(r"^-?\d+$")

# DLP patterns for `SPEC_CLASS_14` webhook scrubbing (zero literal tokens stored)
_WEBHOOK_SECRET_TOKEN_RE = re.compile(
    r"(?:(?<![A-Za-z0-9])(?:sk|rk|pk|whsec)_[A-Za-z0-9_-]{10,}"
    r"|(?<![A-Za-z0-9])sk-(?:proj-|ant-|svcacct-)?[A-Za-z0-9_-]{12,}"
    r"|(?<![A-Za-z0-9])gh[pousr]_[A-Za-z0-9_]{16,}"
    r"|Bearer\s+[A-Za-z0-9._\-]{12,})"
)
_PAN_CANDIDATE_RE = re.compile(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)")
_SENSITIVE_KEY_NAMES: frozenset[str] = frozenset(
    {
        "api_key",
        "apikey",
        "authorization",
        "card_number",
        "cvc",
        "cvv",
        "pan",
        "private_key",
        "secret",
        "secret_key",
        "x_api_key",
    }
)


class _FloatLiteralSentinel:
    """Marker injected via `json.loads(..., parse_float=...)` to catch raw JSON floats."""

    __slots__ = ("raw",)

    def __init__(self, raw: str) -> None:
        self.raw = raw


class SpecClass09Error(ValueError):
    """Raised when an IEEE-754 float, negative slippage, or sub-atomic dust violates `SPEC_CLASS_09`."""


def _get_ledger_lock(db_path: Path) -> threading.Lock:
    resolved = str(db_path.resolve())
    with _LEDGER_LOCKS_GUARD:
        lock = _LEDGER_LOCKS.get(resolved)
        if lock is None:
            lock = threading.Lock()
            _LEDGER_LOCKS[resolved] = lock
        return lock


def _require_strict_int(value: Any, field_name: str) -> int:
    """Parse an exact integer while strictly rejecting `bool`, `float`, and fractional strings."""
    if isinstance(value, bool):
        raise SpecClass09Error(
            f"SPEC_CLASS_09_FLOAT_REJECTED: `{field_name}` cannot be boolean ({value!r}); integer required."
        )
    if isinstance(value, (float, _FloatLiteralSentinel)):
        raw_repr = value.raw if isinstance(value, _FloatLiteralSentinel) else repr(value)
        raise SpecClass09Error(
            f"SPEC_CLASS_09_FLOAT_REJECTED: `{field_name}` received IEEE-754 float `{raw_repr}`; "
            "pass exact integer minor/atomic units."
        )
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        stripped = value.strip()
        if not stripped:
            raise SpecClass09Error(f"SPEC_CLASS_09_INVALID_INT: `{field_name}` is empty.")
        if "." in stripped or "e" in stripped.lower():
            raise SpecClass09Error(
                f"SPEC_CLASS_09_FLOAT_REJECTED: `{field_name}` received fractional/scientific string `{stripped}`; "
                "integer minor/atomic units required."
            )
        if _DIGITS_ONLY_RE.match(stripped):
            return int(stripped)
    raise SpecClass09Error(
        f"SPEC_CLASS_09_INVALID_INT: `{field_name}` must be an exact integer or digit string, got {value!r}."
    )


def _decode_json_or_b64_payload(raw_input: str | Mapping[str, Any]) -> tuple[Any, str]:
    """Decode raw JSON, base64 JSON, base64url JSON, or an in-memory Mapping with float trapping."""
    if isinstance(raw_input, Mapping):
        return raw_input, "dict"
    if not isinstance(raw_input, str) or not raw_input.strip():
        raise ValueError("Header value must be a non-empty JSON or base64/base64url string.")

    s = raw_input.strip()
    if s.startswith(("{", "[")):
        return json.loads(s, parse_float=_FloatLiteralSentinel), "json"

    clean = s.rstrip("=")
    padded = clean + "=" * (-len(clean) % 4)
    encoding_kind = "base64url" if ("-" in s or "_" in s or (len(s) % 4 != 0 and "=" not in s)) else "base64"
    try:
        raw_bytes = (
            base64.urlsafe_b64decode(padded.encode("ascii"))
            if encoding_kind == "base64url"
            else base64.b64decode(padded.encode("ascii"), validate=True)
        )
    except Exception:
        raw_bytes = base64.urlsafe_b64decode(padded.encode("ascii"))
        encoding_kind = "base64url"

    text = raw_bytes.decode("utf-8")
    return json.loads(text, parse_float=_FloatLiteralSentinel), encoding_kind


def _addresses_match(addr_a: str, addr_b: str, *, family: str) -> bool:
    if family == "evm":
        return addr_a.strip().lower() == addr_b.strip().lower()
    return addr_a.strip() == addr_b.strip()


def _resolve_default_max_tx_from_env() -> int:
    raw = os.environ.get("X402_DEFAULT_MAX_TX_USDC_ATOMIC", "").strip()
    if not raw or raw.startswith("${"):
        return DEFAULT_MAX_PER_TX_USDC_ATOMIC
    if _DIGITS_ONLY_RE.match(raw):
        parsed = int(raw)
        if parsed > 0:
            return parsed
    return DEFAULT_MAX_PER_TX_USDC_ATOMIC


# ─── 2. Tool 1: x402_inspect_payment_header ───────────────────────────────────


def inspect_x402_payment_header(
    header_value: str | Mapping[str, Any],
    *,
    header_name: str = "PAYMENT-REQUIRED",
    expected_payee: str = "",
    expected_caip2_network: str = "",
    max_acceptable_minor: int | str | None = None,
    reference_unix_ts: int | None = None,
    trusted_assets_only: bool = True,
) -> dict[str, Any]:
    """Parse and audit HTTP 402 `PAYMENT-REQUIRED`, `X-PAYMENT`, or `PAYMENT-SIGNATURE` headers."""
    ref_ts = int(time.time()) if reference_unix_ts is None else _require_strict_int(reference_unix_ts, "reference_unix_ts")
    ceiling_minor = (
        None
        if max_acceptable_minor is None or max_acceptable_minor == ""
        else _require_strict_int(max_acceptable_minor, "max_acceptable_minor")
    )

    normalized_hdr_name = header_name.strip().upper() or "PAYMENT-REQUIRED"
    decoded_obj, encoding_format = _decode_json_or_b64_payload(header_value)
    if not isinstance(decoded_obj, Mapping):
        raise ValueError("Decoded x402 header must be a JSON object.")

    findings: list[dict[str, str]] = []
    warnings: list[dict[str, str]] = []

    raw_entries: list[Mapping[str, Any]]
    if isinstance(decoded_obj.get("accepts"), list) and decoded_obj["accepts"]:
        raw_entries = [item for item in decoded_obj["accepts"] if isinstance(item, Mapping)]
        envelope_kind = "challenge_accepts_list"
    else:
        raw_entries = [decoded_obj]
        envelope_kind = (
            "payment_authorization"
            if isinstance(decoded_obj.get("payload"), Mapping)
            else "single_payment_descriptor"
        )

    inspected_options: list[dict[str, Any]] = []
    for idx, entry in enumerate(raw_entries):
        raw_net = str(entry.get("network") or entry.get("caip2Network") or "").strip()
        canonical_net = raw_net
        if raw_net.lower() in LEGACY_NETWORK_ALIASES:
            canonical_net = LEGACY_NETWORK_ALIASES[raw_net.lower()]
            warnings.append(
                {
                    "code": "LEGACY_NETWORK_ALIAS_NORMALIZED",
                    "option_index": str(idx),
                    "detail": f"Legacy network `{raw_net}` normalized to CAIP-2 `{canonical_net}`.",
                }
            )

        net_spec = CAIP2_NETWORKS.get(canonical_net)
        family = str(net_spec["family"]) if net_spec else "unknown"
        if net_spec is None:
            findings.append(
                {
                    "code": "UNSUPPORTED_CAIP2_NETWORK",
                    "severity": "ERROR",
                    "option_index": str(idx),
                    "detail": (
                        f"Network `{raw_net}` is not in supported CAIP-2 set "
                        f"{sorted(CAIP2_NETWORKS.keys())}."
                    ),
                }
            )

        if expected_caip2_network.strip() and canonical_net != expected_caip2_network.strip():
            findings.append(
                {
                    "code": "CAIP2_NETWORK_MISMATCH",
                    "severity": "ERROR",
                    "option_index": str(idx),
                    "detail": f"Expected CAIP-2 network `{expected_caip2_network.strip()}`, got `{canonical_net}`.",
                }
            )

        payload_map = entry.get("payload") if isinstance(entry.get("payload"), Mapping) else {}
        auth_map = payload_map.get("authorization") if isinstance(payload_map.get("authorization"), Mapping) else {}

        # Extract atomic amount candidate from challenge or EIP-3009 authorization
        amt_field_name = "amount"
        raw_amt: Any = None
        for candidate_key in ("maxAmountRequired", "amount", "value"):
            if candidate_key in entry:
                amt_field_name = candidate_key
                raw_amt = entry[candidate_key]
                break
        if raw_amt is None and "value" in auth_map:
            amt_field_name = "payload.authorization.value"
            raw_amt = auth_map["value"]

        parsed_amt: int | None = None
        if raw_amt is None:
            findings.append(
                {
                    "code": "MISSING_ATOMIC_AMOUNT",
                    "severity": "ERROR",
                    "option_index": str(idx),
                    "detail": "Missing integer atomic payment amount (`maxAmountRequired`, `amount`, or `authorization.value`).",
                }
            )
        else:
            try:
                parsed_amt = _require_strict_int(raw_amt, amt_field_name)
                if parsed_amt <= 0:
                    findings.append(
                        {
                            "code": "NON_POSITIVE_ATOMIC_AMOUNT",
                            "severity": "ERROR",
                            "option_index": str(idx),
                            "detail": f"`{amt_field_name}` must be strictly positive (> 0), got {parsed_amt}.",
                        }
                    )
                elif ceiling_minor is not None and parsed_amt > ceiling_minor:
                    findings.append(
                        {
                            "code": "AMOUNT_EXCEEDS_MAX_ACCEPTABLE",
                            "severity": "ERROR",
                            "option_index": str(idx),
                            "detail": f"Atomic amount `{parsed_amt}` exceeds caller ceiling `{ceiling_minor}`.",
                        }
                    )
            except SpecClass09Error as exc:
                findings.append(
                    {
                        "code": "NON_INTEGER_FLOAT_AMOUNT",
                        "severity": "CRITICAL",
                        "option_index": str(idx),
                        "detail": str(exc),
                    }
                )

        # Payee check
        payee = str(entry.get("payTo") or entry.get("payee") or auth_map.get("to") or "").strip()
        if not payee:
            findings.append(
                {
                    "code": "MISSING_PAYEE_ADDRESS",
                    "severity": "ERROR",
                    "option_index": str(idx),
                    "detail": "Payment descriptor is missing `payTo` / `authorization.to` recipient address.",
                }
            )
        elif expected_payee.strip() and not _addresses_match(payee, expected_payee.strip(), family=family):
            findings.append(
                {
                    "code": "PAYEE_MISMATCH",
                    "severity": "CRITICAL",
                    "option_index": str(idx),
                    "detail": f"Recipient `{payee}` does not match expected payee `{expected_payee.strip()}`.",
                }
            )

        # Trusted asset contract check
        raw_asset = str(entry.get("asset") or entry.get("token") or "").strip()
        matched_asset_meta: dict[str, Any] | None = None
        if net_spec is not None:
            trusted_map: Mapping[str, dict[str, Any]] = net_spec["trusted_assets"]
            lookup_key = raw_asset.lower() if family == "evm" else raw_asset
            matched_asset_meta = trusted_map.get(lookup_key)
            if not raw_asset:
                if envelope_kind != "payment_authorization":
                    findings.append(
                        {
                            "code": "MISSING_ASSET_CONTRACT",
                            "severity": "ERROR",
                            "option_index": str(idx),
                            "detail": f"Missing `asset` contract/mint identifier for `{canonical_net}`.",
                        }
                    )
            elif trusted_assets_only and matched_asset_meta is None:
                findings.append(
                    {
                        "code": "UNTRUSTED_ASSET_CONTRACT",
                        "severity": "CRITICAL",
                        "option_index": str(idx),
                        "detail": (
                            f"Asset `{raw_asset}` is not an approved canonical token contract on `{canonical_net}`."
                        ),
                    }
                )

        # EIP-3009 / Time-bound authorization window checks (`validAfter`, `validBefore`, `nonce`)
        valid_after_raw = auth_map.get("validAfter", entry.get("validAfter"))
        valid_before_raw = auth_map.get("validBefore", entry.get("validBefore"))
        valid_after_int: int | None = None
        valid_before_int: int | None = None

        if valid_after_raw is not None:
            try:
                valid_after_int = _require_strict_int(valid_after_raw, "validAfter")
                if valid_after_int > ref_ts:
                    findings.append(
                        {
                            "code": "FUTURE_VALID_AFTER",
                            "severity": "ERROR",
                            "option_index": str(idx),
                            "detail": f"`validAfter` ({valid_after_int}) is in the future relative to reference `{ref_ts}`.",
                        }
                    )
            except SpecClass09Error as exc:
                findings.append(
                    {
                        "code": "INVALID_VALID_AFTER",
                        "severity": "ERROR",
                        "option_index": str(idx),
                        "detail": str(exc),
                    }
                )

        if valid_before_raw is not None:
            try:
                valid_before_int = _require_strict_int(valid_before_raw, "validBefore")
                if valid_before_int <= ref_ts:
                    findings.append(
                        {
                            "code": "EXPIRED_VALID_BEFORE",
                            "severity": "ERROR",
                            "option_index": str(idx),
                            "detail": f"`validBefore` ({valid_before_int}) has expired at reference `{ref_ts}`.",
                        }
                    )
            except SpecClass09Error as exc:
                findings.append(
                    {
                        "code": "INVALID_VALID_BEFORE",
                        "severity": "ERROR",
                        "option_index": str(idx),
                        "detail": str(exc),
                    }
                )

        if valid_after_int is not None and valid_before_int is not None and valid_after_int >= valid_before_int:
            findings.append(
                {
                    "code": "INVERTED_VALIDITY_WINDOW",
                    "severity": "ERROR",
                    "option_index": str(idx),
                    "detail": f"`validAfter` ({valid_after_int}) must be strictly less than `validBefore` ({valid_before_int}).",
                }
            )

        nonce_val = auth_map.get("nonce")
        if nonce_val is not None and family == "evm" and not _EIP3009_BYTES32_RE.match(str(nonce_val).strip()):
            findings.append(
                {
                    "code": "MALFORMED_EIP3009_NONCE",
                    "severity": "ERROR",
                    "option_index": str(idx),
                    "detail": "EIP-3009 `TransferWithAuthorization` `nonce` must be a `0x`-prefixed 32-byte (64-hex) value.",
                }
            )

        human_amount: str | None = None
        if parsed_amt is not None and parsed_amt >= 0 and matched_asset_meta is not None:
            human_amount = convert_x402_atomic_units(
                amount=parsed_amt,
                currency=str(matched_asset_meta["symbol"]),
                direction="from_atomic",
            )["formatted_decimal"]
        elif parsed_amt is not None and parsed_amt >= 0 and net_spec is not None:
            human_amount = convert_x402_atomic_units(
                amount=parsed_amt,
                currency=str(net_spec["default_currency"]),
                direction="from_atomic",
            )["formatted_decimal"]

        inspected_options.append(
            {
                "option_index": idx,
                "scheme": str(entry.get("scheme") or "exact"),
                "caip2_network": canonical_net,
                "network_name": net_spec["name"] if net_spec else "Unknown",
                "settlement_scheme": net_spec["settlement_scheme"] if net_spec else "Unknown",
                "asset": raw_asset,
                "trusted_asset_symbol": matched_asset_meta["symbol"] if matched_asset_meta else None,
                "amount_atomic": parsed_amt,
                "formatted_amount": human_amount,
                "payee": payee,
                "valid_after": valid_after_int,
                "valid_before": valid_before_int,
            }
        )

    valid = len(findings) == 0
    return {
        "valid": valid,
        "status": "VERIFIED_X402_HEADER" if valid else "REJECTED_X402_HEADER",
        "header_name": normalized_hdr_name,
        "encoding_format": encoding_format,
        "envelope_kind": envelope_kind,
        "x402_version": decoded_obj.get("x402Version", 1),
        "reference_unix_ts": ref_ts,
        "options": inspected_options,
        "findings": findings,
        "warnings": warnings,
    }


# ─── 3. Tool 2: x402_enforce_spend_policy ─────────────────────────────────────


def _ensure_spend_ledger_schema(conn: sqlite3.Connection) -> None:
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    conn.execute("PRAGMA busy_timeout=5000")
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS x402_spend_ledger (
            idempotency_nonce TEXT PRIMARY KEY,
            day_bucket TEXT NOT NULL,
            payee TEXT NOT NULL,
            caip2_network TEXT NOT NULL,
            amount_minor INTEGER NOT NULL,
            net_minor INTEGER NOT NULL,
            fee_minor INTEGER NOT NULL,
            created_unix_ts INTEGER NOT NULL
        )
        """
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_x402_spend_day ON x402_spend_ledger(day_bucket)"
    )


def enforce_x402_spend_policy(
    *,
    amount_minor: Any,
    payee: str,
    caip2_network: str,
    idempotency_nonce: str,
    max_per_tx_minor: Any = None,
    daily_cap_minor: Any = DEFAULT_DAILY_CAP_USDC_ATOMIC,
    cumulative_spent_minor: Any = 0,
    fee_bps: Any = 0,
    slippage_bps: Any = 0,
    max_slippage_bps: Any = 100,
    allowed_payees: Sequence[str] | None = None,
    allowed_caip2_networks: Sequence[str] | None = None,
    seen_nonces: Sequence[str] | None = None,
    ledger_db_path: str | Path | None = None,
    commit_to_ledger: bool = True,
    day_bucket: str = "",
) -> dict[str, Any]:
    """Deterministic `SPEC_CLASS_09` spend-cap, integer fee/slippage, allowlist & nonce replay gate."""
    violations: list[dict[str, str]] = []

    try:
        amt = _require_strict_int(amount_minor, "amount_minor")
        eff_max_tx = (
            _resolve_default_max_tx_from_env()
            if max_per_tx_minor is None or max_per_tx_minor == ""
            else _require_strict_int(max_per_tx_minor, "max_per_tx_minor")
        )
        daily_cap = _require_strict_int(daily_cap_minor, "daily_cap_minor")
        base_cum = _require_strict_int(cumulative_spent_minor, "cumulative_spent_minor")
        fee = _require_strict_int(fee_bps, "fee_bps")
        slippage = _require_strict_int(slippage_bps, "slippage_bps")
        max_slippage = _require_strict_int(max_slippage_bps, "max_slippage_bps")
    except SpecClass09Error as exc:
        code = "SPEC_CLASS_09_FLOAT_REJECTED" if "FLOAT_REJECTED" in str(exc) else "SPEC_CLASS_09_INVALID_INT"
        return {
            "allowed": False,
            "decision": "DENY",
            "primary_reason": code,
            "violations": [{"code": code, "detail": str(exc)}],
        }

    if amt <= 0:
        violations.append({"code": "NON_POSITIVE_AMOUNT", "detail": f"`amount_minor` must be > 0, got {amt}."})
    if eff_max_tx <= 0:
        violations.append({"code": "INVALID_MAX_PER_TX", "detail": f"`max_per_tx_minor` must be > 0, got {eff_max_tx}."})
    if daily_cap <= 0:
        violations.append({"code": "INVALID_DAILY_CAP", "detail": f"`daily_cap_minor` must be > 0, got {daily_cap}."})
    if base_cum < 0:
        violations.append(
            {"code": "NEGATIVE_CUMULATIVE_SPENT", "detail": f"`cumulative_spent_minor` cannot be negative ({base_cum})."}
        )
    if fee < 0 or fee > 10_000:
        violations.append(
            {"code": "SPEC_CLASS_09_INVALID_FEE_BPS", "detail": f"`fee_bps` must be in [0, 10000], got {fee}."}
        )
    if slippage < 0:
        violations.append(
            {
                "code": "SPEC_CLASS_09_NEGATIVE_SLIPPAGE",
                "detail": f"Negative `slippage_bps` ({slippage}) is forbidden by SPEC_CLASS_09.",
            }
        )
    elif slippage > max_slippage:
        violations.append(
            {
                "code": "SLIPPAGE_EXCEEDS_CEILING",
                "detail": f"`slippage_bps` ({slippage}) exceeds `max_slippage_bps` ({max_slippage}).",
            }
        )

    # Exact integer basis-point math (`SPEC_CLASS_09`: zero floats!)
    safe_fee = min(max(fee, 0), 10_000)
    safe_slip = max(slippage, 0)
    net_minor = (amt * (10_000 - safe_fee)) // 10_000
    fee_minor = amt - net_minor
    max_with_slippage_minor = (amt * (10_000 + safe_slip)) // 10_000

    clean_payee = str(payee or "").strip()
    clean_net = str(caip2_network or "").strip()
    clean_nonce = str(idempotency_nonce or "").strip()

    if not clean_payee:
        violations.append({"code": "MISSING_PAYEE", "detail": "`payee` must be non-empty."})
    if not clean_nonce:
        violations.append({"code": "MISSING_IDEMPOTENCY_NONCE", "detail": "`idempotency_nonce` must be non-empty."})

    permitted_nets = (
        [str(n).strip() for n in allowed_caip2_networks if str(n).strip()]
        if allowed_caip2_networks is not None
        else sorted(CAIP2_NETWORKS.keys())
    )
    if clean_net not in permitted_nets:
        violations.append(
            {
                "code": "NETWORK_NOT_ALLOWLISTED",
                "detail": f"CAIP-2 network `{clean_net}` is not in allowed set {permitted_nets}.",
            }
        )

    family = CAIP2_NETWORKS[clean_net]["family"] if clean_net in CAIP2_NETWORKS else ("evm" if clean_net.startswith("eip155:") else "exact")
    if allowed_payees is not None:
        allow_list = [str(p).strip() for p in allowed_payees if str(p).strip()]
        if allow_list and not any(_addresses_match(clean_payee, candidate, family=family) for candidate in allow_list):
            violations.append(
                {
                    "code": "PAYEE_NOT_ALLOWLISTED",
                    "detail": f"Payee `{clean_payee}` is not in `allowed_payees`.",
                }
            )

    if amt > eff_max_tx:
        violations.append(
            {
                "code": "EXCEEDS_PER_TX_CAP",
                "detail": f"`amount_minor` ({amt}) exceeds `max_per_tx_minor` ({eff_max_tx}).",
            }
        )

    if seen_nonces and clean_nonce in {str(n).strip() for n in seen_nonces}:
        violations.append(
            {
                "code": "IDEMPOTENCY_NONCE_REPLAY",
                "detail": f"Idempotency nonce `{clean_nonce}` was already consumed in `seen_nonces`.",
            }
        )

    eff_day = day_bucket.strip() or datetime.now(timezone.utc).strftime("%Y-%m-%d")
    ledger_committed = False
    ledger_day_spent = 0

    if ledger_db_path is not None and str(ledger_db_path).strip():
        db_file = Path(str(ledger_db_path).strip())
        db_file.parent.mkdir(parents=True, exist_ok=True)
        lock = _get_ledger_lock(db_file)
        with lock:
            conn = sqlite3.connect(str(db_file), timeout=10.0, isolation_level=None)
            try:
                _ensure_spend_ledger_schema(conn)
                conn.execute("BEGIN IMMEDIATE")
                dup_row = conn.execute(
                    "SELECT 1 FROM x402_spend_ledger WHERE idempotency_nonce = ?",
                    (clean_nonce,),
                ).fetchone()
                if dup_row is not None and not any(v["code"] == "IDEMPOTENCY_NONCE_REPLAY" for v in violations):
                    violations.append(
                        {
                            "code": "IDEMPOTENCY_NONCE_REPLAY",
                            "detail": f"Idempotency nonce `{clean_nonce}` already exists in SQLite WAL ledger.",
                        }
                    )

                sum_row = conn.execute(
                    "SELECT COALESCE(SUM(amount_minor), 0) FROM x402_spend_ledger WHERE day_bucket = ?",
                    (eff_day,),
                ).fetchone()
                ledger_day_spent = int(sum_row[0]) if sum_row is not None else 0
                projected_total = base_cum + ledger_day_spent + amt
                if projected_total > daily_cap:
                    violations.append(
                        {
                            "code": "EXCEEDS_DAILY_CAP",
                            "detail": (
                                f"Projected daily spend `{projected_total}` exceeds `daily_cap_minor` (`{daily_cap}`)."
                            ),
                        }
                    )

                if not violations and commit_to_ledger:
                    conn.execute(
                        """
                        INSERT INTO x402_spend_ledger (
                            idempotency_nonce, day_bucket, payee, caip2_network,
                            amount_minor, net_minor, fee_minor, created_unix_ts
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            clean_nonce,
                            eff_day,
                            clean_payee,
                            clean_net,
                            amt,
                            net_minor,
                            fee_minor,
                            int(time.time()),
                        ),
                    )
                    conn.execute("COMMIT")
                    ledger_committed = True
                    ledger_day_spent += amt
                else:
                    conn.execute("ROLLBACK")
            except Exception:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise
            finally:
                conn.close()
    else:
        projected_total = base_cum + amt
        if projected_total > daily_cap:
            violations.append(
                {
                    "code": "EXCEEDS_DAILY_CAP",
                    "detail": f"Projected daily spend `{projected_total}` exceeds `daily_cap_minor` (`{daily_cap}`).",
                }
            )

    allowed = len(violations) == 0
    total_spent_after = (base_cum + ledger_day_spent) if ledger_committed else (base_cum + ledger_day_spent + (amt if allowed else 0))
    return {
        "allowed": allowed,
        "decision": "ALLOW" if allowed else "DENY",
        "primary_reason": "POLICY_PASS" if allowed else violations[0]["code"],
        "amount_minor": amt,
        "fee_bps": fee,
        "fee_minor": fee_minor,
        "net_minor": net_minor,
        "slippage_bps": slippage,
        "max_with_slippage_minor": max_with_slippage_minor,
        "max_per_tx_minor": eff_max_tx,
        "daily_cap_minor": daily_cap,
        "projected_daily_spent_minor": total_spent_after if allowed else (base_cum + ledger_day_spent),
        "remaining_daily_budget_minor": max(0, daily_cap - (total_spent_after if allowed else (base_cum + ledger_day_spent))),
        "day_bucket": eff_day,
        "ledger_committed": ledger_committed,
        "violations": violations,
    }


# ─── 4. Tool 3: ap2_verify_cart_mandate ───────────────────────────────────────


def _find_float_paths(value: Any, prefix: str = "") -> list[str]:
    """Recursively locate any IEEE-754 `float` or `_FloatLiteralSentinel` inside a JSON object."""
    hits: list[str] = []
    if isinstance(value, (float, _FloatLiteralSentinel)) and not isinstance(value, bool):
        hits.append(prefix or "<root>")
    elif isinstance(value, Mapping):
        for k, v in value.items():
            sub = f"{prefix}.{k}" if prefix else str(k)
            hits.extend(_find_float_paths(v, sub))
    elif isinstance(value, (list, tuple)):
        for idx, item in enumerate(value):
            hits.extend(_find_float_paths(item, f"{prefix}[{idx}]"))
    return hits


def sign_ap2_mandate(
    mandate: Mapping[str, Any],
    *,
    seed: str | bytes | None = None,
    kid: str = "ap2-mandate-ed25519-1",
    mode: str = "jws",
) -> dict[str, Any]:
    """Sign an AP2 `IntentMandate` or `CartMandate` with pure-Python RFC 8032 Ed25519 + RFC 8785 JCS."""
    float_paths = _find_float_paths(mandate)
    if float_paths:
        raise SpecClass09Error(f"SPEC_CLASS_09_FLOAT_REJECTED in mandate fields: {float_paths}")

    seed32, _ = parse_seed_input(seed)
    pub32 = ed25519_public_key(seed32)
    if mode == "detached_field":
        unsigned = {k: v for k, v in mandate.items() if k not in ("signature", "signatures")}
        jcs_bytes = jcs_canonicalize_bytes(unsigned)
        sig64 = ed25519_sign(seed32, jcs_bytes)
        signed = dict(unsigned)
        signed["signature"] = b64url_encode(sig64)
        return {
            "signed_mandate": signed,
            "public_key_b64url": b64url_encode(pub32),
            "jwks": {"keys": [{"kty": "OKP", "crv": "Ed25519", "kid": kid, "use": "sig", "alg": "EdDSA", "x": b64url_encode(pub32)}]},
        }

    signed_jws, jwks_doc = sign_jws_object_ed25519(
        mandate,
        seed32=seed32,
        kid=kid,
        cty="application/ap2-mandate+json",
    )
    return {
        "signed_mandate": signed_jws,
        "public_key_b64url": b64url_encode(pub32),
        "jwks": jwks_doc,
    }


def verify_ap2_cart_mandate(
    mandate_json: str | Mapping[str, Any],
    *,
    expected_payee_id: str = "",
    public_key: str = "",
    jwks_json: str | Mapping[str, Any] | None = None,
    intent_mandate_json: str | Mapping[str, Any] | None = None,
    human_confirmation_threshold_minor: Any = None,
    reference_unix_ts: int | None = None,
    require_signature: bool = True,
) -> dict[str, Any]:
    """Verify A2A AP2 `IntentMandate` & `CartMandate` math, ISO-4217/crypto decimals, TTL & Ed25519 JCS sig."""
    ref_ts = int(time.time()) if reference_unix_ts is None else _require_strict_int(reference_unix_ts, "reference_unix_ts")
    mandate_obj, _ = _decode_json_or_b64_payload(mandate_json)
    if not isinstance(mandate_obj, Mapping):
        raise ValueError("AP2 mandate must be a JSON object.")

    findings: list[dict[str, str]] = []

    float_hits = _find_float_paths(mandate_obj)
    if float_hits:
        findings.append(
            {
                "code": "SPEC_CLASS_09_FLOAT_IN_MANDATE",
                "severity": "CRITICAL",
                "detail": f"IEEE-754 float values forbidden in AP2 mandate at {float_hits}.",
            }
        )

    mandate_type = str(mandate_obj.get("type") or mandate_obj.get("mandate_type") or "CartMandate").strip()
    raw_currency = str(mandate_obj.get("currency") or "").strip()
    canonical_currency = _CURRENCY_CANONICAL_LOOKUP.get(raw_currency.upper())
    expected_exponent: int | None = None

    if canonical_currency is None:
        findings.append(
            {
                "code": "UNSUPPORTED_CURRENCY",
                "severity": "ERROR",
                "detail": f"Currency `{raw_currency}` is not in supported minor-unit table {sorted(CURRENCY_EXPONENTS.keys())}.",
            }
        )
    else:
        expected_exponent = CURRENCY_EXPONENTS[canonical_currency]
        declared_exp = mandate_obj.get("currency_exponent", mandate_obj.get("decimals"))
        if declared_exp is not None:
            try:
                dec_exp_int = _require_strict_int(declared_exp, "currency_exponent")
                if dec_exp_int != expected_exponent:
                    findings.append(
                        {
                            "code": "CURRENCY_EXPONENT_MISMATCH",
                            "severity": "CRITICAL",
                            "detail": (
                                f"Mandate declared exponent `{dec_exp_int}` for `{canonical_currency}`, "
                                f"expected `{expected_exponent}`."
                            ),
                        }
                    )
            except SpecClass09Error as exc:
                findings.append({"code": "INVALID_CURRENCY_EXPONENT", "severity": "ERROR", "detail": str(exc)})

    payee_id = str(mandate_obj.get("payee_id") or mandate_obj.get("merchant_id") or "").strip()
    if not payee_id:
        findings.append({"code": "MISSING_PAYEE_ID", "severity": "ERROR", "detail": "Mandate is missing `payee_id`."})
    elif expected_payee_id.strip() and payee_id != expected_payee_id.strip():
        findings.append(
            {
                "code": "PAYEE_ID_MISMATCH",
                "severity": "CRITICAL",
                "detail": f"Mandate `payee_id` `{payee_id}` does not match expected `{expected_payee_id.strip()}`.",
            }
        )

    # TTL checks
    expires_raw = mandate_obj.get("expires_at_unix", mandate_obj.get("expires_at"))
    issued_raw = mandate_obj.get("issued_at_unix", mandate_obj.get("issued_at"))
    expires_int: int | None = None
    issued_int: int | None = None
    if expires_raw is None:
        findings.append({"code": "MISSING_EXPIRY", "severity": "ERROR", "detail": "Mandate requires `expires_at_unix`."})
    else:
        try:
            expires_int = _require_strict_int(expires_raw, "expires_at_unix")
            if expires_int <= ref_ts:
                findings.append(
                    {
                        "code": "MANDATE_EXPIRED",
                        "severity": "ERROR",
                        "detail": f"Mandate `expires_at_unix` ({expires_int}) expired at reference `{ref_ts}`.",
                    }
                )
        except SpecClass09Error as exc:
            findings.append({"code": "INVALID_EXPIRY", "severity": "ERROR", "detail": str(exc)})

    if issued_raw is not None:
        try:
            issued_int = _require_strict_int(issued_raw, "issued_at_unix")
            if expires_int is not None and issued_int > expires_int:
                findings.append(
                    {
                        "code": "INVERTED_MANDATE_TTL",
                        "severity": "ERROR",
                        "detail": f"`issued_at_unix` ({issued_int}) exceeds `expires_at_unix` ({expires_int}).",
                    }
                )
        except SpecClass09Error as exc:
            findings.append({"code": "INVALID_ISSUED_AT", "severity": "ERROR", "detail": str(exc)})

    # Line-item & total minor-unit conservation
    computed_items_sum = 0
    effective_total_minor = 0
    raw_items = mandate_obj.get("items", mandate_obj.get("line_items"))

    if mandate_type == "IntentMandate" and raw_items is None:
        raw_max = mandate_obj.get("max_amount_minor", mandate_obj.get("total_amount_minor"))
        try:
            effective_total_minor = _require_strict_int(raw_max, "max_amount_minor")
            if effective_total_minor <= 0:
                findings.append(
                    {
                        "code": "NON_POSITIVE_INTENT_MAX",
                        "severity": "ERROR",
                        "detail": f"`max_amount_minor` must be > 0, got {effective_total_minor}.",
                    }
                )
        except SpecClass09Error as exc:
            findings.append({"code": "INVALID_INTENT_MAX", "severity": "CRITICAL", "detail": str(exc)})
    else:
        if not isinstance(raw_items, list) or len(raw_items) == 0:
            findings.append(
                {
                    "code": "EMPTY_CART_LINE_ITEMS",
                    "severity": "ERROR",
                    "detail": "`CartMandate` requires at least one line item in `items`.",
                }
            )
        else:
            for idx, item in enumerate(raw_items):
                if not isinstance(item, Mapping):
                    findings.append(
                        {"code": "MALFORMED_LINE_ITEM", "severity": "ERROR", "detail": f"Item[{idx}] must be an object."}
                    )
                    continue
                try:
                    qty = _require_strict_int(item.get("quantity", 1), f"items[{idx}].quantity")
                    unit_minor = _require_strict_int(item.get("unit_price_minor"), f"items[{idx}].unit_price_minor")
                    if qty <= 0 or unit_minor < 0:
                        findings.append(
                            {
                                "code": "INVALID_LINE_ITEM_QUANTITY_OR_PRICE",
                                "severity": "ERROR",
                                "detail": f"Item[{idx}] requires `quantity > 0` and `unit_price_minor >= 0`.",
                            }
                        )
                        continue
                    expected_line_sub = qty * unit_minor
                    if "subtotal_minor" in item:
                        declared_sub = _require_strict_int(item["subtotal_minor"], f"items[{idx}].subtotal_minor")
                        if declared_sub != expected_line_sub:
                            findings.append(
                                {
                                    "code": "LINE_ITEM_SUBTOTAL_MISMATCH",
                                    "severity": "CRITICAL",
                                    "detail": (
                                        f"Item[{idx}] `subtotal_minor` ({declared_sub}) != "
                                        f"`quantity * unit_price_minor` ({expected_line_sub})."
                                    ),
                                }
                            )
                    computed_items_sum += expected_line_sub
                except SpecClass09Error as exc:
                    findings.append({"code": "INVALID_LINE_ITEM_MATH", "severity": "CRITICAL", "detail": str(exc)})

        try:
            tax_minor = _require_strict_int(mandate_obj.get("tax_minor", 0), "tax_minor")
            discount_minor = _require_strict_int(mandate_obj.get("discount_minor", 0), "discount_minor")
            declared_total = _require_strict_int(mandate_obj.get("total_amount_minor"), "total_amount_minor")
            if tax_minor < 0 or discount_minor < 0 or declared_total <= 0:
                findings.append(
                    {
                        "code": "NON_POSITIVE_OR_NEGATIVE_TOTALS",
                        "severity": "ERROR",
                        "detail": "`total_amount_minor` must be > 0 and `tax_minor`/`discount_minor` >= 0.",
                    }
                )
            expected_total = computed_items_sum + tax_minor - discount_minor
            effective_total_minor = declared_total
            if declared_total != expected_total:
                findings.append(
                    {
                        "code": "LINE_ITEM_SUM_MISMATCH",
                        "severity": "CRITICAL",
                        "detail": (
                            f"Declared `total_amount_minor` ({declared_total}) != computed integer total "
                            f"({expected_total} = items {computed_items_sum} + tax {tax_minor} - discount {discount_minor})."
                        ),
                    }
                )
        except SpecClass09Error as exc:
            findings.append({"code": "INVALID_CART_TOTAL", "severity": "CRITICAL", "detail": str(exc)})

    # Optional parent IntentMandate cross-check
    if intent_mandate_json is not None and intent_mandate_json != "":
        intent_obj, _ = _decode_json_or_b64_payload(intent_mandate_json)
        if isinstance(intent_obj, Mapping):
            try:
                intent_cap = _require_strict_int(intent_obj.get("max_amount_minor"), "intent_mandate.max_amount_minor")
                if effective_total_minor > intent_cap:
                    findings.append(
                        {
                            "code": "EXCEEDS_INTENT_MANDATE_CAP",
                            "severity": "CRITICAL",
                            "detail": f"Cart total `{effective_total_minor}` exceeds `IntentMandate.max_amount_minor` `{intent_cap}`.",
                        }
                    )
            except SpecClass09Error as exc:
                findings.append({"code": "INVALID_INTENT_MANDATE", "severity": "ERROR", "detail": str(exc)})
            intent_curr = str(intent_obj.get("currency") or "").strip().upper()
            if intent_curr and raw_currency.upper() != intent_curr:
                findings.append(
                    {
                        "code": "INTENT_CURRENCY_MISMATCH",
                        "severity": "CRITICAL",
                        "detail": f"Cart currency `{raw_currency}` != IntentMandate currency `{intent_curr}`.",
                    }
                )
            intent_payee = str(intent_obj.get("payee_id") or "").strip()
            if intent_payee and payee_id != intent_payee:
                findings.append(
                    {
                        "code": "INTENT_PAYEE_MISMATCH",
                        "severity": "CRITICAL",
                        "detail": f"Cart `payee_id` `{payee_id}` != IntentMandate `payee_id` `{intent_payee}`.",
                    }
                )

    # Human confirmation threshold check
    threshold_raw = (
        human_confirmation_threshold_minor
        if human_confirmation_threshold_minor is not None and human_confirmation_threshold_minor != ""
        else mandate_obj.get("human_confirmation_threshold_minor")
    )
    requires_human_confirmation = False
    if threshold_raw is not None and threshold_raw != "":
        try:
            threshold_int = _require_strict_int(threshold_raw, "human_confirmation_threshold_minor")
            human_confirmed = bool(mandate_obj.get("human_confirmed", False))
            if effective_total_minor > threshold_int and not human_confirmed:
                requires_human_confirmation = True
                findings.append(
                    {
                        "code": "HUMAN_CONFIRMATION_REQUIRED",
                        "severity": "ERROR",
                        "detail": (
                            f"Mandate amount `{effective_total_minor}` exceeds `human_confirmation_threshold_minor` "
                            f"`{threshold_int}` without `human_confirmed=True`."
                        ),
                    }
                )
        except SpecClass09Error as exc:
            findings.append({"code": "INVALID_HUMAN_THRESHOLD", "severity": "ERROR", "detail": str(exc)})

    # Pure-Python RFC 8032 Ed25519 + RFC 8785 JCS signature check
    jwks_obj: Mapping[str, Any] | None = None
    if jwks_json is not None and jwks_json != "":
        parsed_jwks, _ = _decode_json_or_b64_payload(jwks_json)
        if isinstance(parsed_jwks, Mapping):
            jwks_obj = parsed_jwks

    if public_key.strip() and jwks_obj is None:
        pub_bytes = decode_bytes_flexible(public_key.strip(), expected_len=32)
        jwks_obj = {
            "keys": [
                {
                    "kty": "OKP",
                    "crv": "Ed25519",
                    "kid": str(mandate_obj.get("kid") or "ap2-inline"),
                    "use": "sig",
                    "alg": "EdDSA",
                    "x": b64url_encode(pub_bytes),
                }
            ]
        }

    sig_status = "UNSIGNED"
    sig_verified = False
    jcs_sha256 = ""

    if not float_hits:
        unsigned_clean = {k: v for k, v in mandate_obj.items() if k not in ("signature", "signatures")}
        jcs_bytes = jcs_canonicalize_bytes(unsigned_clean)
        jcs_sha256 = hashlib.sha256(jcs_bytes).hexdigest()

        if isinstance(mandate_obj.get("signatures"), list) and mandate_obj["signatures"]:
            jws_res = verify_jws_object_ed25519(mandate_obj, jwks_obj)
            sig_verified = bool(jws_res["verified"])
            sig_status = str(jws_res["status"])
        elif isinstance(mandate_obj.get("signature"), str) and mandate_obj["signature"].strip():
            try:
                sig64 = decode_bytes_flexible(mandate_obj["signature"].strip(), expected_len=64)
                candidate_pubs: list[bytes] = []
                if public_key.strip():
                    candidate_pubs.append(decode_bytes_flexible(public_key.strip(), expected_len=32))
                elif jwks_obj and isinstance(jwks_obj.get("keys"), list):
                    for k_entry in jwks_obj["keys"]:
                        if isinstance(k_entry, Mapping) and k_entry.get("crv") == "Ed25519" and k_entry.get("x"):
                            candidate_pubs.append(decode_bytes_flexible(str(k_entry["x"]), expected_len=32))
                if not candidate_pubs:
                    sig_status = "MISSING_PUBLIC_KEY"
                elif any(ed25519_verify(pub, jcs_bytes, sig64) for pub in candidate_pubs):
                    sig_verified = True
                    sig_status = "VERIFIED_ED25519_JCS"
                else:
                    sig_status = "INVALID_SIGNATURE"
            except Exception as exc:
                sig_status = f"SIGNATURE_DECODE_ERROR:{type(exc).__name__}"

    if require_signature and not sig_verified:
        findings.append(
            {
                "code": "AP2_SIGNATURE_UNVERIFIED",
                "severity": "CRITICAL",
                "detail": f"AP2 mandate Ed25519 + RFC 8785 JCS signature verification failed (`{sig_status}`).",
            }
        )

    valid = len(findings) == 0
    return {
        "valid": valid,
        "status": "VERIFIED_AP2_MANDATE" if valid else "REJECTED_AP2_MANDATE",
        "mandate_type": mandate_type,
        "currency": canonical_currency or raw_currency,
        "currency_exponent": expected_exponent,
        "payee_id": payee_id,
        "computed_items_sum_minor": computed_items_sum,
        "effective_total_minor": effective_total_minor,
        "requires_human_confirmation": requires_human_confirmation,
        "signature_verified": sig_verified,
        "signature_status": sig_status,
        "jcs_sha256": jcs_sha256,
        "findings": findings,
    }


# ─── 5. Tool 4: x402_scaffold_agent_card_extension ────────────────────────────


def scaffold_x402_agent_card_extension(
    *,
    agent_name: str,
    description: str,
    endpoint_url: str,
    payee_address: str,
    price_minor: Any,
    caip2_network: str = "eip155:8453",
    skill_id: str = "paid-a2a-skill",
    skill_name: str = "Paid A2A x402 Skill",
    protocol_binding: str = "JSONRPC",
    max_timeout_seconds: int = 300,
    enable_ap2_extension: bool = True,
    organization: str = "",
    provider_url: str = "",
    documentation_url: str = "https://khoaphan.dev/a2a-iq/",
    kid: str = "",
    seed: str = "",
) -> dict[str, Any]:
    """Generate HTTP 402 `PAYMENT-REQUIRED` headers & `S4-REJECT-005`-safe signed A2A v1.0.1 `agent-card.json`."""
    amt_minor = _require_strict_int(price_minor, "price_minor")
    if amt_minor <= 0:
        raise SpecClass09Error(f"`price_minor` must be > 0, got {amt_minor}.")
    timeout_sec = _require_strict_int(max_timeout_seconds, "max_timeout_seconds")
    if timeout_sec <= 0:
        raise ValueError("`max_timeout_seconds` must be > 0.")

    ep = endpoint_url.strip()
    if not ep.startswith("https://"):
        raise ValueError("`endpoint_url` must be an `https://` URL for A2A v1.0.1 production nodes.")

    net_key = LEGACY_NETWORK_ALIASES.get(caip2_network.strip().lower(), caip2_network.strip())
    if net_key not in CAIP2_NETWORKS:
        raise ValueError(f"Unsupported `caip2_network` `{caip2_network}`; supported: {sorted(CAIP2_NETWORKS.keys())}")

    net_spec = CAIP2_NETWORKS[net_key]
    primary_asset_meta = next(iter(net_spec["trusted_assets"].values()))
    asset_address = str(primary_asset_meta["checksum_address"])
    asset_symbol = str(primary_asset_meta["symbol"])
    clean_payee = payee_address.strip()
    if not clean_payee:
        raise ValueError("`payee_address` must be non-empty.")

    human_price = convert_x402_atomic_units(
        amount=amt_minor,
        currency=asset_symbol,
        direction="from_atomic",
    )["formatted_decimal"]

    extra_block: dict[str, Any] = {
        "symbol": asset_symbol,
        "decimals": int(primary_asset_meta["decimals"]),
        "formattedPrice": f"{human_price} {asset_symbol}",
    }
    if "eip712_name" in primary_asset_meta:
        extra_block["name"] = primary_asset_meta["eip712_name"]
        extra_block["version"] = primary_asset_meta["eip712_version"]

    payment_required_obj: dict[str, Any] = {
        "x402Version": 2,
        "error": "PAYMENT_REQUIRED",
        "resource": {
            "url": ep,
            "description": f"{skill_name} ({human_price} {asset_symbol} per A2A request)",
            "mimeType": "application/json",
        },
        "accepts": [
            {
                "scheme": "exact",
                "network": net_key,
                "asset": asset_address,
                "amount": str(amt_minor),
                "maxAmountRequired": str(amt_minor),
                "payTo": clean_payee,
                "maxTimeoutSeconds": timeout_sec,
                "extra": extra_block,
            }
        ],
    }
    payment_required_json = json.dumps(payment_required_obj, separators=(",", ":"), sort_keys=True)
    payment_required_b64 = base64.b64encode(payment_required_json.encode("utf-8")).decode("ascii")
    payment_required_b64url = b64url_encode(payment_required_json.encode("utf-8"))

    extensions: list[dict[str, Any]] = [
        {
            "uri": "https://x402.org/spec/a2a-v1",
            "description": f"HTTP 402 x402 exact atomic settlement ({human_price} {asset_symbol} on {net_key}).",
            "required": False,
            "params": {
                "x402Version": 2,
                "caip2Network": net_key,
                "asset": asset_address,
                "assetSymbol": asset_symbol,
                "priceAtomic": str(amt_minor),
                "payTo": clean_payee,
                "headerName": "PAYMENT-REQUIRED",
            },
        }
    ]
    if enable_ap2_extension:
        extensions.append(
            {
                "uri": "https://agentpayments.org/spec/ap2-v1",
                "description": "A2A Agent Payments Protocol (AP2) Ed25519 + RFC 8785 JCS CartMandate verification.",
                "required": False,
                "params": {
                    "supportedMandates": ["IntentMandate", "CartMandate"],
                    "signatureProfile": "RFC8032-Ed25519-RFC8785-JCS",
                    "currency": asset_symbol,
                    "currencyExponent": int(primary_asset_meta["decimals"]),
                },
            }
        )

    unsigned_card: dict[str, Any] = {
        "name": agent_name.strip(),
        "description": description.strip(),
        "version": "1.0.0",
        "documentationUrl": documentation_url.strip() or "https://khoaphan.dev/a2a-iq/",
        "supportedInterfaces": [
            {
                "url": ep,
                "protocolBinding": protocol_binding.strip() or "JSONRPC",
                "protocolVersion": "1.0",
            }
        ],
        "capabilities": {
            "streaming": False,
            "pushNotifications": False,
            "extendedAgentCard": False,
            "extensions": extensions,
        },
        "defaultInputModes": ["application/json", "text/plain"],
        "defaultOutputModes": ["application/json", "text/markdown"],
        "skills": [
            {
                "id": skill_id.strip(),
                "name": skill_name.strip(),
                "description": f"{description.strip()} Priced via x402 at {human_price} {asset_symbol} ({amt_minor} atomic units on {net_key}).",
                "tags": ["a2a", "x402", "micropayments", asset_symbol.lower(), net_key],
                "examples": [
                    f"Invoke {skill_id.strip()} with X-PAYMENT authorization for {amt_minor} {asset_symbol} atomic units."
                ],
                "inputModes": ["application/json", "text/plain"],
                "outputModes": ["application/json", "text/markdown"],
            }
        ],
    }
    if organization.strip() or provider_url.strip():
        unsigned_card["provider"] = {
            "organization": organization.strip() or agent_name.strip(),
            "url": provider_url.strip() or ep,
        }

    seed32, is_ephemeral = parse_seed_input(seed or None)
    pub32 = ed25519_public_key(seed32)
    eff_kid = kid.strip() or f"a2a-x402-ed25519-{hashlib.sha256(pub32).hexdigest()[:12]}"

    signed_card, jwks_doc = sign_agent_card_ed25519(unsigned_card, seed32=seed32, kid=eff_kid, strict_v1=True)
    proto_audit = audit_protojson_v1_keys(signed_card)
    jws_verify = verify_agent_card_jws(signed_card, jwks_doc)

    return {
        "http_402_headers": {
            "status_code": 402,
            "PAYMENT-REQUIRED": payment_required_b64,
            "PAYMENT-REQUIRED-BASE64URL": payment_required_b64url,
            "decoded_json": payment_required_obj,
        },
        "bundle_files": {
            "/.well-known/agent-card.json": signed_card,
            "/.well-known/jwks.json": jwks_doc,
        },
        "protojson_s4_audit": proto_audit,
        "jws_verification": jws_verify,
        "ephemeral_signing_key_used": is_ephemeral,
    }


# ─── 6. Tool 5: x402_convert_atomic_units ─────────────────────────────────────


def convert_x402_atomic_units(
    *,
    amount: Any,
    currency: str,
    direction: str = "to_atomic",
    allow_negative: bool = False,
) -> dict[str, Any]:
    """Exact `Decimal` <-> integer minor/atomic unit converter (`0`/`2`/`3`/`6`/`8`/`9`/`18` decimals)."""
    if isinstance(amount, (bool, float, _FloatLiteralSentinel)):
        raise SpecClass09Error(
            f"SPEC_CLASS_09_FLOAT_REJECTED: `amount` cannot be float or bool ({amount!r}); "
            "pass an exact decimal string (e.g. '1.25') or exact integer."
        )

    raw_curr = str(currency or "").strip()
    canonical_curr = _CURRENCY_CANONICAL_LOOKUP.get(raw_curr.upper())
    if canonical_curr is None:
        raise ValueError(
            f"Unsupported currency `{raw_curr}`; supported: {sorted(CURRENCY_EXPONENTS.keys())} (plus alias `ETH` -> `WEI`)."
        )
    exponent = CURRENCY_EXPONENTS[canonical_curr]
    scale = 10**exponent

    dir_mode = direction.strip().lower()
    if dir_mode not in ("to_atomic", "from_atomic"):
        raise ValueError("`direction` must be `'to_atomic'` or `'from_atomic'`.")

    if dir_mode == "to_atomic":
        raw_str = str(amount).strip() if not isinstance(amount, int) else str(amount)
        if not raw_str:
            raise SpecClass09Error("`amount` string is empty.")
        try:
            dec_val = Decimal(raw_str)
        except InvalidOperation as exc:
            raise SpecClass09Error(f"Invalid decimal string `{raw_str}`.") from exc
        if not dec_val.is_finite():
            raise SpecClass09Error(f"Non-finite decimal `{raw_str}` is forbidden.")
        if dec_val < 0 and not allow_negative:
            raise SpecClass09Error(f"Negative amount `{raw_str}` rejected (`allow_negative=False`).")

        scaled = dec_val * Decimal(scale)
        if scaled != scaled.to_integral_value():
            raise SpecClass09Error(
                f"SUB_ATOMIC_DUST_REJECTED: `{raw_str}` {canonical_curr} has fractional digits finer than "
                f"`10^-{exponent}` atomic resolution; implicit rounding is forbidden."
            )
        atomic_int = int(scaled)
        quant = Decimal(1) if exponent == 0 else Decimal(f"1e-{exponent}")
        formatted_dec = format(dec_val.quantize(quant), "f")
        return {
            "currency": canonical_curr,
            "exponent": exponent,
            "direction": "to_atomic",
            "atomic_int": atomic_int,
            "atomic_str": str(atomic_int),
            "formatted_decimal": formatted_dec,
        }

    # direction == "from_atomic"
    atomic_int = _require_strict_int(amount, "amount")
    if atomic_int < 0 and not allow_negative:
        raise SpecClass09Error(f"Negative atomic amount `{atomic_int}` rejected (`allow_negative=False`).")

    dec_val = Decimal(atomic_int) / Decimal(scale)
    quant = Decimal(1) if exponent == 0 else Decimal(f"1e-{exponent}")
    formatted_dec = format(dec_val.quantize(quant), "f")
    trimmed_dec = formatted_dec.rstrip("0").rstrip(".") if "." in formatted_dec else formatted_dec
    return {
        "currency": canonical_curr,
        "exponent": exponent,
        "direction": "from_atomic",
        "atomic_int": atomic_int,
        "atomic_str": str(atomic_int),
        "formatted_decimal": formatted_dec,
        "trimmed_decimal": trimmed_dec,
    }


# ─── 7. Tool 6: x402_verify_settlement_webhook ────────────────────────────────


def _looks_like_luhn_pan(candidate: str) -> bool:
    digits = [int(ch) for ch in candidate if ch.isdigit()]
    if not (13 <= len(digits) <= 19):
        return False
    checksum = 0
    parity = len(digits) % 2
    for idx, d in enumerate(digits):
        val = d
        if idx % 2 == parity:
            val *= 2
            if val > 9:
                val -= 9
        checksum += val
    return checksum % 10 == 0


def redact_webhook_dlp(value: Any) -> tuple[Any, int]:
    """Recursively scrub accidental API keys, secrets, CVVs, and Luhn payment card digits (`SPEC_CLASS_14`)."""
    redactions = 0
    if isinstance(value, Mapping):
        out_map: dict[str, Any] = {}
        for k, v in value.items():
            key_str = str(k)
            norm_k = key_str.lower().replace("-", "_")
            if norm_k in _SENSITIVE_KEY_NAMES and v not in (None, ""):
                out_map[key_str] = "[REDACTED_SPEC_CLASS_14]"
                redactions += 1
            else:
                scrubbed_v, c = redact_webhook_dlp(v)
                out_map[key_str] = scrubbed_v
                redactions += c
        return out_map, redactions

    if isinstance(value, list):
        out_list: list[Any] = []
        for item in value:
            scrubbed_item, c = redact_webhook_dlp(item)
            out_list.append(scrubbed_item)
            redactions += c
        return out_list, redactions

    if isinstance(value, str):
        text = value
        text, tok_count = _WEBHOOK_SECRET_TOKEN_RE.subn("[REDACTED_API_TOKEN]", text)
        redactions += tok_count

        def _replace_pan(match: re.Match[str]) -> str:
            nonlocal redactions
            raw_m = match.group(0)
            if _looks_like_luhn_pan(raw_m):
                redactions += 1
                return "[REDACTED_CARD_PAN]"
            return raw_m

        text = _PAN_CANDIDATE_RE.sub(_replace_pan, text)
        return text, redactions

    return value, 0


def _ensure_webhook_schema(conn: sqlite3.Connection) -> None:
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    conn.execute("PRAGMA busy_timeout=5000")
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS x402_webhook_dedup (
            idempotency_key TEXT PRIMARY KEY,
            event_type TEXT NOT NULL,
            received_unix_ts INTEGER NOT NULL
        )
        """
    )


def verify_x402_settlement_webhook(
    *,
    raw_body: str,
    signature_header: str,
    scheme: str = "hmac-sha256",
    webhook_secret: str = "",
    ed25519_public_key_str: str = "",
    timestamp_header: str | int | None = None,
    max_skew_seconds: int = 300,
    reference_unix_ts: int | None = None,
    seen_idempotency_keys: Sequence[str] | None = None,
    ledger_db_path: str | Path | None = None,
) -> dict[str, Any]:
    """Constant-time `hmac.compare_digest` / Ed25519 settlement webhook & `idempotency_key` verifier."""
    ref_ts = int(time.time()) if reference_unix_ts is None else _require_strict_int(reference_unix_ts, "reference_unix_ts")
    skew_limit = _require_strict_int(max_skew_seconds, "max_skew_seconds")
    if not isinstance(raw_body, str) or not raw_body.strip():
        raise ValueError("`raw_body` must be the exact non-empty raw JSON request body string.")

    findings: list[dict[str, str]] = []
    parsed_body = json.loads(raw_body, parse_float=_FloatLiteralSentinel)
    if not isinstance(parsed_body, Mapping):
        raise ValueError("Webhook JSON body must be an object.")

    # SPEC_CLASS_09 float check on settlement payload
    float_paths = _find_float_paths(parsed_body)
    if float_paths:
        findings.append(
            {
                "code": "SPEC_CLASS_09_FLOAT_IN_WEBHOOK",
                "severity": "CRITICAL",
                "detail": f"IEEE-754 float values forbidden in settlement webhook at {float_paths}.",
            }
        )

    # Timestamp skew check
    ts_int: int | None = None
    if timestamp_header is not None and str(timestamp_header).strip() != "":
        try:
            ts_int = _require_strict_int(timestamp_header, "timestamp_header")
            if abs(ref_ts - ts_int) > skew_limit:
                findings.append(
                    {
                        "code": "WEBHOOK_TIMESTAMP_OUTSIDE_WINDOW",
                        "severity": "ERROR",
                        "detail": f"Webhook timestamp `{ts_int}` outside ±{skew_limit}s replay window around `{ref_ts}`.",
                    }
                )
        except SpecClass09Error as exc:
            findings.append({"code": "INVALID_WEBHOOK_TIMESTAMP", "severity": "ERROR", "detail": str(exc)})

    # Cryptographic verification (`hmac.compare_digest` or RFC 8032 Ed25519)
    norm_scheme = scheme.strip().lower()
    raw_sig = signature_header.strip()
    for prefix in ("sha256=", "v1=", "ed25519="):
        if raw_sig.lower().startswith(prefix):
            raw_sig = raw_sig[len(prefix) :].strip()
            break

    signing_payload = f"{ts_int}.{raw_body}".encode() if ts_int is not None else raw_body.encode("utf-8")
    sig_verified = False

    if norm_scheme == "hmac-sha256":
        if not webhook_secret:
            findings.append({"code": "MISSING_WEBHOOK_SECRET", "severity": "ERROR", "detail": "`webhook_secret` required for `hmac-sha256`."})
        elif not raw_sig:
            findings.append({"code": "MISSING_SIGNATURE_HEADER", "severity": "ERROR", "detail": "`signature_header` is empty."})
        else:
            expected_hex = hmac.new(webhook_secret.encode("utf-8"), signing_payload, hashlib.sha256).hexdigest()
            expected_b64 = base64.b64encode(bytes.fromhex(expected_hex)).decode("ascii")
            sig_verified = hmac.compare_digest(raw_sig.lower(), expected_hex.lower()) or hmac.compare_digest(
                raw_sig, expected_b64
            )
            if not sig_verified:
                findings.append(
                    {
                        "code": "INVALID_HMAC_SIGNATURE",
                        "severity": "CRITICAL",
                        "detail": "Constant-time `hmac.compare_digest` verification failed.",
                    }
                )
    elif norm_scheme == "ed25519":
        if not ed25519_public_key_str.strip():
            findings.append(
                {"code": "MISSING_ED25519_PUBLIC_KEY", "severity": "ERROR", "detail": "`ed25519_public_key_str` required for `ed25519`."}
            )
        elif not raw_sig:
            findings.append({"code": "MISSING_SIGNATURE_HEADER", "severity": "ERROR", "detail": "`signature_header` is empty."})
        else:
            try:
                pub32 = decode_bytes_flexible(ed25519_public_key_str.strip(), expected_len=32)
                sig64 = decode_bytes_flexible(raw_sig, expected_len=64)
                sig_verified = ed25519_verify(pub32, signing_payload, sig64)
            except Exception:
                sig_verified = False
            if not sig_verified:
                findings.append(
                    {
                        "code": "INVALID_ED25519_SIGNATURE",
                        "severity": "CRITICAL",
                        "detail": "Pure-Python RFC 8032 Ed25519 webhook signature verification failed.",
                    }
                )
    else:
        raise ValueError("`scheme` must be `'hmac-sha256'` or `'ed25519'`.")

    # SPEC_CLASS_14 idempotency_key enforcement
    idem_key = str(parsed_body.get("idempotency_key") or parsed_body.get("event_id") or "").strip()
    event_type = str(parsed_body.get("event_type") or parsed_body.get("type") or "x402.settlement").strip()
    if not idem_key:
        findings.append(
            {
                "code": "SPEC_CLASS_14_MISSING_IDEMPOTENCY_KEY",
                "severity": "CRITICAL",
                "detail": "Settlement webhook is missing mandatory `idempotency_key` (`SPEC_CLASS_14`).",
            }
        )
    else:
        if seen_idempotency_keys and idem_key in {str(k).strip() for k in seen_idempotency_keys}:
            findings.append(
                {
                    "code": "SPEC_CLASS_14_DUPLICATE_IDEMPOTENCY_KEY",
                    "severity": "ERROR",
                    "detail": f"Duplicate webhook `idempotency_key` `{idem_key}` rejected.",
                }
            )
        if ledger_db_path is not None and str(ledger_db_path).strip():
            db_file = Path(str(ledger_db_path).strip())
            db_file.parent.mkdir(parents=True, exist_ok=True)
            lock = _get_ledger_lock(db_file)
            with lock:
                conn = sqlite3.connect(str(db_file), timeout=10.0, isolation_level=None)
                try:
                    _ensure_webhook_schema(conn)
                    conn.execute("BEGIN IMMEDIATE")
                    exists = conn.execute(
                        "SELECT 1 FROM x402_webhook_dedup WHERE idempotency_key = ?",
                        (idem_key,),
                    ).fetchone()
                    if exists is not None:
                        findings.append(
                            {
                                "code": "SPEC_CLASS_14_DUPLICATE_IDEMPOTENCY_KEY",
                                "severity": "ERROR",
                                "detail": f"Duplicate webhook `idempotency_key` `{idem_key}` in SQLite WAL ledger.",
                            }
                        )
                        conn.execute("ROLLBACK")
                    elif not findings:
                        conn.execute(
                            "INSERT INTO x402_webhook_dedup(idempotency_key, event_type, received_unix_ts) VALUES (?, ?, ?)",
                            (idem_key, event_type, ref_ts),
                        )
                        conn.execute("COMMIT")
                    else:
                        conn.execute("ROLLBACK")
                except Exception:
                    if conn.in_transaction:
                        conn.execute("ROLLBACK")
                    raise
                finally:
                    conn.close()

    # SPEC_CLASS_14 DLP redaction before returning safe summary
    safe_payload_source = (
        json.loads(raw_body) if float_paths else dict(parsed_body)
    )
    sanitized_payload, redacted_count = redact_webhook_dlp(safe_payload_source)

    verified = len(findings) == 0 and sig_verified
    return {
        "verified": verified,
        "status": "VERIFIED_SETTLEMENT_WEBHOOK" if verified else "REJECTED_SETTLEMENT_WEBHOOK",
        "scheme": norm_scheme,
        "signature_verified": sig_verified,
        "idempotency_key": idem_key,
        "event_type": event_type,
        "redacted_field_count": redacted_count,
        "sanitized_event": sanitized_payload,
        "findings": findings,
    }
