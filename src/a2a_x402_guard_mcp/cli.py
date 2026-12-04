"""Command-Line Interface (`a2a-x402-guard-mcp`) — Deterministic Selftest, Converter, Inspector & Server."""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import sys
from typing import Any

os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
sys.dont_write_bytecode = True

from . import __version__  # noqa: E402
from .ed25519_jcs import ed25519_public_key, ed25519_sign, ed25519_verify  # noqa: E402
from .guard_core import (  # noqa: E402
    convert_x402_atomic_units,
    enforce_x402_spend_policy,
    inspect_x402_payment_header,
    scaffold_x402_agent_card_extension,
    sign_ap2_mandate,
    verify_ap2_cart_mandate,
    verify_x402_settlement_webhook,
)
from .mcp_server import MCP_PROMPTS, MCP_RESOURCES, MCP_TOOLS, serve_stdio  # noqa: E402


def run_selftest() -> dict[str, Any]:
    """Execute deterministic offline self-verification across RFC 8032, SPEC_CLASS_09, AP2, and all 6 tools."""
    # 1. RFC 8032 Section 7.1 Test Vector 1
    tv1_sk = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
    tv1_pk = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
    tv1_sig = bytes.fromhex(
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
        "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
    )
    rfc8032_ok = (
        ed25519_public_key(tv1_sk) == tv1_pk
        and ed25519_sign(tv1_sk, b"") == tv1_sig
        and ed25519_verify(tv1_pk, b"", tv1_sig)
    )

    # 2. Scaffold x402 + signed A2A v1.0.1 AgentCard -> inspect generated 402 header
    scaffold = scaffold_x402_agent_card_extension(
        agent_name="Selftest x402 Node",
        description="Deterministic x402 & AP2 verification node.",
        endpoint_url="https://khoaphan.dev/a2a-iq/",
        payee_address="0x1111111111111111111111111111111111111111",
        price_minor=50_000,
        caip2_network="eip155:8453",
    )
    hdr_res = inspect_x402_payment_header(
        scaffold["http_402_headers"]["PAYMENT-REQUIRED"],
        expected_payee="0x1111111111111111111111111111111111111111",
        expected_caip2_network="eip155:8453",
    )

    # 3. Spend policy + float rejection check
    spend_ok = enforce_x402_spend_policy(
        amount_minor=50_000,
        payee="0x1111111111111111111111111111111111111111",
        caip2_network="eip155:8453",
        idempotency_nonce="0x" + "ab" * 32,
        max_per_tx_minor=100_000,
        daily_cap_minor=1_000_000,
        fee_bps=25,
    )
    float_blocked = enforce_x402_spend_policy(
        amount_minor=0.05,
        payee="0x1111111111111111111111111111111111111111",
        caip2_network="eip155:8453",
        idempotency_nonce="nonce-float",
    )

    # 4. AP2 CartMandate Ed25519 + RFC 8785 JCS round-trip
    signed_ap2 = sign_ap2_mandate(
        {
            "type": "CartMandate",
            "currency": "USDC",
            "currency_exponent": 6,
            "payee_id": "merchant:khoaphan.dev",
            "issued_at_unix": 1_700_000_000,
            "expires_at_unix": 1_900_000_000,
            "items": [{"sku": "audit-1", "quantity": 2, "unit_price_minor": 25_000, "subtotal_minor": 50_000}],
            "total_amount_minor": 50_000,
        }
    )
    ap2_res = verify_ap2_cart_mandate(
        signed_ap2["signed_mandate"],
        jwks_json=signed_ap2["jwks"],
        expected_payee_id="merchant:khoaphan.dev",
        reference_unix_ts=1_800_000_000,
    )

    # 5. Atomic unit conversion & HMAC settlement webhook verification
    conv_res = convert_x402_atomic_units(amount="0.05", currency="USDC", direction="to_atomic")
    wh_body = json.dumps({"idempotency_key": "evt_selftest_1", "amount_minor": 50_000}, separators=(",", ":"))
    wh_secret = "selftest-hmac-key"
    wh_sig = hmac.new(wh_secret.encode("utf-8"), f"1800000000.{wh_body}".encode(), hashlib.sha256).hexdigest()
    wh_res = verify_x402_settlement_webhook(
        raw_body=wh_body,
        signature_header=f"sha256={wh_sig}",
        webhook_secret=wh_secret,
        timestamp_header=1_800_000_000,
        reference_unix_ts=1_800_000_010,
    )

    passed = (
        rfc8032_ok
        and scaffold["protojson_s4_audit"]["strict_v1_compliant"] is True
        and scaffold["jws_verification"]["verified"] is True
        and hdr_res["valid"] is True
        and spend_ok["allowed"] is True
        and spend_ok["net_minor"] == 49_875
        and float_blocked["allowed"] is False
        and ap2_res["valid"] is True
        and conv_res["atomic_int"] == 50_000
        and wh_res["verified"] is True
    )
    return {
        "passed": passed,
        "version": __version__,
        "tools_count": len(MCP_TOOLS),
        "prompts_count": len(MCP_PROMPTS),
        "resources_count": len(MCP_RESOURCES),
        "rfc8032_tv1_verified": rfc8032_ok,
        "s4_reject_005_compliant": scaffold["protojson_s4_audit"]["strict_v1_compliant"],
        "ap2_mandate_status": ap2_res["status"],
        "webhook_status": wh_res["status"],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="a2a-x402-guard-mcp",
        description="Zero-Dependency x402 HTTP 402 & AP2 Agentic Payment Mandate, Spend-Cap & Settlement Guard.",
    )
    parser.add_argument("--version", "-V", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="subcommand")

    p_self = sub.add_parser("selftest", help="Run deterministic offline verification of all 6 payment guard tools.")
    p_self.add_argument("--json", action="store_true", help="Emit JSON selftest receipt.")

    p_conv = sub.add_parser("convert", help="Convert between decimal string and exact integer atomic units.")
    p_conv.add_argument("amount", help="Exact decimal string or integer atomic value.")
    p_conv.add_argument("currency", help="Currency/asset code (USD, EUR, VND, JPY, KWD, USDC, sBTC, SOL, WEI).")
    p_conv.add_argument("--from-atomic", action="store_true", help="Convert from integer atomic units to decimal.")

    p_insp = sub.add_parser("inspect-header", help="Audit an HTTP 402 PAYMENT-REQUIRED or X-PAYMENT header.")
    p_insp.add_argument("header_value", help="Raw JSON or base64/base64url header string.")

    sub.add_parser("serve", help="Run the MCP stdio server.")

    ns = parser.parse_args(argv)
    if ns.subcommand == "selftest":
        res = run_selftest()
        if ns.json:
            print(json.dumps(res, indent=2))
        else:
            print(f"selftest passed={res['passed']} tools={res['tools_count']} version={res['version']}")
        return 0 if res["passed"] else 1

    if ns.subcommand == "convert":
        out = convert_x402_atomic_units(
            amount=ns.amount,
            currency=ns.currency,
            direction="from_atomic" if ns.from_atomic else "to_atomic",
        )
        print(json.dumps(out, indent=2))
        return 0

    if ns.subcommand == "inspect-header":
        out = inspect_x402_payment_header(ns.header_value)
        print(json.dumps(out, indent=2))
        return 0 if out["valid"] else 1

    return serve_stdio()


if __name__ == "__main__":
    raise SystemExit(main())
