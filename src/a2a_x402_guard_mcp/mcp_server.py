"""Spec-Compliant Zero-Dependency `stdio` MCP Server (`a2a-x402-guard-mcp-server`).

Exposes:
- 6 Deterministic Tools (`readOnlyHint=True`): `x402_inspect_payment_header`,
  `x402_enforce_spend_policy`, `ap2_verify_cart_mandate`,
  `x402_scaffold_agent_card_extension`, `x402_convert_atomic_units`,
  `x402_verify_settlement_webhook`.
- 3 Slash Prompts: `audit-402-payment-challenge`, `verify-ap2-cart-mandate`,
  `add-x402-pricing-to-agent-card`.
- 2 Built-in Resources: `x402-guard://spec/caip2-assets-and-decimals`,
  `x402-guard://checklists/spec-class-09-payment-invariants`.

Supports both newline-delimited JSON-RPC 2.0 (`2024-11-05`..`2026-07-28`) and `Content-Length` framed stdio.
"""

from __future__ import annotations

import json
import os
import sys

TYPE_CHECKING = False
if TYPE_CHECKING:
    from typing import Any, BinaryIO

os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
sys.dont_write_bytecode = True

from . import __version__  # noqa: E402

SUPPORTED_PROTOCOLS: frozenset[str] = frozenset(
    {"2024-11-05", "2025-03-26", "2025-06-18", "2026-07-28"}
)
DEFAULT_PROTOCOL = "2025-03-26"

MCP_TOOLS: list[dict[str, Any]] = [
    {
        "name": "x402_inspect_payment_header",
        "description": (
            "Parse & audit HTTP 402 `PAYMENT-REQUIRED`, `X-PAYMENT`, and `PAYMENT-SIGNATURE` headers "
            "(JSON, base64, or base64url JSON) across CAIP-2 networks (`eip155:8453` Base USDC EIP-3009 "
            "`TransferWithAuthorization`, `eip155:84532` Base Sepolia, `solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp`, "
            "`stacks:1` sBTC). Flags IEEE-754 floats, zero/negative atomic amounts, expired `validBefore`, "
            "future `validAfter`, untrusted asset contracts, and payee mismatch."
        ),
        "annotations": {
            "title": "Inspect & Audit HTTP 402 x402 Payment Header",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "required": ["header_value"],
            "properties": {
                "header_value": {
                    "description": "Raw JSON string, base64/base64url string, or JSON object from `PAYMENT-REQUIRED`, `X-PAYMENT`, or `PAYMENT-SIGNATURE`.",
                    "oneOf": [{"type": "string"}, {"type": "object"}],
                },
                "header_name": {
                    "type": "string",
                    "default": "PAYMENT-REQUIRED",
                    "description": "HTTP header name (`PAYMENT-REQUIRED`, `X-PAYMENT`, or `PAYMENT-SIGNATURE`).",
                },
                "expected_payee": {
                    "type": "string",
                    "default": "",
                    "description": "Optional expected recipient wallet/principal address (`payTo` / `authorization.to`).",
                },
                "expected_caip2_network": {
                    "type": "string",
                    "default": "",
                    "description": "Optional required CAIP-2 network identifier (e.g. `eip155:8453`).",
                },
                "max_acceptable_minor": {
                    "description": "Optional integer ceiling in atomic units above which the challenge is rejected.",
                    "oneOf": [{"type": "integer"}, {"type": "string"}],
                },
                "reference_unix_ts": {
                    "type": "integer",
                    "description": "Optional deterministic Unix timestamp (seconds) for `validAfter` / `validBefore` evaluation.",
                },
                "trusted_assets_only": {
                    "type": "boolean",
                    "default": True,
                    "description": "Reject asset contracts outside canonical Base/Sepolia USDC, Solana USDC/SOL, and Stacks sBTC.",
                },
            },
        },
    },
    {
        "name": "x402_enforce_spend_policy",
        "description": (
            "Deterministic `SPEC_CLASS_09` spend-cap & integer fee-math gate (`net_minor = amount_minor * "
            "(10000 - fee_bps) // 10000`, strictly rejecting IEEE-754 floats and `slippage_bps < 0`). "
            "Enforces `max_per_tx_minor`, `cumulative_spent_minor + amount_minor <= daily_cap_minor`, "
            "`allowed_payees`, `allowed_caip2_networks`, and `idempotency_nonce` replay rejection "
            "(stateless batch or optional thread-safe SQLite WAL ledger)."
        ),
        "annotations": {
            "title": "Enforce x402 Spend-Cap, Fee & Nonce Policy",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "required": ["amount_minor", "payee", "caip2_network", "idempotency_nonce"],
            "properties": {
                "amount_minor": {
                    "description": "Exact positive integer payment amount in atomic/minor units (floats rejected).",
                    "oneOf": [{"type": "integer"}, {"type": "string"}],
                },
                "payee": {
                    "type": "string",
                    "description": "Destination wallet or merchant recipient address.",
                },
                "caip2_network": {
                    "type": "string",
                    "description": "CAIP-2 chain identifier (e.g. `eip155:8453`, `stacks:1`).",
                },
                "idempotency_nonce": {
                    "type": "string",
                    "description": "Unique payment authorization nonce or EIP-3009 `bytes32` nonce.",
                },
                "max_per_tx_minor": {
                    "description": "Per-transaction integer atomic cap (defaults to `X402_DEFAULT_MAX_TX_USDC_ATOMIC` or `5000000`).",
                    "oneOf": [{"type": "integer"}, {"type": "string"}],
                },
                "daily_cap_minor": {
                    "description": "Daily cumulative integer atomic cap (default `50000000`).",
                    "oneOf": [{"type": "integer"}, {"type": "string"}],
                },
                "cumulative_spent_minor": {
                    "description": "Prior integer atomic spend in the current UTC day bucket (default `0`).",
                    "oneOf": [{"type": "integer"}, {"type": "string"}],
                },
                "fee_bps": {
                    "type": "integer",
                    "default": 0,
                    "description": "Protocol/facilitator fee in integer basis points (`0..10000`).",
                },
                "slippage_bps": {
                    "type": "integer",
                    "default": 0,
                    "description": "Slippage tolerance in integer basis points (`>= 0`; negative values rejected).",
                },
                "max_slippage_bps": {
                    "type": "integer",
                    "default": 100,
                    "description": "Maximum allowed slippage basis points (default `100` = `1.00%`).",
                },
                "allowed_payees": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional allowlist of approved payee addresses.",
                },
                "allowed_caip2_networks": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional allowlist of permitted CAIP-2 networks.",
                },
                "seen_nonces": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional stateless list of previously used idempotency nonces.",
                },
                "ledger_db_path": {
                    "type": "string",
                    "default": "",
                    "description": "Optional path to a local SQLite WAL spend ledger for atomic multi-process/thread replay protection.",
                },
                "commit_to_ledger": {
                    "type": "boolean",
                    "default": True,
                    "description": "When `ledger_db_path` is provided and policy passes, atomically record the spend row.",
                },
                "day_bucket": {
                    "type": "string",
                    "default": "",
                    "description": "Optional UTC date bucket (`YYYY-MM-DD`) override for deterministic testing.",
                },
            },
        },
    },
    {
        "name": "ap2_verify_cart_mandate",
        "description": (
            "Verify A2A AP2 (`Agent Payments Protocol`) `IntentMandate` & `CartMandate` envelopes: "
            "validates line-item integer minor-unit sum == `total_amount_minor`, ISO-4217 & crypto "
            "currency exponents (`0` JPY/VND, `2` USD/EUR, `3` KWD, `6` USDC, `8` sBTC, `9` SOL, `18` WEI), "
            "`payee_id` binding, TTL expiry, `human_confirmation_threshold_minor`, and pure-Python "
            "RFC 8032 Ed25519 + RFC 8785 JCS signatures."
        ),
        "annotations": {
            "title": "Verify A2A AP2 IntentMandate & CartMandate",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "required": ["mandate_json"],
            "properties": {
                "mandate_json": {
                    "description": "AP2 `CartMandate` or `IntentMandate` JSON object, JSON string, or base64url string.",
                    "oneOf": [{"type": "object"}, {"type": "string"}],
                },
                "expected_payee_id": {
                    "type": "string",
                    "default": "",
                    "description": "Optional merchant/agent `payee_id` that must match the mandate.",
                },
                "public_key": {
                    "type": "string",
                    "default": "",
                    "description": "Optional 32-byte Ed25519 public key (hex, base64, or base64url) for signature verification.",
                },
                "jwks_json": {
                    "description": "Optional RFC 8037 `OKP` `Ed25519` JWKS object or JSON string.",
                    "oneOf": [{"type": "object"}, {"type": "string"}],
                },
                "intent_mandate_json": {
                    "description": "Optional parent `IntentMandate` object or JSON string to cross-check cap, currency, and payee.",
                    "oneOf": [{"type": "object"}, {"type": "string"}],
                },
                "human_confirmation_threshold_minor": {
                    "description": "Optional integer minor-unit threshold requiring `human_confirmed=True` when exceeded.",
                    "oneOf": [{"type": "integer"}, {"type": "string"}],
                },
                "reference_unix_ts": {
                    "type": "integer",
                    "description": "Optional deterministic Unix timestamp for TTL expiry checks.",
                },
                "require_signature": {
                    "type": "boolean",
                    "default": True,
                    "description": "Require a verified RFC 8032 Ed25519 + RFC 8785 JCS signature (`True` by default).",
                },
            },
        },
    },
    {
        "name": "x402_scaffold_agent_card_extension",
        "description": (
            "Generate spec-compliant HTTP 402 `PAYMENT-REQUIRED` JSON/base64 headers and a strict "
            "`S4-REJECT-005`-safe A2A `v1.0.1` `/.well-known/agent-card.json` + `/.well-known/jwks.json` "
            "bundle with `x402` & `AP2` extensions signed in pure Python (RFC 8032 Ed25519 + RFC 8785 JCS) "
            "without breaking ProtoJSON JWS verification."
        ),
        "annotations": {
            "title": "Scaffold x402 Headers & Signed A2A v1.0.1 AgentCard",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "required": ["agent_name", "description", "endpoint_url", "payee_address", "price_minor"],
            "properties": {
                "agent_name": {
                    "type": "string",
                    "description": "Display name for the A2A v1.0.1 agent.",
                },
                "description": {
                    "type": "string",
                    "description": "Capability summary for the A2A agent and paid skill.",
                },
                "endpoint_url": {
                    "type": "string",
                    "description": "Public `https://` A2A JSON-RPC or HTTP endpoint URL.",
                },
                "payee_address": {
                    "type": "string",
                    "description": "Recipient wallet/principal address (`payTo`) on `caip2_network`.",
                },
                "price_minor": {
                    "description": "Exact positive integer price in atomic units (e.g. `50000` = `0.050000` USDC).",
                    "oneOf": [{"type": "integer"}, {"type": "string"}],
                },
                "caip2_network": {
                    "type": "string",
                    "default": "eip155:8453",
                    "description": "CAIP-2 network (`eip155:8453`, `eip155:84532`, `solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp`, `stacks:1`).",
                },
                "skill_id": {
                    "type": "string",
                    "default": "paid-a2a-skill",
                    "description": "Skill identifier inside `agent-card.json` `skills[]`.",
                },
                "skill_name": {
                    "type": "string",
                    "default": "Paid A2A x402 Skill",
                    "description": "Human-readable skill title inside `agent-card.json`.",
                },
                "protocol_binding": {
                    "type": "string",
                    "enum": ["JSONRPC", "HTTP+JSON", "GRPC"],
                    "default": "JSONRPC",
                    "description": "A2A v1.0.1 `supportedInterfaces[0].protocolBinding`.",
                },
                "max_timeout_seconds": {
                    "type": "integer",
                    "default": 300,
                    "description": "Maximum authorization validity window (`maxTimeoutSeconds`).",
                },
                "enable_ap2_extension": {
                    "type": "boolean",
                    "default": True,
                    "description": "Include the AP2 `CartMandate` extension descriptor alongside `x402`.",
                },
                "organization": {
                    "type": "string",
                    "default": "",
                    "description": "Optional `provider.organization` name.",
                },
                "provider_url": {
                    "type": "string",
                    "default": "",
                    "description": "Optional `provider.url` homepage.",
                },
                "documentation_url": {
                    "type": "string",
                    "default": "https://khoaphan.dev/a2a-iq/",
                    "description": "Documentation URL placed in `documentationUrl`.",
                },
                "kid": {
                    "type": "string",
                    "default": "",
                    "description": "Optional JWK/JWS `kid` identifier.",
                },
                "seed": {
                    "type": "string",
                    "default": "",
                    "description": "Optional 32-byte deterministic test seed (hex or base64url) in memory.",
                },
            },
        },
    },
    {
        "name": "x402_convert_atomic_units",
        "description": (
            "Exact `Decimal` string <-> integer minor/atomic unit converter (`USD` 2, `EUR` 2, `VND` 0, "
            "`JPY` 0, `KWD` 3, `USDC` 6, `sBTC` 8, `SOL` 9, `WEI` 18) with explicit `SUB_ATOMIC_DUST_REJECTED` "
            "rounding rejection whenever fractional sub-atomic dust is supplied."
        ),
        "annotations": {
            "title": "Convert Decimal <-> Exact Integer Atomic Units",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "required": ["amount", "currency"],
            "properties": {
                "amount": {
                    "description": "Exact decimal string (e.g. `'1.25'`, `'0.0005'`) or exact integer atomic value (floats rejected).",
                    "oneOf": [{"type": "string"}, {"type": "integer"}],
                },
                "currency": {
                    "type": "string",
                    "description": "Currency or token code (`USD`, `EUR`, `VND`, `JPY`, `KWD`, `USDC`, `sBTC`, `SOL`, `WEI`).",
                },
                "direction": {
                    "type": "string",
                    "enum": ["to_atomic", "from_atomic"],
                    "default": "to_atomic",
                    "description": "`to_atomic` converts human decimal string -> integer minor units; `from_atomic` converts integer -> decimal string.",
                },
                "allow_negative": {
                    "type": "boolean",
                    "default": False,
                    "description": "Allow negative values (default `False` for payment amounts).",
                },
            },
        },
    },
    {
        "name": "x402_verify_settlement_webhook",
        "description": (
            "Verify x402 / facilitator settlement webhooks via constant-time `hmac.compare_digest` (`HMAC-SHA256`) "
            "or pure-Python RFC 8032 `Ed25519`, enforcing timestamp skew limits, mandatory `idempotency_key` "
            "deduplication (`SPEC_CLASS_14`), integer settlement math (`SPEC_CLASS_09`), and automatic redaction "
            "of accidental API keys, secrets, and payment card digits."
        ),
        "annotations": {
            "title": "Verify x402 Settlement Webhook & Scrub DLP",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "required": ["raw_body", "signature_header"],
            "properties": {
                "raw_body": {
                    "type": "string",
                    "description": "Exact unmutated raw HTTP request JSON body string.",
                },
                "signature_header": {
                    "type": "string",
                    "description": "Signature header value (hex or base64/base64url, with optional `sha256=`/`v1=`/`ed25519=` prefix).",
                },
                "scheme": {
                    "type": "string",
                    "enum": ["hmac-sha256", "ed25519"],
                    "default": "hmac-sha256",
                    "description": "Webhook cryptographic verification scheme.",
                },
                "webhook_secret": {
                    "type": "string",
                    "default": "",
                    "description": "Shared HMAC secret when `scheme='hmac-sha256'`.",
                },
                "ed25519_public_key_str": {
                    "type": "string",
                    "default": "",
                    "description": "32-byte Ed25519 public key (hex or base64/base64url) when `scheme='ed25519'`.",
                },
                "timestamp_header": {
                    "description": "Optional Unix timestamp header (`<timestamp>.<raw_body>` signing bind + replay window check).",
                    "oneOf": [{"type": "integer"}, {"type": "string"}],
                },
                "max_skew_seconds": {
                    "type": "integer",
                    "default": 300,
                    "description": "Allowed clock skew / replay window in seconds (default `300`).",
                },
                "reference_unix_ts": {
                    "type": "integer",
                    "description": "Optional deterministic Unix timestamp override.",
                },
                "seen_idempotency_keys": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional stateless list of already processed `idempotency_key` values.",
                },
                "ledger_db_path": {
                    "type": "string",
                    "default": "",
                    "description": "Optional SQLite WAL database path for persistent `idempotency_key` deduplication.",
                },
            },
        },
    },
]

MCP_PROMPTS: list[dict[str, Any]] = [
    {
        "name": "audit-402-payment-challenge",
        "description": "Decode an HTTP 402 `PAYMENT-REQUIRED` or `X-PAYMENT` header, verify CAIP-2 asset authenticity and EIP-3009 time bounds, and evaluate spend-cap policy before signing.",
        "arguments": [
            {"name": "header_value", "description": "Raw JSON or base64/base64url `PAYMENT-REQUIRED` / `X-PAYMENT` header.", "required": True},
            {"name": "max_per_tx_minor", "description": "Optional integer atomic ceiling (e.g. `1000000` = `1.000000` USDC).", "required": False},
        ],
    },
    {
        "name": "verify-ap2-cart-mandate",
        "description": "Verify an A2A AP2 `CartMandate` or `IntentMandate` envelope across ISO-4217/crypto minor-unit exponents, line-item sum conservation, human-confirmation threshold, and Ed25519 JCS signatures.",
        "arguments": [
            {"name": "mandate_json", "description": "AP2 `CartMandate` or `IntentMandate` JSON string.", "required": True},
            {"name": "public_key", "description": "32-byte Ed25519 public key (hex or base64url) or JWKS JSON.", "required": False},
        ],
    },
    {
        "name": "add-x402-pricing-to-agent-card",
        "description": "Scaffold HTTP 402 `PAYMENT-REQUIRED` headers and an `S4-REJECT-005`-compliant Ed25519-signed A2A v1.0.1 `/.well-known/agent-card.json` + `jwks.json` bundle.",
        "arguments": [
            {"name": "agent_name", "description": "Name of the A2A v1.0.1 agent.", "required": True},
            {"name": "endpoint_url", "description": "Public `https://` endpoint URL.", "required": True},
            {"name": "payee_address", "description": "Destination wallet/principal address (`payTo`).", "required": True},
            {"name": "price_usdc_decimal", "description": "Human USDC price string (e.g. `'0.05'`).", "required": False},
        ],
    },
]

MCP_RESOURCES: list[dict[str, Any]] = [
    {
        "uri": "x402-guard://spec/caip2-assets-and-decimals",
        "name": "CAIP-2 Canonical x402 Asset Contracts & Currency Minor-Unit Exponents",
        "description": "Canonical contract/mint addresses for Base USDC (`eip155:8453`), Base Sepolia (`eip155:84532`), Solana USDC/SOL, Stacks sBTC (`stacks:1`), and exact `0/2/3/6/8/9/18` decimal exponents.",
        "mimeType": "application/json",
    },
    {
        "uri": "x402-guard://checklists/spec-class-09-payment-invariants",
        "name": "SPEC_CLASS_09 & SPEC_CLASS_14 Agentic Payment Security Invariants",
        "description": "Engineering checklist covering integer-only minor-unit math, EIP-3009 replay bounds, AP2 Ed25519 + RFC 8785 JCS mandates, S4-REJECT-005 ProtoJSON safety, and webhook DLP hygiene.",
        "mimeType": "application/json",
    },
]


def render_prompt_messages(name: str, arguments: dict[str, Any] | None = None) -> dict[str, Any]:
    """Render one of the 3 built-in Claude Desktop slash prompts."""
    args = arguments or {}
    if name == "audit-402-payment-challenge":
        hdr = str(args.get("header_value") or "<paste-402-header>").strip()
        cap = str(args.get("max_per_tx_minor") or "1000000").strip()
        text = (
            "Audit this HTTP 402 payment challenge before authorizing any funds:\n"
            f"1. Call `x402_inspect_payment_header` on `header_value={hdr!r}` with `max_acceptable_minor={cap!r}`.\n"
            "2. Confirm `valid=True`, canonical CAIP-2 asset match, non-expired `validBefore`, and exact integer atomic units.\n"
            "3. Call `x402_enforce_spend_policy` with the extracted `amount_atomic`, `payee`, `caip2_network`, "
            f"and `max_per_tx_minor={cap!r}` to obtain a deterministic ALLOW/DENY decision."
        )
        return {
            "description": MCP_PROMPTS[0]["description"],
            "messages": [{"role": "user", "content": {"type": "text", "text": text}}],
        }

    if name == "verify-ap2-cart-mandate":
        mandate = str(args.get("mandate_json") or "{}").strip()
        pk = str(args.get("public_key") or "").strip()
        text = (
            "Verify this A2A AP2 (`Agent Payments Protocol`) mandate:\n"
            f"1. Call `ap2_verify_cart_mandate` with `mandate_json={mandate!r}` and `public_key={pk!r}`.\n"
            "2. Report whether line-item integer minor units sum exactly to `total_amount_minor`, whether "
            "ISO-4217/crypto decimals match, whether human confirmation is required, and whether the pure-Python "
            "RFC 8032 Ed25519 + RFC 8785 JCS signature verified."
        )
        return {
            "description": MCP_PROMPTS[1]["description"],
            "messages": [{"role": "user", "content": {"type": "text", "text": text}}],
        }

    if name == "add-x402-pricing-to-agent-card":
        ag_name = str(args.get("agent_name") or "Paid A2A Agent").strip()
        ep_url = str(args.get("endpoint_url") or "https://agent.example.com/a2a").strip()
        payee = str(args.get("payee_address") or "0x000000000000000000000000000000000000dEaD").strip()
        price_dec = str(args.get("price_usdc_decimal") or "0.05").strip()
        text = (
            f"Add `x402` micropayment pricing ({price_dec} USDC) to `{ag_name}` at `{ep_url}`:\n"
            f"1. Call `x402_convert_atomic_units(amount={price_dec!r}, currency='USDC', direction='to_atomic')`.\n"
            f"2. Pass `atomic_int` into `x402_scaffold_agent_card_extension` for `agent_name={ag_name!r}`, "
            f"`endpoint_url={ep_url!r}`, and `payee_address={payee!r}`.\n"
            "3. Output the HTTP 402 `PAYMENT-REQUIRED` header plus the `S4-REJECT-005`-safe signed "
            "`/.well-known/agent-card.json` and `/.well-known/jwks.json` files."
        )
        return {
            "description": MCP_PROMPTS[2]["description"],
            "messages": [{"role": "user", "content": {"type": "text", "text": text}}],
        }

    raise KeyError(f"Unknown prompt: {name}")


def read_builtin_resource(uri: str) -> dict[str, Any]:
    """Read one of the 2 built-in `x402-guard://` JSON reference resources."""
    from .ed25519_jcs import ALLOWED_V1_AGENT_CARD_KEYS
    from .guard_core import CAIP2_NETWORKS, CURRENCY_EXPONENTS

    if uri == "x402-guard://spec/caip2-assets-and-decimals":
        doc = {
            "spec_version": "x402 v2 + A2A AP2 v1 + A2A v1.0.1",
            "caip2_networks": CAIP2_NETWORKS,
            "currency_minor_unit_exponents": CURRENCY_EXPONENTS,
            "reference_benchmarks": "https://khoaphan.dev/a2a-iq/",
            "webhook_security_guide": "https://khoaphan.dev/webhooks/",
        }
        return {
            "contents": [
                {
                    "uri": uri,
                    "mimeType": "application/json",
                    "text": json.dumps(doc, indent=2),
                }
            ]
        }

    if uri == "x402-guard://checklists/spec-class-09-payment-invariants":
        doc = {
            "checklist_id": "SPEC_CLASS_09_AND_14_PAYMENT_INVARIANTS",
            "invariants": [
                {
                    "id": "SPEC_CLASS_09_NO_FLOAT",
                    "rule": "Never represent money, atomic units, or fees as IEEE-754 floats; use exact integers and `net_minor = amount_minor * (10000 - fee_bps) // 10000`.",
                },
                {
                    "id": "SPEC_CLASS_09_NO_NEGATIVE_SLIPPAGE",
                    "rule": "Reject `slippage_bps < 0` and enforce explicit per-tx and daily cumulative caps before signing EIP-3009 or SPL transfers.",
                },
                {
                    "id": "EIP3009_BOUNDED_WINDOW",
                    "rule": "Verify `validAfter <= now < validBefore`, `0x` 32-byte unique nonces, and canonical CAIP-2 token contract addresses.",
                },
                {
                    "id": "AP2_ED25519_JCS_MANDATE",
                    "rule": "Canonicalize AP2 `IntentMandate` and `CartMandate` payloads via RFC 8785 JCS and verify RFC 8032 Ed25519 signatures plus line-item sum conservation.",
                },
                {
                    "id": "S4_REJECT_005_AGENT_CARD",
                    "rule": "Place `x402` and `AP2` metadata inside `capabilities.extensions[]` and `skills[]` — never as unmodeled top-level AgentCard keys.",
                    "allowed_v1_top_level_keys": sorted(ALLOWED_V1_AGENT_CARD_KEYS),
                },
                {
                    "id": "SPEC_CLASS_14_WEBHOOK_DEDUP_AND_DLP",
                    "rule": "Verify settlement webhooks with `hmac.compare_digest` or Ed25519, deduplicate `idempotency_key` in SQLite WAL, and scrub API keys/PANs from logs.",
                },
            ],
            "interactive_a2a_iq_suite": "https://khoaphan.dev/a2a-iq/",
            "production_webhook_patterns": "https://khoaphan.dev/webhooks/",
        }
        return {
            "contents": [
                {
                    "uri": uri,
                    "mimeType": "application/json",
                    "text": json.dumps(doc, indent=2),
                }
            ]
        }

    raise KeyError(f"Unknown resource URI: {uri}")


def dispatch_tool_call(name: str, arguments: dict[str, Any] | None = None) -> dict[str, Any]:
    """Execute one of the 6 deterministic MCP tools and return an MCP `CallToolResult`."""
    from .guard_core import (
        SpecClass09Error,
        convert_x402_atomic_units,
        enforce_x402_spend_policy,
        inspect_x402_payment_header,
        scaffold_x402_agent_card_extension,
        verify_ap2_cart_mandate,
        verify_x402_settlement_webhook,
    )

    args = arguments or {}
    known_names = {t["name"] for t in MCP_TOOLS}
    if name not in known_names:
        raise KeyError(f"Unknown tool: {name}")

    try:
        if name == "x402_inspect_payment_header":
            if "header_value" not in args:
                raise ValueError("Missing required parameter `header_value`")
            out = inspect_x402_payment_header(
                args["header_value"],
                header_name=str(args.get("header_name") or "PAYMENT-REQUIRED"),
                expected_payee=str(args.get("expected_payee") or ""),
                expected_caip2_network=str(args.get("expected_caip2_network") or ""),
                max_acceptable_minor=args.get("max_acceptable_minor"),
                reference_unix_ts=args.get("reference_unix_ts"),
                trusted_assets_only=bool(args.get("trusted_assets_only", True)),
            )
        elif name == "x402_enforce_spend_policy":
            for req in ("amount_minor", "payee", "caip2_network", "idempotency_nonce"):
                if req not in args:
                    raise ValueError(f"Missing required parameter `{req}`")
            out = enforce_x402_spend_policy(
                amount_minor=args["amount_minor"],
                payee=str(args["payee"]),
                caip2_network=str(args["caip2_network"]),
                idempotency_nonce=str(args["idempotency_nonce"]),
                max_per_tx_minor=args.get("max_per_tx_minor"),
                daily_cap_minor=args.get("daily_cap_minor", 50_000_000),
                cumulative_spent_minor=args.get("cumulative_spent_minor", 0),
                fee_bps=args.get("fee_bps", 0),
                slippage_bps=args.get("slippage_bps", 0),
                max_slippage_bps=args.get("max_slippage_bps", 100),
                allowed_payees=args.get("allowed_payees"),
                allowed_caip2_networks=args.get("allowed_caip2_networks"),
                seen_nonces=args.get("seen_nonces"),
                ledger_db_path=args.get("ledger_db_path"),
                commit_to_ledger=bool(args.get("commit_to_ledger", True)),
                day_bucket=str(args.get("day_bucket") or ""),
            )
        elif name == "ap2_verify_cart_mandate":
            if "mandate_json" not in args:
                raise ValueError("Missing required parameter `mandate_json`")
            out = verify_ap2_cart_mandate(
                args["mandate_json"],
                expected_payee_id=str(args.get("expected_payee_id") or ""),
                public_key=str(args.get("public_key") or ""),
                jwks_json=args.get("jwks_json"),
                intent_mandate_json=args.get("intent_mandate_json"),
                human_confirmation_threshold_minor=args.get("human_confirmation_threshold_minor"),
                reference_unix_ts=args.get("reference_unix_ts"),
                require_signature=bool(args.get("require_signature", True)),
            )
        elif name == "x402_scaffold_agent_card_extension":
            for req in ("agent_name", "description", "endpoint_url", "payee_address", "price_minor"):
                if req not in args:
                    raise ValueError(f"Missing required parameter `{req}`")
            out = scaffold_x402_agent_card_extension(
                agent_name=str(args["agent_name"]),
                description=str(args["description"]),
                endpoint_url=str(args["endpoint_url"]),
                payee_address=str(args["payee_address"]),
                price_minor=args["price_minor"],
                caip2_network=str(args.get("caip2_network") or "eip155:8453"),
                skill_id=str(args.get("skill_id") or "paid-a2a-skill"),
                skill_name=str(args.get("skill_name") or "Paid A2A x402 Skill"),
                protocol_binding=str(args.get("protocol_binding") or "JSONRPC"),
                max_timeout_seconds=args.get("max_timeout_seconds", 300),
                enable_ap2_extension=bool(args.get("enable_ap2_extension", True)),
                organization=str(args.get("organization") or ""),
                provider_url=str(args.get("provider_url") or ""),
                documentation_url=str(args.get("documentation_url") or "https://khoaphan.dev/a2a-iq/"),
                kid=str(args.get("kid") or ""),
                seed=str(args.get("seed") or ""),
            )
        elif name == "x402_convert_atomic_units":
            for req in ("amount", "currency"):
                if req not in args:
                    raise ValueError(f"Missing required parameter `{req}`")
            out = convert_x402_atomic_units(
                amount=args["amount"],
                currency=str(args["currency"]),
                direction=str(args.get("direction") or "to_atomic"),
                allow_negative=bool(args.get("allow_negative", False)),
            )
        elif name == "x402_verify_settlement_webhook":
            for req in ("raw_body", "signature_header"):
                if req not in args:
                    raise ValueError(f"Missing required parameter `{req}`")
            out = verify_x402_settlement_webhook(
                raw_body=str(args["raw_body"]),
                signature_header=str(args["signature_header"]),
                scheme=str(args.get("scheme") or "hmac-sha256"),
                webhook_secret=str(args.get("webhook_secret") or ""),
                ed25519_public_key_str=str(args.get("ed25519_public_key_str") or ""),
                timestamp_header=args.get("timestamp_header"),
                max_skew_seconds=args.get("max_skew_seconds", 300),
                reference_unix_ts=args.get("reference_unix_ts"),
                seen_idempotency_keys=args.get("seen_idempotency_keys"),
                ledger_db_path=args.get("ledger_db_path"),
            )
        else:  # pragma: no cover
            raise KeyError(f"Unknown tool: {name}")

        return {
            "content": [{"type": "text", "text": json.dumps(out, indent=2, ensure_ascii=False)}],
            "structuredContent": out,
            "isError": False,
        }
    except SpecClass09Error as exc:
        err_obj = {"error": "SPEC_CLASS_09_VIOLATION", "detail": str(exc)}
        return {
            "content": [{"type": "text", "text": json.dumps(err_obj, indent=2)}],
            "structuredContent": err_obj,
            "isError": True,
        }
    except Exception as exc:
        err_obj = {"error": type(exc).__name__, "detail": str(exc)}
        return {
            "content": [{"type": "text", "text": json.dumps(err_obj, indent=2)}],
            "structuredContent": err_obj,
            "isError": True,
        }


def handle_jsonrpc_message(msg: dict[str, Any]) -> dict[str, Any] | None:
    """Process a single JSON-RPC 2.0 request/notification and return response dict (or `None`)."""
    method = msg.get("method")
    has_id = "id" in msg
    req_id = msg.get("id")
    params = msg.get("params") if isinstance(msg.get("params"), dict) else {}

    if not has_id:
        return None

    if method == "initialize":
        requested_proto = str(params.get("protocolVersion") or DEFAULT_PROTOCOL)
        negotiated = requested_proto if requested_proto in SUPPORTED_PROTOCOLS else DEFAULT_PROTOCOL
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": negotiated,
                "capabilities": {
                    "tools": {"listChanged": False},
                    "prompts": {"listChanged": False},
                    "resources": {"subscribe": False, "listChanged": False},
                },
                "serverInfo": {
                    "name": "a2a-x402-guard-mcp",
                    "version": __version__,
                },
                "instructions": (
                    "Zero-dependency x402 HTTP 402 & A2A AP2 payment guard: inspect CAIP-2 payment headers, "
                    "enforce SPEC_CLASS_09 integer minor-unit spend caps & SQLite WAL nonces, verify Ed25519 + "
                    "RFC 8785 JCS AP2 CartMandates, scaffold S4-REJECT-005-safe signed A2A v1.0.1 AgentCards, "
                    "convert exact atomic units, and verify settlement webhooks."
                ),
            },
        }

    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}

    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": MCP_TOOLS}}

    if method == "tools/call":
        tool_name = str(params.get("name") or "")
        tool_args = params.get("arguments")
        if tool_args is not None and not isinstance(tool_args, dict):
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": "`arguments` must be a JSON object"},
            }
        try:
            call_res = dispatch_tool_call(tool_name, tool_args)
            return {"jsonrpc": "2.0", "id": req_id, "result": call_res}
        except KeyError as exc:
            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32602, "message": str(exc)}}

    if method == "prompts/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"prompts": MCP_PROMPTS}}

    if method == "prompts/get":
        p_name = str(params.get("name") or "")
        p_args = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
        try:
            return {"jsonrpc": "2.0", "id": req_id, "result": render_prompt_messages(p_name, p_args)}
        except KeyError as exc:
            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32602, "message": str(exc)}}

    if method == "resources/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"resources": MCP_RESOURCES}}

    if method == "resources/templates/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"resourceTemplates": []}}

    if method == "resources/read":
        uri = str(params.get("uri") or "")
        try:
            return {"jsonrpc": "2.0", "id": req_id, "result": read_builtin_resource(uri)}
        except KeyError as exc:
            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32602, "message": str(exc)}}

    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def _read_next_message(stream: BinaryIO) -> tuple[dict[str, Any] | None, bool]:
    """Read next JSON-RPC message supporting both newline-delimited JSON and `Content-Length` framing."""
    while True:
        first_line = stream.readline()
        if not first_line:
            return None, False
        stripped = first_line.strip()
        if not stripped:
            continue

        if stripped.lower().startswith(b"content-length:"):
            length = int(stripped.split(b":", 1)[1].strip())
            while True:
                hdr_line = stream.readline()
                if not hdr_line or hdr_line in (b"\r\n", b"\n"):
                    break
            payload = stream.read(length)
            if not payload:
                return None, True
            return json.loads(payload.decode("utf-8")), True

        return json.loads(stripped.decode("utf-8")), False


def _write_message(stream: BinaryIO, payload: dict[str, Any], framed: bool) -> None:
    encoded = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    if framed:
        header = f"Content-Length: {len(encoded)}\r\n\r\n".encode("ascii")
        stream.write(header + encoded)
    else:
        stream.write(encoded + b"\n")
    stream.flush()


def serve_stdio(stdin: BinaryIO | None = None, stdout: BinaryIO | None = None) -> int:
    """Run the synchronous zero-dependency MCP `stdio` loop."""
    in_stream = stdin if stdin is not None else sys.stdin.buffer
    out_stream = stdout if stdout is not None else sys.stdout.buffer

    while True:
        try:
            msg, framed = _read_next_message(in_stream)
        except json.JSONDecodeError as exc:
            err_resp = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": f"Parse error: {exc}"},
            }
            _write_message(out_stream, err_resp, False)
            continue

        if msg is None:
            return 0

        if isinstance(msg, list):
            responses = [
                r for item in msg if isinstance(item, dict) and (r := handle_jsonrpc_message(item)) is not None
            ]
            if responses:
                encoded = json.dumps(responses, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
                if framed:
                    out_stream.write(f"Content-Length: {len(encoded)}\r\n\r\n".encode("ascii") + encoded)
                else:
                    out_stream.write(encoded + b"\n")
                out_stream.flush()
            continue

        if not isinstance(msg, dict):
            _write_message(
                out_stream,
                {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request"}},
                framed,
            )
            continue

        resp = handle_jsonrpc_message(msg)
        if resp is not None:
            _write_message(out_stream, resp, framed)


def main(argv: list[str] | None = None) -> int:
    """Entry point for `a2a-x402-guard-mcp-server`."""
    args = argv if argv is not None else sys.argv[1:]
    if "--version" in args or "-V" in args:
        print(f"a2a-x402-guard-mcp {__version__}")
        return 0
    return serve_stdio()


if __name__ == "__main__":
    raise SystemExit(main())
