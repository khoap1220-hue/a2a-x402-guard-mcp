# Changelog

All notable changes to `a2a-x402-guard-mcp` will be documented in this file.

## [1.0.0] - 2026-12-04

### Added
- **6 Deterministic Zero-Dependency MCP Tools (`readOnlyHint=True`, `SPEC_CLASS_09` & `SPEC_CLASS_14`):**
  - `x402_inspect_payment_header`: Parse and audit HTTP 402 `PAYMENT-REQUIRED`, `X-PAYMENT`, and `PAYMENT-SIGNATURE` headers (JSON, base64, base64url) across CAIP-2 networks (`eip155:8453` Base USDC EIP-3009, `eip155:84532` Base Sepolia, `solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp`, `stacks:1` sBTC).
  - `x402_enforce_spend_policy`: Strict integer minor-unit spend-cap, basis-point fee, slippage, CAIP-2/payee allowlist, and thread-safe SQLite WAL / stateless nonce replay gate.
  - `ap2_verify_cart_mandate`: Verify A2A AP2 `IntentMandate` & `CartMandate` envelopes with ISO-4217 / crypto minor-unit exponents, line-item sum conservation, human-confirmation threshold, and pure-Python RFC 8032 Ed25519 + RFC 8785 JCS signatures.
  - `x402_scaffold_agent_card_extension`: Generate HTTP 402 `PAYMENT-REQUIRED` JSON/base64 headers and `S4-REJECT-005`-safe A2A `v1.0.1` `agent-card.json` + `jwks.json` signed bundles.
  - `x402_convert_atomic_units`: Exact `Decimal` <-> integer minor/atomic unit converter (`0`/`2`/`3`/`6`/`8`/`9`/`18` decimals) with sub-atomic dust rounding rejection.
  - `x402_verify_settlement_webhook`: Constant-time `hmac.compare_digest` / Ed25519 settlement webhook verifier with `idempotency_key` deduplication and automatic DLP secret/PAN redaction.
- **3 Built-in Slash Prompts & 2 Reference Resources** (`x402-guard://spec/caip2-assets-and-decimals`, `x402-guard://checklists/spec-class-09-payment-invariants`).
- **Desktop `.mcpb` v0.3 Bundle (`a2a-x402-guard-mcp.mcpb`)** with `< 50ms` cold-boot stdio launcher and 256x256 emerald/amber coin-shield RGBA icon.
