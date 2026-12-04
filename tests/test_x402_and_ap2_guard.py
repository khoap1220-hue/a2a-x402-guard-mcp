"""Unit, Cryptographic, SPEC_CLASS_09/14, and 20-Thread Concurrency Tests for `a2a-x402-guard-mcp`."""

from __future__ import annotations

import base64
import concurrent.futures
import hashlib
import hmac
import json
import threading
from pathlib import Path

import pytest

from a2a_x402_guard_mcp.ed25519_jcs import (
    audit_protojson_v1_keys,
    b64url_encode,
    ed25519_public_key,
    ed25519_sign,
    ed25519_verify,
    jcs_canonicalize,
    verify_agent_card_jws,
)
from a2a_x402_guard_mcp.guard_core import (
    SpecClass09Error,
    convert_x402_atomic_units,
    enforce_x402_spend_policy,
    inspect_x402_payment_header,
    scaffold_x402_agent_card_extension,
    sign_ap2_mandate,
    verify_ap2_cart_mandate,
    verify_x402_settlement_webhook,
)

# ─── 1. RFC 8032 Ed25519 & RFC 8785 JCS Tests ─────────────────────────────────


@pytest.mark.parametrize(
    ("sk_hex", "msg_hex", "pk_hex", "sig_hex"),
    [
        (
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
            "",
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
            "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        ),
        (
            "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
            "72",
            "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
            "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
        ),
        (
            "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
            "af82",
            "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
            "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
            "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
        ),
    ],
)
def test_rfc8032_official_test_vectors(sk_hex: str, msg_hex: str, pk_hex: str, sig_hex: str) -> None:
    sk = bytes.fromhex(sk_hex)
    msg = bytes.fromhex(msg_hex)
    expected_pk = bytes.fromhex(pk_hex)
    expected_sig = bytes.fromhex(sig_hex)
    assert ed25519_public_key(sk) == expected_pk
    assert ed25519_sign(sk, msg) == expected_sig
    assert ed25519_verify(expected_pk, msg, expected_sig) is True
    assert ed25519_verify(expected_pk, msg + b"\x00", expected_sig) is False


def test_rfc8785_jcs_canonicalization_and_s4_reject_005() -> None:
    obj = {"z": -0.0, "a": [True, None, "x\ny"], "b": 42}
    assert jcs_canonicalize(obj) == '{"a":[true,null,"x\\ny"],"b":42,"z":0}'

    bad_card = {
        "name": "Rogue Card",
        "description": "Has top-level x402 key",
        "version": "1.0.0",
        "x402": {"price": 100},
        "url": "https://legacy.example.com",
    }
    audit = audit_protojson_v1_keys(bad_card)
    assert audit["strict_v1_compliant"] is False
    assert "x402" in audit["smuggled_unknown_keys"]
    assert "url" in audit["legacy_v03_keys"]


# ─── 2. Tool 1: x402_inspect_payment_header Tests ─────────────────────────────


@pytest.mark.parametrize(
    ("caip2_net", "asset_addr", "payee_addr", "amount_str", "expected_fmt"),
    [
        (
            "eip155:8453",
            "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
            "0x2222222222222222222222222222222222222222",
            "250000",
            "0.250000",
        ),
        (
            "eip155:84532",
            "0x036CbD53842c5426634e7929541eC2318f3dCF7e",
            "0x3333333333333333333333333333333333333333",
            "1000000",
            "1.000000",
        ),
        (
            "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp",
            "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v",
            "9xQeWvG816bUx9EPjHmaT23yvVM2ZWbrrpZb9PusVFin",
            "75000",
            "0.075000",
        ),
        (
            "stacks:1",
            "SM3VDXK3WZZSA84XXFKAFAF15NNZX32CTSG82JFQ4.sbtc-token",
            "SP2J6ZY48GV1EZ5V2V5RB9MP66SW86PYKKNRV9EJ7",
            "5000",
            "0.00005000",
        ),
    ],
)
def test_inspect_payment_header_across_all_4_caip2_networks(
    caip2_net: str, asset_addr: str, payee_addr: str, amount_str: str, expected_fmt: str
) -> None:
    challenge = {
        "x402Version": 2,
        "note": "x402—caip2",
        "accepts": [
            {
                "scheme": "exact",
                "network": caip2_net,
                "asset": asset_addr,
                "maxAmountRequired": amount_str,
                "payTo": payee_addr,
            }
        ],
    }
    b64url_hdr = b64url_encode(json.dumps(challenge, ensure_ascii=False).encode("utf-8"))
    res = inspect_x402_payment_header(
        b64url_hdr,
        header_name="PAYMENT-REQUIRED",
        expected_payee=payee_addr,
        expected_caip2_network=caip2_net,
    )
    assert res["valid"] is True
    assert res["encoding_format"] in ("base64", "base64url")
    assert res["options"][0]["formatted_amount"] == expected_fmt


def test_inspect_eip3009_x_payment_valid_and_adversarial_time_bounds() -> None:
    auth_envelope = {
        "x402Version": 2,
        "scheme": "exact",
        "network": "eip155:8453",
        "asset": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
        "payload": {
            "signature": "0x" + "12" * 65,
            "authorization": {
                "from": "0x1111111111111111111111111111111111111111",
                "to": "0x2222222222222222222222222222222222222222",
                "value": "150000",
                "validAfter": "1700000000",
                "validBefore": "1700000600",
                "nonce": "0x" + "ab" * 32,
            },
        },
    }
    b64_hdr = base64.b64encode(json.dumps(auth_envelope).encode("utf-8")).decode("ascii")

    # Valid within [validAfter, validBefore)
    ok = inspect_x402_payment_header(b64_hdr, header_name="X-PAYMENT", reference_unix_ts=1_700_000_100)
    assert ok["valid"] is True

    # Expired validBefore
    expired = inspect_x402_payment_header(b64_hdr, header_name="X-PAYMENT", reference_unix_ts=1_700_000_600)
    assert expired["valid"] is False
    assert any(f["code"] == "EXPIRED_VALID_BEFORE" for f in expired["findings"])

    # Future validAfter
    future = inspect_x402_payment_header(b64_hdr, header_name="PAYMENT-SIGNATURE", reference_unix_ts=1_699_999_900)
    assert future["valid"] is False
    assert any(f["code"] == "FUTURE_VALID_AFTER" for f in future["findings"])


@pytest.mark.parametrize(
    ("raw_json", "expected_code"),
    [
        (
            '{"network":"eip155:8453","asset":"0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913","amount":0.25,"payTo":"0x2222222222222222222222222222222222222222"}',
            "NON_INTEGER_FLOAT_AMOUNT",
        ),
        (
            '{"network":"eip155:8453","asset":"0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913","amount":"0.25","payTo":"0x2222222222222222222222222222222222222222"}',
            "NON_INTEGER_FLOAT_AMOUNT",
        ),
        (
            '{"network":"eip155:8453","asset":"0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913","amount":0,"payTo":"0x2222222222222222222222222222222222222222"}',
            "NON_POSITIVE_ATOMIC_AMOUNT",
        ),
        (
            '{"network":"eip155:8453","asset":"0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913","amount":-100,"payTo":"0x2222222222222222222222222222222222222222"}',
            "NON_POSITIVE_ATOMIC_AMOUNT",
        ),
        (
            '{"network":"eip155:8453","asset":"0xDeaDbeefdEAdbeefdEadbEEFdeadbeEFdEaDbeeF","amount":"1000","payTo":"0x2222222222222222222222222222222222222222"}',
            "UNTRUSTED_ASSET_CONTRACT",
        ),
        (
            '{"network":"eip155:999999","asset":"0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913","amount":"1000","payTo":"0x2222222222222222222222222222222222222222"}',
            "UNSUPPORTED_CAIP2_NETWORK",
        ),
    ],
)
def test_inspect_payment_header_adversarial_rejections(raw_json: str, expected_code: str) -> None:
    res = inspect_x402_payment_header(raw_json)
    assert res["valid"] is False
    assert any(f["code"] == expected_code for f in res["findings"])


def test_inspect_payment_header_payee_mismatch_and_malformed_nonce() -> None:
    payload = {
        "network": "base",
        "asset": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
        "payload": {
            "authorization": {
                "to": "0x9999999999999999999999999999999999999999",
                "value": "50000",
                "nonce": "short-nonce",
            }
        },
    }
    res = inspect_x402_payment_header(
        payload,
        expected_payee="0x1111111111111111111111111111111111111111",
    )
    assert res["valid"] is False
    codes = {f["code"] for f in res["findings"]}
    assert "PAYEE_MISMATCH" in codes
    assert "MALFORMED_EIP3009_NONCE" in codes
    assert res["warnings"][0]["code"] == "LEGACY_NETWORK_ALIAS_NORMALIZED"


# ─── 3. Tool 2: x402_enforce_spend_policy & 20-Thread Storm Tests ─────────────


@pytest.mark.parametrize(
    ("bad_kwargs", "expected_reason"),
    [
        ({"amount_minor": 100.0}, "SPEC_CLASS_09_FLOAT_REJECTED"),
        ({"amount_minor": "12.50"}, "SPEC_CLASS_09_FLOAT_REJECTED"),
        ({"amount_minor": True}, "SPEC_CLASS_09_FLOAT_REJECTED"),
        ({"fee_bps": 2.5}, "SPEC_CLASS_09_FLOAT_REJECTED"),
        ({"slippage_bps": -1}, "SPEC_CLASS_09_NEGATIVE_SLIPPAGE"),
        ({"slippage_bps": 250, "max_slippage_bps": 100}, "SLIPPAGE_EXCEEDS_CEILING"),
        ({"fee_bps": -10}, "SPEC_CLASS_09_INVALID_FEE_BPS"),
        ({"fee_bps": 10_001}, "SPEC_CLASS_09_INVALID_FEE_BPS"),
        ({"amount_minor": 600_000, "max_per_tx_minor": 500_000}, "EXCEEDS_PER_TX_CAP"),
        ({"amount_minor": 300_000, "cumulative_spent_minor": 800_000, "daily_cap_minor": 1_000_000}, "EXCEEDS_DAILY_CAP"),
        ({"allowed_payees": ["0xaaaa"]}, "PAYEE_NOT_ALLOWLISTED"),
        ({"allowed_caip2_networks": ["stacks:1"]}, "NETWORK_NOT_ALLOWLISTED"),
        ({"seen_nonces": ["nonce-1"]}, "IDEMPOTENCY_NONCE_REPLAY"),
    ],
)
def test_enforce_spend_policy_rejections(bad_kwargs: dict[str, object], expected_reason: str) -> None:
    base = {
        "amount_minor": 100_000,
        "payee": "0x2222222222222222222222222222222222222222",
        "caip2_network": "eip155:8453",
        "idempotency_nonce": "nonce-1",
    }
    base.update(bad_kwargs)
    res = enforce_x402_spend_policy(**base)  # type: ignore[arg-type]
    assert res["allowed"] is False
    assert res["primary_reason"] == expected_reason


def test_enforce_spend_policy_exact_integer_fee_math_and_env_default(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("X402_DEFAULT_MAX_TX_USDC_ATOMIC", "250000")
    res = enforce_x402_spend_policy(
        amount_minor=100_003,
        payee="0x2222222222222222222222222222222222222222",
        caip2_network="eip155:8453",
        idempotency_nonce="nonce-exact-1",
        fee_bps=30,
        slippage_bps=50,
    )
    assert res["allowed"] is True
    assert res["max_per_tx_minor"] == 250_000
    assert res["net_minor"] == (100_003 * 9970) // 10_000
    assert res["fee_minor"] == 100_003 - res["net_minor"]
    assert res["max_with_slippage_minor"] == (100_003 * 10_050) // 10_000


def test_20_thread_concurrent_nonce_replay_storm_sqlite_wal(tmp_path: Path) -> None:
    """20 concurrent threads racing the exact same `idempotency_nonce`: exactly 1 ALLOW, 19 DENY."""
    ledger_db = tmp_path / "storm_nonce_wal.sqlite"
    barrier = threading.Barrier(20)

    def _worker(_idx: int) -> dict[str, object]:
        barrier.wait(timeout=5.0)
        return enforce_x402_spend_policy(
            amount_minor=50_000,
            payee="0x2222222222222222222222222222222222222222",
            caip2_network="eip155:8453",
            idempotency_nonce="0x" + "cd" * 32,
            max_per_tx_minor=500_000,
            daily_cap_minor=5_000_000,
            ledger_db_path=ledger_db,
            day_bucket="2026-12-04",
        )

    with concurrent.futures.ThreadPoolExecutor(max_workers=20) as pool:
        results = list(pool.map(_worker, range(20)))

    allowed = [r for r in results if r["allowed"] is True]
    denied = [r for r in results if r["allowed"] is False]
    assert len(allowed) == 1
    assert len(denied) == 19
    assert all(r["primary_reason"] == "IDEMPOTENCY_NONCE_REPLAY" for r in denied)


def test_20_thread_concurrent_daily_cap_conservation_sqlite_wal(tmp_path: Path) -> None:
    """20 concurrent threads with distinct nonces racing against `daily_cap_minor=250_000` (`5 * 50_000`)."""
    ledger_db = tmp_path / "storm_cap_wal.sqlite"
    barrier = threading.Barrier(20)

    def _worker(idx: int) -> dict[str, object]:
        barrier.wait(timeout=5.0)
        return enforce_x402_spend_policy(
            amount_minor=50_000,
            payee="0x2222222222222222222222222222222222222222",
            caip2_network="eip155:8453",
            idempotency_nonce=f"unique-nonce-{idx:02d}",
            max_per_tx_minor=100_000,
            daily_cap_minor=250_000,
            ledger_db_path=ledger_db,
            day_bucket="2026-12-04",
        )

    with concurrent.futures.ThreadPoolExecutor(max_workers=20) as pool:
        results = list(pool.map(_worker, range(20)))

    allowed = [r for r in results if r["allowed"] is True]
    denied = [r for r in results if r["allowed"] is False]
    assert len(allowed) == 5
    assert len(denied) == 15
    assert all(r["primary_reason"] == "EXCEEDS_DAILY_CAP" for r in denied)


# ─── 4. Tool 3: ap2_verify_cart_mandate Tests ─────────────────────────────────


@pytest.mark.parametrize(
    ("currency", "exponent", "unit_price", "qty", "total"),
    [
        ("JPY", 0, 1500, 2, 3000),
        ("VND", 0, 25000, 3, 75000),
        ("USD", 2, 1999, 2, 3998),
        ("EUR", 2, 500, 4, 2000),
        ("KWD", 3, 1250, 2, 2500),
        ("USDC", 6, 50000, 3, 150000),
        ("sBTC", 8, 12500, 2, 25000),
    ],
)
def test_ap2_verify_cart_mandate_exponents_and_ed25519_jcs(
    currency: str, exponent: int, unit_price: int, qty: int, total: int
) -> None:
    cart = {
        "type": "CartMandate",
        "currency": currency,
        "currency_exponent": exponent,
        "payee_id": "merchant:global-node",
        "issued_at_unix": 1_750_000_000,
        "expires_at_unix": 1_850_000_000,
        "items": [{"sku": "item-1", "quantity": qty, "unit_price_minor": unit_price, "subtotal_minor": total}],
        "total_amount_minor": total,
    }
    signed = sign_ap2_mandate(cart, seed="11" * 32)
    res = verify_ap2_cart_mandate(
        signed["signed_mandate"],
        jwks_json=signed["jwks"],
        expected_payee_id="merchant:global-node",
        reference_unix_ts=1_800_000_000,
    )
    assert res["valid"] is True
    assert res["currency_exponent"] == exponent
    assert res["signature_verified"] is True


def test_ap2_detached_signature_and_tamper_rejection() -> None:
    intent = {
        "type": "IntentMandate",
        "currency": "USDC",
        "currency_exponent": 6,
        "payee_id": "merchant:ap2-1",
        "issued_at_unix": 1_750_000_000,
        "expires_at_unix": 1_850_000_000,
        "max_amount_minor": 500_000,
    }
    signed_intent = sign_ap2_mandate(intent, seed="22" * 32, mode="detached_field")
    ok = verify_ap2_cart_mandate(
        signed_intent["signed_mandate"],
        public_key=signed_intent["public_key_b64url"],
        reference_unix_ts=1_800_000_000,
    )
    assert ok["valid"] is True
    assert ok["signature_status"] == "VERIFIED_ED25519_JCS"

    # Tamper max_amount_minor after signing
    tampered = dict(signed_intent["signed_mandate"])
    tampered["max_amount_minor"] = 9_000_000
    bad = verify_ap2_cart_mandate(
        tampered,
        public_key=signed_intent["public_key_b64url"],
        reference_unix_ts=1_800_000_000,
    )
    assert bad["valid"] is False
    assert any(f["code"] == "AP2_SIGNATURE_UNVERIFIED" for f in bad["findings"])


def test_ap2_human_confirmation_line_sum_mismatch_and_intent_cap() -> None:
    cart = {
        "type": "CartMandate",
        "currency": "USD",
        "currency_exponent": 2,
        "payee_id": "merchant:store",
        "issued_at_unix": 1_750_000_000,
        "expires_at_unix": 1_850_000_000,
        "items": [{"sku": "pro-kit", "quantity": 1, "unit_price_minor": 15_000}],
        "tax_minor": 1_000,
        "discount_minor": 500,
        "total_amount_minor": 15_500,
        "human_confirmation_threshold_minor": 10_000,
        "human_confirmed": False,
    }
    signed = sign_ap2_mandate(cart, seed="33" * 32)

    # Exceeds human confirmation threshold AND parent IntentMandate cap
    res = verify_ap2_cart_mandate(
        signed["signed_mandate"],
        jwks_json=signed["jwks"],
        intent_mandate_json={"max_amount_minor": 12_000, "currency": "USD", "payee_id": "merchant:store"},
        reference_unix_ts=1_800_000_000,
    )
    assert res["valid"] is False
    assert res["requires_human_confirmation"] is True
    codes = {f["code"] for f in res["findings"]}
    assert "HUMAN_CONFIRMATION_REQUIRED" in codes
    assert "EXCEEDS_INTENT_MANDATE_CAP" in codes

    # Line-item sum mismatch + float injection check
    raw_float_mandate = '{"type":"CartMandate","currency":"USD","payee_id":"m1","expires_at_unix":1850000000,"items":[{"quantity":1,"unit_price_minor":19.99}],"total_amount_minor":1999}'
    float_res = verify_ap2_cart_mandate(raw_float_mandate, require_signature=False, reference_unix_ts=1_800_000_000)
    assert float_res["valid"] is False
    assert any(f["code"] == "SPEC_CLASS_09_FLOAT_IN_MANDATE" for f in float_res["findings"])


# ─── 5. Tool 4: x402_scaffold_agent_card_extension Tests ──────────────────────


def test_scaffold_agent_card_extension_s4_reject_005_and_jws_roundtrip() -> None:
    out = scaffold_x402_agent_card_extension(
        agent_name="Khoa x402 Audit Node",
        description="Deterministic x402 & AP2 verification service.",
        endpoint_url="https://khoaphan.dev/a2a-iq/",
        payee_address="0x4444444444444444444444444444444444444444",
        price_minor=125_000,
        caip2_network="eip155:8453",
        organization="Khoa Phan Engineering",
        provider_url="https://khoaphan.dev/",
        seed="44" * 32,
    )
    assert out["protojson_s4_audit"]["strict_v1_compliant"] is True
    assert out["protojson_s4_audit"]["cross_sdk_jcs_safe"] is True
    assert out["jws_verification"]["verified"] is True
    assert out["jws_verification"]["status"] == "VERIFIED_EDDSA"

    card = out["bundle_files"]["/.well-known/agent-card.json"]
    jwks = out["bundle_files"]["/.well-known/jwks.json"]
    assert "x402" not in card  # Must NOT pollute ProtoJSON top-level keys!
    assert verify_agent_card_jws(card, jwks)["verified"] is True

    hdr_check = inspect_x402_payment_header(
        out["http_402_headers"]["PAYMENT-REQUIRED"],
        expected_payee="0x4444444444444444444444444444444444444444",
        expected_caip2_network="eip155:8453",
    )
    assert hdr_check["valid"] is True
    assert hdr_check["options"][0]["amount_atomic"] == 125_000


# ─── 6. Tool 5: x402_convert_atomic_units Tests ───────────────────────────────


@pytest.mark.parametrize(
    ("currency", "dec_str", "expected_atomic"),
    [
        ("JPY", "1500", 1500),
        ("VND", "500000", 500_000),
        ("USD", "39.99", 3999),
        ("EUR", "0.05", 5),
        ("KWD", "1.250", 1250),
        ("USDC", "12.345678", 12_345_678),
        ("sBTC", "0.00100000", 100_000),
        ("SOL", "1.500000000", 1_500_000_000),
        ("WEI", "1.234567890123456789", 1_234_567_890_123_456_789),
    ],
)
def test_convert_atomic_units_exact_roundtrip(currency: str, dec_str: str, expected_atomic: int) -> None:
    to_res = convert_x402_atomic_units(amount=dec_str, currency=currency, direction="to_atomic")
    assert to_res["atomic_int"] == expected_atomic
    back_res = convert_x402_atomic_units(amount=expected_atomic, currency=currency, direction="from_atomic")
    assert Decimal_eq(back_res["formatted_decimal"], dec_str)


def Decimal_eq(a: str, b: str) -> bool:
    from decimal import Decimal

    return Decimal(a) == Decimal(b)


@pytest.mark.parametrize(
    ("currency", "dust_str"),
    [
        ("JPY", "10.5"),
        ("VND", "1000.1"),
        ("USD", "1.999"),
        ("KWD", "0.0001"),
        ("USDC", "0.0000001"),
        ("sBTC", "0.000000001"),
        ("WEI", "0.0000000000000000001"),
    ],
)
def test_convert_atomic_units_rejects_sub_atomic_dust_and_floats(currency: str, dust_str: str) -> None:
    with pytest.raises(SpecClass09Error, match="SUB_ATOMIC_DUST_REJECTED"):
        convert_x402_atomic_units(amount=dust_str, currency=currency, direction="to_atomic")

    with pytest.raises(SpecClass09Error, match="SPEC_CLASS_09_FLOAT_REJECTED"):
        convert_x402_atomic_units(amount=1.25, currency=currency, direction="to_atomic")


# ─── 7. Tool 6: x402_verify_settlement_webhook & DLP Tests ────────────────────


def test_verify_settlement_webhook_hmac_ed25519_dedup_and_dlp(tmp_path: Path) -> None:
    db_path = tmp_path / "webhooks.sqlite"
    # Construct synthetic sensitive strings dynamically so source stays 100% token-free
    synth_api_tok = "sk-" + "proj-" + ("x9" * 12)
    synth_pan = "4111" + ("1111" * 3)

    body_dict = {
        "idempotency_key": "evt_x402_001",
        "event_type": "x402.settled",
        "amount_minor": 250_000,
        "debug_note": f"client sent {synth_api_tok} and card {synth_pan}",
        "cvv": "999",
    }
    raw_body = json.dumps(body_dict, separators=(",", ":"))
    secret = "wh-shared-secret-test"
    ts = 1_800_000_000
    sig_hex = hmac.new(secret.encode("utf-8"), f"{ts}.{raw_body}".encode(), hashlib.sha256).hexdigest()

    res1 = verify_x402_settlement_webhook(
        raw_body=raw_body,
        signature_header=f"sha256={sig_hex}",
        scheme="hmac-sha256",
        webhook_secret=secret,
        timestamp_header=ts,
        reference_unix_ts=ts + 15,
        ledger_db_path=db_path,
    )
    assert res1["verified"] is True
    assert res1["redacted_field_count"] >= 3
    sanitized_json = json.dumps(res1["sanitized_event"])
    assert synth_api_tok not in sanitized_json
    assert synth_pan not in sanitized_json
    assert res1["sanitized_event"]["cvv"] == "[REDACTED_SPEC_CLASS_14]"

    # Duplicate idempotency_key against SQLite WAL ledger must fail closed
    res_dup = verify_x402_settlement_webhook(
        raw_body=raw_body,
        signature_header=f"sha256={sig_hex}",
        scheme="hmac-sha256",
        webhook_secret=secret,
        timestamp_header=ts,
        reference_unix_ts=ts + 20,
        ledger_db_path=db_path,
    )
    assert res_dup["verified"] is False
    assert any(f["code"] == "SPEC_CLASS_14_DUPLICATE_IDEMPOTENCY_KEY" for f in res_dup["findings"])

    # Pure-Python Ed25519 settlement webhook verification
    seed = bytes.fromhex("55" * 32)
    pub_b64 = b64url_encode(ed25519_public_key(seed))
    ed_body = json.dumps({"idempotency_key": "evt_ed25519_1", "amount_minor": 75_000}, separators=(",", ":"))
    ed_sig = b64url_encode(ed25519_sign(seed, f"{ts}.{ed_body}".encode()))
    ed_res = verify_x402_settlement_webhook(
        raw_body=ed_body,
        signature_header=f"ed25519={ed_sig}",
        scheme="ed25519",
        ed25519_public_key_str=pub_b64,
        timestamp_header=ts,
        reference_unix_ts=ts + 5,
        ledger_db_path=db_path,
    )
    assert ed_res["verified"] is True
