"""Pure-Python RFC 8032 Ed25519 + RFC 8785 JCS + RFC 7515 JWS Crypto & ProtoJSON Engine.

Zero external dependencies (`100%` Python >= 3.10 stdlib):
- Exact RFC 8032 Section 5.1 Ed25519 twisted Edwards arithmetic (`p = 2**255 - 19`,
  `l = 2**252 + 27742317777372353535851937790883648493`) using homogeneous extended
  coordinates `(X, Y, Z, T)` and fast C-backed `pow(base, exp, mod)` + `hashlib.sha512`.
- Exact RFC 8785 JSON Canonicalization Scheme (`jcs_canonicalize`) with UTF-16BE code-unit
  property sorting and ECMAScript shortest-round-trip number formatting.
- Strict `S4-REJECT-005` A2A `v1.0.1` ProtoJSON top-level key guard (`ALLOWED_V1_AGENT_CARD_KEYS`)
  plus cross-SDK `cleanEmpty()` parity checks (`a2a-python`, `@a2a-js/sdk`, `a2a-go`).
- Detached & embedded RFC 7515 `EdDSA` (`Ed25519`) JWS signing/verification for `AgentCard`
  and AP2 (`Agent Payments Protocol`) `IntentMandate` / `CartMandate` envelopes.
"""

from __future__ import annotations

import base64
import hashlib
import json
import math
import secrets
from collections.abc import Mapping
from decimal import Decimal
from typing import Any

# ─── 1. RFC 8032 Section 5.1 Ed25519 Curve Constants ─────────────────────────

ED25519_P: int = (1 << 255) - 19
ED25519_L: int = (1 << 252) + 27742317777372353535851937790883648493
ED25519_D: int = (-121665 * pow(121666, ED25519_P - 2, ED25519_P)) % ED25519_P
ED25519_I: int = pow(2, (ED25519_P - 1) // 4, ED25519_P)

ExtendedPoint = tuple[int, int, int, int]  # (X, Y, Z, T) with x = X/Z, y = Y/Z, x*y = T/Z
_IDENTITY_POINT: ExtendedPoint = (0, 1, 1, 0)


def _recover_x(y: int, sign: int) -> int | None:
    """Recover curve x-coordinate from y and sign bit per RFC 8032 Section 5.1.3."""
    if y < 0 or y >= ED25519_P:
        return None
    y2 = (y * y) % ED25519_P
    u = (y2 - 1) % ED25519_P
    v = (ED25519_D * y2 + 1) % ED25519_P
    x2 = (u * pow(v, ED25519_P - 2, ED25519_P)) % ED25519_P
    if x2 == 0:
        if sign:
            return None
        return 0
    x = pow(x2, (ED25519_P + 3) // 8, ED25519_P)
    if (x * x - x2) % ED25519_P != 0:
        x = (x * ED25519_I) % ED25519_P
    if (x * x - x2) % ED25519_P != 0:
        return None
    if (x & 1) != sign:
        x = ED25519_P - x
    return x


_BX: int = 15112221349535400772501151409588531511454012693041857206046113283949847762202
_BY: int = 46316835694926478169428394003475163141307993866256225615783033603165251855960
ED25519_BASE_POINT: ExtendedPoint = (_BX, _BY, 1, (_BX * _BY) % ED25519_P)


def _point_add(p1: ExtendedPoint, p2: ExtendedPoint) -> ExtendedPoint:
    """Unified extended twisted Edwards addition (`a = -1`, RFC 8032 Section 5.1.4)."""
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = ((y1 - x1) * (y2 - x2)) % ED25519_P
    b = ((y1 + x1) * (y2 + x2)) % ED25519_P
    c = (t1 * 2 * ED25519_D * t2) % ED25519_P
    d = (z1 * 2 * z2) % ED25519_P
    e = (b - a) % ED25519_P
    f = (d - c) % ED25519_P
    g = (d + c) % ED25519_P
    h = (b + a) % ED25519_P
    return (
        (e * f) % ED25519_P,
        (g * h) % ED25519_P,
        (f * g) % ED25519_P,
        (e * h) % ED25519_P,
    )


def _point_double(pt: ExtendedPoint) -> ExtendedPoint:
    """Dedicated extended twisted Edwards point doubling (RFC 8032 Section 5.1.4)."""
    x1, y1, z1, _ = pt
    a = (x1 * x1) % ED25519_P
    b = (y1 * y1) % ED25519_P
    c = (2 * z1 * z1) % ED25519_P
    h = (a + b) % ED25519_P
    x_plus_y = x1 + y1
    e = (h - ((x_plus_y * x_plus_y) % ED25519_P)) % ED25519_P
    g = (a - b) % ED25519_P
    f = (c + g) % ED25519_P
    return (
        (e * f) % ED25519_P,
        (g * h) % ED25519_P,
        (f * g) % ED25519_P,
        (e * h) % ED25519_P,
    )


def _scalar_mult(scalar: int, pt: ExtendedPoint) -> ExtendedPoint:
    """Multiply point `pt` by non-negative integer `scalar` via double-and-add."""
    if scalar == 0:
        return _IDENTITY_POINT
    res: ExtendedPoint = _IDENTITY_POINT
    addend: ExtendedPoint = pt
    k = scalar
    while k > 0:
        if k & 1:
            res = _point_add(res, addend)
        addend = _point_double(addend)
        k >>= 1
    return res


def _point_equal(p1: ExtendedPoint, p2: ExtendedPoint) -> bool:
    """Projective equality check `X1*Z2 == X2*Z1` and `Y1*Z2 == Y2*Z1` mod `p`."""
    x1, y1, z1, _ = p1
    x2, y2, z2, _ = p2
    if (x1 * z2 - x2 * z1) % ED25519_P != 0:
        return False
    if (y1 * z2 - y2 * z1) % ED25519_P != 0:
        return False
    return True


def _point_compress(pt: ExtendedPoint) -> bytes:
    """Encode an extended point into 32-byte little-endian RFC 8032 format."""
    x, y, z, _ = pt
    zinv = pow(z, ED25519_P - 2, ED25519_P)
    x_aff = (x * zinv) % ED25519_P
    y_aff = (y * zinv) % ED25519_P
    encoded = y_aff | ((x_aff & 1) << 255)
    return encoded.to_bytes(32, "little")


def _point_decompress(encoded: bytes) -> ExtendedPoint | None:
    """Decode a 32-byte RFC 8032 point, rejecting non-canonical `y >= p` encodings."""
    if not isinstance(encoded, (bytes, bytearray)) or len(encoded) != 32:
        return None
    raw_int = int.from_bytes(encoded, "little")
    y = raw_int & ((1 << 255) - 1)
    sign = (raw_int >> 255) & 1
    x = _recover_x(y, sign)
    if x is None:
        return None
    return (x, y, 1, (x * y) % ED25519_P)


def _expand_seed(seed32: bytes) -> tuple[int, bytes]:
    """Expand a 32-byte Ed25519 secret seed into `(clamped_scalar, nonce_prefix)`."""
    if not isinstance(seed32, (bytes, bytearray)) or len(seed32) != 32:
        got = len(seed32) if isinstance(seed32, (bytes, bytearray)) else type(seed32).__name__
        raise ValueError(f"Ed25519 seed must be exactly 32 bytes, got {got}")
    digest = hashlib.sha512(bytes(seed32)).digest()
    clamped = bytearray(digest[:32])
    clamped[0] &= 0xF8
    clamped[31] &= 0x7F
    clamped[31] |= 0x40
    scalar = int.from_bytes(clamped, "little")
    return scalar, digest[32:64]


def ed25519_public_key(seed32: bytes) -> bytes:
    """Derive 32-byte RFC 8032 Ed25519 public key from a 32-byte secret seed."""
    scalar, _ = _expand_seed(seed32)
    return _point_compress(_scalar_mult(scalar, ED25519_BASE_POINT))


def ed25519_sign(seed32: bytes, msg: bytes) -> bytes:
    """Sign `msg` with a 32-byte Ed25519 seed, returning the 64-byte signature `R || S`."""
    if not isinstance(msg, (bytes, bytearray)):
        raise TypeError("Message must be bytes")
    scalar, prefix = _expand_seed(seed32)
    msg_bytes = bytes(msg)
    pub_bytes = _point_compress(_scalar_mult(scalar, ED25519_BASE_POINT))
    r = int.from_bytes(hashlib.sha512(prefix + msg_bytes).digest(), "little") % ED25519_L
    r_bytes = _point_compress(_scalar_mult(r, ED25519_BASE_POINT))
    k = int.from_bytes(hashlib.sha512(r_bytes + pub_bytes + msg_bytes).digest(), "little") % ED25519_L
    s = (r + k * scalar) % ED25519_L
    return r_bytes + s.to_bytes(32, "little")


def ed25519_verify(pub32: bytes, msg: bytes, sig64: bytes) -> bool:
    """Verify a 64-byte RFC 8032 Ed25519 signature (`S < L`, canonical point check, cofactor-cleared)."""
    if (
        not isinstance(pub32, (bytes, bytearray))
        or len(pub32) != 32
        or not isinstance(sig64, (bytes, bytearray))
        or len(sig64) != 64
        or not isinstance(msg, (bytes, bytearray))
    ):
        return False
    pub_bytes = bytes(pub32)
    sig_bytes = bytes(sig64)
    msg_bytes = bytes(msg)
    r_bytes = sig_bytes[:32]
    s_int = int.from_bytes(sig_bytes[32:], "little")
    if s_int >= ED25519_L:
        return False
    a_pt = _point_decompress(pub_bytes)
    r_pt = _point_decompress(r_bytes)
    if a_pt is None or r_pt is None:
        return False
    k = int.from_bytes(hashlib.sha512(r_bytes + pub_bytes + msg_bytes).digest(), "little") % ED25519_L
    lhs = _scalar_mult(8 * s_int, ED25519_BASE_POINT)
    rhs = _scalar_mult(8, _point_add(r_pt, _scalar_mult(k, a_pt)))
    return _point_equal(lhs, rhs)


# ─── 2. Base64 / Hex Helpers & RFC 8785 JSON Canonicalization Scheme (JCS) ────


def b64url_encode(data: bytes) -> str:
    """Encode bytes as unpadded RFC 4648 Section 5 base64url ASCII string."""
    return base64.urlsafe_b64encode(bytes(data)).rstrip(b"=").decode("ascii")


def b64url_decode(segment: str) -> bytes:
    """Strictly decode an unpadded or padded RFC 4648 base64url string."""
    if not isinstance(segment, str) or not segment:
        raise ValueError("Empty base64url segment")
    if any(ch in segment for ch in "+/\n\r\t "):
        raise ValueError("Invalid characters in base64url segment")
    clean = segment.rstrip("=")
    padded = clean + "=" * (-len(clean) % 4)
    return base64.urlsafe_b64decode(padded.encode("ascii"))


def decode_bytes_flexible(raw: str | bytes, *, expected_len: int | None = None) -> bytes:
    """Decode hex (with or without `0x`), base64url, or standard base64 into bytes."""
    if isinstance(raw, (bytes, bytearray)):
        out = bytes(raw)
    elif isinstance(raw, str):
        s = raw.strip()
        if not s:
            raise ValueError("Empty byte encoding")
        hex_candidate = s[2:] if s.startswith(("0x", "0X")) else s
        if len(hex_candidate) % 2 == 0 and all(c in "0123456789abcdefABCDEF" for c in hex_candidate):
            out = bytes.fromhex(hex_candidate)
        else:
            clean = s.rstrip("=")
            padded = clean + "=" * (-len(clean) % 4)
            if "-" in s or "_" in s:
                out = base64.urlsafe_b64decode(padded.encode("ascii"))
            else:
                out = base64.b64decode(padded.encode("ascii"), validate=True)
    else:
        raise TypeError(f"Expected str or bytes, got {type(raw).__name__}")

    if expected_len is not None and len(out) != expected_len:
        raise ValueError(f"Expected {expected_len} bytes, got {len(out)}")
    return out


def _jcs_escape_string(text: str) -> str:
    """Serialize a JSON string per RFC 8785 Section 3.2.2.2."""
    out: list[str] = ['"']
    for ch in text:
        code = ord(ch)
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif code == 0x08:
            out.append("\\b")
        elif code == 0x0C:
            out.append("\\f")
        elif code == 0x0A:
            out.append("\\n")
        elif code == 0x0D:
            out.append("\\r")
        elif code == 0x09:
            out.append("\\t")
        elif code < 0x20:
            out.append(f"\\u{code:04x}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def _jcs_format_number(value: int | float) -> str:
    """Serialize a JSON number per RFC 8785 Section 3.2.2.3 (ECMAScript Number::toString)."""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return "0" if value == 0 else str(value)
    if not math.isfinite(value):
        raise ValueError(f"RFC 8785 JCS forbids non-finite float: {value!r}")
    if value == 0.0:
        return "0"

    sign = "-" if value < 0 else ""
    abs_val = abs(value)
    dec = Decimal(repr(abs_val)).normalize()
    tup = dec.as_tuple()
    digits = "".join(str(d) for d in tup.digits).rstrip("0") or "0"
    if digits == "0":
        return "0"

    n = len(tup.digits) + int(tup.exponent)
    k = len(digits)
    if k <= n <= 21:
        return f"{sign}{digits}{'0' * (n - k)}"
    if 0 < n <= 21:
        return f"{sign}{digits[:n]}.{digits[n:]}"
    if -6 < n <= 0:
        return f"{sign}0.{'0' * (-n)}{digits}"

    e = n - 1
    e_sign = "+" if e >= 0 else "-"
    e_abs = abs(e)
    if k == 1:
        return f"{sign}{digits}e{e_sign}{e_abs}"
    return f"{sign}{digits[0]}.{digits[1:]}e{e_sign}{e_abs}"


def _jcs_utf16_sort_key(key: str) -> bytes:
    """RFC 8785 Section 3.2.3: sort object property names by UTF-16BE code units."""
    return key.encode("utf-16-be")


def jcs_canonicalize(value: Any) -> str:
    """Serialize any JSON-compatible Python value to an RFC 8785 JCS canonical string."""
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return _jcs_format_number(value)
    if isinstance(value, str):
        return _jcs_escape_string(value)
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(jcs_canonicalize(item) for item in value) + "]"
    if isinstance(value, Mapping):
        items: list[tuple[str, Any]] = []
        for k, v in value.items():
            if not isinstance(k, str):
                raise TypeError(f"RFC 8785 JCS requires string object keys, got {type(k).__name__}")
            items.append((k, v))
        items.sort(key=lambda kv: _jcs_utf16_sort_key(kv[0]))
        return "{" + ",".join(f"{_jcs_escape_string(k)}:{jcs_canonicalize(v)}" for k, v in items) + "}"
    raise TypeError(f"Value of type {type(value).__name__} is not JSON-serializable for RFC 8785 JCS")


def jcs_canonicalize_bytes(value: Any) -> bytes:
    """Serialize any JSON-compatible Python value to UTF-8 RFC 8785 JCS bytes."""
    return jcs_canonicalize(value).encode("utf-8")


# ─── 3. S4-REJECT-005 Strict A2A v1.0.1 ProtoJSON Guard & JWS Sign/Verify ────

ALLOWED_V1_AGENT_CARD_KEYS: frozenset[str] = frozenset(
    {
        "name",
        "description",
        "version",
        "documentationUrl",
        "iconUrl",
        "provider",
        "supportedInterfaces",
        "capabilities",
        "securitySchemes",
        "securityRequirements",
        "defaultInputModes",
        "defaultOutputModes",
        "skills",
        "signatures",
    }
)

LEGACY_V03_TOP_KEYS: frozenset[str] = frozenset(
    {
        "url",
        "protocolVersion",
        "preferredTransport",
        "additionalInterfaces",
        "supportsAuthenticatedExtendedCard",
        "security",
        "authentication",
    }
)


def _collect_empty_containers(value: Any, prefix: str = "") -> list[str]:
    """Identify `[]`, `{}`, `""`, or `None` values stripped by SDK `cleanEmpty()`."""
    hits: list[str] = []
    if isinstance(value, Mapping):
        if len(value) == 0 and prefix:
            hits.append(f"{prefix}={{}}")
            return hits
        for k, v in value.items():
            sub = f"{prefix}.{k}" if prefix else str(k)
            hits.extend(_collect_empty_containers(v, sub))
    elif isinstance(value, (list, tuple)):
        if len(value) == 0 and prefix:
            hits.append(f"{prefix}=[]")
            return hits
        for idx, item in enumerate(value):
            hits.extend(_collect_empty_containers(item, f"{prefix}[{idx}]"))
    elif value is None and prefix:
        hits.append(f"{prefix}=null")
    elif value == "" and prefix:
        hits.append(f'{prefix}=""')
    return hits


def audit_protojson_v1_keys(card: Mapping[str, Any]) -> dict[str, Any]:
    """Enforce `S4-REJECT-005` strict A2A v1.0.1 ProtoJSON top-level key compliance."""
    if not isinstance(card, Mapping):
        raise TypeError("AgentCard must be a JSON object")

    present_keys = {str(k) for k in card.keys()}
    disallowed = sorted(present_keys - ALLOWED_V1_AGENT_CARD_KEYS)
    legacy_v03 = sorted(k for k in disallowed if k in LEGACY_V03_TOP_KEYS)
    smuggled_unknown = sorted(k for k in disallowed if k not in LEGACY_V03_TOP_KEYS)

    unsigned = {str(k): v for k, v in card.items() if str(k) != "signatures"}
    empty_hazards = _collect_empty_containers(unsigned)

    caps = card.get("capabilities")
    missing_cap_bools: list[str] = []
    if isinstance(caps, Mapping):
        for bkey in ("streaming", "pushNotifications", "extendedAgentCard"):
            if not isinstance(caps.get(bkey), bool):
                missing_cap_bools.append(bkey)

    issues: list[dict[str, str]] = []
    if smuggled_unknown:
        issues.append(
            {
                "code": "S4-REJECT-005",
                "severity": "ERROR",
                "fields": ", ".join(smuggled_unknown),
                "detail": (
                    f"Unknown top-level AgentCard key(s) {smuggled_unknown} violate strict A2A v1.0.1 "
                    "ProtoJSON schema (stripped by ProtoJSON deserializers causing JWS verification drift)."
                ),
            }
        )
    if legacy_v03:
        issues.append(
            {
                "code": "A2A-V03-LEGACY-TOP-KEYS",
                "severity": "ERROR",
                "fields": ", ".join(legacy_v03),
                "detail": (
                    f"Legacy A2A v0.3 top-level key(s) {legacy_v03} present; A2A v1.0.1 replaces "
                    "`url`/`protocolVersion`/`preferredTransport` with `supportedInterfaces[]`."
                ),
            }
        )
    if empty_hazards:
        issues.append(
            {
                "code": "JCS-CLEAN-EMPTY-DIVERGENCE",
                "severity": "WARNING",
                "fields": ", ".join(empty_hazards[:6]),
                "detail": (
                    f"Empty container/null value(s) ({', '.join(empty_hazards[:6])}) cause `cleanEmpty()` "
                    "byte divergence across `a2a-python`, `@a2a-js/sdk`, and `a2a-go` raw JCS verifiers."
                ),
            }
        )
    if missing_cap_bools:
        issues.append(
            {
                "code": "CAPABILITIES-IMPLICIT-BOOL",
                "severity": "WARNING",
                "fields": ", ".join(f"capabilities.{b}" for b in missing_cap_bools),
                "detail": (
                    f"Explicitly set boolean values for {missing_cap_bools} in `capabilities` so "
                    "ProtoJSON and raw-JSON JCS verifiers emit identical bytes."
                ),
            }
        )

    strict_v1_valid = len(disallowed) == 0
    return {
        "strict_v1_compliant": strict_v1_valid,
        "cross_sdk_jcs_safe": strict_v1_valid and not empty_hazards and not missing_cap_bools,
        "disallowed_top_level_keys": disallowed,
        "smuggled_unknown_keys": smuggled_unknown,
        "legacy_v03_keys": legacy_v03,
        "clean_empty_hazards": empty_hazards,
        "missing_capability_booleans": missing_cap_bools,
        "issues": issues,
    }


def parse_seed_input(seed_input: str | bytes | None = None) -> tuple[bytes, bool]:
    """Parse an optional hex or base64url 32-byte Ed25519 seed, or generate an ephemeral seed."""
    if seed_input is None or (isinstance(seed_input, str) and not seed_input.strip()):
        return secrets.token_bytes(32), True
    return decode_bytes_flexible(seed_input, expected_len=32), False


def ed25519_jwk_public(pub32: bytes, *, kid: str) -> dict[str, str]:
    """Build an RFC 8037 public `OKP` `Ed25519` JWK dictionary (zero private `d` parameter)."""
    if len(pub32) != 32:
        raise ValueError("Ed25519 public key must be 32 bytes")
    return {
        "kty": "OKP",
        "crv": "Ed25519",
        "kid": kid,
        "use": "sig",
        "alg": "EdDSA",
        "x": b64url_encode(pub32),
    }


def sign_jws_object_ed25519(
    obj: Mapping[str, Any],
    *,
    seed32: bytes,
    kid: str,
    cty: str = "application/a2a-agent-card+json",
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Sign any JSON object with RFC 7515 JWS `EdDSA` over RFC 8785 JCS canonical bytes."""
    unsigned = json.loads(
        jcs_canonicalize({k: v for k, v in obj.items() if k not in ("signatures", "signature")})
    )
    payload_jcs_bytes = jcs_canonicalize_bytes(unsigned)
    payload_b64 = b64url_encode(payload_jcs_bytes)

    protected_header = {
        "alg": "EdDSA",
        "cty": cty,
        "kid": kid,
        "typ": "JOSE",
    }
    protected_b64 = b64url_encode(jcs_canonicalize_bytes(protected_header))
    signing_input = f"{protected_b64}.{payload_b64}".encode("ascii")

    sig64 = ed25519_sign(seed32, signing_input)
    pub32 = ed25519_public_key(seed32)

    signed_obj = dict(obj)
    signed_obj.pop("signature", None)
    existing_sigs = list(obj.get("signatures", [])) if isinstance(obj.get("signatures"), list) else []
    existing_sigs.append(
        {
            "protected": protected_b64,
            "signature": b64url_encode(sig64),
        }
    )
    signed_obj["signatures"] = existing_sigs
    jwks_doc = {"keys": [ed25519_jwk_public(pub32, kid=kid)]}
    return signed_obj, jwks_doc


def sign_agent_card_ed25519(
    card: Mapping[str, Any],
    *,
    seed32: bytes,
    kid: str,
    cty: str = "application/a2a-agent-card+json",
    strict_v1: bool = True,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Sign an AgentCard with pure-Python RFC 8032 Ed25519 over RFC 8785 JCS canonical bytes."""
    if strict_v1:
        audit = audit_protojson_v1_keys(card)
        if not audit["strict_v1_compliant"]:
            raise ValueError(
                f"S4-REJECT-005 violation: disallowed top-level keys {audit['disallowed_top_level_keys']}"
            )
    return sign_jws_object_ed25519(card, seed32=seed32, kid=kid, cty=cty)


def verify_jws_object_ed25519(
    obj: Mapping[str, Any],
    jwks: Mapping[str, Any] | None,
) -> dict[str, Any]:
    """Verify RFC 7515 JWS `signatures[]` on a JCS-canonicalized object (`AgentCard` or AP2 Mandate)."""
    if not isinstance(obj, Mapping):
        raise TypeError("Target must be a JSON object")

    unsigned = json.loads(
        jcs_canonicalize({k: v for k, v in obj.items() if k not in ("signatures", "signature")})
    )
    payload_jcs_bytes = jcs_canonicalize_bytes(unsigned)
    payload_sha256 = hashlib.sha256(payload_jcs_bytes).hexdigest()
    payload_b64 = b64url_encode(payload_jcs_bytes)

    sigs = obj.get("signatures")
    if not isinstance(sigs, list) or len(sigs) == 0:
        return {
            "verified": False,
            "status": "UNSIGNED",
            "jcs_sha256": payload_sha256,
            "signature_results": [],
        }

    jwk_keys: list[Mapping[str, Any]] = []
    if isinstance(jwks, Mapping) and isinstance(jwks.get("keys"), list):
        jwk_keys = [k for k in jwks["keys"] if isinstance(k, Mapping)]

    results: list[dict[str, Any]] = []
    any_verified = False
    all_valid = True

    for idx, entry in enumerate(sigs):
        if not isinstance(entry, Mapping):
            all_valid = False
            results.append({"index": idx, "status": "MALFORMED_SIGNATURE_ENTRY", "verified": False})
            continue

        prot_b64 = str(entry.get("protected", "")).strip()
        sig_b64 = str(entry.get("signature", "")).strip()
        unprotected_hdr = entry.get("header") if isinstance(entry.get("header"), Mapping) else {}

        try:
            prot_raw = b64url_decode(prot_b64)
            prot_hdr = json.loads(prot_raw.decode("utf-8"))
            sig_bytes = b64url_decode(sig_b64)
        except Exception as exc:
            all_valid = False
            results.append({"index": idx, "status": "DECODE_ERROR", "verified": False, "detail": str(exc)})
            continue

        if not isinstance(prot_hdr, Mapping):
            all_valid = False
            results.append({"index": idx, "status": "INVALID_PROTECTED_HEADER", "verified": False})
            continue

        alg = str(prot_hdr.get("alg", "")).strip()
        kid = str(prot_hdr.get("kid") or unprotected_hdr.get("kid") or "").strip()
        cty = str(prot_hdr.get("cty", "")).strip()

        if alg.lower() == "none" or not alg:
            all_valid = False
            results.append({"index": idx, "kid": kid, "alg": alg, "status": "REJECTED_ALG_NONE", "verified": False})
            continue

        if "jku" in prot_hdr or "x5u" in prot_hdr or "jku" in unprotected_hdr or "x5u" in unprotected_hdr:
            all_valid = False
            results.append(
                {"index": idx, "kid": kid, "alg": alg, "status": "REJECTED_REMOTE_KEY_HEADER", "verified": False}
            )
            continue

        if alg != "EdDSA":
            all_valid = False
            results.append(
                {"index": idx, "kid": kid, "alg": alg, "status": f"UNSUPPORTED_PURE_PYTHON_ALG_{alg}", "verified": False}
            )
            continue

        if not jwk_keys:
            all_valid = False
            results.append({"index": idx, "kid": kid, "alg": alg, "status": "MISSING_JWKS", "verified": False})
            continue

        candidates = [
            k
            for k in jwk_keys
            if str(k.get("kty", "")) == "OKP"
            and str(k.get("crv", "")) == "Ed25519"
            and (not kid or str(k.get("kid", "")) == kid)
        ]
        if not candidates:
            status = "KID_NOT_FOUND_IN_JWKS" if kid else "NO_ED25519_JWK_IN_JWKS"
            results.append({"index": idx, "kid": kid, "alg": alg, "status": status, "verified": False})
            all_valid = False
            continue

        signing_input = f"{prot_b64}.{payload_b64}".encode("ascii")
        matched_kid: str | None = None
        for jwk in candidates:
            use = str(jwk.get("use", "")).strip()
            if use and use != "sig":
                continue
            try:
                pub_bytes = b64url_decode(str(jwk.get("x", "")))
            except Exception:
                continue
            if ed25519_verify(pub_bytes, signing_input, sig_bytes):
                matched_kid = str(jwk.get("kid", ""))
                break

        if matched_kid is not None:
            any_verified = True
            results.append(
                {"index": idx, "kid": matched_kid, "alg": alg, "cty": cty, "status": "VERIFIED_EDDSA", "verified": True}
            )
        else:
            all_valid = False
            results.append(
                {"index": idx, "kid": kid, "alg": alg, "cty": cty, "status": "INVALID_SIGNATURE", "verified": False}
            )

    overall_verified = any_verified and all_valid
    return {
        "verified": overall_verified,
        "status": "VERIFIED_EDDSA" if overall_verified else (results[0]["status"] if results else "FAILED"),
        "jcs_sha256": payload_sha256,
        "signature_results": results,
    }


def verify_agent_card_jws(
    card: Mapping[str, Any],
    jwks: Mapping[str, Any] | None,
) -> dict[str, Any]:
    """Verify all RFC 7515 JWS `signatures` on an AgentCard in pure Python."""
    return verify_jws_object_ed25519(card, jwks)
