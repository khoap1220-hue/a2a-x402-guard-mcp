"""End-to-End MCP `stdio` JSON-RPC, Prompts, Resources, Assets, CLI & `<50ms` `.mcpb` Boot Tests."""

from __future__ import annotations

import io
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path

import pytest

from a2a_x402_guard_mcp.cli import main as cli_main
from a2a_x402_guard_mcp.mcp_server import (
    MCP_PROMPTS,
    MCP_RESOURCES,
    MCP_TOOLS,
    handle_jsonrpc_message,
    serve_stdio,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_all_6_mcp_tools_have_readonly_hint_and_strict_schemas() -> None:
    assert len(MCP_TOOLS) == 6
    expected_names = {
        "x402_inspect_payment_header",
        "x402_enforce_spend_policy",
        "ap2_verify_cart_mandate",
        "x402_scaffold_agent_card_extension",
        "x402_convert_atomic_units",
        "x402_verify_settlement_webhook",
    }
    assert {t["name"] for t in MCP_TOOLS} == expected_names
    for tool in MCP_TOOLS:
        assert tool["annotations"]["readOnlyHint"] is True
        assert tool["annotations"]["destructiveHint"] is False
        assert tool["annotations"]["idempotentHint"] is True
        assert tool["inputSchema"]["type"] == "object"
        assert tool["inputSchema"]["additionalProperties"] is False


def test_initialize_ping_and_protocol_negotiation() -> None:
    init_resp = handle_jsonrpc_message(
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26"}}
    )
    assert init_resp is not None
    assert init_resp["result"]["protocolVersion"] == "2025-03-26"
    assert init_resp["result"]["serverInfo"]["name"] == "a2a-x402-guard-mcp"
    assert "tools" in init_resp["result"]["capabilities"]
    assert "prompts" in init_resp["result"]["capabilities"]
    assert "resources" in init_resp["result"]["capabilities"]

    assert handle_jsonrpc_message({"jsonrpc": "2.0", "method": "notifications/initialized"}) is None
    assert handle_jsonrpc_message({"jsonrpc": "2.0", "id": 2, "method": "ping"}) == {
        "jsonrpc": "2.0",
        "id": 2,
        "result": {},
    }


@pytest.mark.parametrize(
    "prompt_name",
    [
        "audit-402-payment-challenge",
        "verify-ap2-cart-mandate",
        "add-x402-pricing-to-agent-card",
    ],
)
def test_all_3_prompts_list_and_get(prompt_name: str) -> None:
    plist = handle_jsonrpc_message({"jsonrpc": "2.0", "id": 10, "method": "prompts/list"})
    assert plist is not None
    assert len(plist["result"]["prompts"]) == len(MCP_PROMPTS) == 3

    pget = handle_jsonrpc_message(
        {"jsonrpc": "2.0", "id": 11, "method": "prompts/get", "params": {"name": prompt_name, "arguments": {}}}
    )
    assert pget is not None
    assert pget["result"]["messages"][0]["role"] == "user"
    assert len(pget["result"]["messages"][0]["content"]["text"]) > 40


@pytest.mark.parametrize(
    "resource_uri",
    [
        "x402-guard://spec/caip2-assets-and-decimals",
        "x402-guard://checklists/spec-class-09-payment-invariants",
    ],
)
def test_all_2_resources_list_and_read(resource_uri: str) -> None:
    rlist = handle_jsonrpc_message({"jsonrpc": "2.0", "id": 20, "method": "resources/list"})
    assert rlist is not None
    assert len(rlist["result"]["resources"]) == len(MCP_RESOURCES) == 2

    rread = handle_jsonrpc_message(
        {"jsonrpc": "2.0", "id": 21, "method": "resources/read", "params": {"uri": resource_uri}}
    )
    assert rread is not None
    text = rread["result"]["contents"][0]["text"]
    parsed = json.loads(text)
    assert isinstance(parsed, dict)
    assert "https://khoaphan.dev/a2a-iq/" in text
    assert "https://khoaphan.dev/webhooks/" in text


def test_stdio_content_length_and_newline_framing_plus_tools_call() -> None:
    req_obj = {
        "jsonrpc": "2.0",
        "id": 42,
        "method": "tools/call",
        "params": {
            "name": "x402_convert_atomic_units",
            "arguments": {"amount": "2.50", "currency": "USDC", "direction": "to_atomic"},
        },
    }
    raw_bytes = json.dumps(req_obj).encode("utf-8")
    framed_in = io.BytesIO(f"Content-Length: {len(raw_bytes)}\r\n\r\n".encode("ascii") + raw_bytes)
    framed_out = io.BytesIO()
    assert serve_stdio(framed_in, framed_out) == 0
    out_raw = framed_out.getvalue()
    assert out_raw.startswith(b"Content-Length:")
    _, body = out_raw.split(b"\r\n\r\n", 1)
    resp = json.loads(body.decode("utf-8"))
    assert resp["result"]["isError"] is False
    assert resp["result"]["structuredContent"]["atomic_int"] == 2_500_000


def test_manifest_server_json_icon_and_svg_assets_integrity() -> None:
    manifest = json.loads((REPO_ROOT / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["manifest_version"] == "0.3"
    assert manifest["icon"] == "icon.png"
    assert manifest["documentation"] == "https://khoaphan.dev/a2a-iq/"
    assert "default_max_tx_usdc_atomic" in manifest["user_config"]
    assert manifest["server"]["mcp_config"]["args"] == ["-B", "${__dirname}/a2a_x402_launcher.py"]
    assert len(manifest["tools"]) == 6
    assert len(manifest["prompts"]) == 3

    server_json = json.loads((REPO_ROOT / "server.json").read_text(encoding="utf-8"))
    assert server_json["name"] == "io.github.khoap1220-hue/a2a-x402-guard-mcp"
    assert server_json["version"] == "1.0.0"
    desc = server_json["description"]
    assert len(desc) <= 100
    assert "x402" in desc
    assert "A2A" in desc
    assert "agent-card" in desc
    assert server_json["packages"][0]["registryType"] == "mcpb"

    # Verify 256x256 RGBA PNG header
    png_bytes = (REPO_ROOT / "icon.png").read_bytes()
    assert png_bytes[:8] == b"\x89PNG\r\n\x1a\n"
    w, h, bit_depth, color_type = struct.unpack(">IIBB", png_bytes[16:26])
    assert (w, h, bit_depth, color_type) == (256, 256, 8, 6)

    # Verify SVG banner XML validity
    svg_root = ET.fromstring((REPO_ROOT / "assets" / "hero-x402-guard.svg").read_text(encoding="utf-8"))
    assert svg_root.tag.endswith("svg")


def test_cli_selftest_and_convert_commands(capsys: pytest.CaptureFixture[str]) -> None:
    assert cli_main(["selftest", "--json"]) == 0
    self_out = json.loads(capsys.readouterr().out)
    assert self_out["passed"] is True
    assert self_out["tools_count"] == 6

    assert cli_main(["convert", "0.25", "USDC"]) == 0
    conv_out = json.loads(capsys.readouterr().out)
    assert conv_out["atomic_int"] == 250_000


def test_unpacked_mcpb_boot_from_external_tempdir_with_wiped_env() -> None:
    """Build `.mcpb` zip, unpack into `tempfile.gettempdir()`, wipe env vars, and verify <50ms boot."""
    base_tmp = Path(tempfile.mkdtemp(prefix="mcpb_x402_boot_", dir=tempfile.gettempdir()))
    try:
        mcpb_zip = base_tmp / "a2a-x402-guard-mcp.mcpb"
        unpack_dir = base_tmp / "unpacked_bundle"
        work_cwd = base_tmp / "external_empty_cwd"
        work_cwd.mkdir(parents=True, exist_ok=True)

        with zipfile.ZipFile(mcpb_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            for rel in ("manifest.json", "icon.png", "LICENSE", "README.md", "a2a_x402_launcher.py"):
                zf.write(REPO_ROOT / rel, arcname=rel)
            for py_file in sorted((REPO_ROOT / "src").rglob("*.py")):
                zf.write(py_file, arcname=py_file.relative_to(REPO_ROOT).as_posix())

        with zipfile.ZipFile(mcpb_zip, "r") as zf:
            zf.extractall(unpack_dir)

        launcher = unpack_dir / "a2a_x402_launcher.py"
        assert launcher.is_file()

        minimal_env: dict[str, str] = {"PYTHONDONTWRITEBYTECODE": "1"}
        for k in ("SYSTEMROOT", "WINDIR", "COMSPEC", "PATH", "TEMP", "TMP", "HOME"):
            if k in os.environ:
                minimal_env[k] = os.environ[k]

        probe_code = (
            "import json, sys, time, io; "
            f"sys.path.insert(0, {str(unpack_dir / 'src')!r}); "
            "t0 = time.perf_counter(); "
            "from a2a_x402_guard_mcp.mcp_server import serve_stdio; "
            "inp = io.BytesIO(b'{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{}}\\n"
            "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}\\n'); "
            "out = io.BytesIO(); "
            "serve_stdio(inp, out); "
            "dt_ms = (time.perf_counter() - t0) * 1000.0; "
            "lines = [json.loads(x) for x in out.getvalue().decode('utf-8').splitlines() if x.strip()]; "
            "print(json.dumps({'boot_and_rpc_ms': round(dt_ms, 2), 'tools': len(lines[1]['result']['tools'])}))"
        )
        samples_ms: list[float] = []
        for _ in range(2):
            proc_bench = subprocess.run(
                [sys.executable, "-B", "-c", probe_code],
                cwd=str(work_cwd),
                env=minimal_env,
                capture_output=True,
                text=True,
                check=True,
                timeout=10,
            )
            bench = json.loads(proc_bench.stdout.strip())
            assert bench["tools"] == 6
            samples_ms.append(float(bench["boot_and_rpc_ms"]))
        best_ms = min(samples_ms)
        assert best_ms < 50.0, f"Expected <50ms boot+RPC, got {samples_ms}ms"

        stdin_payload = (
            '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}\n'
            '{"jsonrpc":"2.0","id":2,"method":"tools/list"}\n'
        )
        proc_launcher = subprocess.run(
            [sys.executable, "-B", str(launcher)],
            input=stdin_payload,
            cwd=str(work_cwd),
            env=minimal_env,
            capture_output=True,
            text=True,
            check=True,
            timeout=10,
        )
        out_lines = [json.loads(line) for line in proc_launcher.stdout.splitlines() if line.strip()]
        assert len(out_lines) == 2
        assert out_lines[0]["result"]["serverInfo"]["name"] == "a2a-x402-guard-mcp"
        assert len(out_lines[1]["result"]["tools"]) == 6
        assert list(unpack_dir.rglob("*.pyc")) == []
    finally:
        shutil.rmtree(base_tmp, ignore_errors=True)
