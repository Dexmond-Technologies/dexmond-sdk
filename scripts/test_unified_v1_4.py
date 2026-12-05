#!/usr/bin/env python3
"""End-to-end verification of Python dexmond-sdk==3.5.0 against a real local
instance of dexmond-unified-api v1.4 (`src/server.js`) on an ephemeral 127.0.0.1 port.
"""

from __future__ import annotations

import base64
import hashlib
import io
import json
import os
import shutil
import struct
import subprocess
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "packages" / "python-sdk"))

import dexmond
from dexmond import (
    DexmondAPIError,
    DexmondClient,
    DexmondUnifiedClient,
    discover_modules,
    fetch_tools,
    get_billing_economics,
    to_anthropic_tools,
    to_gemini_tools,
    to_openai_tools,
)

UNIFIED_API_DIR = Path(
    os.environ.get("DEXMOND_UNIFIED_API_DIR") or (ROOT.parent / "dexmond-unified-api")
).resolve()


def find_node24() -> str:
    candidates = [
        os.environ.get("DEXMOND_NODE"),
        "/home/r/.nvm/versions/node/v24.22.0/bin/node",
        shutil.which("node"),
    ]
    for cand in candidates:
        if cand and Path(cand).exists():
            return cand
    raise RuntimeError("Node.js binary not found; set DEXMOND_NODE or prepend Node 24 to PATH.")


def build_zip_apk(files: list[tuple[str, bytes | str]], *, include_v2_sig: bool = False) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, content in files:
            data = content.encode("utf-8") if isinstance(content, str) else content
            zf.writestr(name, data)
    raw = buf.getvalue()
    if not include_v2_sig:
        return raw

    # Insert APK Sig Block 42 immediately before the Central Directory and update EOCD offset
    eocd_pos = raw.rfind(b"\x50\x4b\x05\x06")
    assert eocd_pos >= 0
    cd_offset = struct.unpack_from("<I", raw, eocd_pos + 16)[0]
    sig_block = b"\x01" * 16 + b"APK Sig Block 42"
    new_cd_offset = cd_offset + len(sig_block)
    patched_eocd = (
        raw[eocd_pos : eocd_pos + 16]
        + struct.pack("<I", new_cd_offset)
        + raw[eocd_pos + 20 :]
    )
    return raw[:cd_offset] + sig_block + raw[cd_offset:eocd_pos] + patched_eocd


def build_telemetry_chain(records: list[dict]) -> list[dict]:
    prev = "0" * 64
    out = []
    for rec in records:
        payload = {**rec, "prev_hash": prev}
        # Match Node's JSON.stringify(payload, Object.keys(payload).sort()) (compact separators)
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        entry_hash = hashlib.sha256(canonical).hexdigest()
        prev = entry_hash
        out.append({**payload, "entry_hash": entry_hash})
    return out


def start_local_unified_server() -> tuple[subprocess.Popen, str, dict[str, str]]:
    node_bin = find_node24()
    server_js = UNIFIED_API_DIR / "src" / "server.js"
    assert server_js.exists(), f"Unified API server not found at {server_js}"

    bootstrap = r"""
const { createServer } = require(process.argv[1]);
const gw = createServer({ testMode: true, ipRateLimitRpm: 500 });
gw.server.listen(0, '127.0.0.1', () => {
  const port = gw.server.address().port;
  const keys = {
    starter: gw.store.issueKey({ plan: 'starter', email: 'py-starter@e2e.test' }).api_key,
    pro: gw.store.issueKey({ plan: 'pro', email: 'py-pro@e2e.test' }).api_key,
    enterprise: gw.store.issueKey({ plan: 'enterprise', email: 'py-ent@e2e.test' }).api_key,
  };
  process.stdout.write(JSON.stringify({ baseUrl: `http://127.0.0.1:${port}`, keys }) + '\n');
});
process.on('SIGTERM', () => gw.server.close(() => process.exit(0)));
"""
    proc = subprocess.Popen(
        [node_bin, "-e", bootstrap, str(server_js)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    assert proc.stdout is not None
    ready_line = proc.stdout.readline().strip()
    if not ready_line:
        err = proc.stderr.read() if proc.stderr else ""
        proc.terminate()
        raise RuntimeError(f"Failed to start local dexmond-unified-api server: {err}")
    info = json.loads(ready_line)
    return proc, info["baseUrl"], info["keys"]


def main() -> None:
    assert dexmond.__version__.startswith("3.5."), f"Expected __version__ 3.5.x, got {dexmond.__version__}"

    proc, base_url, keys = start_local_unified_server()
    try:
        starter = DexmondUnifiedClient(api_key=keys["starter"], base_url=base_url)
        pro = DexmondUnifiedClient(api_key=keys["pro"], base_url=base_url)
        ent = DexmondUnifiedClient(api_key=keys["enterprise"], base_url=base_url)

        # 1. Health & /v1/modules discovery (unified + backward-compat commerce)
        health = starter.health()
        assert health["status"] == "ok"
        assert "agent_tool_schemas" in health["v1_4_features"]

        mods = discover_modules(base_url=base_url)
        assert mods["ok"] is True
        assert mods["model_agnostic"] is True
        assert mods["operation_count"] == 21
        assert any(m["module_id"] == "autodrone-rta" for m in mods["modules"])
        assert "dexvault" in mods["internal_only_excluded"]

        sentinel_mod = starter.discover_modules(module="sentinel")
        assert sentinel_mod["module_count"] == 1
        assert sentinel_mod["operation_count"] == 3

        # Adapters also work directly on unified /v1/modules response
        assert len(to_anthropic_tools(mods)) == 21
        assert len(to_gemini_tools(mods)[0]["functionDeclarations"]) == 21
        assert len(to_openai_tools(mods)) == 21

        # Backward-compat live commerce /api/v1/modules.php discovery
        legacy_mods = discover_modules(base_url="https://dexmond.com")
        assert legacy_mods["ok"] is True and legacy_mods["module_count"] >= 10

        # 2. /v1/tools?format=openai|claude|gemini|mcp (+ filters + validation)
        openai_tools = fetch_tools(base_url=base_url, format="openai")
        assert openai_tools["ok"] is True and openai_tools["tool_count"] == 21
        assert openai_tools["tools"][0]["type"] == "function"

        claude_tools = starter.fetch_tools(format="claude", module="android-prolab")
        assert claude_tools["ok"] is True and claude_tools["tool_count"] == 1
        assert claude_tools["tools"][0]["name"] == "dexmond_android_apk_inspect"

        gemini_tools = starter.fetch_tools(format="gemini", module="sentinel")
        assert gemini_tools["ok"] is True and gemini_tools["tool_count"] == 3
        assert isinstance(gemini_tools["functionDeclarations"], list)

        mcp_tools = fetch_tools(base_url=base_url, format="mcp", tier="basic")
        assert mcp_tools["ok"] is True and mcp_tools["tool_count"] >= 9
        assert mcp_tools["tools"][0]["annotations"]["readOnlyHint"] is True

        try:
            fetch_tools(base_url=base_url, format="badfmt")
            raise AssertionError("Expected DexmondAPIError for invalid tool format")
        except DexmondAPIError as exc:
            assert exc.status == 400

        # 3. /v1/billing/economics
        econ = get_billing_economics(base_url=base_url)
        assert econ["currency"] == "EUR"
        assert econ["service_count"] == 21
        assert len(econ["plans"]) == 3
        assert starter.get_billing_economics()["service_count"] == 21

        # 4. B-12 verify_pilot_release (valid simulation + Gate 7 real_aircraft refusal)
        artifact_bytes = b"neuropilot-x-python-sdk-v3.5-artifact"
        artifact_sha = hashlib.sha256(artifact_bytes).hexdigest()
        chain = build_telemetry_chain([
            {"seq": 0, "alt_m": 10, "mode": "SIM_TAKEOFF"},
            {"seq": 1, "alt_m": 14, "mode": "SIM_CRUISE"},
        ])
        b12_ok = starter.verify_pilot_release(
            manifest={
                "pilot_name": "neuropilot-x-goto-sim",
                "version": "3.5.0",
                "stage": "simulation",
                "artifact_sha256": artifact_sha,
            },
            target_environment="simulation",
            artifact_b64=base64.b64encode(artifact_bytes).decode("ascii"),
            telemetry_chain=chain,
            sign_receipt=True,
        )
        assert b12_ok["ok"] is True
        assert b12_ok["service_id"] == "B-12"
        assert b12_ok["output"]["approved_for_target"] is True
        assert b12_ok["output"]["simulation_only"] is True
        assert b12_ok["output"]["flight_certified"] is False
        assert b12_ok["output"]["artifact_digest_verified"] is True
        assert b12_ok["output"]["telemetry_chain"]["intact"] is True
        assert "proof_receipt" in b12_ok

        b12_gate7 = starter.verify_pilot_release(
            manifest={
                "pilot_name": "neuropilot-x-goto-sim",
                "version": "3.5.0",
                "stage": "simulation",
                "artifact_sha256": artifact_sha,
            },
            target_environment="real_aircraft",
        )
        assert b12_gate7["output"]["approved_for_target"] is False
        assert any(f["code"] == "SIMULATION_ONLY_REFUSES_AIRCRAFT" for f in b12_gate7["output"]["findings"])

        # 5. B-13 inspect_apk (clean signed APK + risky APK)
        clean_apk = build_zip_apk(
            [
                ("AndroidManifest.xml", '<manifest package="com.dexmond.clean"><application android:debuggable="false"/></manifest>'),
                ("classes.dex", b"dex\n035\x00"),
                ("resources.arsc", b"ARSC"),
                ("lib/arm64-v8a/libnative.so", b"ELF"),
                ("META-INF/CERT.RSA", b"MOCKCERT"),
            ],
            include_v2_sig=True,
        )
        b13_clean = starter.inspect_apk(
            base64.b64encode(clean_apk).decode("ascii"),
            filename="clean-release.apk",
        )
        assert b13_clean["ok"] is True
        assert b13_clean["service_id"] == "B-13"
        assert b13_clean["output"]["is_valid_apk"] is True
        assert b13_clean["output"]["verdict"] == "LOW_RISK"
        assert b13_clean["output"]["static_analysis_only"] is True
        assert b13_clean["output"]["executed_on_device"] is False

        raw_fake_key = "AKIAIOSFODNN7EXAMPLE"
        risky_apk = build_zip_apk(
            [
                ("AndroidManifest.xml", '<manifest><uses-permission android:name="android.permission.READ_SMS"/><application android:debuggable="true"/></manifest>'),
                ("classes.dex", b"dex\n035\x00"),
                ("assets/config.json", json.dumps({"key": raw_fake_key})),
                ("../evil.sh", "#!/bin/sh"),
            ]
        )
        b13_risky = starter.inspect_apk(base64.b64encode(risky_apk).decode("ascii"), filename="risky.apk")
        assert b13_risky["output"]["verdict"] == "CRITICAL_RISK"
        assert raw_fake_key not in json.dumps(b13_risky["output"])

        # 6. I-06 plan_drone_route + I-05 validate_drone_mission (+ Starter 403 gate)
        try:
            starter.validate_drone_mission(waypoints=[{"x": 0, "y": 0, "z": 10}, {"x": 10, "y": 0, "z": 10}])
            raise AssertionError("Expected 403 PLAN_UPGRADE_REQUIRED for Starter on I-05")
        except DexmondAPIError as exc:
            assert exc.status == 403

        obstacle = {"x": 10, "y": 0, "z": 10, "radius_m": 3}
        i06 = pro.plan_drone_route(
            start={"x": 0, "y": 0, "z": 10},
            goal={"x": 20, "y": 0, "z": 10},
            obstacles=[obstacle],
            bounds={"min_x": -5, "max_x": 25, "min_y": -15, "max_y": 15, "min_z": 2, "max_z": 25},
            resolution_m=2.0,
            clearance_m=2.5,
        )
        assert i06["ok"] is True
        assert i06["service_id"] == "I-06"
        assert i06["output"]["path_found"] is True
        assert i06["output"]["simulation_only"] is True

        i05 = pro.validate_drone_mission(
            waypoints=i06["output"]["waypoints"],
            geofence=[{"x": -10, "y": -20}, {"x": 30, "y": -20}, {"x": 30, "y": 20}, {"x": -10, "y": 20}],
            obstacles=[obstacle],
            envelope={"min_alt_m": 1, "max_alt_m": 100, "max_speed_mps": 12, "min_clearance_m": 1.5},
            battery={"capacity_wh": 120, "reserve_pct": 20, "hover_cruise_watts": 220},
            failsafes={"rth": True, "geofence_breach": "rth", "link_loss": "rth", "low_battery": "land"},
        )
        assert i05["ok"] is True
        assert i05["service_id"] == "I-05"
        assert i05["output"]["passed"] is True
        assert i05["output"]["simulation_only"] is True
        assert i05["output"]["flight_certified"] is False

        # 7. I-08 compile_sentinel_policy
        i08 = starter.compile_sentinel_policy(
            policy_name="py-edge-zero-trust",
            namespace="prod",
            pod_selector={"app": "gateway"},
            targets=["nftables", "kubernetes", "ufw"],
            rules=[
                {"id": "https", "direction": "ingress", "action": "allow", "protocol": "tcp", "cidr": "0.0.0.0/0", "port": 443, "comment": "HTTPS"},
                {"id": "ssh-vpn", "direction": "ingress", "action": "allow", "protocol": "tcp", "cidr": "10.10.0.0/24", "port": 22, "comment": "VPN SSH"},
                {"id": "dns-out", "direction": "egress", "action": "allow", "protocol": "udp", "cidr": "1.1.1.1/32", "port": 53},
            ],
        )
        assert i08["ok"] is True
        assert i08["service_id"] == "I-08"
        assert i08["output"]["audit_passed"] is True
        assert "ct state invalid drop" in i08["output"]["compiled"]["nftables"]
        assert "kind: NetworkPolicy" in i08["output"]["compiled"]["kubernetes"]
        assert "ufw default deny incoming" in i08["output"]["compiled"]["ufw"]

        # 8. Async /v1/jobs submission + wait_for_job via I-06 plan_drone_route, plus removed E-08 400 UNKNOWN_SERVICE check
        i06_submitted = pro.submit_job(
            "I-06",
            {
                "start": {"x": 0, "y": 0, "z": 10},
                "goal": {"x": 20, "y": 0, "z": 10},
                "obstacles": [obstacle],
                "bounds": {"min_x": -5, "max_x": 25, "min_y": -15, "max_y": 15, "min_z": 2, "max_z": 25},
                "resolution_m": 2.0,
                "clearance_m": 2.5,
            },
        )
        assert i06_submitted.get("job_id")
        i06_async = pro.wait_for_job(str(i06_submitted["job_id"]))
        assert i06_async["status"] == "completed"
        assert i06_async["service_id"] == "I-06"
        assert i06_async["output"]["path_found"] is True
        assert i06_async["output"]["simulation_only"] is True

        try:
            ent.execute("E-08", {"waypoints": [{"x": 0, "y": 0, "z": 10}]})
            raise AssertionError("Expected 400 UNKNOWN_SERVICE for removed E-08")
        except DexmondAPIError as exc:
            assert exc.status == 400
            assert "UNKNOWN_SERVICE" in str(exc) or (isinstance(exc.payload, dict) and exc.payload.get("error") == "UNKNOWN_SERVICE")

        # 9. DexmondClient delegators preserve legacy base_url while supporting unified v1.4
        hybrid = DexmondClient(api_key=keys["starter"], unified_base_url=base_url)
        assert hybrid.base_url == "https://dexmond.com"
        assert hybrid.get_billing_economics()["service_count"] == 21
        b12_hybrid = hybrid.verify_pilot_release(
            manifest={"pilot_name": "py-hybrid", "version": "1.0.0", "stage": "simulation", "artifact_sha256": artifact_sha},
            target_environment="simulation",
        )
        assert b12_hybrid["output"]["approved_for_target"] is True

        print(
            f"PYTHON UNIFIED API v1.4 E2E PASS: /v1/modules ({mods['operation_count']} ops), "
            f"/v1/tools (openai={openai_tools['tool_count']}, claude={claude_tools['tool_count']}, "
            f"gemini={gemini_tools['tool_count']}, mcp={mcp_tools['tool_count']}), "
            f"/v1/billing/economics ({econ['service_count']} svcs), "
            f"B-12, B-13, I-05, I-06 (sync+async), I-08, & E-08 removed (400 UNKNOWN_SERVICE) verified on {base_url}"
        )
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()


if __name__ == "__main__":
    main()
