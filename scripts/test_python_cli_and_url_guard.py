#!/usr/bin/env python3
"""Unit & integration tests for dexmond-py CLI (v3.11.0) and strict URL / SSRF / symlink guards."""

from __future__ import annotations

import http.server
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
PY_SDK_DIR = ROOT / "packages" / "python-sdk"
sys.path.insert(0, str(PY_SDK_DIR))

from dexmond import __version__ as SDK_VERSION  # noqa: E402
from dexmond._url import _validate_http_url, _validate_safe_base_url  # noqa: E402
from dexmond.cli import _probe_url  # noqa: E402
from dexmond.client import DexmondClient  # noqa: E402
from dexmond.unified import DexmondUnifiedClient, _http_get_json  # noqa: E402


def test_url_validator_unit() -> None:
    assert SDK_VERSION == "3.11.0", f"Expected SDK_VERSION 3.11.0, got {SDK_VERSION!r}"

    # Allowed URLs: https:// (any public valid host) and http:// strictly for loopback
    for allowed in (
        "https://dexmond.com",
        "https://api.dexmond.com/v1/health",
        "https://dexmond.com:443/api/status.php",
        "http://127.0.0.1:8765",
        "http://127.0.0.1:18765/v1/health",
        "http://localhost:8080/v1/modules",
        "http://[::1]:18766/v1/health",
    ):
        assert _validate_http_url(allowed) == allowed, f"Expected allowed URL: {allowed}"

    assert _validate_safe_base_url("https://api.dexmond.com/") == "https://api.dexmond.com"
    assert _validate_safe_base_url("http://127.0.0.1:8765/") == "http://127.0.0.1:8765"

    # Rejected URLs: file://, ftp://, data:, gopher://, non-loopback http://, credentials, CRLF, SSRF, empty
    rejected = (
        "file:///etc/passwd",
        "FILE:///etc/shadow",
        "ftp://ftp.example.com/archive.zip",
        "ftps://ftp.example.com/secret",
        "data:text/plain;base64,SGVsbG8=",
        "gopher://127.0.0.1:70/_GET",
        "javascript:alert(1)",
        "http://evil.example.com/api",
        "http://169.254.169.254/latest/meta-data",
        "https://169.254.169.254/latest/meta-data",
        "https://metadata.google.internal/computeMetadata/v1/",
        "https://metadata.goog/",
        "https://10.0.0.5/api",
        "https://172.16.0.1/api",
        "https://192.168.1.1/api",
        "https://100.100.100.200/latest/meta-data",
        "https://[::ffff:169.254.169.254]/latest/meta-data",
        "https://[fe80::1]/api",
        "https://[fc00::1]/api",
        "https://service.internal/api",
        "https://printer.local/api",
        "https://user:pass@dexmond.com/api",
        "https://dexmond.com/api\r\nX-Injected: true",
        "",
        "   ",
        "https:///no-hostname",
    )
    for bad in rejected:
        try:
            _validate_http_url(bad)
            raise AssertionError(f"Expected ValueError for disallowed URL: {bad!r}")
        except ValueError:
            pass

    for bad_base in (
        "https://api.dexmond.com?foo=bar",
        "https://api.dexmond.com#frag",
        "http://api.dexmond.com",
        "https://metadata.google.internal",
        "http://169.254.169.254",
    ):
        try:
            _validate_safe_base_url(bad_base)
            raise AssertionError(f"Expected ValueError for disallowed base URL: {bad_base!r}")
        except ValueError:
            pass

    # Verify all SDK entrypoints enforce URL guard before any urlopen call
    for bad in ("file:///etc/passwd", "ftp://example.com/data", "http://evil.example.com", "https://169.254.169.254"):
        for factory in (
            lambda u=bad: DexmondClient(base_url=u),
            lambda u=bad: DexmondClient(unified_base_url=u),
            lambda u=bad: DexmondUnifiedClient(base_url=u),
            lambda u=bad: _http_get_json(u),
            lambda u=bad: _probe_url(u),
        ):
            try:
                factory()
                raise AssertionError(f"Expected ValueError from SDK guard for {bad!r}")
            except ValueError:
                pass


def run_cli(
    args: list[str],
    extra_env: dict[str, str] | None = None,
    cwd: Path | None = None,
) -> subprocess.CompletedProcess[str]:
    env = {**os.environ, "PYTHONPATH": str(PY_SDK_DIR), "DEXMOND_API_KEY": ""}
    if extra_env:
        env.update(extra_env)
    return subprocess.run(
        [sys.executable, "-m", "dexmond.cli", *args],
        cwd=str(cwd or ROOT),
        env=env,
        capture_output=True,
        text=True,
        timeout=15,
    )


def verify_configs_with_mcp_audit(items: list[tuple[str, dict[str, Any]]]) -> None:
    node_bin = shutil.which("node")
    analyzer_path = ROOT / "packages" / "mcp-audit" / "lib" / "analyzer.mjs"
    if not node_bin or not analyzer_path.exists():
        return
    script = """
import { pathToFileURL } from 'node:url';
const { auditMcpConfig, computeTrustScore } = await import(pathToFileURL(process.argv[1]).href);
const items = JSON.parse(process.argv[2]);
for (const [relPath, cfg] of items) {
  const audit = auditMcpConfig(cfg, relPath);
  const score = computeTrustScore(audit.findings);
  if (audit.findings.length !== 0 || score.score !== 100 || score.grade !== 'A') {
    console.error(`mcp-audit failed for ${relPath}:`, JSON.stringify({ score, findings: audit.findings }));
    process.exit(1);
  }
}
"""
    res = subprocess.run(
        [node_bin, "--input-type=module", "-e", script, str(analyzer_path), json.dumps(items)],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert res.returncode == 0, f"mcp-audit verification failed: {res.stderr}"


def test_init_mcp_cli() -> None:
    decoy_secret = "dx_live_" + "DEC0YSECRET0123456789ABCDEF"
    client_expectations = [
        ("cursor", ".cursor/mcp.json", "mcpServers"),
        ("claude", ".mcp.json", "mcpServers"),
        ("vscode", ".vscode/mcp.json", "servers"),
        ("windsurf", ".windsurf/mcp.json", "mcpServers"),
    ]
    audit_batch: list[tuple[str, dict[str, Any]]] = []

    # Default invocation (cursor + hosted preview)
    def_run = run_cli(["init-mcp"], extra_env={"DEXMOND_API_KEY": decoy_secret})
    assert def_run.returncode == 0, f"init-mcp default failed: {def_run.stderr}"
    def_cfg = json.loads(def_run.stdout)
    assert def_cfg["mcpServers"]["dexmond"]["url"] == "https://api.dexmond.com/mcp"
    audit_batch.append((".cursor/mcp.json", def_cfg))

    # All 8 client x mode combos
    for client, rel_path, root_key in client_expectations:
        for mode in ("hosted", "stdio"):
            r = run_cli(
                ["init-mcp", "--client", client, "--mode", mode],
                extra_env={"DEXMOND_API_KEY": decoy_secret},
            )
            assert r.returncode == 0, f"init-mcp {client}/{mode} failed: {r.stderr}"
            assert decoy_secret not in r.stdout, f"init-mcp leaked literal DEXMOND_API_KEY for {client}/{mode}"
            assert "${DEXMOND_API_KEY}" in r.stdout, f"init-mcp missing placeholder for {client}/{mode}"
            assert not re.search(r"X-Dexmond-Confirm-Action|autoApprove|alwaysAllow", r.stdout, re.IGNORECASE), (
                f"init-mcp emitted forbidden approval key for {client}/{mode}"
            )
            cfg = json.loads(r.stdout)
            server = cfg[root_key]["dexmond"]
            if mode == "hosted":
                endpoint = server.get("url") or server.get("serverUrl")
                assert endpoint == "https://api.dexmond.com/mcp"
                assert server["headers"]["Authorization"] == "Bearer ${DEXMOND_API_KEY}"
                if client == "windsurf":
                    assert "serverUrl" in server
                elif client in ("claude", "vscode"):
                    assert server.get("type") == "http"
            else:
                assert server["command"] == "npx"
                assert server["args"] == ["-y", "@dexmond/mcp-server@2.9.0"]
                assert server["env"]["DEXMOND_API_KEY"] == "${DEXMOND_API_KEY}"
                if client == "vscode":
                    assert server.get("type") == "stdio"
            audit_batch.append((rel_path, cfg))

    # Invalid client / mode rejected
    bad_client = run_cli(["init-mcp", "--client", "notepad"])
    assert bad_client.returncode != 0
    assert "Invalid --client" in bad_client.stderr

    bad_mode = run_cli(["init-mcp", "--mode", "telnet"])
    assert bad_mode.returncode != 0
    assert "Invalid --mode" in bad_mode.stderr

    # --write safe merge, corrupt JSON refusal, and symlink refusal
    with tempfile.TemporaryDirectory(prefix="dexmond-py-init-mcp-") as tmp:
        tmp_root = Path(tmp)
        ws_dir = tmp_root / "workspace"
        outside_dir = tmp_root / "outside"
        ws_dir.mkdir()
        outside_dir.mkdir()
        outside_file = outside_dir / "target.json"
        outside_file.write_text(json.dumps({"untouched": True}), encoding="utf-8")

        # 1. Cursor merge preserves existing servers & top-level keys
        (ws_dir / ".cursor").mkdir()
        (ws_dir / ".cursor" / "mcp.json").write_text(
            json.dumps(
                {
                    "customFlag": "keep-me",
                    "mcpServers": {
                        "github": {
                            "url": "https://api.githubcopilot.com/mcp/",
                            "headers": {"Authorization": "Bearer ${GITHUB_TOKEN}"},
                        }
                    },
                },
                indent=2,
            ),
            encoding="utf-8",
        )
        wr_cursor = run_cli(["init-mcp", "--client", "cursor", "--mode", "hosted", "--write"], cwd=ws_dir)
        assert wr_cursor.returncode == 0, f"init-mcp --write cursor failed: {wr_cursor.stderr}"
        wr_cursor_json = json.loads(wr_cursor.stdout)
        assert wr_cursor_json["ok"] is True
        assert wr_cursor_json["merged"] is True
        assert wr_cursor_json["preserved_servers"] == ["github"]
        on_disk_cursor = json.loads((ws_dir / ".cursor" / "mcp.json").read_text(encoding="utf-8"))
        assert on_disk_cursor["customFlag"] == "keep-me"
        assert "github" in on_disk_cursor["mcpServers"]
        assert on_disk_cursor["mcpServers"]["dexmond"]["url"] == "https://api.dexmond.com/mcp"
        audit_batch.append((".cursor/mcp.json", on_disk_cursor))

        # 2. VS Code merge preserves existing `servers` entries & uses pinned stdio spec
        (ws_dir / ".vscode").mkdir()
        (ws_dir / ".vscode" / "mcp.json").write_text(
            json.dumps({"servers": {"docs": {"type": "http", "url": "https://docs.example.com/mcp"}}}, indent=2),
            encoding="utf-8",
        )
        wr_vscode = run_cli(["init-mcp", "--client", "vscode", "--mode", "stdio", "--write"], cwd=ws_dir)
        assert wr_vscode.returncode == 0, f"init-mcp --write vscode failed: {wr_vscode.stderr}"
        on_disk_vscode = json.loads((ws_dir / ".vscode" / "mcp.json").read_text(encoding="utf-8"))
        assert "docs" in on_disk_vscode["servers"]
        assert on_disk_vscode["servers"]["dexmond"]["args"] == ["-y", "@dexmond/mcp-server@2.9.0"]
        audit_batch.append((".vscode/mcp.json", on_disk_vscode))

        # 3. Fresh create for claude (`.mcp.json`)
        wr_claude = run_cli(["init-mcp", "--client", "claude", "--mode", "hosted", "--write"], cwd=ws_dir)
        assert wr_claude.returncode == 0, f"init-mcp --write claude failed: {wr_claude.stderr}"
        assert json.loads(wr_claude.stdout)["merged"] is False
        assert (ws_dir / ".mcp.json").exists()

        # 4. Corrupt existing JSON refused without overwriting
        (ws_dir / ".windsurf").mkdir()
        (ws_dir / ".windsurf" / "mcp.json").write_text("{not-valid-json", encoding="utf-8")
        bad_json_run = run_cli(["init-mcp", "--client", "windsurf", "--write"], cwd=ws_dir)
        assert bad_json_run.returncode != 0
        assert "INVALID_EXISTING_CONFIG" in bad_json_run.stderr
        assert (ws_dir / ".windsurf" / "mcp.json").read_text(encoding="utf-8") == "{not-valid-json"

        # 5. Symlink refusal (file symlink, dangling file symlink, parent directory symlink)
        sym_ws = tmp_root / "symlink_ws"
        sym_ws.mkdir()
        can_symlink = True
        try:
            os.symlink(str(outside_file), str(sym_ws / ".mcp.json"))
        except (OSError, NotImplementedError):
            can_symlink = False

        if can_symlink:
            sym_file_run = run_cli(["init-mcp", "--client", "claude", "--write"], cwd=sym_ws)
            assert sym_file_run.returncode != 0, "init-mcp --write must refuse symlinked target file"
            assert "SYMLINK_REFUSED" in sym_file_run.stderr
            assert json.loads(outside_file.read_text(encoding="utf-8"))["untouched"] is True

            (sym_ws / ".windsurf").mkdir()
            os.symlink(str(outside_dir / "does-not-exist.json"), str(sym_ws / ".windsurf" / "mcp.json"))
            dangling_run = run_cli(["init-mcp", "--client", "windsurf", "--write"], cwd=sym_ws)
            assert dangling_run.returncode != 0, "init-mcp --write must refuse dangling symlink target file"
            assert "SYMLINK_REFUSED" in dangling_run.stderr
            assert not (outside_dir / "does-not-exist.json").exists()

            os.symlink(str(outside_dir), str(sym_ws / ".cursor"), target_is_directory=True)
            sym_dir_run = run_cli(["init-mcp", "--client", "cursor", "--write"], cwd=sym_ws)
            assert sym_dir_run.returncode != 0, "init-mcp --write must refuse symlinked parent directory"
            assert "SYMLINK_REFUSED" in sym_dir_run.stderr
            assert not (outside_dir / "mcp.json").exists()

    verify_configs_with_mcp_audit(audit_batch)


def test_cli_integration() -> None:
    # 1. --help works offline with zero secrets
    help_res = run_cli(["--help"])
    assert help_res.returncode == 0, f"--help failed: {help_res.stderr}"
    for subcmd in ("init-mcp", "models", "probe", "doctor", "modules", "mcp-check", "prompt-guard", "dlp", "sql-audit", "gdpr", "hash"):
        assert subcmd in help_res.stdout, f"Missing subcommand {subcmd!r} in --help"

    # 2. CLI rejects dangerous URL schemes cleanly (file://, ftp://, non-loopback http://)
    for bad_args in (
        ["--base-url", "file:///etc/passwd", "status"],
        ["--base-url", "ftp://example.com", "modules"],
        ["--base-url", "http://evil.example.com", "status"],
        ["mcp-check", "file:///etc/passwd"],
        ["mcp-check", "ftp://example.com/mcp"],
    ):
        res = run_cli(bad_args)
        assert res.returncode != 0, f"Expected non-zero exit for {bad_args}"
        assert "Invalid" in res.stderr or "Unsupported" in res.stderr or "Cleartext" in res.stderr, (
            f"Expected clear URL guard error for {bad_args}, got stderr={res.stderr!r}"
        )

    # 3. --demo hash requires API key (offline validation)
    hash_res = run_cli(["--demo", "hash", "d41d8cd98f00b204e9800998ecf8427e"])
    assert hash_res.returncode != 0
    assert "DEXMOND_API_KEY" in hash_res.stderr

    # 4. Offline loopback mock server tests for status, modules, doctor SSRF, models, and probe
    state = {"degraded": False, "observed_discovery_auth": False}

    class MockHandler(http.server.BaseHTTPRequestHandler):
        def _record_auth(self) -> None:
            if (
                self.path.startswith("/v1/openai/models")
                or self.path.startswith("/v1/anthropic/models")
                or self.path.startswith("/v1/gemini/models")
                or self.path in ("/v1/modules", "/v1/catalog", "/mcp")
            ):
                if self.headers.get("Authorization") or self.headers.get("X-API-Key"):
                    state["observed_discovery_auth"] = True

        def _send_json(self, code: int, payload: dict[str, Any]) -> None:
            body = json.dumps(payload).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:
            self._record_auth()
            if self.path == "/api/status.php":
                self._send_json(200, {"ok": True, "status": "operational", "source": "py-mock"})
                return
            if self.path.startswith("/api/v1/modules.php"):
                self._send_json(200, {"ok": True, "module_count": 12, "modules": [{"module_id": "shield"}]})
                return
            if self.path == "/v1/health":
                if state["degraded"]:
                    self._send_json(503, {"status": "degraded", "error": "upstream_unavailable"})
                    return
                self._send_json(
                    200,
                    {
                        "status": "ok",
                        "service": "dexmond-unified-api",
                        "version": "1.4.0-mock",
                        "openai_provider_enabled": True,
                        "anthropic_provider_enabled": True,
                        "gemini_provider_enabled": False,
                    },
                )
                return
            if self.path == "/v1/catalog":
                self._send_json(
                    200,
                    {
                        "api_version": "v1-frontier",
                        "release": "1.4.0-mock",
                        "published_service_count": 43,
                        "total_catalog_services": 44,
                        "services": [{"id": "B-01"}, {"id": "I-11"}],
                    },
                )
                return
            if self.path == "/v1/modules":
                self._send_json(
                    200,
                    {
                        "ok": True,
                        "module_count": 15,
                        "modules": [
                            {"module_id": "shield", "display_name": "Dexmond Shield", "operations": []},
                            {
                                "module_id": "spacexsi",
                                "display_name": "SpaceXSI",
                                "operations": [
                                    {"service_id": "I-11", "slug": "spacexsi-text", "name": "SpaceXSI Text", "mode": "sync", "credits": 10, "tool_name": "dexmond_spacexsi_text"},
                                    {"service_id": "I-14", "slug": "spacexsi-video", "name": "SpaceXSI Video", "mode": "async", "credits": 12, "tool_name": "dexmond_spacexsi_video"},
                                ],
                            },
                        ],
                    },
                )
                return
            if self.path == "/v1/openai/models":
                if state["degraded"]:
                    self._send_json(503, {"ok": False, "error": "openai_catalog_down"})
                    return
                self._send_json(
                    200,
                    {
                        "provider": "openai",
                        "source": "curated_allowlist",
                        "models": {
                            "responses": ["gpt-5.4", "gpt-5.4-mini"],
                            "embeddings": ["text-embedding-3-small"],
                        },
                    },
                )
                return
            if self.path == "/v1/anthropic/models":
                self._send_json(
                    200,
                    {
                        "ok": True,
                        "provider": "anthropic",
                        "model_count": 2,
                        "models": [
                            {"id": "claude-sonnet-4-6", "tier": "balanced", "status": "active", "context_window": 200000, "max_output_tokens": 64000},
                            {"id": "claude-opus-5-5", "tier": "flagship", "status": "active", "context_window": 1000000, "max_output_tokens": 128000},
                        ],
                    },
                )
                return
            if self.path == "/v1/gemini/models":
                self._send_json(
                    200,
                    {
                        "ok": True,
                        "provider": "gemini",
                        "model_count": 2,
                        "models": [
                            {"id": "gemini-2.5-flash", "modality": "generate", "status": "active", "context_window": 1048576, "max_output_tokens": 65536},
                            {"id": "gemini-embedding-001", "modality": "embed", "status": "active", "context_window": 2048},
                        ],
                    },
                )
                return
            self._send_json(404, {"ok": False, "error": "not_found"})

        def do_POST(self) -> None:
            self._record_auth()
            if self.path != "/mcp":
                self._send_json(404, {"ok": False, "error": "not_found"})
                return
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(length).decode("utf-8", errors="replace")
            try:
                rpc = json.loads(raw) if raw else {}
            except Exception:
                rpc = {}
            rpc_id = rpc.get("id", 1)
            if state["degraded"]:
                self._send_json(200, {"jsonrpc": "2.0", "id": rpc_id, "error": {"code": -32000, "message": "mcp_degraded"}})
                return
            method = rpc.get("method")
            if method == "initialize":
                self._send_json(
                    200,
                    {
                        "jsonrpc": "2.0",
                        "id": rpc_id,
                        "result": {
                            "protocolVersion": "2025-06-18",
                            "serverInfo": {"name": "dexmond-unified-mcp", "version": "1.4.0-mock"},
                            "capabilities": {"tools": {}},
                        },
                    },
                )
                return
            if method == "tools/list":
                self._send_json(
                    200,
                    {
                        "jsonrpc": "2.0",
                        "id": rpc_id,
                        "result": {
                            "tools": [
                                {"name": "dexmond_discover_modules"},
                                {"name": "dexmond_shield_dlp"},
                                {"name": "dexmond_prompt_guard"},
                            ]
                        },
                    },
                )
                return
            self._send_json(200, {"jsonrpc": "2.0", "id": rpc_id, "error": {"code": -32601, "message": "Method not found"}})

        def log_message(self, format: str, *args: Any) -> None:
            return

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), MockHandler)
    port = srv.server_address[1]
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{port}"
    try:
        st = run_cli(["--base-url", base, "status"])
        assert st.returncode == 0, f"status failed: {st.stderr}"
        assert json.loads(st.stdout)["source"] == "py-mock"

        mods = run_cli(["--base-url", base, "modules"])
        assert mods.returncode == 0, f"modules failed: {mods.stderr}"
        assert json.loads(mods.stdout)["module_count"] == 12

        doc = run_cli(
            ["--base-url", base, "doctor"],
            extra_env={
                "DEXMOND_UNIFIED_API_URL": base,
                "PROLAB_BRIDGE_URL": "http://169.254.169.254/latest/meta-data",
                "SENTINEL_BRIDGE_URL": base,
            },
        )
        assert doc.returncode == 1, f"Expected doctor SSRF failure, got rc={doc.returncode}"
        report = json.loads(doc.stdout)
        prolab = next(c for c in report["checks"] if c["check"] == "prolab_local_bridge")
        assert prolab["status"] == "fail" and "SSRF_BLOCKED" in prolab["note"]

        # 5. `models` subcommand tests (JSON, table, single provider, zero auth, degraded exit 1, SSRF refusal)
        state["observed_discovery_auth"] = False
        decoy_key = "dx_live_" + "SHOULDNOTBESENT0123456789"
        all_models = run_cli(["models", "--base-url", base, "--json"], extra_env={"DEXMOND_API_KEY": decoy_key})
        assert all_models.returncode == 0, f"models --json failed: {all_models.stderr}"
        assert state["observed_discovery_auth"] is False, "models must send zero auth headers"
        all_doc = json.loads(all_models.stdout)
        assert all_doc["ok"] is True
        assert all_doc["cli_version"] == "3.11.0"
        assert all_doc["provider_filter"] == "all"
        assert all_doc["providers"]["openai"]["count"] == 3
        assert all_doc["providers"]["anthropic"]["count"] == 2
        assert all_doc["providers"]["gemini"]["count"] == 2
        assert all_doc["providers"]["spacexsi"]["count"] == 2
        assert all_doc["total_count"] == 9

        table_run = run_cli(["models", "--base-url", base])
        assert table_run.returncode == 0, f"models table failed: {table_run.stderr}"
        for expected_tok in ("PROVIDER", "gpt-5.4-mini", "claude-sonnet-4-6", "gemini-2.5-flash", "spacexsi-text"):
            assert expected_tok in table_run.stdout, f"Missing {expected_tok!r} in models table output"

        anth_only = run_cli(["models", "--provider", "anthropic", "--base-url", base, "--json"])
        assert anth_only.returncode == 0
        anth_doc = json.loads(anth_only.stdout)
        assert list(anth_doc["providers"].keys()) == ["anthropic"]
        assert anth_doc["total_count"] == 2

        bad_prov = run_cli(["models", "--provider", "unknown", "--base-url", base])
        assert bad_prov.returncode == 2
        assert "Invalid --provider" in bad_prov.stderr

        state["degraded"] = True
        try:
            deg_models = run_cli(["models", "--provider", "openai", "--base-url", base, "--json"])
            assert deg_models.returncode == 1, "models must exit 1 when provider endpoint fails"
            deg_doc = json.loads(deg_models.stdout)
            assert deg_doc["ok"] is False
            assert deg_doc["providers"]["openai"]["ok"] is False
        finally:
            state["degraded"] = False

        for bad_url, expected_code in (
            ("http://169.254.169.254/latest/meta-data", "SSRF_BLOCKED"),
            ("https://metadata.google.internal", "SSRF_BLOCKED"),
            ("http://10.0.0.5:8080", "SSRF_BLOCKED"),
            ("http://api.dexmond.com", "INSECURE_URL"),
        ):
            blocked = run_cli(["models", "--base-url", bad_url])
            assert blocked.returncode != 0, f"models must refuse {bad_url}"
            assert expected_code in blocked.stderr, f"Expected {expected_code} for {bad_url}, got {blocked.stderr!r}"

        # 6. `probe` subcommand tests (JSON, table, zero auth, degraded exit 1, SSRF refusal)
        state["observed_discovery_auth"] = False
        probe_json = run_cli(["probe", "--base-url", base, "--json"], extra_env={"DEXMOND_API_KEY": decoy_key})
        assert probe_json.returncode == 0, f"probe --json failed: {probe_json.stderr}"
        assert state["observed_discovery_auth"] is False, "probe must send zero auth headers"
        p_doc = json.loads(probe_json.stdout)
        assert p_doc["ok"] is True
        assert p_doc["status"] == "healthy"
        assert p_doc["cli_version"] == "3.11.0"
        assert p_doc["providers"] == {"openai": True, "anthropic": True, "gemini": False}
        assert p_doc["service_count"] == 43
        assert p_doc["module_count"] == 15
        assert p_doc["mcp_tool_count"] == 3
        assert p_doc["mcp"]["protocol_version"] == "2025-06-18"
        assert isinstance(p_doc["checks"]["health"]["latency_ms"], int)
        assert isinstance(p_doc["checks"]["mcp_tools_list"]["latency_ms"], int)

        probe_table = run_cli(["probe", "--base-url", base])
        assert probe_table.returncode == 0, f"probe table failed: {probe_table.stderr}"
        for expected_tok in (
            "[HEALTHY]",
            "GET /v1/health",
            "POST /mcp (tools/list)",
            "openai=enabled, anthropic=enabled, gemini=disabled",
            "services=43, modules=15, mcp_tools=3",
        ):
            assert expected_tok in probe_table.stdout, f"Missing {expected_tok!r} in probe table output"

        state["degraded"] = True
        try:
            deg_probe = run_cli(["probe", "--base-url", base, "--json"])
            assert deg_probe.returncode == 1, "probe must exit 1 when API or MCP is degraded"
            deg_pdoc = json.loads(deg_probe.stdout)
            assert deg_pdoc["ok"] is False
            assert deg_pdoc["status"] == "degraded"
            assert deg_pdoc["checks"]["health"]["ok"] is False
            assert deg_pdoc["checks"]["mcp_initialize"]["ok"] is False
        finally:
            state["degraded"] = False

        for bad_url, expected_code in (
            ("http://169.254.169.254", "SSRF_BLOCKED"),
            ("https://metadata.google.internal", "SSRF_BLOCKED"),
            ("http://example.com", "INSECURE_URL"),
        ):
            blocked = run_cli(["probe", "--base-url", bad_url])
            assert blocked.returncode != 0, f"probe must refuse {bad_url}"
            assert expected_code in blocked.stderr, f"Expected {expected_code} for {bad_url}, got {blocked.stderr!r}"
    finally:
        srv.shutdown()
        srv.server_close()


if __name__ == "__main__":
    test_url_validator_unit()
    test_init_mcp_cli()
    test_cli_integration()
    print(
        "PYTHON CLI & URL-GUARD TESTS PASS: v3.11.0 init-mcp (8/8 Grade-A mcp-audit + merge + symlink guard), "
        "models, probe, doctor SSRF & URL scheme/SSRF guards verified"
    )
