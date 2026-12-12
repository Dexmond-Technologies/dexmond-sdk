#!/usr/bin/env python3
"""Unit & integration tests for dexmond-py CLI and strict URL scheme validation (Bandit B310 guard)."""

from __future__ import annotations

import http.server
import json
import os
import subprocess
import sys
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PY_SDK_DIR = ROOT / "packages" / "python-sdk"
sys.path.insert(0, str(PY_SDK_DIR))

from dexmond._url import _validate_http_url  # noqa: E402
from dexmond.cli import _probe_url  # noqa: E402
from dexmond.client import DexmondClient  # noqa: E402
from dexmond.unified import DexmondUnifiedClient, _http_get_json  # noqa: E402


def test_url_validator_unit() -> None:
    # Allowed URLs: https:// (any valid host) and http:// strictly for loopback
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

    # Rejected URLs: file://, ftp://, data:, gopher://, non-loopback http://, credentials, CRLF, empty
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

    # Verify all SDK entrypoints enforce URL guard before any urlopen call
    for bad in ("file:///etc/passwd", "ftp://example.com/data", "http://evil.example.com"):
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


def run_cli(args: list[str], extra_env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    env = {**os.environ, "PYTHONPATH": str(PY_SDK_DIR), "DEXMOND_API_KEY": ""}
    if extra_env:
        env.update(extra_env)
    return subprocess.run(
        [sys.executable, "-m", "dexmond.cli", *args],
        cwd=str(ROOT),
        env=env,
        capture_output=True,
        text=True,
        timeout=15,
    )


def test_cli_integration() -> None:
    # 1. --help works offline with zero secrets
    help_res = run_cli(["--help"])
    assert help_res.returncode == 0, f"--help failed: {help_res.stderr}"
    for subcmd in ("doctor", "modules", "mcp-check", "prompt-guard", "dlp", "sql-audit", "gdpr", "hash"):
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

    # 4. Offline loopback mock server tests for status, modules, and doctor SSRF check
    class MockHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/api/status.php":
                payload = {"ok": True, "status": "operational", "source": "py-mock"}
            elif self.path.startswith("/api/v1/modules.php"):
                payload = {"ok": True, "module_count": 12, "modules": [{"module_id": "shield"}]}
            elif self.path == "/v1/health":
                payload = {"ok": True, "version": "1.4.0-mock"}
            else:
                self.send_response(404)
                self.end_headers()
                return
            body = json.dumps(payload).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format, *args):
            return

    srv = http.server.HTTPServer(("127.0.0.1", 0), MockHandler)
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
    finally:
        srv.shutdown()
        srv.server_close()


if __name__ == "__main__":
    test_url_validator_unit()
    test_cli_integration()
    print("PYTHON CLI & URL-GUARD TESTS PASS: file://, ftp://, non-loopback http:// rejected + CLI help/loopback/SSRF verified")
