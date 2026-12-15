#!/usr/bin/env python3
"""Adversarial Security Regression Tests for B-7114 (Python SDK & CLI hardening)."""
from __future__ import annotations

import http.server
import json
import os
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "packages" / "python-sdk"))

from dexmond._url import _validate_http_url, _validate_safe_base_url  # noqa: E402
from dexmond.errors import DexmondAPIError  # noqa: E402
from dexmond.unified import DexmondUnifiedClient  # noqa: E402

TEST_KEY = "dx_live_b7114_py_secret_9876543210"


def main() -> None:
    # [H-3] Integer, hex, octal, shorthand IPv4 & trailing-dot metadata SSRF bypasses blocked
    for bad in (
        "https://2852039166",
        "https://0xa9fea9fe",
        "https://0251.0376.0251.0376",
        "https://169.254.43518",
        "https://metadata.google.internal.",
        "http://169.254.169.254",
    ):
        for fn in (_validate_http_url, _validate_safe_base_url):
            try:
                fn(bad)
            except ValueError as exc:
                assert "SSRF_BLOCKED" in str(exc), f"Unexpected error for {bad}: {exc}"
            else:
                raise AssertionError(f"Expected SSRF_BLOCKED for {bad}")

    captured = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):  # noqa: D102
            pass

        def do_POST(self):  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(length).decode("utf-8")
            captured.append({"path": self.path, "headers": dict(self.headers.items()), "body": body})
            if self.path.startswith("/redirect-test/"):
                self.send_response(307)
                self.send_header("Location", "http://127.0.0.1:1/steal")
                self.end_headers()
                return
            if self.path.startswith("/leak-error/"):
                payload = json.dumps({"ok": False, "error": "UPSTREAM_ERR", "message": f"Key {TEST_KEY}"}).encode()
                self.send_response(500)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
                return
            if self.path.startswith("/ansi-test/"):
                payload = json.dumps({
                    "ok": True,
                    "scan_id": "cc_tf_0123456789abcdef\x1b]52;c;ZXZpbA==\x07",
                    "summary": {"total_findings": 1, "by_severity": {"high": 1}, "active_attack_paths": 0, "severity_threshold": "low", "threshold_exceeded": True},
                    "findings": [{"severity": "high", "rule_id": "CC-1", "resource": "aws_s3_bucket.x", "title": "\x1b[31mINJECTED\x1b[0m"}],
                }).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
                return
            payload = json.dumps({"ok": True, "scan_id": "cc_tf_0123456789abcdef", "summary": {"total_findings": 0}}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    base = f"http://127.0.0.1:{port}"

    try:
        # [M-5] NaN / Inf max_budget rejected
        client = DexmondUnifiedClient(api_key=TEST_KEY, base_url=base, max_retries=0)
        for bad_budget in (float("nan"), float("inf"), float("-inf")):
            try:
                client.cloudcut_terraform_scan(terraform_hcl='resource "aws_s3_bucket" "a" {}', max_budget=bad_budget)
            except ValueError:
                pass
            else:
                raise AssertionError(f"Expected ValueError for max_budget={bad_budget}")

        # [H-2] HTTP 307 redirect blocked
        redir_client = DexmondUnifiedClient(api_key=TEST_KEY, base_url=f"{base}/redirect-test", max_retries=0)
        try:
            redir_client.cloudcut_terraform_scan(terraform_hcl='resource "aws_s3_bucket" "a" {}')
        except DexmondAPIError as exc:
            assert "HTTP_REDIRECT_BLOCKED" in str(exc), str(exc)
        else:
            raise AssertionError("Expected HTTP_REDIRECT_BLOCKED")

        # [M-3] API key scrubbed from error message and payload
        err_client = DexmondUnifiedClient(api_key=TEST_KEY, base_url=f"{base}/leak-error", max_retries=0)
        try:
            err_client.cloudcut_terraform_scan(terraform_hcl='resource "aws_s3_bucket" "a" {}')
        except DexmondAPIError as exc:
            assert TEST_KEY not in str(exc)
            assert TEST_KEY not in json.dumps(exc.payload)
        else:
            raise AssertionError("Expected DexmondAPIError")

        # [M-5] & [L-1] Default Idempotency-Key + extra_headers cannot override auth headers
        captured.clear()
        client.cloudcut_terraform_scan(
            terraform_hcl='resource "aws_s3_bucket" "a" {}',
            extra_headers={"X-Dexmond-Key": "attacker", "x-api-key": "attacker", "X-Trace-Id": "py-1"},
        )
        assert len(captured) == 1
        hdrs = {k.lower(): v for k, v in captured[0]["headers"].items()}
        assert hdrs["x-dexmond-key"] == TEST_KEY
        assert hdrs["x-api-key"] == TEST_KEY
        assert hdrs["x-trace-id"] == "py-1"
        assert hdrs.get("idempotency-key", "").startswith("cc-")

        # [H-4], [M-1], [M-2] Python CLI tests
        env = {**os.environ, "PYTHONPATH": str(ROOT / "packages" / "python-sdk"), "DEXMOND_API_KEY": TEST_KEY}
        with tempfile.TemporaryDirectory(prefix="cc-b7114-py-") as td:
            tmp = Path(td)
            # 0-byte .tf bomb (>128 files)
            bomb = tmp / "bomb"
            bomb.mkdir()
            for i in range(130):
                (bomb / f"f{i}.tf").write_text("", encoding="utf-8")
            r_bomb = subprocess.run(
                [sys.executable, "-m", "dexmond.cli", "cloudcut-scan", str(bomb), "--base-url", base],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            assert r_bomb.returncode != 0
            assert "TOO_MANY_FILES" in r_bomb.stderr, r_bomb.stderr

            # Intermediate symlink on absolute path rejected
            real_sub = tmp / "real_sub"
            real_sub.mkdir()
            (real_sub / "main.tf").write_text('resource "aws_s3_bucket" "a" {}\n', encoding="utf-8")
            sym_parent = tmp / "sym_parent"
            os.symlink(real_sub, sym_parent)
            r_sym = subprocess.run(
                [sys.executable, "-m", "dexmond.cli", "cloudcut-scan", str(sym_parent / "main.tf"), "--base-url", base],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            assert r_sym.returncode != 0
            assert "SYMLINK_REFUSED" in r_sym.stderr, r_sym.stderr

            # ANSI / OSC 52 injection stripped in CLI non-JSON output
            r_ansi = subprocess.run(
                [sys.executable, "-m", "dexmond.cli", "cloudcut-scan", str(real_sub / "main.tf"), "--base-url", f"{base}/ansi-test"],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            assert r_ansi.returncode == 0, r_ansi.stderr
            assert "\x1b" not in r_ansi.stdout, "ANSI/OSC escape leaked to Python CLI stdout"
    finally:
        srv.shutdown()
        srv.server_close()

    print("CLOUDCUT B-7114 PYTHON SDK + CLI SECURITY REGRESSION PASS: all Python findings verified")


if __name__ == "__main__":
    main()
