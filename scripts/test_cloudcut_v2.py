#!/usr/bin/env python3
"""Unit, integration & adversarial negative tests for CloudCut Terraform Security Engine v2 (Python SDK & CLI)."""

from __future__ import annotations

import http.server
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
from pathlib import Path
from typing import Any, Dict, List

ROOT = Path(__file__).resolve().parents[1]
PY_SDK_DIR = ROOT / "packages" / "python-sdk"
if str(PY_SDK_DIR) not in sys.path:
    sys.path.insert(0, str(PY_SDK_DIR))

from dexmond import CLOUDCUT_SCAN_ID_RE, DexmondAPIError, DexmondClient, DexmondUnifiedClient  # noqa: E402

SYNTHETIC_KEY = "dx_live_unit_py_cloudcut_v2_secret_654321"
VALID_SCAN_ID = "cc_tf_0123456789abcdef"


class _MockState:
    def __init__(self) -> None:
        self.requests: List[Dict[str, Any]] = []
        self.echo_key_error = False


def _start_mock_server() -> tuple[http.server.ThreadingHTTPServer, str, _MockState]:
    state = _MockState()

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _record_and_read(self) -> tuple[str, Any]:
            length = int(self.headers.get("Content-Length") or "0")
            raw = self.rfile.read(length).decode("utf-8") if length > 0 else ""
            parsed = json.loads(raw) if raw else None
            state.requests.append(
                {
                    "method": self.command,
                    "path": self.path,
                    "headers": {k.lower(): v for k, v in self.headers.items()},
                    "raw_body": raw,
                    "body": parsed,
                }
            )
            return raw, parsed

        def do_POST(self) -> None:  # noqa: N802
            _, parsed = self._record_and_read()
            if self.path == "/v1/cloudcut/terraform/scan":
                if state.echo_key_error:
                    self._send_json(500, {"ok": False, "error": f"Upstream rejected key {SYNTHETIC_KEY}"})
                    return
                body_out: Dict[str, Any] = {
                    "ok": True,
                    "scan_id": VALID_SCAN_ID,
                    "status": "completed",
                    "engine": "dexmond-cloudcut-terraform-v2",
                    "summary": {
                        "total_findings": 1,
                        "confirmed_misconfigurations": 1,
                        "active_attack_paths": 1,
                        "severity_threshold": (parsed or {}).get("severity_threshold", "low"),
                        "threshold_exceeded": True,
                        "by_severity": {"critical": 1, "high": 0, "medium": 0, "low": 0},
                    },
                    "findings": [
                        {
                            "rule_id": "AWS_S3_PUBLIC_ACL",
                            "severity": "critical",
                            "resource": "aws_s3_bucket.public_data",
                            "title": "S3 bucket grants public-read ACL",
                        }
                    ],
                }
                if (parsed or {}).get("sign_receipt"):
                    body_out["proof_receipt"] = {
                        "signature_alg": "ML-DSA-65+Ed25519",
                        "proof_key_id": "dx-pq-test-01",
                    }
                self._send_json(200, body_out)
                return
            self._send_json(404, {"ok": False, "error": "NOT_FOUND"})

        def do_GET(self) -> None:  # noqa: N802
            self._record_and_read()
            if self.path == f"/v1/cloudcut/scans/{VALID_SCAN_ID}":
                self._send_json(
                    200,
                    {
                        "ok": True,
                        "scan_id": VALID_SCAN_ID,
                        "status": "completed",
                        "engine": "dexmond-cloudcut-terraform-v2",
                        "created_at": "2026-12-15T20:00:00Z",
                        "summary": {"total_findings": 1, "active_attack_paths": 1},
                    },
                )
                return
            self._send_json(404, {"ok": False, "error": "NOT_FOUND"})

        def _send_json(self, code: int, payload: Dict[str, Any]) -> None:
            raw = json.dumps(payload).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, f"http://127.0.0.1:{port}", state


def _run_py_cli(
    args: List[str],
    *,
    extra_env: Dict[str, str] | None = None,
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
        check=False,
    )


def test_cloudcut_v2_sdk_and_cli() -> None:
    srv, base_url, state = _start_mock_server()
    tmp_root = Path(tempfile.mkdtemp(prefix="dexmond-cloudcut-v2-py-"))
    try:
        # 1. SDK Happy Paths (DexmondUnifiedClient & DexmondClient)
        assert CLOUDCUT_SCAN_ID_RE.fullmatch(VALID_SCAN_ID) is not None
        assert CLOUDCUT_SCAN_ID_RE.fullmatch("../admin") is None
        assert CLOUDCUT_SCAN_ID_RE.fullmatch(f"{VALID_SCAN_ID}\n") is None

        unified = DexmondUnifiedClient(api_key=SYNTHETIC_KEY, base_url=base_url)
        client = DexmondClient(api_key=SYNTHETIC_KEY, unified_base_url=base_url)

        res1 = unified.cloudcut_terraform_scan(
            terraform_hcl='resource "aws_s3_bucket" "public_data" { acl = "public-read" }',
            variables={"env": "prod"},
            include_remediation_diffs=True,
            severity_threshold="high",
            max_paths=50,
            max_budget=10,
            kubernetes_yaml="apiVersion: v1\nkind: Pod\nmetadata:\n  name: web",
            sign_receipt=True,
            idempotency_key="cc-py-idem-001",
        )
        assert res1["ok"] is True
        assert res1["scan_id"] == VALID_SCAN_ID
        assert res1["proof_receipt"]["signature_alg"] == "ML-DSA-65+Ed25519"

        req1 = state.requests[-1]
        assert req1["method"] == "POST"
        assert req1["path"] == "/v1/cloudcut/terraform/scan"
        assert req1["headers"]["x-dexmond-key"] == SYNTHETIC_KEY
        assert req1["headers"]["x-api-key"] == SYNTHETIC_KEY
        assert req1["headers"]["idempotency-key"] == "cc-py-idem-001"
        assert SYNTHETIC_KEY not in req1["path"]
        assert SYNTHETIC_KEY not in req1["raw_body"]
        assert req1["body"]["sign_receipt"] is True
        assert req1["body"]["severity_threshold"] == "high"
        assert req1["body"]["max_paths"] == 50
        assert req1["body"]["max_budget"] == 10

        # Dict params form via DexmondClient
        res2 = client.cloudcut_terraform_scan(
            {"terraform_json": {"resource": {"aws_s3_bucket": {"b": {"acl": "public-read"}}}}, "sign_receipt": False}
        )
        assert res2["ok"] is True
        assert state.requests[-1]["body"]["sign_receipt"] is False

        # get_cloudcut_scan happy path
        get1 = unified.get_cloudcut_scan(VALID_SCAN_ID)
        assert get1["ok"] is True
        assert get1["scan_id"] == VALID_SCAN_ID
        assert state.requests[-1]["method"] == "GET"
        assert state.requests[-1]["path"] == f"/v1/cloudcut/scans/{VALID_SCAN_ID}"
        assert state.requests[-1]["headers"]["x-dexmond-key"] == SYNTHETIC_KEY
        assert SYNTHETIC_KEY not in state.requests[-1]["path"]

        get2 = client.get_cloudcut_scan(VALID_SCAN_ID)
        assert get2["scan_id"] == VALID_SCAN_ID

        # 2. SDK Negative / Attacker Tests (must reject client-side with ZERO network calls)
        before_neg = len(state.requests)

        bad_scan_ids: List[Any] = [
            "../admin",
            "../../etc/passwd",
            f"{VALID_SCAN_ID}/../admin",
            f"{VALID_SCAN_ID}/extra",
            f"{VALID_SCAN_ID}?admin=1",
            f"{VALID_SCAN_ID}\n",
            f" {VALID_SCAN_ID}",
            "cc_tf_0123456789ABCDEF",
            "cc_tf_0123456789abcde",
            "cc_tf_0123456789abcdef0",
            "cc_tf_0123456789abcdeg",
            "other_0123456789abcdef",
            "",
            None,
            12345,
        ]
        for bad_id in bad_scan_ids:
            try:
                unified.get_cloudcut_scan(bad_id)
                raise AssertionError(f"Expected ValueError for bad scan_id {bad_id!r}")
            except ValueError:
                pass

        for bad_params in ({}, {"terraform_hcl": "   "}, {"terraform_files": []}, {"terraform_json": {}}):
            try:
                unified.cloudcut_terraform_scan(bad_params)
                raise AssertionError(f"Expected ValueError for empty params {bad_params!r}")
            except ValueError:
                pass

        for bad_tf_path in ("../secret.tf", "/etc/passwd", "a/../../b.tf"):
            try:
                unified.cloudcut_terraform_scan(terraform_files=[{"path": bad_tf_path, "content": "x"}])
                raise AssertionError(f"Expected ValueError for bad path {bad_tf_path!r}")
            except ValueError:
                pass

        try:
            unified.cloudcut_terraform_scan(terraform_hcl='resource "x" "y" {}', severity_threshold="extreme")
            raise AssertionError("Expected ValueError for invalid severity_threshold")
        except ValueError:
            pass

        no_key_client = DexmondUnifiedClient(api_key="", base_url=base_url)
        try:
            no_key_client.cloudcut_terraform_scan(terraform_hcl='resource "x" "y" {}')
            raise AssertionError("Expected DexmondAPIError(401) for missing api_key")
        except DexmondAPIError as exc:
            assert exc.status == 401

        assert len(state.requests) == before_neg, "Negative SDK checks must never hit network"

        # 3. Python CLI Tests (`dexmond-py cloudcut-scan`)
        proj_dir = tmp_root / "tf-proj"
        (proj_dir / "modules" / "net").mkdir(parents=True)
        (proj_dir / ".terraform").mkdir(parents=True)
        (proj_dir / "main.tf").write_text('resource "aws_s3_bucket" "public_data" { acl = "public-read" }\n', encoding="utf-8")
        (proj_dir / "modules" / "net" / "sg.tf.json").write_text('{"resource":{"aws_security_group":{"web":{}}}}\n', encoding="utf-8")
        (proj_dir / "prod.tfvars").write_text('env = "prod"\n', encoding="utf-8")
        (proj_dir / "README.md").write_text("# ignored\n", encoding="utf-8")
        (proj_dir / ".terraform" / "ignored.tf").write_text('resource "ignored" "x" {}\n', encoding="utf-8")

        cli_env = {
            "DEXMOND_API_KEY": SYNTHETIC_KEY,
            "DEXMOND_CONFIG_PATH": str(tmp_root / "no-cfg.json"),
        }

        # 3a. Recursive directory scan with --severity, --sign-receipt, --json
        proc = _run_py_cli(
            ["cloudcut-scan", "tf-proj", "--severity", "high", "--sign-receipt", "--json", "--base-url", base_url],
            extra_env=cli_env,
            cwd=tmp_root,
        )
        assert proc.returncode == 0, f"CLI dir scan failed: stderr={proc.stderr}"
        assert SYNTHETIC_KEY not in proc.stdout, "CLI stdout must never echo DEXMOND_API_KEY"
        assert SYNTHETIC_KEY not in proc.stderr, "CLI stderr must never echo DEXMOND_API_KEY"
        cli_json = json.loads(proc.stdout)
        assert cli_json["ok"] is True
        assert cli_json["scan_id"] == VALID_SCAN_ID
        assert cli_json["proof_receipt"]["signature_alg"] == "ML-DSA-65+Ed25519"

        cli_req = state.requests[-1]
        assert cli_req["path"] == "/v1/cloudcut/terraform/scan"
        assert cli_req["headers"]["x-dexmond-key"] == SYNTHETIC_KEY
        assert SYNTHETIC_KEY not in cli_req["raw_body"]
        sent_paths = sorted(f["path"] for f in cli_req["body"]["terraform_files"])
        assert sent_paths == ["main.tf", "modules/net/sg.tf.json", "prod.tfvars"]
        assert cli_req["body"]["severity_threshold"] == "high"
        assert cli_req["body"]["sign_receipt"] is True

        # 3b. Single-file scan (human-readable output)
        proc_file = _run_py_cli(
            ["cloudcut-scan", "tf-proj/main.tf", "--base-url", base_url],
            extra_env=cli_env,
            cwd=tmp_root,
        )
        assert proc_file.returncode == 0, f"CLI single-file scan failed: {proc_file.stderr}"
        assert VALID_SCAN_ID in proc_file.stdout
        assert "AWS_S3_PUBLIC_ACL" in proc_file.stdout
        assert SYNTHETIC_KEY not in proc_file.stdout

        # 3c. CLI Negative Tests (zero network calls!)
        before_cli_neg = len(state.requests)

        # Symlink inside scanned directory
        sym_dir = tmp_root / "sym-proj"
        sym_dir.mkdir(parents=True)
        outside = tmp_root / "outside.tf"
        outside.write_text('resource "aws_s3_bucket" "secret" {}\n', encoding="utf-8")
        os.symlink(outside, sym_dir / "evil.tf")

        sym_res = _run_py_cli(["cloudcut-scan", "sym-proj", "--base-url", base_url], extra_env=cli_env, cwd=tmp_root)
        assert sym_res.returncode != 0, "CLI must refuse symlink inside scanned directory"
        assert "SYMLINK_REFUSED" in sym_res.stderr, f"Expected SYMLINK_REFUSED, got: {sym_res.stderr}"

        # Direct symlink target
        direct_sym = _run_py_cli(["cloudcut-scan", "sym-proj/evil.tf", "--base-url", base_url], extra_env=cli_env, cwd=tmp_root)
        assert direct_sym.returncode != 0, "CLI must refuse direct symlink target"
        assert "SYMLINK_REFUSED" in direct_sym.stderr

        # Parent traversal `..`
        trav_res = _run_py_cli(["cloudcut-scan", "../etc", "--base-url", base_url], extra_env=cli_env, cwd=tmp_root)
        assert trav_res.returncode != 0, "CLI must refuse .. path escape"
        assert "PATH_TRAVERSAL_BLOCKED" in trav_res.stderr

        # Per-file > 256 KiB cap
        big_file_dir = tmp_root / "big-file"
        big_file_dir.mkdir(parents=True)
        (big_file_dir / "huge.tf").write_text("# " + ("A" * (256 * 1024 + 64)), encoding="utf-8")
        big_file_res = _run_py_cli(["cloudcut-scan", "big-file", "--base-url", base_url], extra_env=cli_env, cwd=tmp_root)
        assert big_file_res.returncode != 0, "CLI must reject file > 256 KiB"
        assert "FILE_TOO_LARGE" in big_file_res.stderr

        # Aggregate project > 1 MiB cap
        big_proj_dir = tmp_root / "big-proj"
        big_proj_dir.mkdir(parents=True)
        for idx in range(5):
            (big_proj_dir / f"part{idx}.tf").write_text("# " + ("B" * (220 * 1024)), encoding="utf-8")
        big_proj_res = _run_py_cli(["cloudcut-scan", "big-proj", "--base-url", base_url], extra_env=cli_env, cwd=tmp_root)
        assert big_proj_res.returncode != 0, "CLI must reject project > 1 MiB"
        assert "PROJECT_TOO_LARGE" in big_proj_res.stderr

        # SSRF base-url blocked
        ssrf_res = _run_py_cli(
            ["cloudcut-scan", "tf-proj", "--base-url", "http://169.254.169.254"],
            extra_env=cli_env,
            cwd=tmp_root,
        )
        assert ssrf_res.returncode != 0
        assert "SSRF_BLOCKED" in ssrf_res.stderr

        assert len(state.requests) == before_cli_neg, "Negative CLI checks must never hit network"

        # 3d. Key redaction on upstream error
        state.echo_key_error = True
        err_res = _run_py_cli(
            ["cloudcut-scan", "tf-proj/main.tf", "--base-url", base_url],
            extra_env=cli_env,
            cwd=tmp_root,
        )
        state.echo_key_error = False
        assert err_res.returncode != 0
        assert SYNTHETIC_KEY not in err_res.stderr, "CLI must redact DEXMOND_API_KEY even on error"
        assert "[REDACTED]" in err_res.stderr

        print(
            "CLOUDCUT V2 PYTHON SDK + CLI PASS: "
            "cloudcut_terraform_scan, get_cloudcut_scan, scan_id regex guard, header-only auth, "
            "CLI symlink/traversal/256KiB/1MiB/no-key-echo guards verified"
        )
    finally:
        srv.shutdown()
        srv.server_close()
        shutil.rmtree(tmp_root, ignore_errors=True)


if __name__ == "__main__":
    test_cloudcut_v2_sdk_and_cli()
