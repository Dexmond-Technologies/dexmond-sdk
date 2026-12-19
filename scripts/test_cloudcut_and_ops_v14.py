#!/usr/bin/env python3
"""Unit & adversarial security tests for Python SDK:
  - CloudCut namespace (`client.cloudcut.terraform_scan`, `client.cloudcut.get_scan`)
  - I-10 Elysium Orbital Lifetime Estimate (`estimate_orbital_lifetime`)
  - I-31 Third-Party Enterprise Connectors (`connectors.list/health/describe/list_connections/validate/execute`)
  - I-32 Third-Party Connector Webhook HMAC Verification (`connectors.verify_webhook`)
"""

from __future__ import annotations

import base64
import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any, Dict, List

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "packages" / "python-sdk"))

from dexmond import CONNECTOR_PROVIDER_RE, DexmondAPIError, DexmondClient, DexmondUnifiedClient  # noqa: E402

VALID_TLE_L1 = "1 25544U 98067A   26350.50000000  .00016717  00000-0  10270-3 0  9005"
VALID_TLE_L2 = "2 25544  51.6416 247.4627 0006703 130.5360 325.0288 15.72125391563537"
assert len(VALID_TLE_L1) == 69 and len(VALID_TLE_L2) == 69

CAPTURED: List[Dict[str, Any]] = []


class _MockHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def _handle(self) -> None:
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length).decode("utf-8") if length > 0 else ""
        parsed = json.loads(raw) if raw else None
        hdrs = {k.lower(): v for k, v in self.headers.items()}
        CAPTURED.append({"method": self.command, "path": self.path, "headers": hdrs, "raw": raw, "body": parsed})

        def send(code: int, payload: Dict[str, Any]) -> None:
            data = json.dumps(payload).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        if self.command == "POST" and self.path == "/v1/cloudcut/terraform/scan":
            send(200, {"ok": True, "scan_id": "cc_tf_abcdef0123456789", "status": "completed"})
            return
        if self.command == "GET" and self.path == "/v1/cloudcut/scans/cc_tf_abcdef0123456789":
            send(200, {"ok": True, "scan_id": "cc_tf_abcdef0123456789", "status": "completed"})
            return
        if self.command == "POST" and self.path == "/v1/execute" and (parsed or {}).get("service_id") == "I-10":
            send(200, {"ok": True, "service_id": "I-10", "result": {"norad_id": 25544, "lifetime_years": None}})
            return
        if self.command == "GET" and self.path == "/v1/connectors":
            send(200, {"ok": True, "count": 27, "providers": ["github", "slack", "stripe"]})
            return
        if self.command == "GET" and self.path == "/v1/connectors/health":
            send(200, {"ok": True, "circuit_breakers": "closed"})
            return
        if self.command == "GET" and self.path == "/v1/connectors/github":
            send(200, {"ok": True, "provider": "github", "actions": ["repos.list"]})
            return
        if self.command == "GET" and self.path == "/v1/connectors/connections":
            send(200, {"ok": True, "connections": [{"connection_id": "conn_001", "provider": "github"}]})
            return
        if self.command == "POST" and self.path == "/v1/connectors/github/validate":
            send(200, {"ok": True, "provider": "github", "valid": True})
            return
        if self.command == "POST" and self.path == "/v1/connectors/github/execute":
            if (parsed or {}).get("action") == "trigger_error_leak":
                send(
                    502,
                    {
                        "ok": False,
                        "error": "UPSTREAM_FAILED",
                        "message": f"Leaked {hdrs.get('x-connector-credentials')} and {hdrs.get('x-api-key')}",
                    },
                )
                return
            send(
                200,
                {
                    "ok": True,
                    "provider": "github",
                    "action": (parsed or {}).get("action"),
                    "confirmed": hdrs.get("x-dexmond-confirm-action") == "true",
                },
            )
            return
        if self.command == "POST" and self.path == "/v1/connectors/stripe/webhooks/verify":
            if (parsed or {}).get("raw_body") == "trigger_secret_echo":
                send(
                    401,
                    {
                        "ok": False,
                        "error": "WEBHOOK_SIGNATURE_INVALID",
                        "message": f"Bad sig for {hdrs.get('x-webhook-secret')}",
                    },
                )
                return
            send(200, {"ok": True, "verified": True, "provider": "stripe"})
            return
        send(404, {"ok": False, "error": "NOT_FOUND"})

    def do_GET(self) -> None:
        self._handle()

    def do_POST(self) -> None:
        self._handle()


def main() -> None:
    assert CONNECTOR_PROVIDER_RE.fullmatch("github") is not None
    assert CONNECTOR_PROVIDER_RE.fullmatch("../admin") is None

    srv = HTTPServer(("127.0.0.1", 0), _MockHandler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    base_url = f"http://127.0.0.1:{port}"
    dex_key = "dx_live_unit_py_ops_v14_001"
    wh_secret = "whsec_py_unit_secret_987654321"

    try:
        client = DexmondClient(api_key=dex_key, unified_base_url=base_url, max_retries=0)
        unified = DexmondUnifiedClient(api_key=dex_key, base_url=base_url, max_retries=0)

        # 1. CloudCut namespace
        res = client.cloudcut.terraform_scan(terraform_hcl='resource "aws_s3_bucket" "b" { acl = "public-read" }')
        assert res["ok"] is True and res["scan_id"] == "cc_tf_abcdef0123456789"
        got = unified.cloudcut.get_scan("cc_tf_abcdef0123456789")
        assert got["ok"] is True and got["scan_id"] == "cc_tf_abcdef0123456789"

        # 2. I-10 Orbital Lifetime
        orb = client.estimate_orbital_lifetime(line1=VALID_TLE_L1, line2=VALID_TLE_L2, norad_id=25544, duration_days=7)
        assert orb["ok"] is True and orb["service_id"] == "I-10"

        for bad_kwargs in [
            {},
            {"line1": "short", "line2": "short"},
            {"line1": VALID_TLE_L1, "line2": VALID_TLE_L2, "norad_id": 99999},
            {"norad_id": 25544, "duration_days": 31},
        ]:
            try:
                unified.estimate_orbital_lifetime(**bad_kwargs)
                raise AssertionError(f"Expected ValueError for {bad_kwargs}")
            except ValueError:
                pass

        # 3. I-31 Third-Party Connectors
        assert client.connectors.list()["count"] == 27
        assert client.connectors.health()["ok"] is True
        assert client.connectors.describe("github")["provider"] == "github"
        assert len(client.connectors.list_connections()["connections"]) == 1

        val = client.connectors.validate(
            "github",
            params={"org": "Dexmond-Technologies"},
            connector_credentials={"pat": "unit_py_pat_001"},
        )
        assert val["valid"] is True
        assert CAPTURED[-1]["headers"].get("x-connector-credentials")
        assert "unit_py_pat_001" not in CAPTURED[-1]["raw"]

        # dry_run must omit X-Connector-Credentials
        unified.connectors.execute(
            "github",
            "repos.list",
            connector_credentials={"pat": "unit_py_dry_001"},
            dry_run=True,
        )
        assert "x-connector-credentials" not in CAPTURED[-1]["headers"]
        assert CAPTURED[-1]["body"]["dry_run"] is True

        ex = unified.connectors.execute(
            "github",
            "repos.delete",
            connection_id="conn_001",
            confirm_action=True,
            confirm_call="42:dexmond_connector_execute",
        )
        assert ex["confirmed"] is True
        assert CAPTURED[-1]["headers"]["x-dexmond-confirm-action"] == "true"
        assert CAPTURED[-1]["headers"]["x-dexmond-confirm-call"] == "42:dexmond_connector_execute"

        # 4. I-32 Webhook verification
        wh = client.connectors.verify_webhook(
            "stripe",
            headers={"stripe-signature": "t=1700000000,v1=abc"},
            raw_body='{"id":"evt_1"}',
            webhook_secret=wh_secret,
        )
        assert wh["verified"] is True
        assert CAPTURED[-1]["headers"]["x-webhook-secret"] == wh_secret
        assert wh_secret not in CAPTURED[-1]["raw"]

        # 5. Attacker-path negative tests (must fail closed without hitting network)
        before_neg = len(CAPTURED)
        for bad_prov in ["../admin", "github%2f..", "https://evil.com", "BAD/SLASH", ""]:
            for fn in (
                lambda p=bad_prov: unified.describe_connector(p),
                lambda p=bad_prov: unified.execute_connector(p, "repos.list"),
            ):
                try:
                    fn()
                    raise AssertionError(f"Expected ValueError for bad provider {bad_prov!r}")
                except ValueError:
                    pass

        try:
            unified.execute_connector("github", "repos.list", params={"nested": {"api_key": "smuggled"}})
            raise AssertionError("Expected embedded api_key rejection")
        except ValueError:
            pass

        try:
            unified.verify_connector_webhook(
                "stripe",
                headers={"stripe-signature": "v1=x"},
                payload={"now_sec": 1700000000},
                webhook_secret=wh_secret,
            )
            raise AssertionError("Expected now_sec rejection")
        except ValueError:
            pass

        try:
            unified.verify_connector_webhook(
                "stripe",
                headers={"stripe-signature": "v1=x"},
                raw_body="{}",
            )
            raise AssertionError("Expected missing webhook_secret rejection")
        except ValueError:
            pass

        assert len(CAPTURED) == before_neg, "Rejected attacker-path inputs must never hit network"

        # 6. Error redaction (X-Connector-Credentials, X-Webhook-Secret, API key never leaked)
        cred_obj = {"token": "super_secret_py_tok_999"}
        expected_b64 = base64.urlsafe_b64encode(
            json.dumps(cred_obj, separators=(",", ":")).encode("utf-8")
        ).decode("ascii").rstrip("=")
        try:
            unified.execute_connector("github", "trigger_error_leak", connector_credentials=cred_obj)
            raise AssertionError("Expected DexmondAPIError")
        except DexmondAPIError as exc:
            assert expected_b64 not in str(exc), "Connector credentials leaked in error message"
            assert dex_key not in str(exc), "API key leaked in error message"
            assert expected_b64 not in json.dumps(exc.payload), "Connector credentials leaked in payload"

        try:
            unified.verify_connector_webhook(
                "stripe",
                headers={"stripe-signature": "bad"},
                raw_body="trigger_secret_echo",
                webhook_secret=wh_secret,
            )
            raise AssertionError("Expected DexmondAPIError")
        except DexmondAPIError as exc:
            assert wh_secret not in str(exc), "Webhook secret leaked in error message"
            assert wh_secret not in json.dumps(exc.payload), "Webhook secret leaked in payload"

        print(
            "CLOUDCUT NAMESPACE + I-10 / I-31 / I-32 PYTHON SDK PASS: cloudcut.*, "
            "estimate_orbital_lifetime (I-10), connectors.* (I-31/I-32), attacker-path guards & secret redaction verified"
        )
    finally:
        srv.shutdown()


if __name__ == "__main__":
    main()
