#!/usr/bin/env python3
"""Loopback integration & adversarial security tests for DNSSEC Guardian in Python SDK."""

from __future__ import annotations

import json
import os
import sys
import threading
import unittest
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List, Optional

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "packages" / "python-sdk"))

from dexmond import DexmondAPIError, DexmondClient, DexmondUnifiedClient  # noqa: E402
from dexmond._url import _validate_dnssec_cohort, _validate_dnssec_domain  # noqa: E402

SYNTH_KEY = "dx_test_dnssec_py_synthetic_key_8a7b6c5d"
SYNTH_WHSEC = "whsec_" + "abcdef123456"
SYNTH_SK_LIVE = "sk_live_" + "abcdef123456"
SYNTH_GHP = "ghp_" + "abcdef123456789012"
SYNTH_AKIA = "AKIA" + "IOSFODNN7EXAMPLE"
SYNTH_ASIA = "ASIA" + "IOSFODNN7EXAMPLE"


class _State:
    def __init__(self) -> None:
        self.recorded: List[Dict[str, Any]] = []
        self.force_status: Optional[int] = None
        self.echo_key_error = False
        self.redirect_mode = False
        self.oversized_svg = False
        self.oversized_json = False


def _make_handler(state: _State):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _handle(self) -> None:
            length = int(self.headers.get("Content-Length") or "0")
            raw_body = self.rfile.read(length).decode("utf-8") if length > 0 else ""
            parsed_url = urllib.parse.urlparse(self.path)
            qs = urllib.parse.parse_qs(parsed_url.query)
            state.recorded.append(
                {
                    "method": self.command,
                    "path": parsed_url.path,
                    "query": qs,
                    "headers": {k.lower(): v for k, v in self.headers.items()},
                    "raw_body": raw_body,
                }
            )
            if state.redirect_mode:
                self.send_response(302)
                self.send_header("Location", "https://example.invalid/steal")
                self.end_headers()
                return
            if state.echo_key_error:
                self._send_json(
                    401,
                    {
                        "ok": False,
                        "error": "UNAUTHORIZED",
                        "message": f"Bad key {SYNTH_KEY} {SYNTH_WHSEC} {SYNTH_SK_LIVE} {SYNTH_GHP} {SYNTH_AKIA} {SYNTH_ASIA}",
                    },
                )
                return
            if state.force_status is not None:
                self._send_json(
                    state.force_status,
                    {"ok": False, "error": f"HTTP_{state.force_status}", "message": f"Forced {state.force_status}"},
                )
                return

            has_auth = bool(self.headers.get("X-Dexmond-Key") or self.headers.get("X-API-Key"))
            if parsed_url.path == "/v1/dnssec/check":
                if self.command == "POST":
                    body = json.loads(raw_body or "{}")
                    self._send_json(
                        200,
                        {"ok": True, "domain": body.get("domain"), "rrtype": body.get("rrtype"), "authenticated": has_auth},
                    )
                else:
                    self._send_json(
                        200,
                        {"ok": True, "domain": (qs.get("domain") or [""])[0], "authenticated": has_auth},
                    )
                return
            if parsed_url.path == "/v1/dnssec/portfolio" and self.command == "POST":
                body = json.loads(raw_body or "{}")
                self._send_json(
                    200,
                    {
                        "ok": True,
                        "count": len(body.get("domains") or []),
                        "domains": body.get("domains") or [],
                        "idempotency_key": self.headers.get("Idempotency-Key"),
                    },
                )
                return
            if parsed_url.path == "/v1/dnssec/benchmark" and self.command == "GET":
                if state.oversized_json:
                    self._send_json(200, {"ok": True, "pad": "J" * (4 * 1024 * 1024 + 1024)})
                    return
                self._send_json(200, {"ok": True, "cohort": (qs.get("cohort") or ["global"])[0]})
                return
            if parsed_url.path == "/v1/dnssec/badge" and self.command == "GET":
                fmt = (qs.get("format") or ["json"])[0]
                dom = (qs.get("domain") or [""])[0]
                sd = (qs.get("show_domain") or [None])[0]
                if fmt == "svg":
                    payload = ("<svg>" + ("A" * (130 * 1024)) + "</svg>") if state.oversized_svg else f'<svg><text>{dom}:{sd or ""}</text></svg>'
                    data = payload.encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "image/svg+xml")
                    self.send_header("Content-Length", str(len(data)))
                    self.end_headers()
                    self.wfile.write(data)
                    return
                if fmt == "shields":
                    self._send_json(200, {"schemaVersion": 1, "label": "DNSSEC", "message": "secure", "show_domain": sd})
                    return
                self._send_json(200, {"ok": True, "domain": dom, "format": "json", "show_domain": sd})
                return
            if parsed_url.path == "/v1/dnssec/monitors":
                if not has_auth:
                    self._send_json(401, {"ok": False, "error": "UNAUTHORIZED"})
                    return
                if self.command == "GET":
                    self._send_json(200, {"ok": True, "monitors": [{"domain": "example.com"}]})
                    return
                if self.command == "POST":
                    self._send_json(201, {"ok": True, "added": json.loads(raw_body or "{}")})
                    return
                if self.command == "DELETE":
                    self._send_json(
                        200,
                        {
                            "ok": True,
                            "removed": (qs.get("domain") or [""])[0],
                            "body_len": len(raw_body),
                            "has_content_type": bool(self.headers.get("Content-Type")),
                        },
                    )
                    return
            if parsed_url.path == "/v1/dnssec/dispute" and self.command == "POST":
                self._send_json(201, {"ok": True, "dispute": json.loads(raw_body or "{}"), "authenticated": has_auth})
                return
            self._send_json(404, {"ok": False, "error": "NOT_FOUND"})

        def _send_json(self, code: int, obj: Dict[str, Any]) -> None:
            data = json.dumps(obj).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        do_GET = _handle
        do_POST = _handle
        do_DELETE = _handle

    return Handler


class DnssecSdkTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.state = _State()
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), _make_handler(cls.state))
        cls.base_url = f"http://127.0.0.1:{cls.server.server_address[1]}"
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self) -> None:
        self.state.recorded.clear()
        self.state.force_status = None
        self.state.echo_key_error = False
        self.state.redirect_mode = False
        self.state.oversized_svg = False
        self.state.oversized_json = False

    def test_domain_and_cohort_validation(self) -> None:
        self.assertEqual(_validate_dnssec_domain("Example.COM."), "example.com")
        self.assertEqual(_validate_dnssec_domain("xn--bcher-kva.de"), "xn--bcher-kva.de")
        self.assertEqual(_validate_dnssec_cohort("EU-Banks_v1.2"), "eu-banks_v1.2")
        for bad in (
            "",
            "https://example.com",
            "example.com/path",
            "../evil.com",
            "a..b.com",
            ".example.com",
            "example.com%2f",
            "example.com%2e%2e",
            "foo bar.com",
            "example.com\r\nX-Test: 1",
            "127.0.0.1",
            "169.254.169.254",
            "1.2.3.4",
            "::1",
            "[::1]",
            "localhost",
            "metadata.google.internal",
            "-bad.com",
            "bad-.com",
            "example.com:443",
            "user@example.com",
            # M-1 reserved/internal TLDs & trailing-dot variants
            "foo.internal",
            "foo.internal.",
            "foo.local",
            "foo.localdomain",
            "foo.lan",
            "foo.arpa",
            "foo.home",
            "foo.corp",
            "foo.intranet",
            "foo.consul",
            "foo.svc",
            "foo.private",
            "foo.onion",
            "foo.test",
            "foo.example",
            "foo.example.",
            "foo.invalid",
        ):
            with self.assertRaises(ValueError, msg=f"Should reject {bad!r}"):
                _validate_dnssec_domain(bad)
        for bad_c in ("", "../etc", "a..b", "bad cohort", "eu\n1", "bad!"):
            with self.assertRaises(ValueError, msg=f"Should reject cohort {bad_c!r}"):
                _validate_dnssec_cohort(bad_c)

    def test_env_url_fallback(self) -> None:
        old_base = os.environ.pop("DEXMOND_UNIFIED_API_BASE", None)
        old_url = os.environ.get("DEXMOND_UNIFIED_API_URL")
        os.environ["DEXMOND_UNIFIED_API_URL"] = self.base_url
        try:
            u = DexmondUnifiedClient(api_key="")
            c = DexmondClient(api_key="")
            self.assertEqual(u.base_url, self.base_url)
            self.assertEqual(c.unified_base_url, self.base_url)
        finally:
            if old_base is not None:
                os.environ["DEXMOND_UNIFIED_API_BASE"] = old_base
            if old_url is None:
                os.environ.pop("DEXMOND_UNIFIED_API_URL", None)
            else:
                os.environ["DEXMOND_UNIFIED_API_URL"] = old_url

    def test_all_8_methods_and_security_invariants(self) -> None:
        anon = DexmondUnifiedClient(api_key="", base_url=self.base_url, max_retries=0)
        self.assertFalse(anon.dnssec.check("EXAMPLE.COM")["authenticated"])
        self.assertEqual(anon.dnssec.check("example.com", rrtype="ds")["rrtype"], "DS")
        self.assertEqual(self.state.recorded[-1]["method"], "POST")
        self.assertEqual(anon.dnssec.benchmark()["cohort"], "global")
        self.assertEqual(anon.dnssec.benchmark("eu-banks")["cohort"], "eu-banks")
        self.assertEqual(anon.dnssec.badge("example.com", format="json", show_domain=False)["show_domain"], "0")
        self.assertEqual(anon.dnssec.badge("example.com", format="shields", show_domain=1)["schemaVersion"], 1)
        svg = anon.dnssec.badge("example.com", format="svg", show_domain=True)
        self.assertIsInstance(svg, str)
        self.assertTrue(svg.startswith("<svg"))
        self.assertEqual(self.state.recorded[-1]["headers"].get("accept"), "image/svg+xml")
        self.assertFalse(anon.dnssec.submit_dispute({"domain": "Example.ORG", "reason": "stale_ds"})["authenticated"])

        for fn in (
            lambda: anon.dnssec.portfolio(["example.com"]),
            lambda: anon.dnssec.list_monitors(),
            lambda: anon.dnssec.add_monitor("example.com"),
            lambda: anon.dnssec.remove_monitor("example.com"),
        ):
            with self.assertRaises(DexmondAPIError) as ctx:
                fn()
            self.assertEqual(ctx.exception.status, 401)

        auth = DexmondUnifiedClient(api_key=SYNTH_KEY, base_url=self.base_url, max_retries=0)
        self.assertTrue(auth.dnssec.check("example.com")["authenticated"])
        self.assertEqual(self.state.recorded[-1]["headers"].get("x-dexmond-key"), SYNTH_KEY)
        self.assertEqual(self.state.recorded[-1]["headers"].get("x-api-key"), SYNTH_KEY)
        pf = auth.dnssec.portfolio(["A.example.com", "B.example.com."], idempotency_key="py-idem-1")
        self.assertEqual(pf["count"], 2)
        self.assertEqual(pf["domains"], ["a.example.com", "b.example.com"])
        self.assertEqual(pf["idempotency_key"], "py-idem-1")
        self.assertEqual(auth.dnssec.list_monitors()["monitors"][0]["domain"], "example.com")
        added = auth.dnssec.add_monitor("Example.Net", alert_email="ops@example.net", webhook_url="https://hooks.example.net/hook")
        self.assertEqual(added["added"]["domain"], "example.net")
        removed = auth.dnssec.remove_monitor("Example.Net", extra_headers={"Content-Type": "application/json"})
        self.assertEqual(removed["removed"], "example.net")
        self.assertEqual(removed["body_len"], 0)
        self.assertFalse(removed["has_content_type"])
        self.assertTrue(auth.dnssec.submit_dispute({"domain": "example.com"})["authenticated"])

        main = DexmondClient(api_key=SYNTH_KEY, unified_base_url=self.base_url, max_retries=0)
        self.assertEqual(main.dnssec.check("example.com")["domain"], "example.com")
        self.assertEqual(main.dnssec.portfolio(["example.com"])["count"], 1)
        self.assertEqual(main.dnssec.benchmark("eu")["cohort"], "eu")
        self.assertTrue(str(main.dnssec.badge("example.com", format="svg")).startswith("<svg"))
        self.assertTrue(main.dnssec.list_monitors()["ok"])
        self.assertTrue(main.dnssec.add_monitor("example.com")["ok"])
        self.assertEqual(main.dnssec.remove_monitor("example.com")["body_len"], 0)
        self.assertTrue(main.dnssec.submit_dispute({"domain": "example.com"})["authenticated"])

        # Attacker rejections
        with self.assertRaises(ValueError):
            auth.dnssec.portfolio([])
        with self.assertRaises(ValueError):
            auth.dnssec.portfolio([f"d{i}.example.com" for i in range(26)])
        with self.assertRaises(ValueError):
            auth.dnssec.add_monitor("example.com", webhook_url="http://hooks.example.com/a")
        with self.assertRaises(ValueError):
            auth.dnssec.add_monitor("example.com", webhook_url="https://127.0.0.1/a")
        with self.assertRaises(ValueError):
            auth.dnssec.add_monitor("example.com", webhook_url="https://169.254.169.254/latest")
        # B-1 & M-2 SSRF webhook bypass vectors
        for bad_wh in (
            "https://127.0.0.2/hook",
            "https://0177.0.0.2/hook",
            "https://0x7f000002/hook",
            "https://2130706434/hook",
            "https://[::ffff:127.0.0.1]/hook",
            "https://[::ffff:7f00:1]/hook",
            "https://[0:0:0:0:0:0:0:1]/hook",
            "https://[::0001]/hook",
            "https://[64:ff9b::1]/hook",
            "https://[64:ff9b:1::1]/hook",
            "https://[2002:7f00:1::]/hook",
            "https://[2001:0::1]/hook",
            "https://[2001:db8::1]/hook",
            "https://[fc00::1]/hook",
            "https://[fe80::1]/hook",
            "https://[ff02::1]/hook",
            "https://[::]/hook",
            "https://[::1]/hook",
            "https://@hooks.example.com/hook",
            "https://hooks.example.com:8443/hook",
            "https://hook.corp/a",
            "https://hook.onion/a",
            "https://hook.home/a",
            "https://hook.localdomain/a",
            "https://hook.invalid/a",
            "https://hook.internal/a",
        ):
            with self.assertRaises(ValueError, msg=f"Should reject webhook_url {bad_wh!r}"):
                auth.dnssec.add_monitor("example.com", webhook_url=bad_wh)
        self.assertTrue(auth.dnssec.add_monitor("example.com", webhook_url="https://hooks.example.com:443/ok")["ok"])
        # M-4 Authorization header stripped; dispute contact_email & evidence_url validated
        auth.dnssec.list_monitors(extra_headers={"Authorization": "Bearer should-be-stripped"})
        self.assertIsNone(self.state.recorded[-1]["headers"].get("authorization"))
        with self.assertRaises(ValueError):
            auth.dnssec.submit_dispute({"domain": "example.com", "contact_email": "not-an-email"})
        with self.assertRaises(ValueError):
            auth.dnssec.submit_dispute({"domain": "example.com", "evidence_url": "https://127.0.0.2/x"})
        # L-3 non-string format rejected
        with self.assertRaises(ValueError):
            anon.dnssec.badge("example.com", format=["svg"])  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            auth.dnssec.submit_dispute({"domain": "example.com", "api_key": "smuggled"})
        with self.assertRaises(ValueError):
            anon.dnssec.badge("example.com", format="html")

        # Oversized SVG, oversized JSON, redirects, errors & secret redaction
        self.state.oversized_svg = True
        with self.assertRaises(DexmondAPIError) as ctx:
            anon.dnssec.badge("example.com", format="svg")
        self.assertEqual(ctx.exception.status, 502)
        self.state.oversized_svg = False

        self.state.oversized_json = True
        with self.assertRaises(DexmondAPIError) as ctx:
            anon.dnssec.benchmark()
        self.assertEqual(ctx.exception.status, 502)
        self.state.oversized_json = False

        self.state.redirect_mode = True
        with self.assertRaises(DexmondAPIError) as ctx:
            anon.dnssec.check("example.com")
        self.assertEqual(ctx.exception.status, 302)
        self.state.redirect_mode = False

        for code in (401, 403, 501, 503):
            self.state.force_status = code
            with self.assertRaises(DexmondAPIError) as ctx:
                auth.dnssec.list_monitors()
            self.assertEqual(ctx.exception.status, code)
        self.state.force_status = None

        self.state.echo_key_error = True
        with self.assertRaises(DexmondAPIError) as ctx:
            auth.dnssec.list_monitors()
        for leaked in (
            SYNTH_KEY,
            SYNTH_WHSEC,
            SYNTH_SK_LIVE,
            SYNTH_GHP,
            SYNTH_AKIA,
            SYNTH_ASIA,
        ):
            self.assertNotIn(leaked, str(ctx.exception))
            self.assertNotIn(leaked, json.dumps(ctx.exception.payload))


if __name__ == "__main__":
    unittest.main()
