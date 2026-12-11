#!/usr/bin/env python3
import http.server
import json
import sys
import threading
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "packages" / "python-sdk"))

from dexmond.unified import DexmondUnifiedClient  # noqa: E402

received = []


class Handler(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(length).decode("utf-8") or "{}")
        has_upstream = bool(self.headers.get("X-Upstream-Api-Key"))
        received.append({"path": self.path, "body": body, "has_upstream": has_upstream})
        out = json.dumps({
            "ok": True,
            "provider": body.get("provider"),
            "model": body.get("model"),
            "dry_run": body.get("dry_run"),
            "received_upstream_header": has_upstream,
        }).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)

    def log_message(self, format, *args):
        return


srv = http.server.HTTPServer(("127.0.0.1", 0), Handler)
port = srv.server_address[1]
t = threading.Thread(target=srv.serve_forever, daemon=True)
t.start()

try:
    client = DexmondUnifiedClient(api_key="dxk_test_py_proxy_unit", base_url=f"http://127.0.0.1:{port}")
    synthetic_key = "unit_" + "py_byok_01"

    prev = client.preview_pii_redaction(messages=[{"role": "user", "content": "IBAN DE89370400440532013000"}])
    assert prev["dry_run"] is True
    assert prev["received_upstream_header"] is False
    assert received[-1]["body"]["block_secrets"] is True

    r_open = client.proxy_openai(messages=[{"role": "user", "content": "hi"}], upstream_api_key=synthetic_key)
    assert r_open["provider"] == "openai" and r_open["model"] == "gpt-4o-mini" and r_open["received_upstream_header"] is True

    r_anth = client.proxy_anthropic(messages=[{"role": "user", "content": "hi"}], upstream_api_key=synthetic_key)
    assert r_anth["provider"] == "anthropic" and r_anth["model"] == "claude-3-5-sonnet-latest"

    r_gem = client.proxy_gemini(messages=[{"role": "user", "content": "hi"}], upstream_api_key=synthetic_key)
    assert r_gem["provider"] == "gemini" and r_gem["model"] == "gemini-2.5-flash"

    before = len(received)
    for bad_call in (
        lambda: client.proxy_chat_completions(provider="evil", model="m", messages=[{"role": "user", "content": "x"}]),
        lambda: client.proxy_openai(model="gpt-4o\r\nX-Bad: 1", messages=[{"role": "user", "content": "x"}], upstream_api_key=synthetic_key),
        lambda: client.proxy_openai(messages=[{"role": "user", "content": "x"}], upstream_api_key="bad\r\nkey"),
        lambda: client.proxy_openai(messages=[], upstream_api_key=synthetic_key),
    ):
        try:
            bad_call()
            raise AssertionError("Expected ValueError for invalid EU PII proxy input")
        except ValueError:
            pass

    assert len(received) == before, "Rejected proxy requests must never hit the network"
    print("PYTHON UNIFIED EU PII PROXY HELPERS PASS: preview_pii_redaction + OpenAI/Anthropic/Gemini + CRLF/provider validation verified")
finally:
    srv.shutdown()
    srv.server_close()
