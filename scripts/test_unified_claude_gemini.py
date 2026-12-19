#!/usr/bin/env python3
import http.server
import json
import sys
import threading
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "packages" / "python-sdk"))

import dexmond  # noqa: E402
from dexmond.errors import DexmondAPIError  # noqa: E402
from dexmond.unified import DexmondUnifiedClient  # noqa: E402

received = []


class Handler(http.server.BaseHTTPRequestHandler):
    def _handle(self, method: str) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        raw_body = self.rfile.read(length).decode("utf-8") if length > 0 else ""
        try:
            body = json.loads(raw_body) if raw_body else None
        except Exception:
            body = raw_body
        headers_lc = {k.lower(): v for k, v in self.headers.items()}
        received.append(
            {
                "method": method,
                "path": self.path,
                "headers": headers_lc,
                "raw_body": raw_body,
                "body": body,
            }
        )

        if isinstance(body, dict) and body.get("force_401") is True:
            payload = json.dumps({"error": "MISSING_PROVIDER_KEY", "message": "Missing required BYOK header"}).encode("utf-8")
            self.send_response(401)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            return

        if self.path == "/v1/anthropic/messages" and isinstance(body, dict) and body.get("stream") is True:
            if body.get("force_error") is True:
                payload = json.dumps({"error": "QUOTA_EXCEEDED", "message": "No credits left"}).encode("utf-8")
                self.send_response(402)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
                return
            sse = (
                ": keepalive\n"
                "event: content_block_delta\n"
                'data: {"type":"content_block_delta","delta":{"type":"text_delta","text":"Bonjour "}}\n\n'
                "event: content_block_delta\n"
                'data: {"type":"content_block_delta","delta":{"type":"text_delta","text":"Claude"}}\n\n'
                "event: message_stop\n"
                'data: {"type":"message_stop"}\n\n'
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Content-Length", str(len(sse)))
            self.end_headers()
            self.wfile.write(sse)
            return

        if self.path == "/v1/gemini/generate" and isinstance(body, dict) and body.get("stream") is True:
            if body.get("force_error") is True:
                payload = json.dumps(
                    {"error": "TRANSFER_CONSENT_REQUIRED", "message": 'Provide transfer_consent: ["gemini"]'}
                ).encode("utf-8")
                self.send_response(400)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
                return
            sse = (
                ": keepalive\n"
                'data: {"candidates":[{"content":{"parts":[{"text":"Hello "}]}}]}\n\n'
                'data: {"candidates":[{"content":{"parts":[{"text":"Gemini"}]}}]}\n\n'
                "data: [DONE]\n\n"
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Content-Length", str(len(sse)))
            self.end_headers()
            self.wfile.write(sse)
            return

        if self.path == "/v1/mcp" and method == "POST":
            payload = json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": body.get("id", "1") if isinstance(body, dict) else "1",
                    "result": {
                        "protocolVersion": body.get("params", {}).get("protocolVersion"),
                        "echoClientInfo": body.get("params", {}).get("clientInfo"),
                    },
                }
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            return

        out = json.dumps(
            {
                "ok": True,
                "method": method,
                "url": self.path,
                "body": body,
            }
        ).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)

    def do_GET(self) -> None:
        self._handle("GET")

    def do_POST(self) -> None:
        self._handle("POST")

    def log_message(self, format, *args) -> None:
        return


def assert_no_secret_in_body_or_url(entry: dict, secret: str) -> None:
    assert secret not in entry["path"], f"Secret leaked into URL: {entry['path']}"
    assert secret not in entry["raw_body"], f"Secret leaked into body: {entry['raw_body']}"


srv = http.server.HTTPServer(("127.0.0.1", 0), Handler)
port = srv.server_address[1]
t = threading.Thread(target=srv.serve_forever, daemon=True)
t.start()

SYNTHETIC_ANTHROPIC_KEY = "unit_" + "py_anthropic_byok_001"
SYNTHETIC_GEMINI_KEY = "unit_" + "py_gemini_byok_001"

try:
    assert dexmond.__version__ == "3.11.0"

    base_url = f"http://127.0.0.1:{port}"
    pub_client = DexmondUnifiedClient(base_url=base_url)
    client = DexmondUnifiedClient(api_key="dxk_test_py_claude_gemini_v39", base_url=base_url, max_retries=0)

    # 1. Version bump check on mcp_initialize & User-Agent
    init_res = pub_client.mcp_initialize()
    assert init_res["echoClientInfo"]["version"] == "3.11.0"
    assert received[-1]["headers"]["user-agent"] == "dexmond-sdk-python/3.11.0"

    # 2. Public Anthropic discovery & health endpoints
    a_caps = pub_client.anthropic_capabilities()
    assert a_caps["method"] == "GET" and a_caps["url"] == "/v1/anthropic/capabilities"

    a_models = pub_client.anthropic_models()
    assert a_models["method"] == "GET" and a_models["url"] == "/v1/anthropic/models"

    a_health = pub_client.anthropic_health()
    assert a_health["method"] == "GET" and a_health["url"] == "/v1/anthropic/health"

    # 3. Anthropic Messages (sync, BYOK header, sign_receipt, confirm_action, idempotency_key)
    msg_res = client.anthropic_messages(
        {
            "model": "claude-sonnet-4-6",
            "max_tokens": 256,
            "messages": [{"role": "user", "content": "Hello Claude"}],
            "transfer_consent": ["anthropic"],
        },
        anthropic_key=SYNTHETIC_ANTHROPIC_KEY,
        sign_receipt=True,
        confirm_action=True,
        idempotency_key="idem-py-claude-1",
        extra_headers={"X-Trace-Tag": "py-claude"},
    )
    assert msg_res["method"] == "POST" and msg_res["url"] == "/v1/anthropic/messages"
    assert msg_res["body"]["sign_receipt"] is True
    last = received[-1]
    assert last["headers"]["x-anthropic-key"] == SYNTHETIC_ANTHROPIC_KEY
    assert last["headers"]["x-dexmond-confirm-action"] == "true"
    assert last["headers"]["idempotency-key"] == "idem-py-claude-1"
    assert last["headers"]["x-trace-tag"] == "py-claude"
    assert_no_secret_in_body_or_url(last, SYNTHETIC_ANTHROPIC_KEY)

    # dry_run omits X-Anthropic-Key
    client.anthropic_messages(
        {"model": "claude-sonnet-4-6", "prompt": "dry", "transfer_consent": ["anthropic"]},
        anthropic_key=SYNTHETIC_ANTHROPIC_KEY,
        dry_run=True,
    )
    assert "x-anthropic-key" not in received[-1]["headers"]
    assert received[-1]["body"]["dry_run"] is True
    assert_no_secret_in_body_or_url(received[-1], SYNTHETIC_ANTHROPIC_KEY)

    # 4. Anthropic SSE streaming
    a_events = list(
        client.anthropic_messages_stream(
            {"model": "claude-sonnet-4-6", "max_tokens": 128, "prompt": "stream", "transfer_consent": ["anthropic"]},
            anthropic_key=SYNTHETIC_ANTHROPIC_KEY,
            sign_receipt=True,
        )
    )
    assert len(a_events) == 3
    assert "".join(e["delta"]["text"] for e in a_events if e["type"] == "content_block_delta") == "Bonjour Claude"
    assert a_events[-1]["type"] == "message_stop"
    assert received[-1]["path"] == "/v1/anthropic/messages"
    assert received[-1]["body"]["stream"] is True
    assert received[-1]["headers"]["x-anthropic-key"] == SYNTHETIC_ANTHROPIC_KEY
    assert_no_secret_in_body_or_url(received[-1], SYNTHETIC_ANTHROPIC_KEY)

    # Stream error handling
    try:
        list(client.anthropic_messages_stream({"force_error": True}, anthropic_key=SYNTHETIC_ANTHROPIC_KEY))
        raise AssertionError("Expected DexmondAPIError 402 from Anthropic stream")
    except DexmondAPIError as exc:
        assert exc.status == 402

    # 5. Anthropic Count Tokens (I-28)
    tok_res = client.anthropic_count_tokens(
        {"model": "claude-sonnet-4-6", "prompt": "count me", "transfer_consent": ["anthropic"]},
        anthropic_key=SYNTHETIC_ANTHROPIC_KEY,
        sign_receipt=True,
        idempotency_key="idem-py-claude-tok",
    )
    assert tok_res["method"] == "POST" and tok_res["url"] == "/v1/anthropic/messages/count_tokens"
    assert received[-1]["headers"]["x-anthropic-key"] == SYNTHETIC_ANTHROPIC_KEY
    assert received[-1]["headers"]["idempotency-key"] == "idem-py-claude-tok"
    assert_no_secret_in_body_or_url(received[-1], SYNTHETIC_ANTHROPIC_KEY)

    client.anthropic_count_tokens(
        {"model": "claude-sonnet-4-6", "prompt": "dry count", "transfer_consent": ["anthropic"]},
        anthropic_key=SYNTHETIC_ANTHROPIC_KEY,
        dry_run=True,
    )
    assert "x-anthropic-key" not in received[-1]["headers"]
    assert received[-1]["body"]["dry_run"] is True
    assert_no_secret_in_body_or_url(received[-1], SYNTHETIC_ANTHROPIC_KEY)

    # 6. Public Google Gemini discovery & health endpoints
    g_caps = pub_client.gemini_capabilities()
    assert g_caps["method"] == "GET" and g_caps["url"] == "/v1/gemini/capabilities"

    g_models = pub_client.gemini_models()
    assert g_models["method"] == "GET" and g_models["url"] == "/v1/gemini/models"

    g_health = pub_client.gemini_health()
    assert g_health["method"] == "GET" and g_health["url"] == "/v1/gemini/health"

    # 7. Gemini GenerateContent (sync, BYOK header, sign_receipt, confirm_action, idempotency_key)
    gen_res = client.gemini_generate(
        {"model": "gemini-2.5-flash", "prompt": "Hello Gemini", "transfer_consent": ["gemini"]},
        gemini_key=SYNTHETIC_GEMINI_KEY,
        sign_receipt=True,
        confirm_action=True,
        idempotency_key="idem-py-gemini-1",
        extra_headers={"X-Trace-Tag": "py-gemini"},
    )
    assert gen_res["method"] == "POST" and gen_res["url"] == "/v1/gemini/generate"
    assert gen_res["body"]["sign_receipt"] is True
    last = received[-1]
    assert last["headers"]["x-gemini-key"] == SYNTHETIC_GEMINI_KEY
    assert last["headers"]["x-dexmond-confirm-action"] == "true"
    assert last["headers"]["idempotency-key"] == "idem-py-gemini-1"
    assert last["headers"]["x-trace-tag"] == "py-gemini"
    assert_no_secret_in_body_or_url(last, SYNTHETIC_GEMINI_KEY)

    # dry_run omits X-Gemini-Key
    client.gemini_generate(
        {"model": "gemini-2.5-flash", "prompt": "dry", "transfer_consent": ["gemini"]},
        gemini_key=SYNTHETIC_GEMINI_KEY,
        dry_run=True,
    )
    assert "x-gemini-key" not in received[-1]["headers"]
    assert received[-1]["body"]["dry_run"] is True
    assert_no_secret_in_body_or_url(received[-1], SYNTHETIC_GEMINI_KEY)

    # 8. Gemini SSE streaming
    g_events = list(
        client.gemini_generate_stream(
            {"model": "gemini-2.5-flash", "prompt": "stream gemini", "transfer_consent": ["gemini"]},
            gemini_key=SYNTHETIC_GEMINI_KEY,
            sign_receipt=True,
        )
    )
    assert len(g_events) == 2
    assert "".join(e["candidates"][0]["content"]["parts"][0]["text"] for e in g_events) == "Hello Gemini"
    assert received[-1]["path"] == "/v1/gemini/generate"
    assert received[-1]["body"]["stream"] is True
    assert received[-1]["headers"]["x-gemini-key"] == SYNTHETIC_GEMINI_KEY
    assert_no_secret_in_body_or_url(received[-1], SYNTHETIC_GEMINI_KEY)

    try:
        list(client.gemini_generate_stream({"force_error": True}, gemini_key=SYNTHETIC_GEMINI_KEY))
        raise AssertionError("Expected DexmondAPIError 400 from Gemini stream")
    except DexmondAPIError as exc:
        assert exc.status == 400

    # 9. Gemini Embeddings (I-30)
    emb_res = client.gemini_embeddings(
        {"model": "gemini-embedding-001", "texts": ["a", "b"], "transfer_consent": ["gemini"]},
        gemini_key=SYNTHETIC_GEMINI_KEY,
        sign_receipt=True,
        idempotency_key="idem-py-gemini-emb",
    )
    assert emb_res["method"] == "POST" and emb_res["url"] == "/v1/gemini/embeddings"
    assert received[-1]["headers"]["x-gemini-key"] == SYNTHETIC_GEMINI_KEY
    assert received[-1]["headers"]["idempotency-key"] == "idem-py-gemini-emb"
    assert_no_secret_in_body_or_url(received[-1], SYNTHETIC_GEMINI_KEY)

    client.gemini_embeddings(
        {"model": "gemini-embedding-001", "text": "dry", "transfer_consent": ["gemini"]},
        gemini_key=SYNTHETIC_GEMINI_KEY,
        dry_run=True,
    )
    assert "x-gemini-key" not in received[-1]["headers"]
    assert received[-1]["body"]["dry_run"] is True
    assert_no_secret_in_body_or_url(received[-1], SYNTHETIC_GEMINI_KEY)

    # 10. Sync HTTP 401 error propagation
    for call in (
        lambda: client.anthropic_messages({"force_401": True}),
        lambda: client.gemini_generate({"force_401": True}),
    ):
        try:
            call()
            raise AssertionError("Expected DexmondAPIError 401")
        except DexmondAPIError as exc:
            assert exc.status == 401

    # 11. Adversarial CRLF / control-char header injection MUST fail BEFORE hitting network
    count_before = len(received)
    for bad_call in (
        lambda: client.anthropic_messages({"prompt": "hi"}, anthropic_key="bad\r\nX-Injected: 1"),
        lambda: client.anthropic_count_tokens({"prompt": "hi"}, anthropic_key="bad\nkey"),
        lambda: list(client.anthropic_messages_stream({"prompt": "hi"}, anthropic_key="bad\rkey")),
        lambda: client.gemini_generate({"prompt": "hi"}, gemini_key="bad\r\nX-Injected: 1"),
        lambda: client.gemini_embeddings({"text": "hi"}, gemini_key="bad\x00key"),
        lambda: list(client.gemini_generate_stream({"prompt": "hi"}, gemini_key="bad\nkey")),
    ):
        try:
            bad_call()
            raise AssertionError("Expected ValueError for CRLF header injection")
        except ValueError:
            pass
    assert len(received) == count_before, "CRLF-rejected requests must never hit the network"

    print("PYTHON UNIFIED CLAUDE & GEMINI v3.9.0 TESTS PASS: 12 Anthropic Claude + Google Gemini methods, BYOK header isolation, SSE streaming & CRLF guards verified")
finally:
    srv.shutdown()
    srv.server_close()
