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

        if (
            self.path == "/v1/openai/responses/resp_err_403"
            and method == "DELETE"
            and headers_lc.get("x-dexmond-confirm-action") != "true"
        ):
            payload = json.dumps(
                {
                    "error": "HUMAN_APPROVAL_REQUIRED",
                    "message": "Supply header X-Dexmond-Confirm-Action: true",
                }
            ).encode("utf-8")
            self.send_response(403)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            return

        if (
            self.path in ("/v1/openai/responses", "/v1/shield/responses")
            and isinstance(body, dict)
            and body.get("stream") is True
        ):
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
                "event: response.output_text.delta\n"
                'data: {"type":"response.output_text.delta","delta":"Hello "}\n\n'
                'data: {"type":"response.output_text.delta","delta":"world"}\n\n'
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
                "service_id": body.get("service_id") if isinstance(body, dict) else None,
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

    def do_DELETE(self) -> None:
        self._handle("DELETE")

    def log_message(self, format, *args) -> None:
        return


def assert_no_secret_in_body_or_url(entry: dict, secret: str) -> None:
    assert secret not in entry["path"], f"Secret leaked into URL: {entry['path']}"
    assert secret not in entry["raw_body"], f"Secret leaked into body: {entry['raw_body']}"


srv = http.server.HTTPServer(("127.0.0.1", 0), Handler)
port = srv.server_address[1]
t = threading.Thread(target=srv.serve_forever, daemon=True)
t.start()

SYNTHETIC_OPENAI_KEY = "unit_" + "py_openai_byok_001"
SYNTHETIC_XAI_KEY = "unit_" + "py_xai_byok_001"

try:
    assert dexmond.__version__ == "3.11.0"

    base_url = f"http://127.0.0.1:{port}"
    pub_client = DexmondUnifiedClient(base_url=base_url)
    client = DexmondUnifiedClient(api_key="dxk_test_py_openai_spacexsi_v38", base_url=base_url, max_retries=0)

    # 1. Version bump check on mcp_initialize & User-Agent
    init_res = pub_client.mcp_initialize()
    assert init_res["echoClientInfo"]["version"] == "3.11.0"
    assert received[-1]["headers"]["user-agent"] == "dexmond-sdk-python/3.11.0"

    # 2. Public OpenAI discovery & health endpoints
    caps = pub_client.openai_capabilities()
    assert caps["method"] == "GET" and caps["url"] == "/v1/openai/capabilities"

    models_pub = pub_client.openai_models(data_region="eu")
    assert models_pub["method"] == "GET" and models_pub["url"] == "/v1/openai/models?data_region=eu"

    health_pub = pub_client.openai_health()
    assert health_pub["method"] == "GET" and health_pub["url"] == "/v1/openai/health"

    # Live probes (authenticated)
    models_live = client.openai_models(live=True, data_region="global", openai_key=SYNTHETIC_OPENAI_KEY)
    assert models_live["url"] == "/v1/openai/models?live=true&data_region=global"
    assert received[-1]["headers"]["x-openai-key"] == SYNTHETIC_OPENAI_KEY
    assert_no_secret_in_body_or_url(received[-1], SYNTHETIC_OPENAI_KEY)

    health_live = client.openai_health(live=True, openai_key=SYNTHETIC_OPENAI_KEY)
    assert health_live["url"] == "/v1/openai/health?live=true"
    assert received[-1]["headers"]["x-openai-key"] == SYNTHETIC_OPENAI_KEY
    assert_no_secret_in_body_or_url(received[-1], SYNTHETIC_OPENAI_KEY)

    # 3. OpenAI Responses (sync, dry_run, get, cancel, delete, shield)
    resp_sync = client.openai_responses(
        {"model": "gpt-5.4-mini", "input": "Hello", "transfer_consent": ["openai"]},
        openai_key=SYNTHETIC_OPENAI_KEY,
        openai_project="proj_eu_1",
        openai_organization="org_eu_1",
        confirm_action=True,
        sign_receipt=True,
        idempotency_key="idem-py-oai-1",
    )
    assert resp_sync["method"] == "POST" and resp_sync["url"] == "/v1/openai/responses"
    assert resp_sync["body"]["sign_receipt"] is True
    last = received[-1]
    assert last["headers"]["x-openai-key"] == SYNTHETIC_OPENAI_KEY
    assert last["headers"]["x-openai-project"] == "proj_eu_1"
    assert last["headers"]["x-openai-organization"] == "org_eu_1"
    assert last["headers"]["x-dexmond-confirm-action"] == "true"
    assert last["headers"]["idempotency-key"] == "idem-py-oai-1"
    assert_no_secret_in_body_or_url(last, SYNTHETIC_OPENAI_KEY)

    # dry_run omits BYOK key header
    client.openai_responses(
        {"model": "gpt-5.4-mini", "input": "dry", "transfer_consent": ["openai"]},
        openai_key=SYNTHETIC_OPENAI_KEY,
        dry_run=True,
    )
    assert "x-openai-key" not in received[-1]["headers"]
    assert received[-1]["body"]["dry_run"] is True
    assert_no_secret_in_body_or_url(received[-1], SYNTHETIC_OPENAI_KEY)

    resp_get = client.openai_get_response("resp_abc_123", openai_key=SYNTHETIC_OPENAI_KEY)
    assert resp_get["method"] == "GET" and resp_get["url"] == "/v1/openai/responses/resp_abc_123"
    assert received[-1]["headers"]["x-openai-key"] == SYNTHETIC_OPENAI_KEY

    resp_cancel = client.openai_cancel_response("resp_abc_123", openai_key=SYNTHETIC_OPENAI_KEY)
    assert resp_cancel["method"] == "POST" and resp_cancel["url"] == "/v1/openai/responses/resp_abc_123/cancel"

    resp_del = client.openai_delete_response("resp_abc_123", openai_key=SYNTHETIC_OPENAI_KEY, confirm_action=True)
    assert resp_del["method"] == "DELETE" and resp_del["url"] == "/v1/openai/responses/resp_abc_123"
    assert received[-1]["headers"]["x-dexmond-confirm-action"] == "true"

    # Error handling: missing confirm_action triggers 403 DexmondAPIError
    try:
        client.openai_delete_response("resp_err_403", openai_key=SYNTHETIC_OPENAI_KEY)
        raise AssertionError("Expected DexmondAPIError 403")
    except DexmondAPIError as exc:
        assert exc.status == 403

    shield_res = client.shield_responses(
        {"model": "gpt-5.4-mini", "input": "IBAN IE29AIBK93115212345678", "transfer_consent": ["openai"]},
        openai_key=SYNTHETIC_OPENAI_KEY,
        sign_receipt=True,
    )
    assert shield_res["method"] == "POST" and shield_res["url"] == "/v1/shield/responses"
    assert received[-1]["headers"]["x-openai-key"] == SYNTHETIC_OPENAI_KEY
    assert_no_secret_in_body_or_url(received[-1], SYNTHETIC_OPENAI_KEY)

    # 4. SSE Streaming: openai_responses_stream & shield_responses_stream
    oai_chunks = list(
        client.openai_responses_stream(
            {"model": "gpt-5.4-mini", "input": "stream", "transfer_consent": ["openai"]},
            openai_key=SYNTHETIC_OPENAI_KEY,
        )
    )
    assert len(oai_chunks) == 2
    assert "".join(c["delta"] for c in oai_chunks) == "Hello world"
    assert received[-1]["path"] == "/v1/openai/responses"
    assert received[-1]["body"]["stream"] is True
    assert received[-1]["headers"]["x-openai-key"] == SYNTHETIC_OPENAI_KEY
    assert_no_secret_in_body_or_url(received[-1], SYNTHETIC_OPENAI_KEY)

    shield_chunks = list(
        client.shield_responses_stream(
            {"model": "gpt-5.4-mini", "input": "shield stream", "transfer_consent": ["openai"]},
            openai_key=SYNTHETIC_OPENAI_KEY,
            confirm_action=True,
        )
    )
    assert len(shield_chunks) == 2
    assert "".join(c["delta"] for c in shield_chunks) == "Hello world"
    assert received[-1]["path"] == "/v1/shield/responses"
    assert received[-1]["headers"]["x-dexmond-confirm-action"] == "true"

    # Stream HTTP error handling
    try:
        list(client.openai_responses_stream({"force_error": True}, openai_key=SYNTHETIC_OPENAI_KEY))
        raise AssertionError("Expected DexmondAPIError 402 from stream")
    except DexmondAPIError as exc:
        assert exc.status == 402

    # 5. Images, Audio, Realtime, Embeddings, Moderations
    openai_endpoints = [
        ("openai_generate_image", "/v1/openai/images/generations", {"prompt": "logo", "transfer_consent": ["openai"]}),
        ("openai_edit_image", "/v1/openai/images/edits", {"prompt": "recolor", "image_b64": "AA==", "transfer_consent": ["openai"]}),
        ("openai_transcribe_audio", "/v1/openai/audio/transcriptions", {"audio_b64": "AA==", "transfer_consent": ["openai"]}),
        ("openai_translate_audio", "/v1/openai/audio/translations", {"audio_b64": "AA==", "transfer_consent": ["openai"]}),
        ("openai_speak_audio", "/v1/openai/audio/speech", {"input": "hello", "voice": "alloy", "transfer_consent": ["openai"]}),
        ("openai_realtime_session", "/v1/openai/realtime/sessions", {"model": "gpt-realtime-2.1", "transfer_consent": ["openai"]}),
        ("openai_embeddings", "/v1/openai/embeddings", {"input": "vectorize me", "transfer_consent": ["openai"]}),
        ("openai_moderations", "/v1/openai/moderations", {"input": "check safety", "transfer_consent": ["openai"]}),
    ]
    for fn_name, expected_path, payload in openai_endpoints:
        out = getattr(client, fn_name)(payload, openai_key=SYNTHETIC_OPENAI_KEY, sign_receipt=True)
        assert out["method"] == "POST", f"{fn_name} method"
        assert out["url"] == expected_path, f"{fn_name} path"
        assert received[-1]["headers"]["x-openai-key"] == SYNTHETIC_OPENAI_KEY
        assert received[-1]["body"]["sign_receipt"] is True
        assert_no_secret_in_body_or_url(received[-1], SYNTHETIC_OPENAI_KEY)

    # 6. openai_data + path traversal & protocol rejection
    files_list = client.openai_data("files", method="GET", query={"purpose": "assistants"}, openai_key=SYNTHETIC_OPENAI_KEY)
    assert files_list["method"] == "GET" and files_list["url"] == "/v1/openai/files?purpose=assistants"
    assert received[-1]["raw_body"] == ""

    vs_search = client.openai_data(
        "/vector-stores/vs_123/search",
        method="POST",
        body={"query": "compliance", "transfer_consent": ["openai"]},
        openai_key=SYNTHETIC_OPENAI_KEY,
        sign_receipt=True,
    )
    assert vs_search["method"] == "POST" and vs_search["url"] == "/v1/openai/vector-stores/vs_123/search"
    assert vs_search["body"]["sign_receipt"] is True
    assert_no_secret_in_body_or_url(received[-1], SYNTHETIC_OPENAI_KEY)

    file_del = client.openai_data("files/file_999", method="DELETE", openai_key=SYNTHETIC_OPENAI_KEY, confirm_action=True)
    assert file_del["method"] == "DELETE" and file_del["url"] == "/v1/openai/files/file_999"
    assert received[-1]["headers"]["x-dexmond-confirm-action"] == "true"

    for data_path in ("batches", "fine-tuning/jobs", "evals", "containers", "conversations"):
        r = client.openai_data(data_path, method="GET", openai_key=SYNTHETIC_OPENAI_KEY)
        assert r["url"] == f"/v1/openai/{data_path}"

    # Adversarial checks (must NEVER hit network)
    count_before = len(received)
    bad_paths = [
        "",
        "../billing/usage",
        "files/../../secret",
        "https://evil.example/files",
        "http://127.0.0.1/files",
        "//evil.example/files",
        "files/%2e%2e/secret",
        "files\\secret",
        "files/a\r\nb",
        "unknown-resource/123",
    ]
    for bad in bad_paths:
        try:
            client.openai_data(bad, openai_key=SYNTHETIC_OPENAI_KEY)
            raise AssertionError(f"Expected ValueError for {bad!r}")
        except ValueError:
            pass

    for bad_call in (
        lambda: client.openai_data("files", method="PUT"),
        lambda: client.openai_get_response("../secret"),
        lambda: client.openai_responses({"input": "hi"}, openai_key="bad\r\nX-Injected: 1"),
        lambda: client.spacexsi_text({"prompt": "hi", "transfer_consent": ["grok"]}, xai_key="bad\nkey"),
    ):
        try:
            bad_call()
            raise AssertionError("Expected ValueError for invalid input")
        except ValueError:
            pass

    assert len(received) == count_before, "Rejected requests must never hit the network"

    # 7. All 10 SpaceXSI BYOK services (I-11..I-20)
    spacexsi_cases = [
        ("spacexsi_text", "I-11", {"prompt": "hello", "transfer_consent": ["grok"]}),
        ("spacexsi_x_search", "I-12", {"prompt": "latest launches", "transfer_consent": ["grok"]}),
        ("spacexsi_image", "I-13", {"operation": "generate", "prompt": "rocket", "transfer_consent": ["grok"]}),
        ("spacexsi_video", "I-14", {"operation": "start", "prompt": "orbit", "transfer_consent": ["grok"]}),
        ("spacexsi_stt", "I-15", {"url": "https://example.com/a.mp3", "transfer_consent": ["grok"]}),
        ("spacexsi_tts", "I-16", {"operation": "speak", "text": "hello", "transfer_consent": ["grok"]}),
        ("spacexsi_realtime", "I-17", {"voice": "eve", "transfer_consent": ["grok"]}),
        ("spacexsi_stt_stream", "I-18", {"encoding": "pcm", "sample_rate": 16000, "transfer_consent": ["grok"]}),
        ("spacexsi_code", "I-19", {"prompt": "compute 2+2", "transfer_consent": ["grok"]}),
        ("spacexsi_collections", "I-20", {"prompt": "find doc", "file_search": {"collection_ids": ["col_1"]}, "transfer_consent": ["grok"]}),
    ]
    for fn_name, expected_id, params in spacexsi_cases:
        out = getattr(client, fn_name)(
            params,
            xai_key=SYNTHETIC_XAI_KEY,
            sign_receipt=True,
            idempotency_key=f"idem-py-{expected_id}",
        )
        assert out["method"] == "POST" and out["url"] == "/v1/execute"
        assert out["service_id"] == expected_id
        assert out["body"]["sign_receipt"] is True
        entry = received[-1]
        assert entry["headers"]["x-xai-key"] == SYNTHETIC_XAI_KEY
        assert entry["headers"]["idempotency-key"] == f"idem-py-{expected_id}"
        assert_no_secret_in_body_or_url(entry, SYNTHETIC_XAI_KEY)

    # SpaceXSI alternative upstream_api_key + confirm_action + dry_run key omission + execute extra_headers
    client.spacexsi_text(
        {"prompt": "alt header", "transfer_consent": ["grok"]},
        upstream_api_key=SYNTHETIC_XAI_KEY,
        confirm_action=True,
    )
    assert received[-1]["headers"]["x-upstream-api-key"] == SYNTHETIC_XAI_KEY
    assert received[-1]["headers"]["x-dexmond-confirm-action"] == "true"
    assert_no_secret_in_body_or_url(received[-1], SYNTHETIC_XAI_KEY)

    client.spacexsi_text(
        {"prompt": "dry run", "transfer_consent": ["grok"]},
        xai_key=SYNTHETIC_XAI_KEY,
        dry_run=True,
    )
    assert "x-xai-key" not in received[-1]["headers"]
    assert received[-1]["body"]["dry_run"] is True
    assert_no_secret_in_body_or_url(received[-1], SYNTHETIC_XAI_KEY)

    client.execute(
        "I-11",
        {"prompt": "raw execute", "transfer_consent": ["grok"]},
        extra_headers={"X-XAI-Key": SYNTHETIC_XAI_KEY},
        confirm_action=True,
        confirm_call="rpc-42:dexmond_openai_data",
    )
    assert received[-1]["headers"]["x-xai-key"] == SYNTHETIC_XAI_KEY
    assert received[-1]["headers"]["x-dexmond-confirm-action"] == "true"
    assert received[-1]["headers"]["x-dexmond-confirm-call"] == "rpc-42:dexmond_openai_data"
    assert_no_secret_in_body_or_url(received[-1], SYNTHETIC_XAI_KEY)

    print("PYTHON UNIFIED OPENAI & SPACEXSI TESTS PASS: OpenAI methods + SpaceXSI BYOK + SSE + r-00 F3 confirm_call verified")
finally:
    srv.shutdown()
    srv.server_close()
