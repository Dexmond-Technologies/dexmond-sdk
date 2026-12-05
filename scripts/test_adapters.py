#!/usr/bin/env python3
"""Live discovery + Claude, Gemini & OpenAI tool-calling adapter tests for dexmond-sdk==3.4.0."""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "packages" / "python-sdk"))

from dexmond import (
    DexmondClient,
    handle_anthropic_tool_use,
    handle_gemini_function_call,
    handle_openai_tool_call,
    to_anthropic_tools,
    to_gemini_tools,
    to_openai_tools,
)

# 1. Live /api/v1/modules.php discovery
live_client = DexmondClient(api_key="")
reg = live_client.list_modules()
assert reg["ok"] is True and reg["model_agnostic"] is True
assert reg["module_count"] >= 10
assert live_client.get_module("sentinel")["module_id"] == "sentinel"

# 2. Schema translation for Claude, Gemini, OpenAI
claude = to_anthropic_tools(reg)
gemini = to_gemini_tools(reg)
openai = to_openai_tools(reg)
assert any(t["name"] == "dexmond__sentinel__policy_compile" for t in claude)
assert any(t["name"] == "dexmond__prolab__apk_inspect" for t in gemini[0]["functionDeclarations"])
assert any(t["function"]["name"] == "dexmond__shield__prompt_guard" for t in openai)

ro = to_anthropic_tools(reg, read_only_only=True)
assert not any(t["name"] == "dexmond__r3d__authorized_assessment" for t in ro)

# 3. Dispatchers + confirmation gate
class MockClient:
    def call(self, service, operation, payload):
        return {"ok": True, "service": service, "operation": operation, "echo": payload}

mc = MockClient()
c_res = handle_anthropic_tool_use(mc, {"id": "tu_1", "name": "dexmond__sentinel__policy_compile", "input": {"rules": []}})
assert c_res["type"] == "tool_result" and json.loads(c_res["content"])["service"] == "sentinel"

g_res = handle_gemini_function_call(mc, {"name": "dexmond__prolab__apk_inspect", "args": {"apk_base64": "UEs="}})
assert g_res["functionResponse"]["response"]["service"] == "prolab"

o_res = handle_openai_tool_call(mc, {"id": "c_1", "function": {"name": "dexmond__shield__prompt_guard", "arguments": '{"text":"hi"}'}})
assert o_res["role"] == "tool" and json.loads(o_res["content"])["service"] == "shield"

try:
    handle_anthropic_tool_use(mc, {"id": "tu_2", "name": "dexmond__r3d__authorized_assessment", "input": {"domain": "example.com"}})
    raise AssertionError("Expected PermissionError without confirm_action")
except PermissionError:
    pass

c_ok = handle_anthropic_tool_use(mc, {"id": "tu_3", "name": "dexmond__r3d__authorized_assessment", "input": {"domain": "example.com"}}, confirm_action=True)
assert json.loads(c_ok["content"])["echo"]["confirm_action"] is True

print(f"PYTHON LLM ADAPTERS PASS: live /api/v1/modules.php ({reg['module_count']} modules) -> Claude/Gemini/OpenAI + confirmation guard verified")
