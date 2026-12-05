"""Model-agnostic LLM tool-calling adapters for Anthropic Claude, Google Gemini, and OpenAI."""

from __future__ import annotations

import json
import re
from typing import Any, Dict, Iterable, List, Optional, Tuple

_OPERATION_SCHEMAS: Dict[str, Dict[str, Any]] = {
    "sentinel.policy_compile": {
        "type": "object",
        "required": ["rules"],
        "properties": {
            "default_inbound": {"type": "string", "description": "Default inbound policy: deny or allow"},
            "rules": {"type": "array", "description": "Firewall rule list", "items": {"type": "object"}},
        },
    },
    "prolab.apk_inspect": {
        "type": "object",
        "required": ["apk_base64"],
        "properties": {
            "apk_base64": {"type": "string", "description": "Base64-encoded APK bytes"},
            "filename": {"type": "string", "description": "APK filename"},
        },
    },
    "shield.prompt_guard": {
        "type": "object",
        "required": ["text"],
        "properties": {"text": {"type": "string", "description": "Prompt text to inspect"}},
    },
    "shield.dlp_scan": {
        "type": "object",
        "required": ["text"],
        "properties": {
            "text": {"type": "string", "description": "Text to scan and redact"},
            "include_pii": {"type": "boolean", "description": "Include PII detectors"},
        },
    },
    "sqlalpha.audit": {
        "type": "object",
        "required": ["sql"],
        "properties": {"sql": {"type": "string", "description": "SQL query or schema DDL"}},
    },
    "law.gdpr_screen": {
        "type": "object",
        "required": ["text"],
        "properties": {"text": {"type": "string", "description": "Privacy policy or AI spec"}},
    },
    "ai.security_review": {
        "type": "object",
        "required": ["code"],
        "properties": {
            "code": {"type": "string", "description": "Source code snippet"},
            "language": {"type": "string", "description": "Language hint"},
        },
    },
}

_SENSITIVE_OPS = {"r3d.authorized_assessment", "sandbox.exec", "orchestrator.run_workflow"}


def _flatten_ops(
    modules_or_response: Any,
    *,
    read_only_only: bool = False,
    modules: Optional[Iterable[str]] = None,
) -> List[Dict[str, Any]]:
    raw = (
        modules_or_response
        if isinstance(modules_or_response, list)
        else (modules_or_response.get("modules", []) if isinstance(modules_or_response, dict) else [])
    )
    allowed = set(modules) if modules is not None else None
    out: List[Dict[str, Any]] = []
    for mod in raw:
        if not isinstance(mod, dict):
            continue
        if allowed is not None and mod.get("module_id") not in allowed:
            continue
        for op in mod.get("operations") or []:
            access = str(op.get("access_class") or "read_only")
            if read_only_only and access != "read_only":
                continue
            full = str(op.get("operation") or "")
            if "." in full:
                svc, name = full.split(".", 1)
                schema = _OPERATION_SCHEMAS.get(
                    full,
                    {"type": "object", "properties": {"input": {"type": "object", "description": f"Input for {full}"}}},
                )
                out.append({
                    "tool_name": f"dexmond__{svc}__{name}",
                    "description": f"[{access} | {op.get('credit_cost', '?')} cr] {op.get('summary') or full}",
                    "schema": schema,
                })
            elif op.get("service_id") and op.get("slug"):
                # Unified API v1.4 `/v1/modules` operation entry
                slug = str(op["slug"])
                tool_name = str(op.get("tool_name") or f"dexmond_{slug.replace('-', '_')}")
                aliases = op.get("aliases") if isinstance(op.get("aliases"), list) else []
                alias_match = next((a for a in aliases if a in _OPERATION_SCHEMAS), None)
                schema = _OPERATION_SCHEMAS.get(
                    alias_match or "",
                    {"type": "object", "properties": {}, "additionalProperties": True},
                )
                out.append({
                    "tool_name": tool_name,
                    "description": f"[{op['service_id']} | {access} | {op.get('credits', '?')} cr] {op.get('name') or slug}",
                    "schema": schema,
                })
    return out


def to_anthropic_tools(
    modules_or_response: Any, *, read_only_only: bool = False, modules: Optional[Iterable[str]] = None
) -> List[Dict[str, Any]]:
    return [
        {"name": o["tool_name"], "description": o["description"], "input_schema": o["schema"]}
        for o in _flatten_ops(modules_or_response, read_only_only=read_only_only, modules=modules)
    ]


def to_gemini_tools(
    modules_or_response: Any, *, read_only_only: bool = False, modules: Optional[Iterable[str]] = None
) -> List[Dict[str, Any]]:
    return [
        {
            "functionDeclarations": [
                {"name": o["tool_name"], "description": o["description"], "parameters": o["schema"]}
                for o in _flatten_ops(modules_or_response, read_only_only=read_only_only, modules=modules)
            ]
        }
    ]


def to_openai_tools(
    modules_or_response: Any, *, read_only_only: bool = False, modules: Optional[Iterable[str]] = None
) -> List[Dict[str, Any]]:
    return [
        {
            "type": "function",
            "function": {"name": o["tool_name"], "description": o["description"], "parameters": o["schema"]},
        }
        for o in _flatten_ops(modules_or_response, read_only_only=read_only_only, modules=modules)
    ]


def parse_dexmond_tool_name(tool_name: str) -> Tuple[str, str]:
    m = re.match(r"^dexmond__([a-z0-9_]+)__([a-z0-9_]+)$", str(tool_name or ""), re.I)
    if not m:
        raise ValueError(f"Invalid Dexmond tool name: {tool_name}")
    return m.group(1).lower(), m.group(2).lower()


def execute_llm_tool_call(
    client: Any,
    tool_name: str,
    args: Optional[Dict[str, Any]] = None,
    *,
    confirm_action: bool = False,
    require_confirmation: bool = True,
) -> Dict[str, Any]:
    svc, op = parse_dexmond_tool_name(tool_name)
    full = f"{svc}.{op}"
    if full in _SENSITIVE_OPS and require_confirmation and not confirm_action:
        raise PermissionError(
            f"Operation '{full}' requires explicit customer authorization (pass confirm_action=True)."
        )
    payload = dict(args or {})
    if confirm_action:
        payload["confirm_action"] = True
    if require_confirmation and full in _SENSITIVE_OPS:
        payload["require_confirmation"] = True
    return client.call(svc, op, payload)


def handle_anthropic_tool_use(
    client: Any, tool_use_block: Dict[str, Any], *, confirm_action: bool = False, require_confirmation: bool = True
) -> Dict[str, Any]:
    res = execute_llm_tool_call(
        client,
        tool_use_block["name"],
        tool_use_block.get("input") or {},
        confirm_action=confirm_action,
        require_confirmation=require_confirmation,
    )
    return {"type": "tool_result", "tool_use_id": tool_use_block["id"], "content": json.dumps(res)}


def handle_gemini_function_call(
    client: Any, function_call: Dict[str, Any], *, confirm_action: bool = False, require_confirmation: bool = True
) -> Dict[str, Any]:
    res = execute_llm_tool_call(
        client,
        function_call["name"],
        function_call.get("args") or {},
        confirm_action=confirm_action,
        require_confirmation=require_confirmation,
    )
    return {"functionResponse": {"name": function_call["name"], "response": res}}


def handle_openai_tool_call(
    client: Any, tool_call: Dict[str, Any], *, confirm_action: bool = False, require_confirmation: bool = True
) -> Dict[str, Any]:
    fn = tool_call["function"]
    raw_args = fn.get("arguments")
    parsed = json.loads(raw_args) if isinstance(raw_args, str) else (raw_args or {})
    res = execute_llm_tool_call(
        client,
        fn["name"],
        parsed,
        confirm_action=confirm_action,
        require_confirmation=require_confirmation,
    )
    return {"role": "tool", "tool_call_id": tool_call["id"], "content": json.dumps(res)}
