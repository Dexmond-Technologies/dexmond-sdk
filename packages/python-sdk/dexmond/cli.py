"""Zero-dependency Python CLI (`dexmond-py`) for the Dexmond Commercial & Unified API Platform."""
from __future__ import annotations

import argparse
import concurrent.futures
import errno
import json
import os
import platform
import re
import stat
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from . import __version__
from ._url import _validate_http_url, _validate_safe_base_url
from .client import DexmondAPIError, DexmondClient
from .unified import DexmondUnifiedClient

USER_AGENT = f"dexmond-sdk-python/{__version__}"
HOSTED_MCP_URL = "https://api.dexmond.com/mcp"
PINNED_MCP_SERVER_SPEC = "@dexmond/mcp-server@2.9.0"
DEFAULT_UNIFIED_URL = "https://api.dexmond.com"

MCP_CLIENT_TARGETS: Dict[str, Tuple[str, str]] = {
    "cursor": (".cursor/mcp.json", "mcpServers"),
    "claude": (".mcp.json", "mcpServers"),
    "vscode": (".vscode/mcp.json", "servers"),
    "windsurf": (".windsurf/mcp.json", "mcpServers"),
}

VALID_MODEL_PROVIDERS = frozenset({"all", "openai", "anthropic", "gemini", "spacexsi"})
CLOUDCUT_VALID_SEVERITIES = frozenset({"low", "medium", "high", "critical"})
CLOUDCUT_MAX_FILE_BYTES = 256 * 1024
CLOUDCUT_MAX_PROJECT_BYTES = 1024 * 1024
CLOUDCUT_MAX_FILES = 128
CLOUDCUT_MAX_WALK_DEPTH = 32
CLOUDCUT_SKIP_DIRS = frozenset({".git", "node_modules", ".terraform", "vendor", "dist", "build", ".venv", "venv"})
_ANSI_ESCAPE_RE = re.compile(r"(?:\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b\[[0-?]*[ -/]*[@-~]|\x1b[@-Z\\-_])")
_CTRL_TERM_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")


def _sanitize_terminal(value: Any) -> str:
    text = _ANSI_ESCAPE_RE.sub("", str(value if value is not None else ""))
    return _CTRL_TERM_RE.sub(" ", text)


def _is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _format_table(headers: Sequence[str], rows: Sequence[Sequence[Any]]) -> str:
    safe_headers = [_sanitize_terminal(h) for h in headers]
    str_rows = [[_sanitize_terminal(r[idx] if idx < len(r) and r[idx] is not None else "") for idx in range(len(safe_headers))] for r in rows]
    widths = [
        max([len(h)] + [len(r[idx]) for r in str_rows])
        for idx, h in enumerate(safe_headers)
    ]

    def _pad(cols: Sequence[str]) -> str:
        return "  ".join(cols[idx].ljust(widths[idx]) for idx in range(len(safe_headers))).rstrip()

    sep = "  ".join("-" * w for w in widths)
    lines = [_pad(safe_headers), sep, *(_pad(r) for r in str_rows)]
    return "\n".join(lines)


def _build_mcp_server_entry(client: str, mode: str) -> Dict[str, Any]:
    if mode == "hosted":
        base_headers = {"Authorization": "Bearer ${DEXMOND_API_KEY}"}
        if client == "windsurf":
            return {"serverUrl": HOSTED_MCP_URL, "headers": base_headers}
        if client in ("claude", "vscode"):
            return {"type": "http", "url": HOSTED_MCP_URL, "headers": base_headers}
        return {"url": HOSTED_MCP_URL, "headers": base_headers}

    stdio_entry: Dict[str, Any] = {
        "command": "npx",
        "args": ["-y", PINNED_MCP_SERVER_SPEC],
        "env": {
            "DEXMOND_API_KEY": "${DEXMOND_API_KEY}",
        },
    }
    if client == "vscode":
        return {"type": "stdio", **stdio_entry}
    return stdio_entry


def _write_mcp_config_safely(rel_path: str, root_key: str, entry: Dict[str, Any]) -> Dict[str, Any]:
    cwd_real = os.path.realpath(os.getcwd())
    segments = [s for s in rel_path.split("/") if s]
    if not segments or any(s in (".", "..") or "\\" in s or "/" in s for s in segments):
        raise ValueError(f'PATH_TRAVERSAL_BLOCKED: Refusing unsafe MCP config path "{rel_path}".')

    full_path = os.path.abspath(os.path.join(cwd_real, *segments))
    try:
        common = os.path.commonpath([cwd_real, full_path])
    except ValueError as exc:
        raise ValueError(f'PATH_TRAVERSAL_BLOCKED: Target "{rel_path}" escapes current working directory.') from exc
    if common != cwd_real or full_path == cwd_real:
        raise ValueError(f'PATH_TRAVERSAL_BLOCKED: Target "{rel_path}" escapes current working directory.')

    # Inspect every parent directory segment with islink + lstat (catches live AND dangling symlinks)
    walk = cwd_real
    for dir_seg in segments[:-1]:
        walk = os.path.join(walk, dir_seg)
        if os.path.islink(walk):
            raise ValueError(f'SYMLINK_REFUSED: Refusing to traverse symlink directory "{dir_seg}".')
        try:
            st = os.lstat(walk)
        except FileNotFoundError:
            st = None
        if st is not None:
            if stat.S_ISLNK(st.st_mode):
                raise ValueError(f'SYMLINK_REFUSED: Refusing to traverse symlink directory "{dir_seg}".')
            if not stat.S_ISDIR(st.st_mode):
                raise ValueError(f'INVALID_TARGET: Path component "{dir_seg}" exists and is not a directory.')

    # Inspect target file itself with islink + lstat (catches live AND dangling symlinks)
    if os.path.islink(full_path):
        raise ValueError(f'SYMLINK_REFUSED: Refusing to write to symlink "{rel_path}".')
    try:
        target_stat = os.lstat(full_path)
    except FileNotFoundError:
        target_stat = None
    if target_stat is not None:
        if stat.S_ISLNK(target_stat.st_mode):
            raise ValueError(f'SYMLINK_REFUSED: Refusing to write to symlink "{rel_path}".')
        if not stat.S_ISREG(target_stat.st_mode):
            raise ValueError(f'INVALID_TARGET: "{rel_path}" exists and is not a regular file.')

    parent_dir = os.path.dirname(full_path)
    os.makedirs(parent_dir, exist_ok=True)
    parent_real = os.path.realpath(parent_dir)
    try:
        parent_common = os.path.commonpath([cwd_real, parent_real])
    except ValueError as exc:
        raise ValueError(f'PATH_TRAVERSAL_BLOCKED: Resolved directory for "{rel_path}" escapes working directory.') from exc
    if parent_common != cwd_real:
        raise ValueError(f'PATH_TRAVERSAL_BLOCKED: Resolved directory for "{rel_path}" escapes working directory.')

    no_follow = getattr(os, "O_NOFOLLOW", 0)
    existed = target_stat is not None
    merged: Dict[str, Any] = {root_key: {"dexmond": entry}}
    preserved_servers: List[str] = []

    if existed:
        try:
            rfd = os.open(full_path, os.O_RDONLY | no_follow)
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise ValueError(f'SYMLINK_REFUSED: Refusing to read symlink "{rel_path}".') from exc
            raise
        with os.fdopen(rfd, "r", encoding="utf-8") as rfh:
            raw = rfh.read()
        try:
            existing = json.loads(raw) if raw.strip() else {}
        except json.JSONDecodeError as exc:
            raise ValueError(f'INVALID_EXISTING_CONFIG: Cannot merge into unreadable JSON "{rel_path}": {exc}') from exc
        if not isinstance(existing, dict):
            raise ValueError(f'INVALID_EXISTING_CONFIG: Expected top-level JSON object in "{rel_path}".')
        existing_section = existing.get(root_key)
        if existing_section is not None and not isinstance(existing_section, dict):
            raise ValueError(f'INVALID_EXISTING_CONFIG: Expected "{root_key}" in "{rel_path}" to be a JSON object.')
        prior_map = dict(existing_section) if existing_section else {}
        preserved_servers = [k for k in prior_map.keys() if k != "dexmond"]
        merged = {
            **existing,
            root_key: {
                **prior_map,
                "dexmond": entry,
            },
        }

    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | no_follow
    payload_bytes = (json.dumps(merged, indent=2) + "\n").encode("utf-8")
    try:
        wfd = os.open(full_path, flags, 0o644)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ValueError(f'SYMLINK_REFUSED: Refusing to write to symlink "{rel_path}".') from exc
        raise
    with os.fdopen(wfd, "wb") as wfh:
        wfh.write(payload_bytes)

    return {
        "merged": merged,
        "existed": existed,
        "preserved_servers": preserved_servers,
    }


def _run_init_mcp(client_arg: Optional[str], mode_arg: Optional[str], should_write: bool) -> Dict[str, Any]:
    client = (client_arg or "cursor").strip().lower()
    mode = (mode_arg or "hosted").strip().lower()
    if client not in MCP_CLIENT_TARGETS:
        raise ValueError(f'Invalid --client "{client}". Expected one of: cursor, claude, vscode, windsurf.')
    if mode not in ("hosted", "stdio"):
        raise ValueError(f'Invalid --mode "{mode}". Expected one of: hosted, stdio.')

    rel_path, root_key = MCP_CLIENT_TARGETS[client]
    entry = _build_mcp_server_entry(client, mode)
    if not should_write:
        return {root_key: {"dexmond": entry}}

    result = _write_mcp_config_safely(rel_path, root_key, entry)
    return {
        "ok": True,
        "action": "written",
        "client": client,
        "mode": mode,
        "path": rel_path,
        "merged": result["existed"],
        "preserved_servers": result["preserved_servers"],
        "config": result["merged"],
    }


def _normalize_openai_models(data: Dict[str, Any]) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    source = str(data.get("source") or "")
    models_field = data.get("models")
    if isinstance(models_field, dict):
        for category, items in models_field.items():
            if not isinstance(items, list):
                continue
            for item in items:
                if isinstance(item, str):
                    mid = item
                elif isinstance(item, dict):
                    mid = str(item.get("id") or item.get("name") or "")
                else:
                    mid = ""
                if not mid:
                    continue
                rows.append({
                    "provider": "openai",
                    "id": mid,
                    "category": str(category),
                    "details": source or "allowlist",
                })
        return rows

    arr = models_field if isinstance(models_field, list) else (data.get("data") if isinstance(data.get("data"), list) else [])
    for item in arr:
        if isinstance(item, str):
            rows.append({"provider": "openai", "id": item, "category": "default", "details": source})
        elif isinstance(item, dict) and (item.get("id") or item.get("name")):
            rows.append({
                "provider": "openai",
                "id": str(item.get("id") or item.get("name")),
                "category": str(item.get("category") or item.get("modality") or item.get("tier") or "default"),
                "details": str(item.get("status") or source),
            })
    return rows


def _format_context_details(item: Dict[str, Any]) -> str:
    parts: List[str] = []
    cw = item.get("context_window")
    if _is_number(cw) and cw > 0:
        parts.append(f"ctx={round(cw / 1000)}k")
    mot = item.get("max_output_tokens")
    if _is_number(mot) and mot > 0:
        parts.append(f"out={round(mot / 1000)}k")
    if item.get("status"):
        parts.append(str(item["status"]))
    return " ".join(parts)


def _normalize_structured_provider_models(
    provider: str,
    data: Dict[str, Any],
    default_category: str,
) -> List[Dict[str, Any]]:
    models_field = data.get("models")
    arr = models_field if isinstance(models_field, list) else (data.get("data") if isinstance(data.get("data"), list) else [])
    rows: List[Dict[str, Any]] = []
    for item in arr:
        if isinstance(item, str):
            rows.append({"provider": provider, "id": item, "category": default_category, "details": ""})
        elif isinstance(item, dict) and (item.get("id") or item.get("name")):
            cw = item.get("context_window")
            mot = item.get("max_output_tokens")
            rows.append({
                "provider": provider,
                "id": str(item.get("id") or item.get("name")),
                "category": str(item.get("modality") or item.get("tier") or item.get("family") or default_category),
                "context_window": cw if _is_number(cw) else None,
                "max_output_tokens": mot if _is_number(mot) else None,
                "status": str(item["status"]) if item.get("status") else None,
                "details": _format_context_details(item),
            })
    return rows


def _normalize_spacexsi_models(data: Dict[str, Any]) -> List[Dict[str, Any]]:
    modules = data.get("modules") if isinstance(data.get("modules"), list) else []
    mod = next(
        (m for m in modules if isinstance(m, dict) and str(m.get("module_id") or "").lower() == "spacexsi"),
        None,
    )
    if isinstance(mod, dict) and isinstance(mod.get("operations"), list):
        ops = mod["operations"]
    else:
        ops = [
            op
            for m in modules
            if isinstance(m, dict) and isinstance(m.get("operations"), list)
            for op in m["operations"]
            if isinstance(op, dict) and str(op.get("slug") or "").lower().startswith("spacexsi")
        ]
    rows: List[Dict[str, Any]] = []
    for op in ops:
        if not isinstance(op, dict):
            continue
        oid = str(op.get("slug") or op.get("service_id") or "")
        parts: List[str] = []
        if op.get("service_id"):
            parts.append(str(op["service_id"]))
        credits_val = op.get("credits")
        if _is_number(credits_val):
            parts.append(f"{credits_val} cr")
        if op.get("tool_name"):
            parts.append(str(op["tool_name"]))
        rows.append({
            "provider": "spacexsi",
            "id": oid,
            "service_id": op.get("service_id"),
            "category": str(op.get("mode") or op.get("tier") or "sync"),
            "name": op.get("name"),
            "credits": credits_val if _is_number(credits_val) else None,
            "tool_name": op.get("tool_name"),
            "details": " | ".join(parts),
        })
    return rows


def _probe_mcp_rpc(url: str, method: str, params: Dict[str, Any], timeout: float = 8.0) -> Dict[str, Any]:
    validated_url = _validate_http_url(url)
    t0 = time.monotonic()
    body = json.dumps({
        "jsonrpc": "2.0",
        "id": 1,
        "method": method,
        "params": params,
    }).encode("utf-8")
    req = urllib.request.Request(
        validated_url,
        data=body,
        headers={
            "Content-Type": "application/json",
            "Accept": "application/json",
            "MCP-Protocol-Version": "2025-06-18",
            "User-Agent": USER_AGENT,
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # nosec B310
            raw = resp.read().decode("utf-8", errors="replace")
            parsed = None
            try:
                parsed = json.loads(raw)
            except Exception:
                parsed = None
            rpc_err = None
            if isinstance(parsed, dict) and parsed.get("error"):
                err_obj = parsed["error"]
                rpc_err = err_obj.get("message") if isinstance(err_obj, dict) and err_obj.get("message") else json.dumps(err_obj)
            res: Dict[str, Any] = {
                "reachable": True,
                "status": resp.status,
                "ok": (200 <= resp.status < 300) and parsed is not None and not rpc_err,
                "latency_ms": int((time.monotonic() - t0) * 1000),
                "json": parsed,
            }
            if rpc_err:
                res["error"] = str(rpc_err)
            return res
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        parsed = None
        try:
            parsed = json.loads(raw)
        except Exception:
            parsed = None
        return {
            "reachable": True,
            "status": exc.code,
            "ok": False,
            "latency_ms": int((time.monotonic() - t0) * 1000),
            "json": parsed,
            "error": str(exc),
        }
    except Exception as exc:
        return {
            "reachable": False,
            "status": 0,
            "ok": False,
            "latency_ms": int((time.monotonic() - t0) * 1000),
            "json": None,
            "error": str(exc),
        }


def _run_models(provider_arg: Optional[str], raw_base_url: Optional[str], as_json: bool) -> bool:
    provider_filter = (provider_arg or "all").strip().lower()
    if provider_filter not in VALID_MODEL_PROVIDERS:
        raise ValueError(
            f'Invalid --provider "{provider_filter}". Expected one of: all, openai, anthropic, gemini, spacexsi.'
        )
    base_url = _validate_safe_base_url(
        raw_base_url or os.environ.get("DEXMOND_UNIFIED_API_URL") or DEFAULT_UNIFIED_URL,
        "--base-url",
    )
    selected = ["openai", "anthropic", "gemini", "spacexsi"] if provider_filter == "all" else [provider_filter]

    endpoint_map: Dict[str, Tuple[str, Callable[[Dict[str, Any]], List[Dict[str, Any]]]]] = {
        "openai": ("/v1/openai/models", _normalize_openai_models),
        "anthropic": ("/v1/anthropic/models", lambda j: _normalize_structured_provider_models("anthropic", j, "messages")),
        "gemini": ("/v1/gemini/models", lambda j: _normalize_structured_provider_models("gemini", j, "generate")),
        "spacexsi": ("/v1/modules", _normalize_spacexsi_models),
    }

    def _fetch_provider(prov: str) -> Tuple[str, Dict[str, Any]]:
        ep_path, parse_fn = endpoint_map[prov]
        probe = _probe_url(f"{base_url}{ep_path}", timeout=8.0)
        pj = probe.get("json")
        prov_ok = bool(probe["ok"] and isinstance(pj, dict))
        models = parse_fn(pj) if prov_ok and isinstance(pj, dict) else []
        entry: Dict[str, Any] = {
            "ok": prov_ok,
            "endpoint": ep_path,
            "status": probe["status"],
            "latency_ms": probe["latency_ms"],
            "count": len(models),
            "models": models,
        }
        if not prov_ok:
            entry["error"] = probe.get("error") or f"HTTP {probe['status']}"
        return prov, entry

    with concurrent.futures.ThreadPoolExecutor(max_workers=len(selected)) as pool:
        results = list(pool.map(_fetch_provider, selected))

    providers = dict(results)
    all_models = [m for _, r in results for m in r["models"]]
    ok = all(r["ok"] for _, r in results)

    payload = {
        "ok": ok,
        "cli_version": __version__,
        "base_url": base_url,
        "provider_filter": provider_filter,
        "total_count": len(all_models),
        "providers": providers,
        "models": all_models,
    }

    if as_json:
        print(json.dumps(payload, indent=2))
    else:
        table_rows = [[m["provider"], m["id"], m.get("category") or "-", m.get("details") or "-"] for m in all_models]
        if table_rows:
            print(_format_table(["PROVIDER", "MODEL / OPERATION", "CATEGORY", "DETAILS"], table_rows))
        else:
            print("No models discovered.")
        failed = [
            f"{p} ({r['error'] if r.get('error') else 'HTTP ' + str(r['status'])})"
            for p, r in results
            if not r["ok"]
        ]
        print(f"\nTotal: {len(all_models)} entries across {len(selected)} provider(s) from {base_url}")
        if failed:
            print(f"Errors: {', '.join(failed)}")
    return ok


def _run_probe(raw_base_url: Optional[str], as_json: bool) -> bool:
    base_url = _validate_safe_base_url(
        raw_base_url or os.environ.get("DEXMOND_UNIFIED_API_URL") or DEFAULT_UNIFIED_URL,
        "--base-url",
    )
    t0 = time.monotonic()

    def _run_mcp_seq() -> Tuple[Dict[str, Any], Dict[str, Any]]:
        init_res = _probe_mcp_rpc(
            f"{base_url}/mcp",
            "initialize",
            {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "dexmond-py-cli", "version": __version__},
            },
            timeout=8.0,
        )
        tools_res = _probe_mcp_rpc(f"{base_url}/mcp", "tools/list", {}, timeout=8.0)
        return init_res, tools_res

    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        f_health = pool.submit(_probe_url, f"{base_url}/v1/health", 8.0)
        f_catalog = pool.submit(_probe_url, f"{base_url}/v1/catalog", 8.0)
        f_modules = pool.submit(_probe_url, f"{base_url}/v1/modules", 8.0)
        f_mcp = pool.submit(_run_mcp_seq)
        health = f_health.result()
        catalog = f_catalog.result()
        modules = f_modules.result()
        mcp_init, mcp_tools = f_mcp.result()

    total_latency_ms = int((time.monotonic() - t0) * 1000)
    h_json = health.get("json") if isinstance(health.get("json"), dict) else None
    c_json = catalog.get("json") if isinstance(catalog.get("json"), dict) else None
    m_json = modules.get("json") if isinstance(modules.get("json"), dict) else None

    init_json = mcp_init.get("json") if isinstance(mcp_init.get("json"), dict) else None
    init_res = init_json.get("result") if (init_json and isinstance(init_json.get("result"), dict)) else None

    tools_json = mcp_tools.get("json") if isinstance(mcp_tools.get("json"), dict) else None
    tools_result = tools_json.get("result") if (tools_json and isinstance(tools_json.get("result"), dict)) else None
    tools_list = tools_result.get("tools") if (tools_result and isinstance(tools_result.get("tools"), list)) else None

    def _provider_flag(key: str, nested_key: str) -> bool:
        if not h_json:
            return False
        if h_json.get(key) is not None:
            return bool(h_json.get(key))
        nested = h_json.get("providers")
        if isinstance(nested, dict) and nested.get(nested_key) is not None:
            return bool(nested.get(nested_key))
        return False

    providers = {
        "openai": _provider_flag("openai_provider_enabled", "openai"),
        "anthropic": _provider_flag("anthropic_provider_enabled", "anthropic"),
        "gemini": _provider_flag("gemini_provider_enabled", "gemini"),
    }

    service_count: Optional[int] = None
    if c_json:
        if _is_number(c_json.get("published_service_count")):
            service_count = int(c_json["published_service_count"])
        elif _is_number(c_json.get("total_catalog_services")):
            service_count = int(c_json["total_catalog_services"])
        elif isinstance(c_json.get("services"), list):
            service_count = len(c_json["services"])

    total_catalog_services = (
        int(c_json["total_catalog_services"])
        if (c_json and _is_number(c_json.get("total_catalog_services")))
        else service_count
    )

    module_count: Optional[int] = None
    if m_json:
        if _is_number(m_json.get("module_count")):
            module_count = int(m_json["module_count"])
        elif isinstance(m_json.get("modules"), list):
            module_count = len(m_json["modules"])

    mcp_tool_count = len(tools_list) if tools_list is not None else None

    health_ok = bool(health["ok"] and h_json and (h_json.get("status") == "ok" or h_json.get("ok") is True))
    catalog_ok = bool(catalog["ok"] and _is_number(service_count))
    modules_ok = bool(modules["ok"] and m_json and m_json.get("ok") is not False and _is_number(module_count))
    mcp_init_ok = bool(mcp_init["ok"] and init_res is not None)
    mcp_tools_ok = bool(mcp_tools["ok"] and _is_number(mcp_tool_count))

    healthy = health_ok and catalog_ok and modules_ok and mcp_init_ok and mcp_tools_ok

    def _with_err(base_dict: Dict[str, Any], probe_dict: Dict[str, Any]) -> Dict[str, Any]:
        if probe_dict.get("error"):
            base_dict["error"] = probe_dict["error"]
        return base_dict

    report = {
        "ok": healthy,
        "status": "healthy" if healthy else "degraded",
        "cli_version": __version__,
        "base_url": base_url,
        "total_latency_ms": total_latency_ms,
        "providers": providers,
        "service_count": service_count,
        "total_catalog_services": total_catalog_services,
        "module_count": module_count,
        "mcp_tool_count": mcp_tool_count,
        "mcp": {
            "protocol_version": init_res.get("protocolVersion") if init_res else None,
            "server_info": init_res.get("serverInfo") if init_res else None,
            "tool_count": mcp_tool_count,
        },
        "checks": {
            "health": _with_err(
                {
                    "ok": health_ok,
                    "status": health["status"],
                    "latency_ms": health["latency_ms"],
                    "version": h_json.get("version") if h_json else None,
                    "service": h_json.get("service") if h_json else None,
                },
                health,
            ),
            "catalog": _with_err(
                {
                    "ok": catalog_ok,
                    "status": catalog["status"],
                    "latency_ms": catalog["latency_ms"],
                    "service_count": service_count,
                    "total_catalog_services": total_catalog_services,
                },
                catalog,
            ),
            "modules": _with_err(
                {
                    "ok": modules_ok,
                    "status": modules["status"],
                    "latency_ms": modules["latency_ms"],
                    "module_count": module_count,
                },
                modules,
            ),
            "mcp_initialize": _with_err(
                {
                    "ok": mcp_init_ok,
                    "status": mcp_init["status"],
                    "latency_ms": mcp_init["latency_ms"],
                    "protocol_version": init_res.get("protocolVersion") if init_res else None,
                },
                mcp_init,
            ),
            "mcp_tools_list": _with_err(
                {
                    "ok": mcp_tools_ok,
                    "status": mcp_tools["status"],
                    "latency_ms": mcp_tools["latency_ms"],
                    "tool_count": mcp_tool_count,
                },
                mcp_tools,
            ),
        },
    }

    if as_json:
        print(json.dumps(report, indent=2))
    else:
        badge = "HEALTHY" if healthy else "DEGRADED"
        print(f"Dexmond Unified API Probe — {base_url} [{badge}] ({total_latency_ms}ms)\n")
        rows = [
            ["GET /v1/health", "PASS" if health_ok else "FAIL", str(health["status"]), f"{health['latency_ms']}ms", (h_json.get("version") if h_json else None) or health.get("error") or "-"],
            ["GET /v1/catalog", "PASS" if catalog_ok else "FAIL", str(catalog["status"]), f"{catalog['latency_ms']}ms", f"{service_count} published services" if service_count is not None else (catalog.get("error") or "-")],
            ["GET /v1/modules", "PASS" if modules_ok else "FAIL", str(modules["status"]), f"{modules['latency_ms']}ms", f"{module_count} modules" if module_count is not None else (modules.get("error") or "-")],
            ["POST /mcp (initialize)", "PASS" if mcp_init_ok else "FAIL", str(mcp_init["status"]), f"{mcp_init['latency_ms']}ms", f"MCP {init_res['protocolVersion']}" if (init_res and init_res.get("protocolVersion")) else (mcp_init.get("error") or "-")],
            ["POST /mcp (tools/list)", "PASS" if mcp_tools_ok else "FAIL", str(mcp_tools["status"]), f"{mcp_tools['latency_ms']}ms", f"{mcp_tool_count} tools" if mcp_tool_count is not None else (mcp_tools.get("error") or "-")],
        ]
        print(_format_table(["ENDPOINT", "STATUS", "HTTP", "LATENCY", "SUMMARY"], rows))
        print(
            f"\nProviders: openai={'enabled' if providers['openai'] else 'disabled'}, "
            f"anthropic={'enabled' if providers['anthropic'] else 'disabled'}, "
            f"gemini={'enabled' if providers['gemini'] else 'disabled'}"
        )
        print(
            f"Counts: services={service_count if service_count is not None else 'n/a'}, "
            f"modules={module_count if module_count is not None else 'n/a'}, "
            f"mcp_tools={mcp_tool_count if mcp_tool_count is not None else 'n/a'}"
        )
    return healthy


def _read_text(value: Optional[str], file_path: Optional[str]) -> str:
    if file_path:
        return Path(file_path).read_text(encoding="utf-8", errors="replace")
    if value is not None:
        return value
    if not sys.stdin.isatty():
        return sys.stdin.read()
    raise SystemExit("Provide text argument, --file, or pipe stdin.")


def _is_loopback_url(raw_url: str) -> bool:
    try:
        u = urllib.parse.urlparse(raw_url.strip())
        if u.scheme not in ("http", "https"):
            return False
        if u.username or u.password:
            return False
        host = (u.hostname or "").lower()
        return host in ("127.0.0.1", "localhost", "::1")
    except Exception:
        return False


def _probe_url(url: str, timeout: float = 5.0) -> Dict[str, Any]:
    validated_url = _validate_http_url(url)
    t0 = time.monotonic()
    req = urllib.request.Request(
        validated_url,
        headers={"Accept": "application/json", "User-Agent": USER_AGENT},
        method="GET",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # nosec B310
            raw = resp.read().decode("utf-8", errors="replace")
            parsed = None
            try:
                parsed = json.loads(raw)
            except Exception:
                pass
            return {
                "reachable": True,
                "status": resp.status,
                "ok": 200 <= resp.status < 300,
                "latency_ms": int((time.monotonic() - t0) * 1000),
                "json": parsed,
            }
    except urllib.error.HTTPError as exc:
        return {
            "reachable": True,
            "status": exc.code,
            "ok": False,
            "latency_ms": int((time.monotonic() - t0) * 1000),
            "error": str(exc),
        }
    except Exception as exc:
        return {
            "reachable": False,
            "status": 0,
            "ok": False,
            "latency_ms": int((time.monotonic() - t0) * 1000),
            "error": str(exc),
        }


def _run_doctor(client: DexmondClient) -> Dict[str, Any]:
    checks: List[Dict[str, Any]] = []
    checks.append({
        "check": "python_runtime",
        "status": "pass" if sys.version_info >= (3, 9) else "fail",
        "version": platform.python_version(),
        "note": "Zero-dependency stdlib urllib runtime",
    })

    # API key & config permissions audit (NEVER prints secret values)
    cfg_path = Path(os.environ.get("DEXMOND_CONFIG_PATH") or (Path.home() / ".dexmond" / "config.json"))
    cfg_perms: Optional[str] = None
    if cfg_path.exists():
        try:
            mode = stat.S_IMODE(cfg_path.stat().st_mode)
            cfg_perms = f"0{mode:o}"
        except Exception:
            pass
    key = client.api_key or ""
    valid_fmt = key.startswith("dx_live_")
    checks.append({
        "check": "api_key_config",
        "status": "pass" if valid_fmt else "warn",
        "configured": bool(key),
        "source": "env:DEXMOND_API_KEY" if os.environ.get("DEXMOND_API_KEY") else (str(cfg_path) if cfg_path.exists() else "none"),
        "config_permissions": cfg_perms,
        "note": (
            f"Key present; tighten {cfg_path} to chmod 0600"
            if (valid_fmt and cfg_perms and cfg_perms != "0600")
            else ("API key configured (prefix dx_live_)" if valid_fmt else "Not set — set DEXMOND_API_KEY or register free at https://dexmond.com/register.php")
        ),
    })

    # Live commercial module discovery
    modules_url = f"{client.base_url.rstrip('/')}/api/v1/modules.php"
    mp = _probe_url(modules_url, timeout=6.0)
    mj = mp.get("json") or {}
    checks.append({
        "check": "commercial_module_discovery",
        "status": "pass" if (mp["ok"] and mj.get("ok")) else "fail",
        "url": modules_url,
        "http_status": mp["status"],
        "latency_ms": mp["latency_ms"],
        "module_count": mj.get("module_count"),
        "latest_mcp": mj.get("mcp_package"),
        "latest_sdks": mj.get("sdk_packages"),
    })

    # Optional Unified API health
    unified_base = (os.environ.get("DEXMOND_UNIFIED_API_URL") or "https://api.dexmond.com").rstrip("/")
    up = _probe_url(f"{unified_base}/v1/health", timeout=5.0)
    uj = up.get("json") or {}
    checks.append({
        "check": "unified_api_health",
        "status": "pass" if up["ok"] else "warn",
        "url": f"{unified_base}/v1/health",
        "http_status": up["status"],
        "latency_ms": up["latency_ms"],
        "api_version": uj.get("version") or uj.get("api_version"),
        "note": "Unified API reachable" if up["ok"] else "Optional Unified API /v1/health not active at this endpoint",
    })

    # Optional loopback edge bridges (strictly SSRF-safe loopback-only)
    for label, env_var, default_url in (
        ("prolab_local_bridge", "PROLAB_BRIDGE_URL", "http://127.0.0.1:18765"),
        ("sentinel_edge_bridge", "SENTINEL_BRIDGE_URL", "http://127.0.0.1:18766"),
    ):
        raw = (os.environ.get(env_var) or default_url).rstrip("/")
        if not _is_loopback_url(raw):
            checks.append({
                "check": label,
                "status": "fail",
                "url": raw,
                "note": f"SSRF_BLOCKED: {env_var} must target loopback only (127.0.0.1/localhost/[::1])",
            })
            continue
        bp = _probe_url(f"{raw}/v1/health", timeout=1.5)
        bj = bp.get("json") or {}
        checks.append({
            "check": label,
            "status": "pass" if bp["ok"] else "info",
            "url": f"{raw}/v1/health",
            "running": bp["ok"],
            "latency_ms": bp["latency_ms"],
            "version": bj.get("version"),
            "mutations_enabled": bj.get("mutations_enabled") if "mutations_enabled" in bj else bj.get("enforce_enabled"),
            "note": "Local loopback bridge online" if bp["ok"] else "Not running locally (optional)",
        })

    if valid_fmt:
        try:
            echo = client.echo()
            checks.append({
                "check": "authenticated_balance",
                "status": "pass" if echo.get("ok") else "fail",
                "plan": echo.get("plan") or (echo.get("data") or {}).get("plan"),
                "available_credits": echo.get("available_credits") or (echo.get("data") or {}).get("available_credits"),
            })
        except DexmondAPIError as exc:
            checks.append({"check": "authenticated_balance", "status": "fail", "http_status": exc.status, "error": str(exc)})

    failed = sum(1 for c in checks if c["status"] == "fail")
    return {
        "ok": failed == 0,
        "cli_version": __version__,
        "passed": sum(1 for c in checks if c["status"] == "pass"),
        "warnings": sum(1 for c in checks if c["status"] == "warn"),
        "failed": failed,
        "checks": checks,
    }


def _run_mcp_check(target_url: Optional[str], api_key: Optional[str]) -> Dict[str, Any]:
    raw_base = (target_url or os.environ.get("DEXMOND_UNIFIED_API_URL") or "https://api.dexmond.com").strip().rstrip("/")
    if raw_base.endswith("/v1/mcp"):
        raw_base = raw_base[:-7]
    elif raw_base.endswith("/mcp"):
        raw_base = raw_base[:-4]
    u = DexmondUnifiedClient(api_key=api_key, base_url=raw_base)
    t0 = time.monotonic()
    init = u.mcp_initialize({"name": "dexmond-py-cli", "version": __version__})
    tools = u.mcp_list_tools()
    secret_args = {"api_key", "apikey", "secret", "password", "passwd", "access_token", "auth_token", "private_key"}
    missing_annotations: List[str] = []
    credential_arg_warnings: List[str] = []
    read_only = 0
    mutating = 0
    for t in tools:
        name = str(t.get("name") or "(unnamed)")
        ann = t.get("annotations") if isinstance(t, dict) else None
        if not isinstance(ann, dict) or not isinstance(ann.get("readOnlyHint"), bool) or not isinstance(ann.get("destructiveHint"), bool):
            missing_annotations.append(name)
        elif ann["readOnlyHint"]:
            read_only += 1
        else:
            mutating += 1
        props = ((t.get("inputSchema") or {}).get("properties") or {}) if isinstance(t, dict) else {}
        if isinstance(props, dict):
            for k in props.keys():
                if str(k).lower().replace("-", "_") in secret_args:
                    credential_arg_warnings.append(f"{name}.{k}")
    return {
        "ok": len(missing_annotations) == 0 and len(credential_arg_warnings) == 0,
        "endpoint": f"{raw_base}/v1/mcp",
        "latency_ms": round((time.monotonic() - t0) * 1000),
        "protocol_version": init.get("protocolVersion") if isinstance(init, dict) else None,
        "server_info": init.get("serverInfo") if isinstance(init, dict) else None,
        "tool_count": len(tools),
        "annotated_count": len(tools) - len(missing_annotations),
        "read_only_count": read_only,
        "mutating_count": mutating,
        "missing_annotations": missing_annotations,
        "credential_arg_warnings": credential_arg_warnings,
    }


def _is_cloudcut_tf_file(file_name: str) -> bool:
    lower = str(file_name or "").lower()
    return (
        lower.endswith(".tf")
        or lower.endswith(".tf.json")
        or lower.endswith(".tfvars")
        or lower.endswith(".tfvars.json")
    )


def _read_regular_file_nofollow(file_path: str, label: str, max_bytes: int) -> Tuple[str, int]:
    no_follow = getattr(os, "O_NOFOLLOW", 0)
    non_block = getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(file_path, os.O_RDONLY | no_follow | non_block)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ValueError(f'SYMLINK_REFUSED: Refusing to read symlink "{label}".') from exc
        raise
    try:
        fstat = os.fstat(fd)
        if not stat.S_ISREG(fstat.st_mode):
            raise ValueError(f'INVALID_TARGET: "{label}" is not a regular file.')
        if fstat.st_size > max_bytes:
            raise ValueError(
                f'FILE_TOO_LARGE: "{label}" ({fstat.st_size} bytes) exceeds per-file 256 KiB ({max_bytes} bytes) cap.'
            )
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            raw = fh.read(max_bytes + 1)
        if len(raw) > max_bytes:
            raise ValueError(
                f'FILE_TOO_LARGE: "{label}" ({len(raw)} bytes) exceeds per-file 256 KiB ({max_bytes} bytes) cap.'
            )
        return raw.decode("utf-8"), len(raw)
    finally:
        if fd >= 0:
            os.close(fd)


def _collect_cloudcut_terraform_files(target_arg: str) -> Tuple[List[Dict[str, str]], int]:
    raw_target = str(target_arg or "").strip()
    if not raw_target or any(ord(ch) < 32 or ord(ch) == 127 for ch in raw_target):
        raise ValueError(
            "Usage: dexmond-py cloudcut-scan <dir-or-file> "
            "[--severity low|medium|high|critical] [--sign-receipt] [--base-url <url>] [--json]"
        )
    raw_segments = re.split(r"[\\/]", raw_target)
    if ".." in raw_segments:
        raise ValueError(f'PATH_TRAVERSAL_BLOCKED: Refusing parent traversal ".." in path "{raw_target}".')

    if os.path.isabs(raw_target):
        abs_target = os.path.abspath(raw_target)
        p_abs = Path(abs_target)
        darwin_sys_links = (
            {os.path.join(os.sep, d) for d in ("tmp", "var", "etc")} if sys.platform == "darwin" else set()
        )
        walk_p = Path(p_abs.anchor)
        for seg in p_abs.parts[1:]:
            walk_p = walk_p / seg
            if str(walk_p) in darwin_sys_links:
                continue
            if os.path.islink(walk_p):
                raise ValueError(f'SYMLINK_REFUSED: Refusing to traverse symlink "{seg}" in "{raw_target}".')
    else:
        cwd_real = os.path.realpath(os.getcwd())
        abs_target = os.path.abspath(os.path.join(cwd_real, raw_target))
        try:
            common = os.path.commonpath([cwd_real, abs_target])
        except ValueError as exc:
            raise ValueError(
                f'PATH_TRAVERSAL_BLOCKED: Target "{raw_target}" escapes current working directory.'
            ) from exc
        if common != cwd_real:
            raise ValueError(f'PATH_TRAVERSAL_BLOCKED: Target "{raw_target}" escapes current working directory.')
        rel_from_cwd = os.path.relpath(abs_target, cwd_real)
        if rel_from_cwd not in ("", "."):
            walk_path = cwd_real
            for seg in [s for s in rel_from_cwd.split(os.sep) if s]:
                walk_path = os.path.join(walk_path, seg)
                if os.path.islink(walk_path):
                    raise ValueError(f'SYMLINK_REFUSED: Refusing to traverse symlink "{seg}" in "{raw_target}".')

    if os.path.islink(abs_target):
        raise ValueError(f'SYMLINK_REFUSED: Refusing to scan symlink "{raw_target}".')
    try:
        target_stat = os.lstat(abs_target)
    except FileNotFoundError as exc:
        raise ValueError(f'NOT_FOUND: Target path "{raw_target}" does not exist.') from exc
    if stat.S_ISLNK(target_stat.st_mode):
        raise ValueError(f'SYMLINK_REFUSED: Refusing to scan symlink "{raw_target}".')

    files: List[Dict[str, str]] = []
    total_bytes = 0

    if stat.S_ISREG(target_stat.st_mode):
        base_name = os.path.basename(abs_target)
        if not _is_cloudcut_tf_file(base_name):
            raise ValueError(
                f'INVALID_TARGET: Unsupported file "{base_name}". Expected .tf, .tf.json, .tfvars, or .tfvars.json.'
            )
        content, nbytes = _read_regular_file_nofollow(abs_target, base_name, CLOUDCUT_MAX_FILE_BYTES)
        files.append({"path": base_name, "content": content})
        return files, nbytes

    if not stat.S_ISDIR(target_stat.st_mode):
        raise ValueError(f'INVALID_TARGET: "{raw_target}" is neither a regular file nor a directory.')

    root_real = os.path.realpath(abs_target)

    def _walk(cur_dir: str, depth: int = 0) -> None:
        nonlocal total_bytes
        if depth > CLOUDCUT_MAX_WALK_DEPTH:
            raise ValueError(
                f"MAX_DEPTH_EXCEEDED: Directory tree exceeds maximum walk depth ({CLOUDCUT_MAX_WALK_DEPTH})."
            )
        for name in sorted(os.listdir(cur_dir)):
            full = os.path.join(cur_dir, name)
            rel = os.path.relpath(full, abs_target).replace(os.sep, "/")
            if not rel or ".." in rel.split("/") or os.path.isabs(rel):
                raise ValueError(f'PATH_TRAVERSAL_BLOCKED: Refusing path escaping scan root: "{rel}".')
            if os.path.islink(full):
                raise ValueError(
                    f'SYMLINK_REFUSED: Refusing symlink "{rel}" encountered during CloudCut Terraform scan.'
                )
            st = os.lstat(full)
            if stat.S_ISLNK(st.st_mode):
                raise ValueError(
                    f'SYMLINK_REFUSED: Refusing symlink "{rel}" encountered during CloudCut Terraform scan.'
                )
            if stat.S_ISDIR(st.st_mode):
                if name in CLOUDCUT_SKIP_DIRS:
                    continue
                dir_real = os.path.realpath(full)
                try:
                    cpath = os.path.commonpath([root_real, dir_real])
                except ValueError as exc:
                    raise ValueError(
                        f'PATH_TRAVERSAL_BLOCKED: Directory "{rel}" resolves outside scan root.'
                    ) from exc
                if cpath != root_real:
                    raise ValueError(f'PATH_TRAVERSAL_BLOCKED: Directory "{rel}" resolves outside scan root.')
                _walk(full, depth + 1)
                continue
            if stat.S_ISREG(st.st_mode) and _is_cloudcut_tf_file(name):
                if len(files) >= CLOUDCUT_MAX_FILES:
                    raise ValueError(
                        f"TOO_MANY_FILES: Terraform project exceeds maximum {CLOUDCUT_MAX_FILES} files cap."
                    )
                file_real = os.path.realpath(full)
                try:
                    cpath = os.path.commonpath([root_real, file_real])
                except ValueError as exc:
                    raise ValueError(f'PATH_TRAVERSAL_BLOCKED: File "{rel}" resolves outside scan root.') from exc
                if cpath != root_real:
                    raise ValueError(f'PATH_TRAVERSAL_BLOCKED: File "{rel}" resolves outside scan root.')
                content, nbytes = _read_regular_file_nofollow(full, rel, CLOUDCUT_MAX_FILE_BYTES)
                if total_bytes + nbytes > CLOUDCUT_MAX_PROJECT_BYTES:
                    raise ValueError(
                        f"PROJECT_TOO_LARGE: Terraform project exceeds 1 MiB "
                        f'({CLOUDCUT_MAX_PROJECT_BYTES} bytes) aggregate cap at "{rel}".'
                    )
                total_bytes += nbytes
                files.append({"path": rel, "content": content})

    _walk(abs_target, 0)

    if not files:
        raise ValueError(
            f'NO_TERRAFORM_FILES: No .tf, .tf.json, .tfvars, or .tfvars.json files found in "{raw_target}".'
        )
    return files, total_bytes


def _read_saved_api_key() -> str:
    cfg_path = Path(os.environ.get("DEXMOND_CONFIG_PATH") or (Path.home() / ".dexmond" / "config.json"))
    if not cfg_path.exists():
        return ""
    try:
        parsed = json.loads(cfg_path.read_text(encoding="utf-8"))
        if isinstance(parsed, dict) and isinstance(parsed.get("apiKey"), str):
            return parsed["apiKey"]
    except Exception:
        return ""
    return ""


def _redact_secret(text: str, secret: str) -> str:
    if secret and len(secret) >= 8 and secret in text:
        return text.replace(secret, "[REDACTED]")
    return text


def _run_cloudcut_scan(
    target: str,
    *,
    severity: str,
    sign_receipt: bool,
    raw_base_url: Optional[str],
    as_json: bool,
    api_key: str,
) -> None:
    sev = str(severity or "low").strip().lower()
    if sev not in CLOUDCUT_VALID_SEVERITIES:
        raise ValueError(f'Invalid --severity "{sev}". Expected one of: low, medium, high, critical.')
    base_url = _validate_safe_base_url(
        raw_base_url
        or os.environ.get("DEXMOND_UNIFIED_API_URL")
        or os.environ.get("DEXMOND_UNIFIED_API_BASE")
        or DEFAULT_UNIFIED_URL,
        "--base-url",
    )
    files, total_bytes = _collect_cloudcut_terraform_files(target)
    unified = DexmondUnifiedClient(api_key=api_key, base_url=base_url)
    result = unified.cloudcut_terraform_scan(
        terraform_files=files,
        severity_threshold=sev,
        include_remediation_diffs=True,
        sign_receipt=bool(sign_receipt),
    )

    if as_json:
        print(json.dumps(result, indent=2))
        return

    summary = result.get("summary") if isinstance(result.get("summary"), dict) else {}
    by_sev = summary.get("by_severity") if isinstance(summary.get("by_severity"), dict) else {}
    print(
        f"Dexmond CloudCut Terraform v2 Scan — {_sanitize_terminal(result.get('scan_id') or '(unknown)')} "
        f"({len(files)} file(s), {total_bytes} bytes)"
    )
    print(
        f"Findings: {int(summary.get('total_findings', 0) or 0)} "
        f"(critical={int(by_sev.get('critical', 0) or 0)}, high={int(by_sev.get('high', 0) or 0)}, "
        f"medium={int(by_sev.get('medium', 0) or 0)}, low={int(by_sev.get('low', 0) or 0)}) | "
        f"Active Attack Paths: {int(summary.get('active_attack_paths', 0) or 0)} | "
        f"Threshold ({_sanitize_terminal(summary.get('severity_threshold') or sev)}): "
        f"{'EXCEEDED' if summary.get('threshold_exceeded') else 'PASS'}"
    )
    receipt = result.get("proof_receipt")
    if isinstance(receipt, dict) and receipt.get("signature_alg"):
        print(
            f"Proof Receipt: {_sanitize_terminal(receipt['signature_alg'])} "
            f"({_sanitize_terminal(receipt.get('proof_key_id') or 'signed')})"
        )
    findings = result.get("findings")
    if isinstance(findings, list) and findings:
        rows = [
            [
                str(f.get("severity") or "-").upper(),
                str(f.get("rule_id") or f.get("id") or "-"),
                str(f.get("resource") or f.get("file") or "-"),
                str(f.get("title") or f.get("message") or "-"),
            ]
            for f in findings
            if isinstance(f, dict)
        ]
        if rows:
            print("\n" + _format_table(["SEVERITY", "RULE", "RESOURCE", "TITLE"], rows))


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="dexmond-py",
        description=f"Dexmond Commercial & Unified API CLI v{__version__} (EU-hosted security, DLP, Prompt Guard, Malware IOC, SQL/RLS, GDPR/AI Act & Local Bridge Diagnostics).",
    )
    parser.add_argument("--demo", action="store_true", help="Use zero-signup public /api/demo.php endpoint (rate-limited)")
    parser.add_argument("--api-key", default=None, help="Dexmond dx_live_... API key (or set DEXMOND_API_KEY)")
    parser.add_argument("--base-url", default=None, help="Override API base URL (default: https://dexmond.com)")

    sub = parser.add_subparsers(dest="cmd", required=True)
    p_init_mcp = sub.add_parser(
        "init-mcp",
        help="Generate (or safely merge) Grade-A MCP client config with ${DEXMOND_API_KEY} placeholder",
    )
    p_init_mcp.add_argument(
        "--client",
        default="cursor",
        help="Target MCP client: cursor, claude, vscode, windsurf (default: cursor)",
    )
    p_init_mcp.add_argument(
        "--mode",
        default="hosted",
        help="MCP transport mode: hosted or stdio (default: hosted)",
    )
    p_init_mcp.add_argument(
        "--write",
        action="store_true",
        help="Safely merge into the client MCP config file inside the current working directory",
    )

    p_models = sub.add_parser(
        "models",
        help="List public AI provider models & SpaceXSI operations from Unified API (no key required)",
    )
    p_models.add_argument(
        "--provider",
        default="all",
        help="Provider filter: all, openai, anthropic, gemini, spacexsi (default: all)",
    )
    p_models.add_argument(
        "--base-url",
        dest="sub_base_url",
        default=None,
        help="Override Unified API base URL (https:// or http:// loopback; default: https://api.dexmond.com)",
    )
    p_models.add_argument(
        "--json",
        dest="as_json",
        action="store_true",
        help="Emit machine-readable JSON output",
    )

    p_probe = sub.add_parser(
        "probe",
        help="Probe Unified API /v1/health, /v1/catalog, /v1/modules & Streamable-HTTP POST /mcp",
    )
    p_probe.add_argument(
        "--base-url",
        dest="sub_base_url",
        default=None,
        help="Override Unified API base URL (https:// or http:// loopback; default: https://api.dexmond.com)",
    )
    p_probe.add_argument(
        "--json",
        dest="as_json",
        action="store_true",
        help="Emit machine-readable JSON output",
    )

    sub.add_parser("doctor", help="Verify Python runtime, API key, live module discovery, Unified API & local loopback bridges")

    p_mods = sub.add_parser("modules", help="Discover live Dexmond operational modules & safety classifications (no key required)")
    p_mods.add_argument("module_id", nargs="?", default=None, help="Optional module_id (e.g. sentinel, prolab, shield)")

    p_mcp = sub.add_parser("mcp-check", help="Verify a Streamable-HTTP MCP server (annotations & credential-arg security audit)")
    p_mcp.add_argument("url", nargs="?", default=None, help="MCP server base URL or /mcp URL (default: https://api.dexmond.com)")

    p_mcpa = sub.add_parser("mcp-audit", help="Audit an MCP tools/list JSON manifest for tool poisoning, key leaks & annotations")
    p_mcpa.add_argument("json_text", nargs="?", default=None)
    p_mcpa.add_argument("--file", default=None)

    sub.add_parser("status", help="Fetch live Dexmond platform telemetry")

    p_pg = sub.add_parser("prompt-guard", help="Scan text for prompt injection, jailbreaks & smuggling")
    p_pg.add_argument("text", nargs="?", default=None)
    p_pg.add_argument("--file", default=None)
    p_pg.add_argument("--deep", action="store_true", help="Enable optional semantic classifier mode")

    p_dlp = sub.add_parser("dlp", help="Scan & redact secrets, cloud keys, IBANs, credit cards & EU PII")
    p_dlp.add_argument("text", nargs="?", default=None)
    p_dlp.add_argument("--file", default=None)

    p_sql = sub.add_parser("sql-audit", help="Audit SQL/migrations for SQLi, missing PostgreSQL RLS & hardcoded secrets")
    p_sql.add_argument("sql", nargs="?", default=None)
    p_sql.add_argument("--file", default=None)

    p_law = sub.add_parser("gdpr", help="Screen privacy policy/specs for EU GDPR, Irish CRA 2022 & EU AI Act triggers")
    p_law.add_argument("text", nargs="?", default=None)
    p_law.add_argument("--file", default=None)
    p_law.add_argument("--deep", action="store_true", help="Enable optional semantic clause review")

    p_hash = sub.add_parser("hash", help="Check MD5/SHA-1/SHA-256 against Dexmond MIE live malware catalog")
    p_hash.add_argument("digest", help="Hex MD5, SHA-1, or SHA-256 digest")

    p_cc = sub.add_parser(
        "cloudcut-scan",
        help="Scan Terraform (.tf/.tf.json/.tfvars) files or directories with CloudCut Security Engine v2",
    )
    p_cc.add_argument("target", help="Terraform file or project directory to scan (refuses symlinks and .. escapes)")
    p_cc.add_argument(
        "--severity",
        default="low",
        help="Minimum severity threshold: low, medium, high, critical (default: low)",
    )
    p_cc.add_argument(
        "--sign-receipt",
        dest="sign_receipt",
        action="store_true",
        help="Request a post-quantum ML-DSA-65 + Ed25519 compliance proof receipt",
    )
    p_cc.add_argument(
        "--base-url",
        dest="sub_base_url",
        default=None,
        help="Override Unified API base URL (https:// or http:// loopback; default: https://api.dexmond.com)",
    )
    p_cc.add_argument(
        "--json",
        dest="as_json",
        action="store_true",
        help="Emit machine-readable JSON output",
    )

    args = parser.parse_args(argv)

    if args.cmd == "init-mcp":
        try:
            report = _run_init_mcp(args.client, args.mode, args.write)
        except ValueError as exc:
            sys.stderr.write(f"Invalid input: {exc}\n")
            return 2
        except OSError as exc:
            sys.stderr.write(f"Filesystem error: {exc}\n")
            return 1
        print(json.dumps(report, indent=2))
        return 0

    if args.cmd == "models":
        try:
            ok = _run_models(args.provider, args.sub_base_url or args.base_url, args.as_json)
        except ValueError as exc:
            sys.stderr.write(f"Invalid input: {exc}\n")
            return 2
        return 0 if ok else 1

    if args.cmd == "probe":
        try:
            healthy = _run_probe(args.sub_base_url or args.base_url, args.as_json)
        except ValueError as exc:
            sys.stderr.write(f"Invalid input: {exc}\n")
            return 2
        return 0 if healthy else 1

    if args.cmd == "cloudcut-scan":
        api_key = args.api_key or os.environ.get("DEXMOND_API_KEY") or _read_saved_api_key()
        try:
            _run_cloudcut_scan(
                args.target,
                severity=args.severity,
                sign_receipt=args.sign_receipt,
                raw_base_url=args.sub_base_url or args.base_url,
                as_json=args.as_json,
                api_key=api_key,
            )
        except ValueError as exc:
            sys.stderr.write(f"Invalid input: {_redact_secret(str(exc), api_key)}\n")
            return 2
        except DexmondAPIError as exc:
            sys.stderr.write(f"Dexmond API error ({exc.status}): {_redact_secret(str(exc), api_key)}\n")
            return 1
        except OSError as exc:
            sys.stderr.write(f"Filesystem error: {_redact_secret(str(exc), api_key)}\n")
            return 1
        return 0

    try:
        client = DexmondClient(api_key=args.api_key, base_url=args.base_url)
    except ValueError as exc:
        sys.stderr.write(f"Invalid configuration: {exc}\n")
        return 2

    try:
        if args.cmd == "doctor":
            report = _run_doctor(client)
            print(json.dumps(report, indent=2))
            return 0 if report["ok"] else 1
        elif args.cmd == "modules":
            res = client.get_module(args.module_id) if args.module_id else client.list_modules()
        elif args.cmd == "mcp-check":
            report = _run_mcp_check(args.url, args.api_key or os.environ.get("DEXMOND_API_KEY"))
            print(json.dumps(report, indent=2))
            return 0 if report["ok"] else 1
        elif args.cmd == "mcp-audit":
            raw = _read_text(args.json_text, args.file)
            res = client.demo("shield.mcp_audit", {"json": raw}) if args.demo else client.mcp_audit(raw)
        elif args.cmd == "status":
            res = client.status()
        elif args.cmd == "prompt-guard":
            text = _read_text(args.text, args.file)
            res = client.demo("shield.prompt_guard", {"text": text}) if args.demo else client.prompt_guard(text, deep_scan=args.deep)
        elif args.cmd == "dlp":
            text = _read_text(args.text, args.file)
            res = client.demo("shield.dlp_scan", {"text": text, "redact": True}) if args.demo else client.dlp_scan(text, redact=True)
        elif args.cmd == "sql-audit":
            sql = _read_text(args.sql, args.file)
            res = client.demo("sqlalpha.audit", {"sql": sql}) if args.demo else client.sqlalpha_audit(sql)
        elif args.cmd == "gdpr":
            text = _read_text(args.text, args.file)
            res = client.demo("law.gdpr_screen", {"text": text}) if args.demo else client.law_gdpr_screen(text, mode="deep" if args.deep else "deterministic")
        elif args.cmd == "hash":
            if args.demo:
                raise SystemExit("hash lookup requires DEXMOND_API_KEY (5,000 free welcome credits at https://dexmond.com/register.php).")
            res = client.mie.hash_reputation(args.digest)
        else:
            raise SystemExit(f"Unknown command: {args.cmd}")
    except ValueError as exc:
        sys.stderr.write(f"Invalid input: {exc}\n")
        return 2
    except DexmondAPIError as exc:
        sys.stderr.write(f"Dexmond API error ({exc.status}): {exc}\n")
        return 1

    print(json.dumps(res, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
