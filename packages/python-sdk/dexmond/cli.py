"""Zero-dependency Python CLI (`dexmond-py`) for the Dexmond Commercial API Platform."""
from __future__ import annotations

import argparse
import json
import os
import platform
import stat
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional

from . import __version__
from ._url import _validate_http_url
from .client import DexmondAPIError, DexmondClient
from .unified import DexmondUnifiedClient

USER_AGENT = f"dexmond-sdk-python/{__version__}"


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


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="dexmond-py",
        description=f"Dexmond Commercial & Unified API CLI v{__version__} (EU-hosted security, DLP, Prompt Guard, Malware IOC, SQL/RLS, GDPR/AI Act & Local Bridge Diagnostics).",
    )
    parser.add_argument("--demo", action="store_true", help="Use zero-signup public /api/demo.php endpoint (rate-limited)")
    parser.add_argument("--api-key", default=None, help="Dexmond dx_live_... API key (or set DEXMOND_API_KEY)")
    parser.add_argument("--base-url", default=None, help="Override API base URL (default: https://dexmond.com)")

    sub = parser.add_subparsers(dest="cmd", required=True)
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

    args = parser.parse_args(argv)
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
