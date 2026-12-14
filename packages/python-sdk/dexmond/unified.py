"""First-class zero-dependency Python client & discovery helpers for Dexmond Unified Commercial API v1.4."""

from __future__ import annotations

import json
import os
import secrets
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, List, Optional, Sequence

from ._url import _validate_http_url
from .errors import DexmondAPIError

DEFAULT_UNIFIED_BASE_URL = "https://api.dexmond.com"
DEFAULT_COMMERCE_BASE_URL = "https://dexmond.com"
VALID_TOOL_FORMATS = frozenset({"openai", "claude", "gemini", "mcp"})
_USER_AGENT = "dexmond-sdk-python/3.5.0"


def _build_query(params: Dict[str, Optional[str]]) -> str:
    clean = {k: str(v).strip() for k, v in params.items() if v is not None and str(v).strip() != ""}
    return f"?{urllib.parse.urlencode(clean)}" if clean else ""


def _is_legacy_commerce_host(base_url: str) -> bool:
    try:
        host = (urllib.parse.urlparse(base_url).hostname or "").lower()
        return host in ("dexmond.com", "www.dexmond.com")
    except Exception:
        return False


def _http_get_json(url: str, timeout: float = 30.0) -> Dict[str, Any]:
    validated_url = _validate_http_url(url)
    req = urllib.request.Request(
        validated_url,
        headers={"Accept": "application/json", "User-Agent": _USER_AGENT},
        method="GET",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # nosec B310
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        try:
            parsed = json.loads(raw)
        except Exception:
            parsed = None
        msg = (
            (parsed.get("message") or parsed.get("error"))
            if isinstance(parsed, dict)
            else f"Dexmond API HTTP {exc.code}"
        )
        raise DexmondAPIError(str(msg), status=exc.code, payload=parsed or raw) from exc


def discover_modules(
    *,
    base_url: Optional[str] = None,
    gateway: str = "auto",
    module: Optional[str] = None,
    category: Optional[str] = None,
    maturity: Optional[str] = None,
    access_class: Optional[str] = None,
    timeout: float = 30.0,
) -> Dict[str, Any]:
    """Discover Dexmond operational modules from EITHER:
    - Unified API v1.4:  https://api.dexmond.com/v1/modules
    - Commerce Gateway:  https://dexmond.com/api/v1/modules.php

    Works with zero API key required.
    """
    gw = (gateway or "auto").strip().lower()
    default_base = DEFAULT_COMMERCE_BASE_URL if gw in ("commerce", "php") else DEFAULT_UNIFIED_BASE_URL
    raw_base = (base_url or default_base).rstrip("/")
    qs = _build_query(
        {
            "module": module,
            "category": category,
            "maturity": maturity,
            "access_class": access_class,
        }
    )

    candidates: List[str]
    if raw_base.endswith("/v1/modules") or raw_base.endswith("/api/v1/modules.php"):
        candidates = [f"{raw_base}{qs}"]
    elif gw in ("commerce", "php"):
        candidates = [f"{raw_base}/api/v1/modules.php{qs}"]
    elif gw == "unified":
        candidates = [f"{raw_base}/v1/modules{qs}"]
    elif _is_legacy_commerce_host(raw_base):
        candidates = [f"{raw_base}/api/v1/modules.php{qs}"]
    else:
        candidates = [f"{raw_base}/v1/modules{qs}", f"{raw_base}/api/v1/modules.php{qs}"]

    last_err: Optional[DexmondAPIError] = None
    for idx, url in enumerate(candidates):
        try:
            data = _http_get_json(url, timeout=timeout)
            if isinstance(data, dict) and data.get("ok") is False:
                raise DexmondAPIError(
                    str(data.get("message") or data.get("error") or "Module discovery failed"),
                    status=400,
                    payload=data,
                )
            return data
        except DexmondAPIError as exc:
            last_err = exc
            if exc.status == 404 and idx + 1 < len(candidates):
                continue
            raise
    raise last_err or DexmondAPIError("Module discovery failed")


def fetch_tools(
    *,
    format: str = "openai",
    module: Optional[str] = None,
    tier: Optional[str] = None,
    base_url: Optional[str] = None,
    timeout: float = 30.0,
) -> Dict[str, Any]:
    """Fetch model-agnostic agent tool schemas from Unified API v1.4 (`GET /v1/tools`)."""
    fmt = str(format or "openai").strip().lower()
    if fmt not in VALID_TOOL_FORMATS:
        raise DexmondAPIError(
            f"format must be one of: openai, claude, gemini, mcp (received {format!r}).",
            status=400,
        )
    raw_base = (base_url or os.environ.get("DEXMOND_UNIFIED_API_BASE") or DEFAULT_UNIFIED_BASE_URL).rstrip("/")
    endpoint = raw_base if raw_base.endswith("/v1/tools") else f"{raw_base}/v1/tools"
    qs = _build_query({"format": fmt, "module": module, "tier": tier})
    return _http_get_json(f"{endpoint}{qs}", timeout=timeout)


def get_billing_economics(
    *,
    base_url: Optional[str] = None,
    timeout: float = 30.0,
) -> Dict[str, Any]:
    """Fetch public unit economics & per-plan pricing from Unified API v1.4 (`GET /v1/billing/economics`)."""
    raw_base = (base_url or os.environ.get("DEXMOND_UNIFIED_API_BASE") or DEFAULT_UNIFIED_BASE_URL).rstrip("/")
    endpoint = raw_base if raw_base.endswith("/v1/billing/economics") else f"{raw_base}/v1/billing/economics"
    return _http_get_json(endpoint, timeout=timeout)


class DexmondUnifiedClient:
    """Zero-dependency client for Dexmond Unified Commercial API v1.4 (`https://api.dexmond.com`)."""

    def __init__(
        self,
        api_key: Optional[str] = None,
        base_url: Optional[str] = None,
        timeout: float = 30.0,
        max_retries: int = 2,
    ) -> None:
        self.api_key = api_key if api_key is not None else os.environ.get("DEXMOND_API_KEY", "")
        self.base_url = _validate_http_url(
            (base_url or os.environ.get("DEXMOND_UNIFIED_API_BASE") or DEFAULT_UNIFIED_BASE_URL).rstrip("/")
        )
        self.timeout = timeout
        self.max_retries = max_retries

    # --- Public / Discovery endpoints ---

    def health(self) -> Dict[str, Any]:
        return _http_get_json(f"{self.base_url}/v1/health", timeout=self.timeout)

    def catalog(self) -> Dict[str, Any]:
        return _http_get_json(f"{self.base_url}/v1/catalog", timeout=self.timeout)

    def get_proof_public_key(self) -> Dict[str, Any]:
        return _http_get_json(f"{self.base_url}/v1/proof/public-key", timeout=self.timeout)

    def get_billing_economics(self) -> Dict[str, Any]:
        return get_billing_economics(base_url=self.base_url, timeout=self.timeout)

    def discover_modules(
        self,
        *,
        module: Optional[str] = None,
        category: Optional[str] = None,
        maturity: Optional[str] = None,
        access_class: Optional[str] = None,
        gateway: str = "unified",
    ) -> Dict[str, Any]:
        return discover_modules(
            base_url=self.base_url,
            gateway=gateway,
            module=module,
            category=category,
            maturity=maturity,
            access_class=access_class,
            timeout=self.timeout,
        )

    def fetch_tools(
        self,
        *,
        format: str = "openai",
        module: Optional[str] = None,
        tier: Optional[str] = None,
    ) -> Dict[str, Any]:
        return fetch_tools(
            format=format,
            module=module,
            tier=tier,
            base_url=self.base_url,
            timeout=self.timeout,
        )

    # --- Authenticated endpoints ---

    def usage(self) -> Dict[str, Any]:
        return self._request("GET", f"{self.base_url}/v1/billing/usage")

    def x402_catalog(self) -> Dict[str, Any]:
        return _http_get_json(f"{self.base_url}/v1/x402/catalog", timeout=self.timeout)

    def create_mcp_scorecard(
        self,
        *,
        server_name: str,
        tools: List[Dict[str, Any]],
        version: Optional[str] = None,
        sign_receipt: bool = False,
    ) -> Dict[str, Any]:
        body: Dict[str, Any] = {"server_name": server_name, "tools": tools}
        if version:
            body["version"] = version
        if sign_receipt:
            body["sign_receipt"] = True
        url = _validate_http_url(f"{self.base_url}/v1/mcp/scorecard")
        req = urllib.request.Request(
            url,
            data=json.dumps(body).encode("utf-8"),
            headers={"Content-Type": "application/json", "Accept": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:  # nosec B310
            return json.loads(resp.read().decode("utf-8"))

    def get_mcp_scorecard(self, token: str) -> Dict[str, Any]:
        return _http_get_json(
            f"{self.base_url}/v1/mcp/scorecard?token={urllib.parse.quote(token)}",
            timeout=self.timeout,
        )

    def proxy_chat_completions(
        self,
        *,
        model: str,
        messages: List[Dict[str, Any]],
        provider: str = "openai",
        upstream_api_key: Optional[str] = None,
        restore_pii: bool = True,
        block_secrets: bool = False,
        dry_run: bool = False,
        sign_receipt: bool = False,
        max_tokens: Optional[int] = None,
        temperature: Optional[float] = None,
    ) -> Dict[str, Any]:
        clean_provider = (provider or "").strip().lower()
        if clean_provider not in ("openai", "anthropic", "gemini"):
            raise ValueError(f"Unsupported EU PII proxy provider: {clean_provider}. Allowed: openai, anthropic, gemini.")
        clean_model = (model or "").strip()
        if not clean_model or len(clean_model) > 128 or any(ord(ch) < 32 or ord(ch) == 127 for ch in clean_model):
            raise ValueError("Invalid model identifier for EU PII proxy (must be 1-128 printable characters).")
        if not isinstance(messages, list) or len(messages) == 0:
            raise ValueError("EU PII proxy requires a non-empty messages list.")

        body: Dict[str, Any] = {
            "provider": clean_provider,
            "model": clean_model,
            "messages": messages,
            "restore_pii": restore_pii,
            "block_secrets": block_secrets,
            "dry_run": dry_run,
        }
        if sign_receipt:
            body["sign_receipt"] = True
        if max_tokens is not None:
            body["max_tokens"] = max_tokens
        if temperature is not None:
            body["temperature"] = temperature

        extra: Optional[Dict[str, str]] = None
        if upstream_api_key and not dry_run:
            if any(ord(ch) < 32 or ord(ch) == 127 for ch in upstream_api_key):
                raise ValueError("Invalid X-Upstream-Api-Key header value (control characters rejected).")
            extra = {"X-Upstream-Api-Key": upstream_api_key}
        return self._request("POST", f"{self.base_url}/v1/proxy/chat/completions", body=body, extra_headers=extra)

    def proxy_openai(
        self,
        *,
        messages: List[Dict[str, Any]],
        model: str = "gpt-4o-mini",
        upstream_api_key: Optional[str] = None,
        restore_pii: bool = True,
        block_secrets: bool = True,
        dry_run: bool = False,
        sign_receipt: bool = False,
        max_tokens: Optional[int] = None,
        temperature: Optional[float] = None,
    ) -> Dict[str, Any]:
        key = upstream_api_key if upstream_api_key is not None else os.environ.get("OPENAI_API_KEY")
        return self.proxy_chat_completions(
            provider="openai",
            model=model,
            messages=messages,
            upstream_api_key=key,
            restore_pii=restore_pii,
            block_secrets=block_secrets,
            dry_run=dry_run,
            sign_receipt=sign_receipt,
            max_tokens=max_tokens,
            temperature=temperature,
        )

    def proxy_anthropic(
        self,
        *,
        messages: List[Dict[str, Any]],
        model: str = "claude-3-5-sonnet-latest",
        upstream_api_key: Optional[str] = None,
        restore_pii: bool = True,
        block_secrets: bool = True,
        dry_run: bool = False,
        sign_receipt: bool = False,
        max_tokens: Optional[int] = None,
        temperature: Optional[float] = None,
    ) -> Dict[str, Any]:
        key = upstream_api_key if upstream_api_key is not None else os.environ.get("ANTHROPIC_API_KEY")
        return self.proxy_chat_completions(
            provider="anthropic",
            model=model,
            messages=messages,
            upstream_api_key=key,
            restore_pii=restore_pii,
            block_secrets=block_secrets,
            dry_run=dry_run,
            sign_receipt=sign_receipt,
            max_tokens=max_tokens,
            temperature=temperature,
        )

    def proxy_gemini(
        self,
        *,
        messages: List[Dict[str, Any]],
        model: str = "gemini-2.5-flash",
        upstream_api_key: Optional[str] = None,
        restore_pii: bool = True,
        block_secrets: bool = True,
        dry_run: bool = False,
        sign_receipt: bool = False,
        max_tokens: Optional[int] = None,
        temperature: Optional[float] = None,
    ) -> Dict[str, Any]:
        key = upstream_api_key if upstream_api_key is not None else os.environ.get("GEMINI_API_KEY")
        return self.proxy_chat_completions(
            provider="gemini",
            model=model,
            messages=messages,
            upstream_api_key=key,
            restore_pii=restore_pii,
            block_secrets=block_secrets,
            dry_run=dry_run,
            sign_receipt=sign_receipt,
            max_tokens=max_tokens,
            temperature=temperature,
        )

    def preview_pii_redaction(
        self,
        *,
        messages: List[Dict[str, Any]],
        provider: str = "openai",
        model: str = "gpt-4o-mini",
        block_secrets: bool = True,
        sign_receipt: bool = False,
    ) -> Dict[str, Any]:
        return self.proxy_chat_completions(
            provider=provider,
            model=model,
            messages=messages,
            upstream_api_key=None,
            restore_pii=True,
            block_secrets=block_secrets,
            dry_run=True,
            sign_receipt=sign_receipt,
        )

    def remediate_iac(
        self,
        *,
        terraform_hcl: Optional[str] = None,
        kubernetes_yaml: Optional[str] = None,
        max_budget: Optional[float] = None,
        sign_receipt: bool = False,
    ) -> Dict[str, Any]:
        params: Dict[str, Any] = {}
        if terraform_hcl:
            params["terraform_hcl"] = terraform_hcl
        if kubernetes_yaml:
            params["kubernetes_yaml"] = kubernetes_yaml
        if max_budget is not None:
            params["max_budget"] = max_budget
        return self.execute("E-04", params, sign_receipt=sign_receipt)

    def execute(
        self,
        service_id: str,
        params: Optional[Dict[str, Any]] = None,
        *,
        sign_receipt: bool = False,
        dry_run: bool = False,
        async_mode: bool = False,
        idempotency_key: Optional[str] = None,
    ) -> Dict[str, Any]:
        idem = idempotency_key or f"dxupy-{secrets.token_hex(12)}"
        body: Dict[str, Any] = {
            "service_id": service_id,
            "params": params or {},
        }
        if sign_receipt:
            body["sign_receipt"] = True
        if dry_run:
            body["dry_run"] = True
        if async_mode:
            body["async"] = True
        return self._request(
            "POST",
            f"{self.base_url}/v1/execute",
            body=body,
            extra_headers={"Idempotency-Key": idem},
        )

    def submit_job(
        self,
        service_id: str,
        params: Optional[Dict[str, Any]] = None,
        *,
        sign_receipt: bool = False,
    ) -> Dict[str, Any]:
        body: Dict[str, Any] = {"service_id": service_id, "params": params or {}}
        if sign_receipt:
            body["sign_receipt"] = True
        return self._request("POST", f"{self.base_url}/v1/jobs", body=body)

    def get_job(self, job_id: str) -> Dict[str, Any]:
        return self._request("GET", f"{self.base_url}/v1/jobs/{urllib.parse.quote(job_id)}")

    def list_jobs(self, limit: int = 25) -> Dict[str, Any]:
        return self._request("GET", f"{self.base_url}/v1/jobs?limit={int(limit)}")

    def wait_for_job(
        self,
        job_id: str,
        *,
        poll_interval: float = 0.15,
        timeout: float = 60.0,
    ) -> Dict[str, Any]:
        deadline = time.monotonic() + timeout
        while time.monotonic() <= deadline:
            job = self.get_job(job_id)
            if job.get("status") in ("completed", "failed"):
                return job
            time.sleep(poll_interval)
        raise DexmondAPIError(f"Timed out waiting for async job {job_id} after {timeout}s", status=408)

    def execute_pipeline(
        self,
        steps: Sequence[Dict[str, Any]],
        *,
        dry_run: bool = False,
        sign_receipt: bool = False,
    ) -> Dict[str, Any]:
        body: Dict[str, Any] = {"steps": list(steps)}
        if dry_run:
            body["dry_run"] = True
        if sign_receipt:
            body["sign_receipt"] = True
        return self._request("POST", f"{self.base_url}/v1/execute/pipeline", body=body)

    # --- Typed v1.4 Service Convenience Helpers ---

    def verify_pilot_release(
        self,
        manifest: Dict[str, Any],
        *,
        target_environment: str = "simulation",
        artifact_b64: Optional[str] = None,
        telemetry_chain: Optional[List[Dict[str, Any]]] = None,
        sign_receipt: bool = False,
        dry_run: bool = False,
        idempotency_key: Optional[str] = None,
    ) -> Dict[str, Any]:
        """B-12 (`pilot-release-verify`): AUTODRONE pilot release stage-gate & telemetry chain verifier."""
        params: Dict[str, Any] = {
            "manifest": manifest,
            "target_environment": target_environment,
        }
        if artifact_b64 is not None:
            params["artifact_b64"] = artifact_b64
        if telemetry_chain is not None:
            params["telemetry_chain"] = telemetry_chain
        return self.execute(
            "B-12",
            params,
            sign_receipt=sign_receipt,
            dry_run=dry_run,
            idempotency_key=idempotency_key,
        )

    def inspect_apk(
        self,
        apk_b64: str,
        *,
        filename: Optional[str] = None,
        sign_receipt: bool = False,
        dry_run: bool = False,
        idempotency_key: Optional[str] = None,
    ) -> Dict[str, Any]:
        """B-13 (`android-apk-inspect` / `prolab.apk_inspect`): Pure-memory static Android APK security audit."""
        params: Dict[str, Any] = {"apk_b64": apk_b64}
        if filename is not None:
            params["filename"] = filename
        return self.execute(
            "B-13",
            params,
            sign_receipt=sign_receipt,
            dry_run=dry_run,
            idempotency_key=idempotency_key,
        )

    def validate_drone_mission(
        self,
        waypoints: List[Dict[str, Any]],
        *,
        geofence: Optional[List[Dict[str, Any]]] = None,
        obstacles: Optional[List[Dict[str, Any]]] = None,
        envelope: Optional[Dict[str, Any]] = None,
        battery: Optional[Dict[str, Any]] = None,
        failsafes: Optional[Dict[str, Any]] = None,
        sign_receipt: bool = False,
        dry_run: bool = False,
        idempotency_key: Optional[str] = None,
    ) -> Dict[str, Any]:
        """I-05 (`drone-mission-validate`): AUTODRONE pre-flight geofence, obstacle, battery RTH & failsafe auditor."""
        params: Dict[str, Any] = {"waypoints": waypoints}
        if geofence is not None:
            params["geofence"] = geofence
        if obstacles is not None:
            params["obstacles"] = obstacles
        if envelope is not None:
            params["envelope"] = envelope
        if battery is not None:
            params["battery"] = battery
        if failsafes is not None:
            params["failsafes"] = failsafes
        return self.execute(
            "I-05",
            params,
            sign_receipt=sign_receipt,
            dry_run=dry_run,
            idempotency_key=idempotency_key,
        )

    def plan_drone_route(
        self,
        start: Dict[str, Any],
        goal: Dict[str, Any],
        *,
        obstacles: Optional[List[Dict[str, Any]]] = None,
        bounds: Optional[Dict[str, Any]] = None,
        resolution_m: Optional[float] = None,
        clearance_m: Optional[float] = None,
        sign_receipt: bool = False,
        dry_run: bool = False,
        idempotency_key: Optional[str] = None,
    ) -> Dict[str, Any]:
        """I-06 (`drone-route-plan`): AUTODRONE bounded 3D A* obstacle-aware waypoint planner."""
        params: Dict[str, Any] = {"start": start, "goal": goal}
        if obstacles is not None:
            params["obstacles"] = obstacles
        if bounds is not None:
            params["bounds"] = bounds
        if resolution_m is not None:
            params["resolution_m"] = resolution_m
        if clearance_m is not None:
            params["clearance_m"] = clearance_m
        return self.execute(
            "I-06",
            params,
            sign_receipt=sign_receipt,
            dry_run=dry_run,
            idempotency_key=idempotency_key,
        )

    def compile_sentinel_policy(
        self,
        rules: List[Dict[str, Any]],
        *,
        targets: Optional[List[str]] = None,
        policy_name: Optional[str] = None,
        namespace: Optional[str] = None,
        pod_selector: Optional[Dict[str, str]] = None,
        sign_receipt: bool = False,
        dry_run: bool = False,
        idempotency_key: Optional[str] = None,
    ) -> Dict[str, Any]:
        """I-08 (`sentinel-policy-compile` / `sentinel.policy_compile`): Sentinel 2.0 firewall & K8s NetworkPolicy compiler."""
        params: Dict[str, Any] = {"rules": rules}
        if targets is not None:
            params["targets"] = targets
        if policy_name is not None:
            params["policy_name"] = policy_name
        if namespace is not None:
            params["namespace"] = namespace
        if pod_selector is not None:
            params["pod_selector"] = pod_selector
        return self.execute(
            "I-08",
            params,
            sign_receipt=sign_receipt,
            dry_run=dry_run,
            idempotency_key=idempotency_key,
        )

    # --- Stateless Streamable-HTTP MCP (POST /mcp, MCP 2025-06-18) ---

    def mcp_request(
        self,
        method: str,
        params: Optional[Dict[str, Any]] = None,
        *,
        require_auth: bool = False,
        sign_receipt: bool = False,
        protocol_version: str = "2025-06-18",
    ) -> Dict[str, Any]:
        """Send a JSON-RPC 2.0 request to Streamable-HTTP `POST /mcp` (credentials in headers only)."""
        if require_auth and not self.api_key:
            raise DexmondAPIError("Missing Dexmond API key. Set DEXMOND_API_KEY or pass api_key.", status=401)
        headers: Dict[str, str] = {
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": _USER_AGENT,
            "MCP-Protocol-Version": protocol_version,
        }
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        if sign_receipt:
            headers["X-Dexmond-Sign-Receipt"] = "true"
        payload: Dict[str, Any] = {
            "jsonrpc": "2.0",
            "id": f"dxmcp-{secrets.token_hex(8)}",
            "method": method,
        }
        if params is not None:
            payload["params"] = params
        url = _validate_http_url(f"{self.base_url}/v1/mcp")
        req = urllib.request.Request(
            url,
            data=json.dumps(payload).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:  # nosec B310
                parsed = json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            raw = exc.read().decode("utf-8", errors="replace")
            try:
                err_doc = json.loads(raw)
            except Exception:
                err_doc = None
            msg = (
                (err_doc.get("error", {}).get("message") if isinstance(err_doc.get("error"), dict) else err_doc.get("message"))
                if isinstance(err_doc, dict)
                else f"Dexmond MCP HTTP {exc.code}"
            )
            raise DexmondAPIError(str(msg or f"Dexmond MCP HTTP {exc.code}"), status=exc.code, payload=err_doc or raw) from exc
        if isinstance(parsed, dict) and parsed.get("error"):
            err = parsed["error"]
            raise DexmondAPIError(str(err.get("message", "MCP JSON-RPC error")), status=400, payload=parsed)
        return parsed.get("result", parsed) if isinstance(parsed, dict) else {"result": parsed}

    def mcp_initialize(
        self,
        client_info: Optional[Dict[str, str]] = None,
        *,
        protocol_version: str = "2025-06-18",
    ) -> Dict[str, Any]:
        """Perform an unauthenticated MCP `initialize` handshake against `POST /mcp`."""
        return self.mcp_request(
            "initialize",
            {
                "protocolVersion": protocol_version,
                "capabilities": {},
                "clientInfo": client_info or {"name": "dexmond-sdk-python", "version": "3.7.0"},
            },
            require_auth=False,
            protocol_version=protocol_version,
        )

    def mcp_list_tools(self) -> List[Dict[str, Any]]:
        """List all annotated MCP tools exposed by `POST /mcp` (no API key required)."""
        res = self.mcp_request("tools/list", {}, require_auth=False)
        tools = res.get("tools", [])
        return tools if isinstance(tools, list) else []

    def mcp_call_tool(
        self,
        name: str,
        arguments: Optional[Dict[str, Any]] = None,
        *,
        sign_receipt: bool = False,
    ) -> Dict[str, Any]:
        """Call a tool via Streamable-HTTP `POST /mcp`. Raises `DexmondAPIError` on `isError`."""
        require_auth = name != "dexmond_discover_modules"
        result = self.mcp_request(
            "tools/call",
            {"name": name, "arguments": arguments or {}},
            require_auth=require_auth,
            sign_receipt=sign_receipt,
        )
        if result.get("isError"):
            sc = result.get("structuredContent") if isinstance(result.get("structuredContent"), dict) else {}
            code = sc.get("error", "")
            status = 401 if code == "UNAUTHORIZED" else (403 if code in ("PLAN_UPGRADE_REQUIRED", "SERVICE_INTERNAL_ONLY") else 400)
            raise DexmondAPIError(str(sc.get("message") or code or f"MCP tool {name} returned error"), status=status, payload=result)
        sc = result.get("structuredContent")
        return sc if isinstance(sc, dict) else result

    def shield_chat(
        self,
        model: str,
        messages: List[Dict[str, Any]],
        *,
        provider: Optional[str] = None,
        provider_key: str = "",
        block_prompt_injection: bool = True,
        block_secrets: bool = False,
        restore_pii: bool = True,
        sign_receipt: bool = False,
        dry_run: bool = False,
        max_tokens: Optional[int] = None,
        temperature: Optional[float] = None,
        custom_patterns: Optional[List[Dict[str, str]]] = None,
    ) -> Dict[str, Any]:
        """Call EU Sovereign Zero-Retention AI Shield Proxy (`POST /v1/shield/chat/completions`)."""
        body: Dict[str, Any] = {
            "model": model,
            "messages": messages,
            "block_prompt_injection": bool(block_prompt_injection),
            "block_secrets": bool(block_secrets),
            "restore_pii": bool(restore_pii),
            "sign_receipt": bool(sign_receipt),
            "dry_run": bool(dry_run),
        }
        if provider:
            body["provider"] = provider
        if max_tokens is not None:
            body["max_tokens"] = int(max_tokens)
        if temperature is not None:
            body["temperature"] = float(temperature)
        if custom_patterns is not None:
            body["custom_patterns"] = custom_patterns
        extra_headers = {"X-Provider-Key": provider_key} if provider_key else None
        return self._request("POST", f"{self.base_url}/v1/shield/chat/completions", body=body, extra_headers=extra_headers)

    def shield_chat_stream(
        self,
        model: str,
        messages: List[Dict[str, Any]],
        *,
        provider: Optional[str] = None,
        provider_key: str = "",
        block_prompt_injection: bool = True,
        block_secrets: bool = False,
        restore_pii: bool = True,
        sign_receipt: bool = False,
        max_tokens: Optional[int] = None,
        temperature: Optional[float] = None,
        custom_patterns: Optional[List[Dict[str, str]]] = None,
    ):
        """Stream SSE chunks from EU Sovereign AI Shield Proxy (`POST /v1/shield/chat/completions`, `stream=True`)."""
        if not self.api_key:
            raise DexmondAPIError("Missing Dexmond API key. Set DEXMOND_API_KEY or pass api_key.", status=401)
        body: Dict[str, Any] = {
            "model": model,
            "messages": messages,
            "stream": True,
            "block_prompt_injection": bool(block_prompt_injection),
            "block_secrets": bool(block_secrets),
            "restore_pii": bool(restore_pii),
            "sign_receipt": bool(sign_receipt),
        }
        if provider:
            body["provider"] = provider
        if max_tokens is not None:
            body["max_tokens"] = int(max_tokens)
        if temperature is not None:
            body["temperature"] = float(temperature)
        if custom_patterns is not None:
            body["custom_patterns"] = custom_patterns
        headers = {
            "Content-Type": "application/json",
            "Accept": "text/event-stream",
            "User-Agent": _USER_AGENT,
            "X-Dexmond-Key": self.api_key,
            "X-API-Key": self.api_key,
        }
        if provider_key:
            headers["X-Provider-Key"] = provider_key
        validated_url = _validate_http_url(f"{self.base_url}/v1/shield/chat/completions")
        req = urllib.request.Request(validated_url, data=json.dumps(body).encode("utf-8"), headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:  # nosec B310
                for raw_line in resp:
                    line = raw_line.decode("utf-8", errors="replace").strip()
                    if not line.startswith("data:"):
                        continue
                    data = line[5:].strip()
                    if data == "[DONE]":
                        return
                    if data:
                        try:
                            yield json.loads(data)
                        except Exception:
                            continue
        except urllib.error.HTTPError as exc:
            raw = exc.read().decode("utf-8", errors="replace")
            try:
                parsed = json.loads(raw)
            except Exception:
                parsed = None
            msg = (parsed.get("message") or parsed.get("error")) if isinstance(parsed, dict) else f"Dexmond Shield Stream HTTP {exc.code}"
            raise DexmondAPIError(str(msg), status=exc.code, payload=parsed or raw) from exc

    def shield_mcp(
        self,
        upstream_url: str,
        rpc: Dict[str, Any],
        *,
        lockfile: Optional[Dict[str, Any]] = None,
        policy: Optional[Dict[str, Any]] = None,
        sign_receipt: bool = False,
        alert_email: Optional[str] = None,
        upstream_authorization: str = "",
        upstream_headers: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        """Proxy an MCP JSON-RPC 2.0 request through the EU Sovereign MCP Security Gateway (`POST /v1/shield/mcp`)."""
        body: Dict[str, Any] = {
            "upstream_url": upstream_url,
            "rpc": rpc,
            "sign_receipt": bool(sign_receipt),
        }
        if lockfile is not None:
            body["lockfile"] = lockfile
        if policy is not None:
            body["policy"] = policy
        if alert_email:
            body["alert_email"] = alert_email
        if upstream_headers:
            body["upstream_headers"] = upstream_headers
        extra_headers = {"X-Upstream-Authorization": upstream_authorization} if upstream_authorization else None
        return self._request("POST", f"{self.base_url}/v1/shield/mcp", body=body, extra_headers=extra_headers)

    def _request(
        self,
        method: str,
        url: str,
        body: Optional[Dict[str, Any]] = None,
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        if not self.api_key:
            raise DexmondAPIError("Missing Dexmond API key. Set DEXMOND_API_KEY or pass api_key.", status=401)
        data = json.dumps(body).encode("utf-8") if body is not None else None
        headers = {
            "Content-Type": "application/json",
            "User-Agent": _USER_AGENT,
            "X-Dexmond-Key": self.api_key,
            "X-API-Key": self.api_key,
            **(extra_headers or {}),
        }
        validated_url = _validate_http_url(url)
        last_err: Optional[Exception] = None
        for attempt in range(self.max_retries + 1):
            req = urllib.request.Request(validated_url, data=data, headers=headers, method=method)
            try:
                with urllib.request.urlopen(req, timeout=self.timeout) as resp:  # nosec B310
                    return json.loads(resp.read().decode("utf-8"))
            except urllib.error.HTTPError as exc:
                raw = exc.read().decode("utf-8", errors="replace")
                try:
                    parsed = json.loads(raw)
                except Exception:
                    parsed = None
                if exc.code in (429, 503) and attempt < self.max_retries:
                    wait_sec = min(5.0, float((parsed or {}).get("retry_after", attempt + 1)))
                    time.sleep(wait_sec)
                    continue
                msg = (
                    (parsed.get("message") or parsed.get("error"))
                    if isinstance(parsed, dict)
                    else f"Dexmond Unified API HTTP {exc.code}"
                )
                raise DexmondAPIError(str(msg), status=exc.code, payload=parsed or raw) from exc
            except Exception as exc:
                last_err = exc
                if attempt >= self.max_retries:
                    raise
                time.sleep(1.0)
        raise DexmondAPIError(str(last_err or "Request failed"))
