"""Official zero-dependency Python SDK for the Dexmond Commercial & Unified API v1.4 Platform (v3.10.0)."""

from __future__ import annotations

import json
import os
import secrets
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, List, Optional

from ._url import _validate_http_url
from .errors import DexmondAPIError
from .unified import (
    DEFAULT_UNIFIED_BASE_URL,
    DexmondUnifiedClient,
    discover_modules,
    fetch_tools,
    get_billing_economics,
)


class _Namespace:
    def __init__(self, client: "DexmondClient", service: str) -> None:
        self._client = client
        self._service = service

    def _call(
        self,
        operation: str,
        payload: Optional[Dict[str, Any]] = None,
        units: int = 1,
        idempotency_key: Optional[str] = None,
    ) -> Dict[str, Any]:
        return self._client.call(
            self._service,
            operation,
            payload or {},
            units=units,
            idempotency_key=idempotency_key,
        )


class ShieldAPI(_Namespace):
    def dlp_scan(self, text: str, include_pii: bool = True, redact: bool = True) -> Dict[str, Any]:
        return self._call("dlp_scan", {"text": text, "include_pii": include_pii, "redact": redact})

    def dlp_batch(self, items: List[Any], include_pii: bool = True, redact: bool = True) -> Dict[str, Any]:
        return self._call(
            "dlp_batch",
            {"items": items, "include_pii": include_pii, "redact": redact},
            units=max(1, min(50, len(items))),
        )

    def prompt_guard(self, text: str, deep_scan: bool = False) -> Dict[str, Any]:
        body: Dict[str, Any] = {"text": text}
        if deep_scan:
            body["deep_scan"] = True
        return self._call("prompt_guard", body)

    def mcp_audit(self, manifest_or_tools: Any) -> Dict[str, Any]:
        if isinstance(manifest_or_tools, str):
            body: Dict[str, Any] = {"json": manifest_or_tools}
        elif isinstance(manifest_or_tools, list):
            body = {"tools": manifest_or_tools}
        else:
            body = dict(manifest_or_tools or {})
        return self._call("mcp_audit", body)

    def artifact_inspect(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        return self._call("artifact_inspect", payload)

    def domain_audit(self, domain: str) -> Dict[str, Any]:
        return self._call("domain_audit", {"domain": domain})


class CypherNightAPI(_Namespace):
    def encrypt(self, plaintext: str, passphrase: str, aad: str = "") -> Dict[str, Any]:
        return self._call("encrypt", {"plaintext": plaintext, "passphrase": passphrase, "aad": aad})

    def decrypt(self, envelope: Dict[str, Any], passphrase: str, aad: str = "") -> Dict[str, Any]:
        return self._call("decrypt", {"envelope": envelope, "passphrase": passphrase, "aad": aad})

    def sign(self, message: str, secret_key_base64: Optional[str] = None) -> Dict[str, Any]:
        body: Dict[str, Any] = {"message": message}
        if secret_key_base64:
            body["secret_key_base64"] = secret_key_base64
        return self._call("sign", body)

    def verify(self, message: str, public_key_base64: str, signature_base64: str) -> Dict[str, Any]:
        return self._call(
            "verify",
            {"message": message, "public_key_base64": public_key_base64, "signature_base64": signature_base64},
        )

    def archive_inspect(self, content_base64: str, filename: str = "archive.zip") -> Dict[str, Any]:
        return self._call("archive_inspect", {"content_base64": content_base64, "filename": filename})

    def stego_detect(self, content_base64: str) -> Dict[str, Any]:
        return self._call("stego_detect", {"content_base64": content_base64})


class MieAPI(_Namespace):
    def scan_static(
        self,
        *,
        text: Optional[str] = None,
        content_base64: Optional[str] = None,
        filename: str = "sample.bin",
    ) -> Dict[str, Any]:
        body: Dict[str, Any] = {"filename": filename}
        if text is not None:
            body["text"] = text
        if content_base64 is not None:
            body["content_base64"] = content_base64
        return self._call("scan_static", body)

    def hash_reputation(self, digest: str) -> Dict[str, Any]:
        return self._call("hash_reputation", {"hash": digest})

    def hash_batch(self, hashes: List[str]) -> Dict[str, Any]:
        units = max(1, (min(100, len(hashes)) + 9) // 10)
        return self._call("hash_batch", {"hashes": hashes}, units=units)

    def deep_scan(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        return self._call("deep_scan", payload)


class DexmondClient:
    """Zero-dependency client for https://dexmond.com/api/v1/commerce.php."""

    def __init__(
        self,
        api_key: Optional[str] = None,
        base_url: Optional[str] = None,
        unified_base_url: Optional[str] = None,
        timeout: float = 30.0,
        max_retries: int = 2,
    ) -> None:
        self.api_key = api_key if api_key is not None else os.environ.get("DEXMOND_API_KEY", "")
        self.base_url = _validate_http_url(
            (base_url or os.environ.get("DEXMOND_API_BASE") or "https://dexmond.com").rstrip("/")
        )
        self.unified_base_url = _validate_http_url(
            (unified_base_url or os.environ.get("DEXMOND_UNIFIED_API_BASE") or DEFAULT_UNIFIED_BASE_URL).rstrip("/")
        )
        self.timeout = timeout
        self.max_retries = max_retries

        self.shield = ShieldAPI(self, "shield")
        self.cyphernight = CypherNightAPI(self, "cyphernight")
        self.mie = MieAPI(self, "mie")

    def status(self) -> Dict[str, Any]:
        url = _validate_http_url(f"{self.base_url}/api/status.php")
        req = urllib.request.Request(url, method="GET")
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:  # nosec B310
            return json.loads(resp.read().decode("utf-8"))

    def demo(self, demo_op: str, payload: Dict[str, Any]) -> Dict[str, Any]:
        """Run a zero-signup public demo operation against /api/demo.php (rate-limited)."""
        url = _validate_http_url(f"{self.base_url}/api/demo.php")
        data = json.dumps({"demo": demo_op, "input": payload}).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=data,
            headers={"Content-Type": "application/json", "User-Agent": "dexmond-sdk-python/3.10.0"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:  # nosec B310
            return json.loads(resp.read().decode("utf-8"))

    def prompt_guard(self, text: str, deep_scan: bool = False) -> Dict[str, Any]:
        return self.shield.prompt_guard(text, deep_scan=deep_scan)

    def mcp_audit(self, manifest_or_tools: Any) -> Dict[str, Any]:
        return self.shield.mcp_audit(manifest_or_tools)

    def dlp_scan(self, text: str, include_pii: bool = True, redact: bool = True) -> Dict[str, Any]:
        return self.shield.dlp_scan(text, include_pii=include_pii, redact=redact)

    def echo(self) -> Dict[str, Any]:
        return self.call("gateway", "echo", {})

    def catalog(self) -> Dict[str, Any]:
        return self.call("catalog", "specs", {})

    def prolab_apk_inspect(self, content_base64: str) -> Dict[str, Any]:
        return self.call("prolab", "apk_inspect", {"content_base64": content_base64})

    def sqlalpha_audit(self, sql: str) -> Dict[str, Any]:
        return self.call("sqlalpha", "audit", {"sql": sql})

    def sqlalpha_generate(self, question: str, schema_ddl: str = "", dialect: str = "postgresql") -> Dict[str, Any]:
        return self.call("sqlalpha", "generate", {"question": question, "schema_ddl": schema_ddl, "dialect": dialect})

    def elysium_decay_forecast(self, **kwargs: Any) -> Dict[str, Any]:
        return self.call("elysium", "decay_forecast", kwargs)

    def law_gdpr_screen(self, text: str, mode: str = "deterministic") -> Dict[str, Any]:
        payload: Dict[str, Any] = {"text": text}
        if mode != "deterministic":
            payload["mode"] = mode
        return self.call("law", "gdpr_screen", payload)

    def sentinel_policy_compile(self, rules: List[Dict[str, Any]], **kwargs: Any) -> Dict[str, Any]:
        return self.call("sentinel", "policy_compile", {"rules": rules, **kwargs})

    # STRICTLY ANALYSIS-ONLY (no trade execution, not financial advice)
    def intellidex_analyze(self, prices: List[float], symbol: str = "SERIES", **kwargs: Any) -> Dict[str, Any]:
        return self.call("intellidex", "analyze", {"symbol": symbol, "prices": prices, **kwargs})

    def polyclaw_analyze(self, outcomes: List[Dict[str, Any]], **kwargs: Any) -> Dict[str, Any]:
        return self.call("polyclaw", "analyze", {"outcomes": outcomes, **kwargs})

    def orbital_intel(self, **kwargs: Any) -> Dict[str, Any]:
        return self.call("intel", "orbital", kwargs)

    def global_risk(self, **kwargs: Any) -> Dict[str, Any]:
        return self.call("intel", "global_risk", kwargs)

    def shielded_ai(self, prompt: str, **kwargs: Any) -> Dict[str, Any]:
        return self.call("ai", "shielded_complete", {"prompt": prompt, **kwargs})

    def r3d_verify_domain(self, domain: str, action: str = "challenge") -> Dict[str, Any]:
        return self.call("r3d", "verify_domain", {"domain": domain, "action": action})

    def r3d_authorized_assessment(self, domain: str, profile: str = "passive_headers_tls", **kwargs: Any) -> Dict[str, Any]:
        return self.call("r3d", "authorized_assessment", {"domain": domain, "profile": profile, **kwargs})

    def job_get(self, job_id: str) -> Dict[str, Any]:
        return self._request("GET", f"{self.base_url}/api/v1/jobs.php?id={urllib.parse.quote(job_id)}")

    def call(
        self,
        service: str,
        operation: str,
        payload: Optional[Dict[str, Any]] = None,
        units: int = 1,
        idempotency_key: Optional[str] = None,
    ) -> Dict[str, Any]:
        idem = idempotency_key or f"dxpy-{secrets.token_hex(12)}"
        body = {"service": service, "operation": operation, "units": units, "input": payload or {}}
        return self._request(
            "POST",
            f"{self.base_url}/api/v1/commerce.php",
            body=body,
            extra_headers={"Idempotency-Key": idem},
        )

    def list_modules(
        self,
        *,
        module: Optional[str] = None,
        category: Optional[str] = None,
        access_class: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Discover verified Dexmond operational modules & access classes (/api/v1/modules.php)."""
        params = {}
        if module:
            params["module"] = module
        if category:
            params["category"] = category
        if access_class:
            params["access_class"] = access_class
        qs = f"?{urllib.parse.urlencode(params)}" if params else ""
        url = _validate_http_url(f"{self.base_url}/api/v1/modules.php{qs}")
        req = urllib.request.Request(
            url,
            headers={"Accept": "application/json", "User-Agent": "dexmond-sdk-python/3.10.0"},
            method="GET",
        )
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:  # nosec B310
            return json.loads(resp.read().decode("utf-8"))

    def get_module(self, module_id: str) -> Optional[Dict[str, Any]]:
        mods = self.list_modules(module=module_id).get("modules") or []
        return mods[0] if mods else None

    def unified(self, *, base_url: Optional[str] = None, api_key: Optional[str] = None) -> DexmondUnifiedClient:
        """Return a DexmondUnifiedClient configured with this client's API key & unified_base_url."""
        return DexmondUnifiedClient(
            api_key=self.api_key if api_key is None else api_key,
            base_url=base_url or self.unified_base_url,
            timeout=self.timeout,
            max_retries=self.max_retries,
        )

    def discover_modules(
        self,
        *,
        base_url: Optional[str] = None,
        gateway: str = "auto",
        module: Optional[str] = None,
        category: Optional[str] = None,
        maturity: Optional[str] = None,
        access_class: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Discover operational modules from either /api/v1/modules.php or unified /v1/modules."""
        return discover_modules(
            base_url=base_url or self.base_url,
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
        base_url: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Fetch model-agnostic agent tool schemas from Unified API v1.4 (/v1/tools)."""
        return fetch_tools(
            format=format,
            module=module,
            tier=tier,
            base_url=base_url or self.unified_base_url,
            timeout=self.timeout,
        )

    def get_billing_economics(self, *, base_url: Optional[str] = None) -> Dict[str, Any]:
        """Fetch public unit economics & per-plan pricing from Unified API v1.4 (/v1/billing/economics)."""
        return get_billing_economics(base_url=base_url or self.unified_base_url, timeout=self.timeout)

    def verify_pilot_release(self, manifest: Dict[str, Any], **kwargs: Any) -> Dict[str, Any]:
        return self.unified().verify_pilot_release(manifest, **kwargs)

    def inspect_apk(self, apk_b64: str, **kwargs: Any) -> Dict[str, Any]:
        return self.unified().inspect_apk(apk_b64, **kwargs)

    def validate_drone_mission(self, waypoints: List[Dict[str, Any]], **kwargs: Any) -> Dict[str, Any]:
        return self.unified().validate_drone_mission(waypoints, **kwargs)

    def plan_drone_route(self, start: Dict[str, Any], goal: Dict[str, Any], **kwargs: Any) -> Dict[str, Any]:
        return self.unified().plan_drone_route(start, goal, **kwargs)

    def compile_sentinel_policy(self, rules: List[Dict[str, Any]], **kwargs: Any) -> Dict[str, Any]:
        return self.unified().compile_sentinel_policy(rules, **kwargs)

    def cloudcut_terraform_scan(self, params: Optional[Dict[str, Any]] = None, **kwargs: Any) -> Dict[str, Any]:
        """Run CloudCut Terraform Security Engine v2 (`POST /v1/cloudcut/terraform/scan`)."""
        return self.unified().cloudcut_terraform_scan(params, **kwargs)

    def get_cloudcut_scan(self, scan_id: str, **kwargs: Any) -> Dict[str, Any]:
        """Retrieve a tenant-isolated CloudCut Terraform v2 scan (`GET /v1/cloudcut/scans/{scan_id}`)."""
        return self.unified().get_cloudcut_scan(scan_id, **kwargs)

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
            "User-Agent": "dexmond-sdk-python/3.10.0",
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
                    wait = min(5.0, float((parsed or {}).get("retry_after", attempt + 1)))
                    time.sleep(wait)
                    continue
                msg = (parsed or {}).get("error") if isinstance(parsed, dict) else f"Dexmond API HTTP {exc.code}"
                raise DexmondAPIError(str(msg), status=exc.code, payload=parsed or raw) from exc
            except Exception as exc:
                last_err = exc
                if attempt >= self.max_retries:
                    raise
                time.sleep(1.0)
        raise DexmondAPIError(str(last_err or "Request failed"))
