"""First-class zero-dependency Python client & discovery helpers for Dexmond Unified Commercial API v1.4."""

from __future__ import annotations

import json
import os
import secrets
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, List, Optional, Sequence, Union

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
    req = urllib.request.Request(
        url,
        headers={"Accept": "application/json", "User-Agent": _USER_AGENT},
        method="GET",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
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
        self.base_url = (
            base_url or os.environ.get("DEXMOND_UNIFIED_API_BASE") or DEFAULT_UNIFIED_BASE_URL
        ).rstrip("/")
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

    def evaluate_neuropilot_sim(
        self,
        waypoints: List[Dict[str, Any]],
        *,
        obstacles: Optional[List[Dict[str, Any]]] = None,
        rta_limits: Optional[Dict[str, Any]] = None,
        wind_mps: Optional[float] = None,
        sensor_drift_m: Optional[float] = None,
        seed: Optional[int] = None,
        sign_receipt: bool = False,
        dry_run: bool = False,
        async_mode: bool = False,
        wait: bool = False,
        poll_interval: float = 0.15,
        wait_timeout: float = 60.0,
        idempotency_key: Optional[str] = None,
    ) -> Dict[str, Any]:
        """E-08 (`neuropilot-sim-eval`): NeuroPilot-X Runtime Assurance (RTA) deterministic kinematic simulation evaluator."""
        params: Dict[str, Any] = {"waypoints": waypoints}
        if obstacles is not None:
            params["obstacles"] = obstacles
        if rta_limits is not None:
            params["rta_limits"] = rta_limits
        if wind_mps is not None:
            params["wind_mps"] = wind_mps
        if sensor_drift_m is not None:
            params["sensor_drift_m"] = sensor_drift_m
        if seed is not None:
            params["seed"] = seed

        if wait:
            submitted = self.execute(
                "E-08",
                params,
                sign_receipt=sign_receipt,
                dry_run=dry_run,
                async_mode=True,
                idempotency_key=idempotency_key,
            )
            job_id = submitted.get("job_id") or submitted.get("id")
            if not job_id:
                return submitted
            return self.wait_for_job(str(job_id), poll_interval=poll_interval, timeout=wait_timeout)

        return self.execute(
            "E-08",
            params,
            sign_receipt=sign_receipt,
            dry_run=dry_run,
            async_mode=async_mode,
            idempotency_key=idempotency_key,
        )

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
        last_err: Optional[Exception] = None
        for attempt in range(self.max_retries + 1):
            req = urllib.request.Request(url, data=data, headers=headers, method=method)
            try:
                with urllib.request.urlopen(req, timeout=self.timeout) as resp:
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
