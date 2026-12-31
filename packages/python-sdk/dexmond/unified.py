"""First-class zero-dependency Python client & discovery helpers for Dexmond Unified Commercial API v1.4."""

from __future__ import annotations

import base64
import json
import math
import os
import re
import secrets
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, Iterator, List, Optional, Sequence, Tuple, Union

from ._url import (
    DNSSEC_COHORT_RE,
    DNSSEC_DOMAIN_RE,
    _validate_dnssec_alert_email,
    _validate_dnssec_cohort,
    _validate_dnssec_domain,
    _validate_dnssec_rrtype,
    _validate_dnssec_webhook_url,
    _validate_http_url,
)
from .errors import DexmondAPIError


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Fail-closed HTTP redirect handler (CWE-918 / CWE-522: never forward API keys across 3xx redirects)."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        raise DexmondAPIError(
            f"HTTP_REDIRECT_BLOCKED: Refusing HTTP {code} redirect to avoid forwarding credentials.",
            status=int(code or 302),
            payload={"error": "HTTP_REDIRECT_BLOCKED", "status": int(code or 302)},
        )


_NO_REDIRECT_OPENER = urllib.request.build_opener(_NoRedirectHandler)
_RESERVED_AUTH_HEADERS = frozenset({"x-dexmond-key", "x-api-key", "authorization", "content-type"})
_DEX_KEY_TOKEN_RE = re.compile(
    r"\b(?:dx_(?:live|test)_[A-Za-z0-9_-]{8,}|whsec_[A-Za-z0-9_-]{8,}|sk_live_[A-Za-z0-9_-]{8,}|ghp_[A-Za-z0-9]{16,}|(?:AKIA|ASIA)[0-9A-Z]{16})\b"
)
_DEFAULT_MAX_JSON_BYTES = 4 * 1024 * 1024
_SECRET_HEADER_NAMES = frozenset(
    {
        "authorization",
        "x-api-key",
        "x-dexmond-key",
        "x-openai-key",
        "x-anthropic-key",
        "x-gemini-key",
        "x-xai-key",
        "x-upstream-api-key",
        "x-upstream-authorization",
        "x-connector-credentials",
        "x-webhook-secret",
    }
)
_EMBEDDED_CRED_KEY_RE = re.compile(
    r"^(?:api[_-]?key|x[_-]?api[_-]?key|dexmond[_-]?key|x[_-]?dexmond[_-]?key|"
    r"openai[_-]?(?:api[_-]?)?key|x[_-]?openai[_-]?key|"
    r"anthropic[_-]?(?:api[_-]?)?key|x[_-]?anthropic[_-]?key|"
    r"gemini[_-]?(?:api[_-]?)?key|x[_-]?gemini[_-]?key|"
    r"xai[_-]?(?:api[_-]?)?key|x[_-]?xai[_-]?key|"
    r"upstream[_-]?api[_-]?key|client[_-]?secret|"
    r"webhook[_-]?secret|x[_-]?webhook[_-]?secret|origin[_-]?secret|"
    r"aws[_-]?secret[_-]?access[_-]?key|secret[_-]?access[_-]?key|"
    r"connector[_-]?credentials|x[_-]?connector[_-]?credentials|"
    r"access[_-]?token|refresh[_-]?token|bearer[_-]?token|auth[_-]?token|"
    r"session[_-]?token|claim[_-]?token|private[_-]?key|authorization|"
    r"credentials|password|passwd|pat|secret)$",
    re.IGNORECASE,
)


def _scrub_secret_obj(val: Any, api_key: str, extra_secrets: Sequence[str] = ()) -> Any:
    if isinstance(val, str):
        s = val
        if api_key and len(api_key) >= 8 and api_key in s:
            s = s.replace(api_key, "[REDACTED]")
        for sec in extra_secrets:
            if isinstance(sec, str) and len(sec) >= 6 and sec in s:
                s = s.replace(sec, "[REDACTED]")
        return _DEX_KEY_TOKEN_RE.sub("[REDACTED]", s)
    if isinstance(val, list):
        return [_scrub_secret_obj(x, api_key, extra_secrets) for x in val]
    if isinstance(val, dict):
        return {k: _scrub_secret_obj(v, api_key, extra_secrets) for k, v in val.items()}
    return val


def _collect_header_secrets(headers: Dict[str, str]) -> List[str]:
    out: List[str] = []
    for k, v in headers.items():
        if not isinstance(v, str) or not v.strip():
            continue
        if k.lower() in _SECRET_HEADER_NAMES:
            val = v.strip()
            out.append(val)
            if val.lower().startswith("bearer "):
                out.append(val[7:].strip())
    return out


def _assert_no_embedded_creds(val: Any, depth: int = 0) -> None:
    if depth > 10:
        raise ValueError("Params nesting depth exceeded security ceiling.")
    if isinstance(val, list):
        for item in val:
            _assert_no_embedded_creds(item, depth + 1)
    elif isinstance(val, dict):
        for k, v in val.items():
            if isinstance(k, str) and _EMBEDDED_CRED_KEY_RE.match(k.strip()):
                raise ValueError(
                    f'Embedded credential field "{k}" is forbidden in request body; '
                    "pass credentials strictly via HTTP headers (connector_credentials / webhook_secret)."
                )
            _assert_no_embedded_creds(v, depth + 1)

DEFAULT_UNIFIED_BASE_URL = "https://api.dexmond.com"
DEFAULT_COMMERCE_BASE_URL = "https://dexmond.com"
VALID_TOOL_FORMATS = frozenset({"openai", "claude", "gemini", "mcp"})
_USER_AGENT = "dexmond-sdk-python/3.11.0"
_OPENAI_DATA_PREFIXES = frozenset(
    {
        "files",
        "vector-stores",
        "batches",
        "fine-tuning",
        "evals",
        "containers",
        "conversations",
    }
)
_OPENAI_DATA_METHODS = frozenset({"GET", "POST", "DELETE"})
_HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9-]+$")
_ENCODED_TRAVERSAL_RE = re.compile(r"%2e%2e|%2f|%5c", re.IGNORECASE)
_ENCODED_SEG_RE = re.compile(r"%2e|%2f|%5c", re.IGNORECASE)
CLOUDCUT_SCAN_ID_RE = re.compile(r"\Acc_tf_[0-9a-f]{16}\Z")
CLOUDCUT_VALID_SEVERITIES = frozenset({"low", "medium", "high", "critical"})
CONNECTOR_PROVIDER_RE = re.compile(r"\A[a-z0-9][a-z0-9_-]{0,63}\Z")
DNSSEC_MAX_PORTFOLIO_DOMAINS = 25
DNSSEC_BADGE_FORMATS = frozenset({"svg", "shields", "json"})
DNSSEC_SVG_MAX_BYTES = 128 * 1024
__all__ = [
    "DEFAULT_UNIFIED_BASE_URL",
    "DEFAULT_COMMERCE_BASE_URL",
    "VALID_TOOL_FORMATS",
    "CLOUDCUT_SCAN_ID_RE",
    "CLOUDCUT_VALID_SEVERITIES",
    "CONNECTOR_PROVIDER_RE",
    "DNSSEC_DOMAIN_RE",
    "DNSSEC_COHORT_RE",
    "DexmondUnifiedClient",
    "discover_modules",
    "fetch_tools",
    "get_billing_economics",
]
_WIN_DRIVE_RE = re.compile(r"^[A-Za-z]:")


def _validate_connector_provider(provider: str) -> str:
    if not isinstance(provider, str):
        raise ValueError("Connector provider must be a non-empty slug string (e.g. 'github', 'slack').")
    clean = provider.strip().lower()
    if not CONNECTOR_PROVIDER_RE.fullmatch(clean):
        raise ValueError(
            f'Invalid connector provider "{provider}": must match ^[a-z0-9][a-z0-9_-]{{0,63}}$ '
            "(path traversal and special characters rejected)."
        )
    return clean


def _encode_connector_credentials_header(creds: Any) -> str:
    if creds is None:
        return ""
    if isinstance(creds, str):
        trimmed = creds.strip()
        if not trimmed:
            return ""
        return _validate_header_string(trimmed, "X-Connector-Credentials")
    if isinstance(creds, dict):
        if not creds:
            raise ValueError("connector_credentials dict must not be empty.")
        raw = json.dumps(creds, separators=(",", ":")).encode("utf-8")
        encoded = base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
        return _validate_header_string(encoded, "X-Connector-Credentials")
    raise ValueError("connector_credentials must be a dict or JSON/base64url string.")


def _validate_orbital_lifetime_params(
    *,
    norad_id: Optional[int] = None,
    line1: Optional[str] = None,
    line2: Optional[str] = None,
    duration_days: Optional[float] = None,
) -> Dict[str, Any]:
    has_l1 = line1 is not None
    has_l2 = line2 is not None
    has_norad = norad_id is not None
    if (has_l1 or has_l2) and (not isinstance(line1, str) or not isinstance(line2, str)):
        raise ValueError("line1 and line2 must both be 69-character TLE strings.")
    out: Dict[str, Any] = {}
    tle_catalog: Optional[int] = None
    if has_l1:
        if not isinstance(line1, str) or not isinstance(line2, str):
            raise ValueError("line1 and line2 must both be 69-character TLE strings.")
        l1 = line1.strip()
        l2 = line2.strip()
        if len(l1) != 69 or len(l2) != 69:
            raise ValueError("TLE lines must be exactly 69 characters.")
        digits = l1[2:7].strip()
        if digits.isdigit():
            tle_catalog = int(digits)
        out["line1"] = l1
        out["line2"] = l2
    if has_norad:
        if isinstance(norad_id, bool) or not isinstance(norad_id, int) or norad_id < 1 or norad_id > 99999:
            raise ValueError("norad_id must be an integer from 1 to 99999.")
        if has_l1 and tle_catalog is not None and tle_catalog != norad_id:
            raise ValueError("norad_id does not match the TLE catalog number.")
        out["norad_id"] = norad_id
    if not has_l1 and not has_norad:
        raise ValueError("Provide line1 and line2, or a norad_id.")
    if duration_days is not None:
        if (
            isinstance(duration_days, bool)
            or not isinstance(duration_days, (int, float))
            or not math.isfinite(duration_days)
            or duration_days < 1
            or duration_days > 30
        ):
            raise ValueError("duration_days must be a finite number from 1 to 30.")
        out["duration_days"] = duration_days
    return out


def _validate_cloudcut_scan_id(scan_id: str) -> str:
    if not isinstance(scan_id, str) or not CLOUDCUT_SCAN_ID_RE.fullmatch(scan_id):
        raise ValueError("Invalid CloudCut scan_id: expected exact format cc_tf_<16 lowercase hex chars>.")
    return scan_id


def _build_cloudcut_terraform_payload(
    params: Optional[Dict[str, Any]] = None,
    *,
    terraform_hcl: Optional[str] = None,
    terraform_json: Optional[Any] = None,
    terraform_files: Optional[List[Dict[str, str]]] = None,
    variables: Optional[Dict[str, Any]] = None,
    include_remediation_diffs: Optional[bool] = None,
    severity_threshold: Optional[str] = None,
    max_paths: Optional[int] = None,
    max_budget: Optional[float] = None,
    kubernetes_yaml: Optional[str] = None,
    sign_receipt: Optional[bool] = None,
) -> Dict[str, Any]:
    merged: Dict[str, Any] = {}
    if params is not None:
        if not isinstance(params, dict):
            raise ValueError("CloudCut Terraform scan params must be a dict.")
        merged.update(params)

    overrides: Dict[str, Any] = {
        "terraform_hcl": terraform_hcl,
        "terraform_json": terraform_json,
        "terraform_files": terraform_files,
        "variables": variables,
        "include_remediation_diffs": include_remediation_diffs,
        "severity_threshold": severity_threshold,
        "max_paths": max_paths,
        "max_budget": max_budget,
        "kubernetes_yaml": kubernetes_yaml,
        "sign_receipt": sign_receipt,
    }
    for k, v in overrides.items():
        if v is not None:
            merged[k] = v

    payload: Dict[str, Any] = {}
    has_tf_input = False

    hcl_val = merged.get("terraform_hcl")
    if hcl_val is not None:
        if not isinstance(hcl_val, str):
            raise ValueError("terraform_hcl must be a string.")
        if hcl_val.strip():
            payload["terraform_hcl"] = hcl_val
            has_tf_input = True

    tf_json = merged.get("terraform_json")
    if tf_json is not None:
        if isinstance(tf_json, str):
            if tf_json.strip():
                payload["terraform_json"] = tf_json
                has_tf_input = True
        elif isinstance(tf_json, dict):
            if tf_json:
                payload["terraform_json"] = tf_json
                has_tf_input = True
        else:
            raise ValueError("terraform_json must be a JSON string or dict.")

    tf_files = merged.get("terraform_files")
    if tf_files is not None:
        if not isinstance(tf_files, list):
            raise ValueError("terraform_files must be a list of {'path': str, 'content': str} dicts.")
        clean_files: List[Dict[str, str]] = []
        for entry in tf_files:
            if not isinstance(entry, dict):
                raise ValueError("Each terraform_files entry must be a dict with 'path' and 'content'.")
            epath = entry.get("path")
            econtent = entry.get("content")
            if not isinstance(epath, str) or not epath.strip() or not isinstance(econtent, str):
                raise ValueError("Each terraform_files entry requires string 'path' and string 'content'.")
            p = epath.strip()
            segs = re.split(r"[\\/]", p)
            if (
                _has_control_chars(p)
                or p.startswith("/")
                or p.startswith("\\")
                or _WIN_DRIVE_RE.match(p)
                or ".." in segs
            ):
                raise ValueError(f'Invalid terraform_files path "{p}": path traversal or absolute path rejected.')
            clean_files.append({"path": p, "content": econtent})
        if clean_files:
            payload["terraform_files"] = clean_files
            has_tf_input = True

    if not has_tf_input:
        raise ValueError(
            "CloudCut Terraform scan requires at least one Terraform input: "
            "terraform_hcl, terraform_json, or terraform_files."
        )

    vars_val = merged.get("variables")
    if vars_val is not None:
        if not isinstance(vars_val, dict):
            raise ValueError("variables must be a dict.")
        payload["variables"] = vars_val

    if "include_remediation_diffs" in merged and merged["include_remediation_diffs"] is not None:
        payload["include_remediation_diffs"] = bool(merged["include_remediation_diffs"])

    sev_val = merged.get("severity_threshold")
    if sev_val is not None:
        sev = str(sev_val).strip().lower()
        if sev not in CLOUDCUT_VALID_SEVERITIES:
            raise ValueError(
                f'Invalid severity_threshold "{sev_val}". Expected one of: low, medium, high, critical.'
            )
        payload["severity_threshold"] = sev

    mp_val = merged.get("max_paths")
    if mp_val is not None:
        if isinstance(mp_val, bool) or not isinstance(mp_val, int) or mp_val <= 0:
            raise ValueError("max_paths must be a positive integer.")
        payload["max_paths"] = mp_val

    mb_val = merged.get("max_budget")
    if mb_val is not None:
        if isinstance(mb_val, bool) or not isinstance(mb_val, (int, float)) or not math.isfinite(mb_val) or mb_val < 0:
            raise ValueError("max_budget must be a non-negative finite number.")
        payload["max_budget"] = mb_val

    k8s_val = merged.get("kubernetes_yaml")
    if k8s_val is not None:
        if not isinstance(k8s_val, str):
            raise ValueError("kubernetes_yaml must be a string.")
        if k8s_val.strip():
            payload["kubernetes_yaml"] = k8s_val

    sr_val = merged.get("sign_receipt")
    if sr_val is True:
        payload["sign_receipt"] = True
    elif sr_val is False:
        payload["sign_receipt"] = False

    return payload


def _has_control_chars(value: str) -> bool:
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in value)


def _validate_header_string(value: str, label: str) -> str:
    text = str(value)
    if _has_control_chars(text):
        raise ValueError(f"Invalid {label} header value (control characters rejected).")
    return text


def _sanitize_extra_headers(extra_headers: Optional[Dict[str, str]]) -> Dict[str, str]:
    out: Dict[str, str] = {}
    if not extra_headers:
        return out
    for k, v in extra_headers.items():
        if v is None or v == "":
            continue
        clean_name = _validate_header_string(k, "header name").strip()
        if not clean_name or not _HEADER_NAME_RE.match(clean_name):
            raise ValueError(f"Invalid HTTP header name: {clean_name}")
        if clean_name.lower() in _RESERVED_AUTH_HEADERS:
            continue
        out[clean_name] = _validate_header_string(v, clean_name)
    return out


def _validate_path_segment(value: str, field_name: str) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{field_name} must be a non-empty string.")
    text = value.strip()
    if (
        not text
        or len(text) > 256
        or _has_control_chars(text)
        or "/" in text
        or "\\" in text
        or text in (".", "..")
        or ".." in text
        or _ENCODED_SEG_RE.search(text)
    ):
        raise ValueError(f"Invalid {field_name}: path traversal or illegal characters rejected.")
    return text


def _validate_openai_data_path(resource_path: str) -> Tuple[str, str]:
    if not isinstance(resource_path, str) or not resource_path.strip():
        raise ValueError("resource_path must be a non-empty string.")
    raw = resource_path.strip()
    if (
        _has_control_chars(raw)
        or "://" in raw
        or raw.startswith("//")
        or "\\" in raw
        or ".." in raw
        or _ENCODED_TRAVERSAL_RE.search(raw)
    ):
        raise ValueError("Invalid OpenAI data resource_path: path traversal or protocol prefix rejected.")
    normalized = raw[1:] if raw.startswith("/") else raw
    if "?" in normalized:
        path_part, query_part = normalized.split("?", 1)
    else:
        path_part, query_part = normalized, ""
    if not path_part or "//" in path_part:
        raise ValueError("Invalid OpenAI data resource_path: empty or malformed path segments.")
    segments = path_part.split("/")
    if any(not seg or seg in (".", "..") for seg in segments):
        raise ValueError("Invalid OpenAI data resource_path: illegal path segment.")
    if segments[0] not in _OPENAI_DATA_PREFIXES:
        allowed = ", ".join(sorted(_OPENAI_DATA_PREFIXES))
        raise ValueError(f"Unsupported OpenAI data resource prefix {segments[0]!r}. Allowed: {allowed}.")
    return path_part, query_part


def _build_query(params: Dict[str, Optional[str]]) -> str:
    clean = {k: str(v).strip() for k, v in params.items() if v is not None and str(v).strip() != ""}
    return f"?{urllib.parse.urlencode(clean)}" if clean else ""


def _is_legacy_commerce_host(base_url: str) -> bool:
    try:
        host = (urllib.parse.urlparse(base_url).hostname or "").lower()
        return host in ("dexmond.com", "www.dexmond.com")
    except Exception:
        return False


def _read_bounded_bytes(stream: Any, max_bytes: int = _DEFAULT_MAX_JSON_BYTES) -> bytes:
    data = stream.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise DexmondAPIError(
            f"RESPONSE_TOO_LARGE: Upstream response exceeded {max_bytes} bytes.",
            status=502,
            payload={"error": "RESPONSE_TOO_LARGE"},
        )
    return data


def _http_get_json(url: str, timeout: float = 30.0, max_bytes: int = _DEFAULT_MAX_JSON_BYTES) -> Dict[str, Any]:
    validated_url = _validate_http_url(url)
    req = urllib.request.Request(
        validated_url,
        headers={"Accept": "application/json", "User-Agent": _USER_AGENT},
        method="GET",
    )
    try:
        with _NO_REDIRECT_OPENER.open(req, timeout=timeout) as resp:  # nosec B310
            return json.loads(_read_bounded_bytes(resp, max_bytes).decode("utf-8"))
    except urllib.error.HTTPError as exc:
        raw = exc.read(max_bytes + 1).decode("utf-8", errors="replace")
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


def _http_get_text(
    url: str,
    *,
    accept: str = "image/svg+xml",
    timeout: float = 30.0,
    max_bytes: int = DNSSEC_SVG_MAX_BYTES,
    api_key: str = "",
    extra_secrets: Sequence[str] = (),
) -> str:
    validated_url = _validate_http_url(url)
    req = urllib.request.Request(
        validated_url,
        headers={"Accept": accept, "User-Agent": _USER_AGENT},
        method="GET",
    )
    try:
        with _NO_REDIRECT_OPENER.open(req, timeout=timeout) as resp:  # nosec B310
            data = resp.read(max_bytes + 1)
            if len(data) > max_bytes:
                raise DexmondAPIError(
                    f"RESPONSE_TOO_LARGE: Upstream response exceeded {max_bytes} bytes.",
                    status=502,
                    payload={"error": "RESPONSE_TOO_LARGE"},
                )
            return data.decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        raw = exc.read(max_bytes + 1).decode("utf-8", errors="replace")
        try:
            parsed = json.loads(raw)
        except Exception:
            parsed = None
        msg = (
            (parsed.get("message") or parsed.get("error"))
            if isinstance(parsed, dict)
            else f"Dexmond API HTTP {exc.code}"
        )
        raise DexmondAPIError(
            str(_scrub_secret_obj(str(msg), api_key, extra_secrets)),
            status=exc.code,
            payload=_scrub_secret_obj(parsed or raw, api_key, extra_secrets),
        ) from exc


def _http_public_post_json(
    url: str,
    body: Dict[str, Any],
    *,
    timeout: float = 30.0,
    max_bytes: int = _DEFAULT_MAX_JSON_BYTES,
    extra_headers: Optional[Dict[str, str]] = None,
    api_key: str = "",
) -> Dict[str, Any]:
    validated_url = _validate_http_url(url)
    headers = {
        **_sanitize_extra_headers(extra_headers),
        "Content-Type": "application/json",
        "Accept": "application/json",
        "User-Agent": _USER_AGENT,
    }
    header_secrets = _collect_header_secrets(headers)
    req = urllib.request.Request(
        validated_url,
        data=json.dumps(body).encode("utf-8"),
        headers=headers,
        method="POST",
    )
    try:
        with _NO_REDIRECT_OPENER.open(req, timeout=timeout) as resp:  # nosec B310
            return json.loads(_read_bounded_bytes(resp, max_bytes).decode("utf-8"))
    except urllib.error.HTTPError as exc:
        raw = exc.read(max_bytes + 1).decode("utf-8", errors="replace")
        try:
            parsed = json.loads(raw)
        except Exception:
            parsed = None
        msg = (
            (parsed.get("message") or parsed.get("error"))
            if isinstance(parsed, dict)
            else f"Dexmond API HTTP {exc.code}"
        )
        raise DexmondAPIError(
            str(_scrub_secret_obj(str(msg), api_key, header_secrets)),
            status=exc.code,
            payload=_scrub_secret_obj(parsed or raw, api_key, header_secrets),
        ) from exc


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
    raw_base = (
        base_url
        or os.environ.get("DEXMOND_UNIFIED_API_BASE")
        or os.environ.get("DEXMOND_UNIFIED_API_URL")
        or DEFAULT_UNIFIED_BASE_URL
    ).rstrip("/")
    endpoint = raw_base if raw_base.endswith("/v1/tools") else f"{raw_base}/v1/tools"
    qs = _build_query({"format": fmt, "module": module, "tier": tier})
    return _http_get_json(f"{endpoint}{qs}", timeout=timeout)


def get_billing_economics(
    *,
    base_url: Optional[str] = None,
    timeout: float = 30.0,
) -> Dict[str, Any]:
    """Fetch public unit economics & per-plan pricing from Unified API v1.4 (`GET /v1/billing/economics`)."""
    raw_base = (
        base_url
        or os.environ.get("DEXMOND_UNIFIED_API_BASE")
        or os.environ.get("DEXMOND_UNIFIED_API_URL")
        or DEFAULT_UNIFIED_BASE_URL
    ).rstrip("/")
    endpoint = raw_base if raw_base.endswith("/v1/billing/economics") else f"{raw_base}/v1/billing/economics"
    return _http_get_json(endpoint, timeout=timeout)


class _CloudcutNamespace:
    def __init__(self, client: "DexmondUnifiedClient") -> None:
        self._client = client

    def terraform_scan(self, params: Optional[Dict[str, Any]] = None, **kwargs: Any) -> Dict[str, Any]:
        return self._client.cloudcut_terraform_scan(params, **kwargs)

    def get_scan(self, scan_id: str, **kwargs: Any) -> Dict[str, Any]:
        return self._client.get_cloudcut_scan(scan_id, **kwargs)


class _ConnectorsNamespace:
    def __init__(self, client: "DexmondUnifiedClient") -> None:
        self._client = client

    def list(self) -> Dict[str, Any]:
        return self._client.list_connectors()

    def health(self) -> Dict[str, Any]:
        return self._client.get_connectors_health()

    def describe(self, provider: str) -> Dict[str, Any]:
        return self._client.describe_connector(provider)

    def list_connections(self, *, extra_headers: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
        return self._client.list_connector_connections(extra_headers=extra_headers)

    def validate(self, provider: str, **kwargs: Any) -> Dict[str, Any]:
        return self._client.validate_connector(provider, **kwargs)

    def execute(self, provider: str, action: str, **kwargs: Any) -> Dict[str, Any]:
        return self._client.execute_connector(provider, action, **kwargs)

    def verify_webhook(self, provider: str, **kwargs: Any) -> Dict[str, Any]:
        return self._client.verify_connector_webhook(provider, **kwargs)


class _DnssecNamespace:
    def __init__(self, client: "DexmondUnifiedClient") -> None:
        self._client = client

    def check(
        self,
        domain: str,
        *,
        rrtype: Optional[str] = None,
        method: Optional[str] = None,
        authenticated: bool = False,
        sign_receipt: bool = False,
        dry_run: bool = False,
        idempotency_key: Optional[str] = None,
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        clean_domain = _validate_dnssec_domain(domain)
        clean_rrtype = _validate_dnssec_rrtype(rrtype) if rrtype not in (None, "") else None
        force_post = (method or "").upper() == "POST" or bool(clean_rrtype) or sign_receipt or dry_run
        headers = _sanitize_extra_headers(extra_headers)
        if idempotency_key:
            headers["Idempotency-Key"] = _validate_header_string(idempotency_key, "Idempotency-Key")
        if force_post:
            body: Dict[str, Any] = {"domain": clean_domain}
            if clean_rrtype:
                body["rrtype"] = clean_rrtype
            if sign_receipt:
                body["sign_receipt"] = True
            if dry_run:
                body["dry_run"] = True
            if self._client.api_key or authenticated:
                return self._client._request(
                    "POST",
                    f"{self._client.base_url}/v1/dnssec/check",
                    body=body,
                    extra_headers=headers or None,
                )
            return _http_public_post_json(
                f"{self._client.base_url}/v1/dnssec/check",
                body,
                timeout=self._client.timeout,
                extra_headers=headers or None,
                api_key=self._client.api_key,
            )
        url = f"{self._client.base_url}/v1/dnssec/check?domain={urllib.parse.quote(clean_domain, safe='')}"
        if self._client.api_key or authenticated:
            return self._client._request("GET", url, extra_headers=headers or None)
        return _http_get_json(url, timeout=self._client.timeout)

    def portfolio(
        self,
        domains: Sequence[str],
        *,
        sign_receipt: bool = False,
        dry_run: bool = False,
        idempotency_key: Optional[str] = None,
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        if not isinstance(domains, (list, tuple)) or len(domains) == 0 or len(domains) > DNSSEC_MAX_PORTFOLIO_DOMAINS:
            raise ValueError(
                f"INVALID_PORTFOLIO_DOMAINS: DNSSEC portfolio requires between 1 and {DNSSEC_MAX_PORTFOLIO_DOMAINS} domains."
            )
        cleaned_domains = [_validate_dnssec_domain(d) for d in domains]
        body: Dict[str, Any] = {"domains": cleaned_domains}
        if sign_receipt:
            body["sign_receipt"] = True
        if dry_run:
            body["dry_run"] = True
        headers = _sanitize_extra_headers(extra_headers)
        if idempotency_key:
            headers["Idempotency-Key"] = _validate_header_string(idempotency_key, "Idempotency-Key")
        return self._client._request(
            "POST",
            f"{self._client.base_url}/v1/dnssec/portfolio",
            body=body,
            extra_headers=headers or None,
        )

    def benchmark(self, cohort_id: Optional[str] = None) -> Dict[str, Any]:
        url = f"{self._client.base_url}/v1/dnssec/benchmark"
        if cohort_id not in (None, ""):
            cohort = _validate_dnssec_cohort(cohort_id)
            url = f"{url}?cohort={urllib.parse.quote(cohort, safe='')}"
        return _http_get_json(url, timeout=self._client.timeout)

    def badge(
        self,
        domain: str,
        *,
        format: str = "json",
        show_domain: Optional[Union[bool, int, str]] = None,
    ) -> Union[str, Dict[str, Any]]:
        clean_domain = _validate_dnssec_domain(domain)
        if not isinstance(format, str):
            raise ValueError(f"INVALID_BADGE_FORMAT: format must be a string (svg, shields, or json), got {type(format).__name__}.")
        fmt = format.strip().lower()
        if fmt not in DNSSEC_BADGE_FORMATS:
            raise ValueError(f"INVALID_BADGE_FORMAT: format must be one of svg, shields, json (got {format!r}).")
        params: Dict[str, Optional[str]] = {"domain": clean_domain, "format": fmt}
        if show_domain is not None:
            if show_domain in (True, 1, "1", "true"):
                params["show_domain"] = "1"
            elif show_domain in (False, 0, "0", "false"):
                params["show_domain"] = "0"
            else:
                raise ValueError("INVALID_PARAMS: show_domain must be a boolean or 0/1.")
        url = f"{self._client.base_url}/v1/dnssec/badge{_build_query(params)}"
        if fmt == "svg":
            return _http_get_text(
                url,
                accept="image/svg+xml",
                timeout=self._client.timeout,
                max_bytes=DNSSEC_SVG_MAX_BYTES,
                api_key=self._client.api_key,
            )
        return _http_get_json(url, timeout=self._client.timeout)

    def list_monitors(self, *, extra_headers: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
        headers = _sanitize_extra_headers(extra_headers)
        return self._client._request(
            "GET",
            f"{self._client.base_url}/v1/dnssec/monitors",
            extra_headers=headers or None,
        )

    def add_monitor(
        self,
        domain: str,
        *,
        alert_email: Optional[str] = None,
        webhook_url: Optional[str] = None,
        idempotency_key: Optional[str] = None,
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        clean_domain = _validate_dnssec_domain(domain)
        body: Dict[str, Any] = {"domain": clean_domain}
        if alert_email not in (None, ""):
            body["alert_email"] = _validate_dnssec_alert_email(alert_email)
        if webhook_url not in (None, ""):
            body["webhook_url"] = _validate_dnssec_webhook_url(webhook_url)
        headers = _sanitize_extra_headers(extra_headers)
        if idempotency_key:
            headers["Idempotency-Key"] = _validate_header_string(idempotency_key, "Idempotency-Key")
        return self._client._request(
            "POST",
            f"{self._client.base_url}/v1/dnssec/monitors",
            body=body,
            extra_headers=headers or None,
        )

    def remove_monitor(
        self,
        domain: str,
        *,
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        clean_domain = _validate_dnssec_domain(domain)
        headers = _sanitize_extra_headers(extra_headers)
        return self._client._request(
            "DELETE",
            f"{self._client.base_url}/v1/dnssec/monitors?domain={urllib.parse.quote(clean_domain, safe='')}",
            body=None,
            extra_headers=headers or None,
        )

    def submit_dispute(
        self,
        payload: Dict[str, Any],
        *,
        sign_receipt: bool = False,
        dry_run: bool = False,
        idempotency_key: Optional[str] = None,
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        if not isinstance(payload, dict):
            raise ValueError("INVALID_PARAMS: DNSSEC dispute payload must be a dict.")
        _assert_no_embedded_creds(payload)
        body = dict(payload)
        body["domain"] = _validate_dnssec_domain(payload.get("domain", ""))
        contact_email = payload.get("contact_email")
        if contact_email not in (None, ""):
            body["contact_email"] = _validate_dnssec_alert_email(contact_email)
        evidence_url = payload.get("evidence_url")
        if evidence_url not in (None, ""):
            body["evidence_url"] = _validate_dnssec_webhook_url(evidence_url)
        if sign_receipt:
            body["sign_receipt"] = True
        if dry_run:
            body["dry_run"] = True
        headers = _sanitize_extra_headers(extra_headers)
        if idempotency_key:
            headers["Idempotency-Key"] = _validate_header_string(idempotency_key, "Idempotency-Key")
        if self._client.api_key:
            return self._client._request(
                "POST",
                f"{self._client.base_url}/v1/dnssec/dispute",
                body=body,
                extra_headers=headers or None,
            )
        return _http_public_post_json(
            f"{self._client.base_url}/v1/dnssec/dispute",
            body,
            timeout=self._client.timeout,
            extra_headers=headers or None,
            api_key=self._client.api_key,
        )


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
            (
                base_url
                or os.environ.get("DEXMOND_UNIFIED_API_BASE")
                or os.environ.get("DEXMOND_UNIFIED_API_URL")
                or DEFAULT_UNIFIED_BASE_URL
            ).rstrip("/")
        )
        self.timeout = timeout
        self.max_retries = max_retries
        self.cloudcut = _CloudcutNamespace(self)
        self.connectors = _ConnectorsNamespace(self)
        self.dnssec = _DnssecNamespace(self)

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
        with _NO_REDIRECT_OPENER.open(req, timeout=self.timeout) as resp:  # nosec B310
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

    def cloudcut_terraform_scan(
        self,
        params: Optional[Dict[str, Any]] = None,
        *,
        terraform_hcl: Optional[str] = None,
        terraform_json: Optional[Any] = None,
        terraform_files: Optional[List[Dict[str, str]]] = None,
        variables: Optional[Dict[str, Any]] = None,
        include_remediation_diffs: Optional[bool] = None,
        severity_threshold: Optional[str] = None,
        max_paths: Optional[int] = None,
        max_budget: Optional[float] = None,
        kubernetes_yaml: Optional[str] = None,
        sign_receipt: Optional[bool] = None,
        idempotency_key: Optional[str] = None,
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        """Run CloudCut Multi-Cloud Terraform Security Engine v2 (`POST /v1/cloudcut/terraform/scan`).

        Validates that at least one Terraform input (`terraform_hcl`, `terraform_json`,
        or `terraform_files`) is provided before sending the request.
        """
        payload = _build_cloudcut_terraform_payload(
            params,
            terraform_hcl=terraform_hcl,
            terraform_json=terraform_json,
            terraform_files=terraform_files,
            variables=variables,
            include_remediation_diffs=include_remediation_diffs,
            severity_threshold=severity_threshold,
            max_paths=max_paths,
            max_budget=max_budget,
            kubernetes_yaml=kubernetes_yaml,
            sign_receipt=sign_receipt,
        )
        headers = _sanitize_extra_headers(extra_headers)
        headers["Idempotency-Key"] = (
            _validate_header_string(idempotency_key, "Idempotency-Key")
            if idempotency_key
            else f"cc-{secrets.token_hex(12)}"
        )
        return self._request(
            "POST",
            f"{self.base_url}/v1/cloudcut/terraform/scan",
            body=payload,
            extra_headers=headers,
        )

    def get_cloudcut_scan(
        self,
        scan_id: str,
        *,
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        """Retrieve a tenant-isolated CloudCut Terraform v2 scan (`GET /v1/cloudcut/scans/{scan_id}`).

        Strictly validates `^cc_tf_[0-9a-f]{16}$` client-side to prevent path injection.
        """
        valid_id = _validate_cloudcut_scan_id(scan_id)
        headers = _sanitize_extra_headers(extra_headers)
        encoded = urllib.parse.quote(valid_id, safe="")
        return self._request(
            "GET",
            f"{self.base_url}/v1/cloudcut/scans/{encoded}",
            extra_headers=headers or None,
        )

    # --- I-10: Elysium Orbital Lifetime Estimate (SGP4) ---

    def estimate_orbital_lifetime(
        self,
        *,
        norad_id: Optional[int] = None,
        line1: Optional[str] = None,
        line2: Optional[str] = None,
        duration_days: Optional[float] = None,
        sign_receipt: bool = False,
        dry_run: bool = False,
        idempotency_key: Optional[str] = None,
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        """I-10: Engineering SGP4 orbital lifetime estimate (`POST /v1/execute`, `service_id="I-10"`)."""
        cleaned = _validate_orbital_lifetime_params(
            norad_id=norad_id,
            line1=line1,
            line2=line2,
            duration_days=duration_days,
        )
        return self.execute(
            "I-10",
            cleaned,
            sign_receipt=sign_receipt,
            dry_run=dry_run,
            idempotency_key=idempotency_key,
            extra_headers=extra_headers,
        )

    # --- I-31 & I-32: Third-Party Enterprise Connectors (27 Customer-BYOK Providers) ---

    def list_connectors(self) -> Dict[str, Any]:
        """Public catalog of supported Third-Party Enterprise Connectors (`GET /v1/connectors`)."""
        return _http_get_json(f"{self.base_url}/v1/connectors", timeout=self.timeout)

    def get_connectors_health(self) -> Dict[str, Any]:
        """Public SRE health & circuit-breaker status for connectors (`GET /v1/connectors/health`)."""
        return _http_get_json(f"{self.base_url}/v1/connectors/health", timeout=self.timeout)

    def describe_connector(self, provider: str) -> Dict[str, Any]:
        """Public capability & operation contract for one connector provider (`GET /v1/connectors/{provider}`)."""
        slug = _validate_connector_provider(provider)
        encoded = urllib.parse.quote(slug, safe="")
        return _http_get_json(f"{self.base_url}/v1/connectors/{encoded}", timeout=self.timeout)

    def list_connector_connections(
        self,
        *,
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        """List authenticated tenant's encrypted connector connections (`GET /v1/connectors/connections`)."""
        headers = _sanitize_extra_headers(extra_headers)
        return self._request(
            "GET",
            f"{self.base_url}/v1/connectors/connections",
            extra_headers=headers or None,
        )

    def validate_connector(
        self,
        provider: str,
        *,
        connection_id: Optional[str] = None,
        params: Optional[Dict[str, Any]] = None,
        connector_credentials: Optional[Any] = None,
        dry_run: bool = False,
        sign_receipt: bool = False,
        idempotency_key: Optional[str] = None,
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        """I-31: Validate customer-BYOK/OAuth2 credentials (`POST /v1/connectors/{provider}/validate`)."""
        slug = _validate_connector_provider(provider)
        body: Dict[str, Any] = {}
        if connection_id is not None:
            body["connection_id"] = str(connection_id)
        if params is not None:
            if not isinstance(params, dict):
                raise ValueError("params must be a dict.")
            _assert_no_embedded_creds(params)
            body["params"] = params
        if dry_run:
            body["dry_run"] = True
        if sign_receipt:
            body["sign_receipt"] = True

        headers = _sanitize_extra_headers(extra_headers)
        headers["Idempotency-Key"] = (
            _validate_header_string(idempotency_key, "Idempotency-Key")
            if idempotency_key
            else f"dxconn-{secrets.token_hex(12)}"
        )
        if not dry_run and connector_credentials is not None:
            enc = _encode_connector_credentials_header(connector_credentials)
            if enc:
                headers["X-Connector-Credentials"] = enc
        encoded = urllib.parse.quote(slug, safe="")
        return self._request(
            "POST",
            f"{self.base_url}/v1/connectors/{encoded}/validate",
            body=body,
            extra_headers=headers,
        )

    def execute_connector(
        self,
        provider: str,
        action: str,
        *,
        connection_id: Optional[str] = None,
        params: Optional[Dict[str, Any]] = None,
        connector_credentials: Optional[Any] = None,
        confirm_action: bool = False,
        confirm_call: Optional[str] = None,
        dry_run: bool = False,
        sign_receipt: bool = False,
        idempotency_key: Optional[str] = None,
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        """I-31: Execute a customer-BYOK third-party connector action (`POST /v1/connectors/{provider}/execute`)."""
        slug = _validate_connector_provider(provider)
        if not isinstance(action, str) or not action.strip() or _has_control_chars(action):
            raise ValueError("action must be a non-empty string without control characters.")
        body: Dict[str, Any] = {"action": action.strip()}
        if connection_id is not None:
            body["connection_id"] = str(connection_id)
        if params is not None:
            if not isinstance(params, dict):
                raise ValueError("params must be a dict.")
            _assert_no_embedded_creds(params)
            body["params"] = params
        if dry_run:
            body["dry_run"] = True
        if sign_receipt:
            body["sign_receipt"] = True

        headers = _sanitize_extra_headers(extra_headers)
        headers["Idempotency-Key"] = (
            _validate_header_string(idempotency_key, "Idempotency-Key")
            if idempotency_key
            else f"dxconn-{secrets.token_hex(12)}"
        )
        if not dry_run and connector_credentials is not None:
            enc = _encode_connector_credentials_header(connector_credentials)
            if enc:
                headers["X-Connector-Credentials"] = enc
        if confirm_action:
            headers["X-Dexmond-Confirm-Action"] = "true"
        if confirm_call:
            headers["X-Dexmond-Confirm-Call"] = _validate_header_string(confirm_call, "X-Dexmond-Confirm-Call")
        encoded = urllib.parse.quote(slug, safe="")
        return self._request(
            "POST",
            f"{self.base_url}/v1/connectors/{encoded}/execute",
            body=body,
            extra_headers=headers,
        )

    def verify_connector_webhook(
        self,
        provider: str,
        *,
        headers: Dict[str, str],
        raw_body: Optional[str] = None,
        payload: Optional[Any] = None,
        url: Optional[str] = None,
        webhook_secret: Optional[str] = None,
        dry_run: bool = False,
        sign_receipt: bool = False,
        idempotency_key: Optional[str] = None,
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        """I-32: Timing-safe webhook signature verification (`POST /v1/connectors/{provider}/webhooks/verify`).

        Supplies `webhook_secret` strictly via `X-Webhook-Secret` header (never in URL or body).
        """
        slug = _validate_connector_provider(provider)
        if not isinstance(headers, dict):
            raise ValueError("headers must be a dict of webhook request headers.")
        _assert_no_embedded_creds(headers)
        if raw_body is None and payload is None:
            raise ValueError("verify_connector_webhook requires raw_body (str) or payload.")
        if raw_body is not None and not isinstance(raw_body, str):
            raise ValueError("raw_body must be a string.")
        if isinstance(payload, dict):
            _assert_no_embedded_creds(payload)
            if "now_sec" in payload:
                raise ValueError("Caller-supplied now_sec is forbidden on I-32 webhook verification.")

        body: Dict[str, Any] = {"headers": headers}
        if raw_body is not None:
            body["raw_body"] = raw_body
        if payload is not None:
            body["payload"] = payload
        if isinstance(url, str) and url.strip():
            body["url"] = url.strip()
        if dry_run:
            body["dry_run"] = True
        if sign_receipt:
            body["sign_receipt"] = True

        req_headers = _sanitize_extra_headers(extra_headers)
        req_headers["Idempotency-Key"] = (
            _validate_header_string(idempotency_key, "Idempotency-Key")
            if idempotency_key
            else f"dxwh-{secrets.token_hex(12)}"
        )
        if not dry_run:
            if not isinstance(webhook_secret, str) or not webhook_secret.strip():
                raise ValueError(
                    "webhook_secret is required (sent strictly via X-Webhook-Secret header) unless dry_run=True."
                )
            req_headers["X-Webhook-Secret"] = _validate_header_string(webhook_secret, "X-Webhook-Secret")
        encoded = urllib.parse.quote(slug, safe="")
        return self._request(
            "POST",
            f"{self.base_url}/v1/connectors/{encoded}/webhooks/verify",
            body=body,
            extra_headers=req_headers,
        )

    def execute(
        self,
        service_id: str,
        params: Optional[Dict[str, Any]] = None,
        *,
        sign_receipt: bool = False,
        dry_run: bool = False,
        async_mode: bool = False,
        idempotency_key: Optional[str] = None,
        confirm_action: bool = False,
        confirm_call: Optional[str] = None,
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        idem = (
            _validate_header_string(idempotency_key, "Idempotency-Key")
            if idempotency_key
            else f"dxupy-{secrets.token_hex(12)}"
        )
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
        headers = _sanitize_extra_headers(extra_headers)
        headers["Idempotency-Key"] = idem
        if confirm_action:
            headers["X-Dexmond-Confirm-Action"] = "true"
        if confirm_call:
            headers["X-Dexmond-Confirm-Call"] = _validate_header_string(confirm_call, "X-Dexmond-Confirm-Call")
        return self._request(
            "POST",
            f"{self.base_url}/v1/execute",
            body=body,
            extra_headers=headers,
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

    # --- SpaceXSI BYOK Connectors (I-11..I-20 via POST /v1/execute) ---

    def _execute_spacexsi(
        self,
        service_id: str,
        params: Optional[Dict[str, Any]] = None,
        *,
        xai_key: Optional[str] = None,
        upstream_api_key: Optional[str] = None,
        sign_receipt: bool = False,
        dry_run: bool = False,
        async_mode: bool = False,
        idempotency_key: Optional[str] = None,
        confirm_action: bool = False,
        confirm_call: Optional[str] = None,
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        headers = _sanitize_extra_headers(extra_headers)
        if not dry_run:
            if xai_key:
                headers["X-XAI-Key"] = _validate_header_string(xai_key, "X-XAI-Key")
            elif upstream_api_key:
                headers["X-Upstream-Api-Key"] = _validate_header_string(upstream_api_key, "X-Upstream-Api-Key")
        return self.execute(
            service_id,
            dict(params) if params else {},
            sign_receipt=sign_receipt,
            dry_run=dry_run,
            async_mode=async_mode,
            idempotency_key=idempotency_key,
            confirm_action=confirm_action,
            extra_headers=headers,
        )

    def spacexsi_text(
        self,
        params: Dict[str, Any],
        *,
        xai_key: Optional[str] = None,
        upstream_api_key: Optional[str] = None,
        sign_receipt: bool = False,
        dry_run: bool = False,
        async_mode: bool = False,
        idempotency_key: Optional[str] = None,
        confirm_action: bool = False,
        confirm_call: Optional[str] = None,
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        """I-11 (`spacexsi-text`): SpaceXSI Text & Tools BYOK Responses (`grok-4.7` default, `store: false`)."""
        return self._execute_spacexsi(
            "I-11",
            params,
            xai_key=xai_key,
            upstream_api_key=upstream_api_key,
            sign_receipt=sign_receipt,
            dry_run=dry_run,
            async_mode=async_mode,
            idempotency_key=idempotency_key,
            confirm_action=confirm_action,
            extra_headers=extra_headers,
        )

    def spacexsi_x_search(
        self,
        params: Dict[str, Any],
        *,
        xai_key: Optional[str] = None,
        upstream_api_key: Optional[str] = None,
        sign_receipt: bool = False,
        dry_run: bool = False,
        async_mode: bool = False,
        idempotency_key: Optional[str] = None,
        confirm_action: bool = False,
        confirm_call: Optional[str] = None,
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        """I-12 (`spacexsi-x-search`): SpaceXSI X Search BYOK Responses."""
        return self._execute_spacexsi(
            "I-12",
            params,
            xai_key=xai_key,
            upstream_api_key=upstream_api_key,
            sign_receipt=sign_receipt,
            dry_run=dry_run,
            async_mode=async_mode,
            idempotency_key=idempotency_key,
            confirm_action=confirm_action,
            extra_headers=extra_headers,
        )

    def spacexsi_image(
        self,
        params: Dict[str, Any],
        *,
        xai_key: Optional[str] = None,
        upstream_api_key: Optional[str] = None,
        sign_receipt: bool = False,
        dry_run: bool = False,
        async_mode: bool = False,
        idempotency_key: Optional[str] = None,
        confirm_action: bool = False,
        confirm_call: Optional[str] = None,
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        """I-13 (`spacexsi-image`): SpaceXSI Imagine image generation, edit, or deferred status poll (BYOK)."""
        return self._execute_spacexsi(
            "I-13",
            params,
            xai_key=xai_key,
            upstream_api_key=upstream_api_key,
            sign_receipt=sign_receipt,
            dry_run=dry_run,
            async_mode=async_mode,
            idempotency_key=idempotency_key,
            confirm_action=confirm_action,
            extra_headers=extra_headers,
        )

    def spacexsi_video(
        self,
        params: Dict[str, Any],
        *,
        xai_key: Optional[str] = None,
        upstream_api_key: Optional[str] = None,
        sign_receipt: bool = False,
        dry_run: bool = False,
        async_mode: bool = False,
        idempotency_key: Optional[str] = None,
        confirm_action: bool = False,
        confirm_call: Optional[str] = None,
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        """I-14 (`spacexsi-video`): SpaceXSI Imagine video start, status, edit, or extend (BYOK)."""
        return self._execute_spacexsi(
            "I-14",
            params,
            xai_key=xai_key,
            upstream_api_key=upstream_api_key,
            sign_receipt=sign_receipt,
            dry_run=dry_run,
            async_mode=async_mode,
            idempotency_key=idempotency_key,
            confirm_action=confirm_action,
            extra_headers=extra_headers,
        )

    def spacexsi_stt(
        self,
        params: Dict[str, Any],
        *,
        xai_key: Optional[str] = None,
        upstream_api_key: Optional[str] = None,
        sign_receipt: bool = False,
        dry_run: bool = False,
        async_mode: bool = False,
        idempotency_key: Optional[str] = None,
        confirm_action: bool = False,
        confirm_call: Optional[str] = None,
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        """I-15 (`spacexsi-stt`): SpaceXSI batch Speech-to-Text transcription (BYOK)."""
        return self._execute_spacexsi(
            "I-15",
            params,
            xai_key=xai_key,
            upstream_api_key=upstream_api_key,
            sign_receipt=sign_receipt,
            dry_run=dry_run,
            async_mode=async_mode,
            idempotency_key=idempotency_key,
            confirm_action=confirm_action,
            extra_headers=extra_headers,
        )

    def spacexsi_tts(
        self,
        params: Dict[str, Any],
        *,
        xai_key: Optional[str] = None,
        upstream_api_key: Optional[str] = None,
        sign_receipt: bool = False,
        dry_run: bool = False,
        async_mode: bool = False,
        idempotency_key: Optional[str] = None,
        confirm_action: bool = False,
        confirm_call: Optional[str] = None,
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        """I-16 (`spacexsi-tts`): SpaceXSI Text-to-Speech synthesis or voice listing (BYOK)."""
        return self._execute_spacexsi(
            "I-16",
            params,
            xai_key=xai_key,
            upstream_api_key=upstream_api_key,
            sign_receipt=sign_receipt,
            dry_run=dry_run,
            async_mode=async_mode,
            idempotency_key=idempotency_key,
            confirm_action=confirm_action,
            extra_headers=extra_headers,
        )

    def spacexsi_realtime(
        self,
        params: Optional[Dict[str, Any]] = None,
        *,
        xai_key: Optional[str] = None,
        upstream_api_key: Optional[str] = None,
        sign_receipt: bool = False,
        dry_run: bool = False,
        async_mode: bool = False,
        idempotency_key: Optional[str] = None,
        confirm_action: bool = False,
        confirm_call: Optional[str] = None,
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        """I-17 (`spacexsi-realtime`): Mint ephemeral SpaceXSI Realtime Voice client secret (BYOK)."""
        return self._execute_spacexsi(
            "I-17",
            params or {},
            xai_key=xai_key,
            upstream_api_key=upstream_api_key,
            sign_receipt=sign_receipt,
            dry_run=dry_run,
            async_mode=async_mode,
            idempotency_key=idempotency_key,
            confirm_action=confirm_action,
            extra_headers=extra_headers,
        )

    def spacexsi_stt_stream(
        self,
        params: Optional[Dict[str, Any]] = None,
        *,
        xai_key: Optional[str] = None,
        upstream_api_key: Optional[str] = None,
        sign_receipt: bool = False,
        dry_run: bool = False,
        async_mode: bool = False,
        idempotency_key: Optional[str] = None,
        confirm_action: bool = False,
        confirm_call: Optional[str] = None,
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        """I-18 (`spacexsi-stt-stream`): Validate BYOK key & return SpaceXSI streaming STT websocket metadata."""
        return self._execute_spacexsi(
            "I-18",
            params or {},
            xai_key=xai_key,
            upstream_api_key=upstream_api_key,
            sign_receipt=sign_receipt,
            dry_run=dry_run,
            async_mode=async_mode,
            idempotency_key=idempotency_key,
            confirm_action=confirm_action,
            extra_headers=extra_headers,
        )

    def spacexsi_code(
        self,
        params: Dict[str, Any],
        *,
        xai_key: Optional[str] = None,
        upstream_api_key: Optional[str] = None,
        sign_receipt: bool = False,
        dry_run: bool = False,
        async_mode: bool = False,
        idempotency_key: Optional[str] = None,
        confirm_action: bool = False,
        confirm_call: Optional[str] = None,
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        """I-19 (`spacexsi-code`): SpaceXSI sandboxed Python code_interpreter BYOK Responses call."""
        return self._execute_spacexsi(
            "I-19",
            params,
            xai_key=xai_key,
            upstream_api_key=upstream_api_key,
            sign_receipt=sign_receipt,
            dry_run=dry_run,
            async_mode=async_mode,
            idempotency_key=idempotency_key,
            confirm_action=confirm_action,
            extra_headers=extra_headers,
        )

    def spacexsi_collections(
        self,
        params: Dict[str, Any],
        *,
        xai_key: Optional[str] = None,
        upstream_api_key: Optional[str] = None,
        sign_receipt: bool = False,
        dry_run: bool = False,
        async_mode: bool = False,
        idempotency_key: Optional[str] = None,
        confirm_action: bool = False,
        confirm_call: Optional[str] = None,
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        """I-20 (`spacexsi-collections`): SpaceXSI Collections file_search BYOK Responses call."""
        return self._execute_spacexsi(
            "I-20",
            params,
            xai_key=xai_key,
            upstream_api_key=upstream_api_key,
            sign_receipt=sign_receipt,
            dry_run=dry_run,
            async_mode=async_mode,
            idempotency_key=idempotency_key,
            confirm_action=confirm_action,
            extra_headers=extra_headers,
        )

    # --- First-Class OpenAI Provider & Shield Responses (/v1/openai/*, /v1/shield/responses) ---

    def _build_openai_headers(
        self,
        *,
        openai_key: Optional[str] = None,
        openai_project: Optional[str] = None,
        openai_organization: Optional[str] = None,
        confirm_action: bool = False,
        confirm_call: Optional[str] = None,
        idempotency_key: Optional[str] = None,
        extra_headers: Optional[Dict[str, str]] = None,
        include_key: bool = True,
    ) -> Dict[str, str]:
        headers = _sanitize_extra_headers(extra_headers)
        if include_key and openai_key:
            headers["X-OpenAI-Key"] = _validate_header_string(openai_key, "X-OpenAI-Key")
        if openai_project:
            headers["X-OpenAI-Project"] = _validate_header_string(openai_project, "X-OpenAI-Project")
        if openai_organization:
            headers["X-OpenAI-Organization"] = _validate_header_string(openai_organization, "X-OpenAI-Organization")
        if confirm_action:
            headers["X-Dexmond-Confirm-Action"] = "true"
        if confirm_call:
            headers["X-Dexmond-Confirm-Call"] = _validate_header_string(confirm_call, "X-Dexmond-Confirm-Call")
        if idempotency_key:
            headers["Idempotency-Key"] = _validate_header_string(idempotency_key, "Idempotency-Key")
        return headers

    def _openai_post(
        self,
        path: str,
        params: Optional[Dict[str, Any]] = None,
        *,
        openai_key: Optional[str] = None,
        openai_project: Optional[str] = None,
        openai_organization: Optional[str] = None,
        confirm_action: bool = False,
        sign_receipt: bool = False,
        dry_run: bool = False,
        async_mode: bool = False,
        idempotency_key: Optional[str] = None,
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        body: Dict[str, Any] = dict(params) if params else {}
        if sign_receipt:
            body["sign_receipt"] = True
        if dry_run:
            body["dry_run"] = True
        if async_mode:
            body["async"] = True
        headers = self._build_openai_headers(
            openai_key=openai_key,
            openai_project=openai_project,
            openai_organization=openai_organization,
            confirm_action=confirm_action,
            idempotency_key=idempotency_key,
            extra_headers=extra_headers,
            include_key=not dry_run,
        )
        return self._request("POST", f"{self.base_url}{path}", body=body, extra_headers=headers or None)

    def openai_capabilities(self) -> Dict[str, Any]:
        """Public discovery of OpenAI provider capabilities (`GET /v1/openai/capabilities`)."""
        return _http_get_json(f"{self.base_url}/v1/openai/capabilities", timeout=self.timeout)

    def openai_models(
        self,
        *,
        live: bool = False,
        data_region: Optional[str] = None,
        openai_key: Optional[str] = None,
        openai_project: Optional[str] = None,
        openai_organization: Optional[str] = None,
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        """List supported OpenAI models (`GET /v1/openai/models`). Pass `live=True` for authenticated live probe."""
        qs = _build_query({"live": "true" if live else None, "data_region": data_region})
        url = f"{self.base_url}/v1/openai/models{qs}"
        if live:
            headers = self._build_openai_headers(
                openai_key=openai_key,
                openai_project=openai_project,
                openai_organization=openai_organization,
                extra_headers=extra_headers,
            )
            return self._request("GET", url, extra_headers=headers or None)
        return _http_get_json(url, timeout=self.timeout)

    def openai_health(
        self,
        *,
        live: bool = False,
        openai_key: Optional[str] = None,
        openai_project: Optional[str] = None,
        openai_organization: Optional[str] = None,
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        """Check OpenAI provider health (`GET /v1/openai/health`). Pass `live=True` for authenticated live probe."""
        qs = _build_query({"live": "true" if live else None})
        url = f"{self.base_url}/v1/openai/health{qs}"
        if live:
            headers = self._build_openai_headers(
                openai_key=openai_key,
                openai_project=openai_project,
                openai_organization=openai_organization,
                extra_headers=extra_headers,
            )
            return self._request("GET", url, extra_headers=headers or None)
        return _http_get_json(url, timeout=self.timeout)

    def openai_responses(
        self,
        params: Dict[str, Any],
        *,
        openai_key: Optional[str] = None,
        openai_project: Optional[str] = None,
        openai_organization: Optional[str] = None,
        confirm_action: bool = False,
        sign_receipt: bool = False,
        dry_run: bool = False,
        async_mode: bool = False,
        idempotency_key: Optional[str] = None,
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        """Create an OpenAI response (`POST /v1/openai/responses`)."""
        return self._openai_post(
            "/v1/openai/responses",
            params,
            openai_key=openai_key,
            openai_project=openai_project,
            openai_organization=openai_organization,
            confirm_action=confirm_action,
            sign_receipt=sign_receipt,
            dry_run=dry_run,
            async_mode=async_mode,
            idempotency_key=idempotency_key,
            extra_headers=extra_headers,
        )

    def openai_responses_stream(
        self,
        params: Dict[str, Any],
        *,
        openai_key: Optional[str] = None,
        openai_project: Optional[str] = None,
        openai_organization: Optional[str] = None,
        confirm_action: bool = False,
        sign_receipt: bool = False,
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> Iterator[Dict[str, Any]]:
        """Stream OpenAI Responses SSE events (`POST /v1/openai/responses`, `stream=True`)."""
        body: Dict[str, Any] = dict(params) if params else {}
        body["stream"] = True
        if sign_receipt:
            body["sign_receipt"] = True
        headers = self._build_openai_headers(
            openai_key=openai_key,
            openai_project=openai_project,
            openai_organization=openai_organization,
            confirm_action=confirm_action,
            extra_headers=extra_headers,
        )
        yield from self._stream_sse_post(
            f"{self.base_url}/v1/openai/responses",
            body,
            extra_headers=headers,
            error_prefix="Dexmond OpenAI Stream",
        )

    def openai_get_response(
        self,
        response_id: str,
        *,
        openai_key: Optional[str] = None,
        openai_project: Optional[str] = None,
        openai_organization: Optional[str] = None,
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        """Retrieve an OpenAI response by ID (`GET /v1/openai/responses/:id`)."""
        clean_id = urllib.parse.quote(_validate_path_segment(response_id, "response_id"), safe="")
        headers = self._build_openai_headers(
            openai_key=openai_key,
            openai_project=openai_project,
            openai_organization=openai_organization,
            extra_headers=extra_headers,
        )
        return self._request("GET", f"{self.base_url}/v1/openai/responses/{clean_id}", extra_headers=headers or None)

    def openai_cancel_response(
        self,
        response_id: str,
        *,
        openai_key: Optional[str] = None,
        openai_project: Optional[str] = None,
        openai_organization: Optional[str] = None,
        confirm_action: bool = False,
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        """Cancel an in-progress OpenAI background response (`POST /v1/openai/responses/:id/cancel`)."""
        clean_id = urllib.parse.quote(_validate_path_segment(response_id, "response_id"), safe="")
        headers = self._build_openai_headers(
            openai_key=openai_key,
            openai_project=openai_project,
            openai_organization=openai_organization,
            confirm_action=confirm_action,
            extra_headers=extra_headers,
        )
        return self._request(
            "POST",
            f"{self.base_url}/v1/openai/responses/{clean_id}/cancel",
            extra_headers=headers or None,
        )

    def openai_delete_response(
        self,
        response_id: str,
        *,
        openai_key: Optional[str] = None,
        openai_project: Optional[str] = None,
        openai_organization: Optional[str] = None,
        confirm_action: bool = False,
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        """Delete an OpenAI response (`DELETE /v1/openai/responses/:id`). Supports `confirm_action=True`."""
        clean_id = urllib.parse.quote(_validate_path_segment(response_id, "response_id"), safe="")
        headers = self._build_openai_headers(
            openai_key=openai_key,
            openai_project=openai_project,
            openai_organization=openai_organization,
            confirm_action=confirm_action,
            extra_headers=extra_headers,
        )
        return self._request(
            "DELETE",
            f"{self.base_url}/v1/openai/responses/{clean_id}",
            extra_headers=headers or None,
        )

    def shield_responses(
        self,
        params: Dict[str, Any],
        *,
        openai_key: Optional[str] = None,
        openai_project: Optional[str] = None,
        openai_organization: Optional[str] = None,
        confirm_action: bool = False,
        sign_receipt: bool = False,
        dry_run: bool = False,
        async_mode: bool = False,
        idempotency_key: Optional[str] = None,
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        """EU Sovereign Zero-Retention Shielded OpenAI Responses (`POST /v1/shield/responses`)."""
        return self._openai_post(
            "/v1/shield/responses",
            params,
            openai_key=openai_key,
            openai_project=openai_project,
            openai_organization=openai_organization,
            confirm_action=confirm_action,
            sign_receipt=sign_receipt,
            dry_run=dry_run,
            async_mode=async_mode,
            idempotency_key=idempotency_key,
            extra_headers=extra_headers,
        )

    def shield_responses_stream(
        self,
        params: Dict[str, Any],
        *,
        openai_key: Optional[str] = None,
        openai_project: Optional[str] = None,
        openai_organization: Optional[str] = None,
        confirm_action: bool = False,
        sign_receipt: bool = False,
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> Iterator[Dict[str, Any]]:
        """Stream EU Sovereign Shielded OpenAI Responses SSE events (`POST /v1/shield/responses`, `stream=True`)."""
        body: Dict[str, Any] = dict(params) if params else {}
        body["stream"] = True
        if sign_receipt:
            body["sign_receipt"] = True
        headers = self._build_openai_headers(
            openai_key=openai_key,
            openai_project=openai_project,
            openai_organization=openai_organization,
            confirm_action=confirm_action,
            extra_headers=extra_headers,
        )
        yield from self._stream_sse_post(
            f"{self.base_url}/v1/shield/responses",
            body,
            extra_headers=headers,
            error_prefix="Dexmond Shield Responses Stream",
        )

    def openai_generate_image(
        self,
        params: Dict[str, Any],
        *,
        openai_key: Optional[str] = None,
        openai_project: Optional[str] = None,
        openai_organization: Optional[str] = None,
        confirm_action: bool = False,
        sign_receipt: bool = False,
        dry_run: bool = False,
        idempotency_key: Optional[str] = None,
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        """OpenAI image generation (`POST /v1/openai/images/generations`)."""
        return self._openai_post(
            "/v1/openai/images/generations",
            params,
            openai_key=openai_key,
            openai_project=openai_project,
            openai_organization=openai_organization,
            confirm_action=confirm_action,
            sign_receipt=sign_receipt,
            dry_run=dry_run,
            idempotency_key=idempotency_key,
            extra_headers=extra_headers,
        )

    def openai_edit_image(
        self,
        params: Dict[str, Any],
        *,
        openai_key: Optional[str] = None,
        openai_project: Optional[str] = None,
        openai_organization: Optional[str] = None,
        confirm_action: bool = False,
        sign_receipt: bool = False,
        dry_run: bool = False,
        idempotency_key: Optional[str] = None,
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        """OpenAI image editing (`POST /v1/openai/images/edits`)."""
        return self._openai_post(
            "/v1/openai/images/edits",
            params,
            openai_key=openai_key,
            openai_project=openai_project,
            openai_organization=openai_organization,
            confirm_action=confirm_action,
            sign_receipt=sign_receipt,
            dry_run=dry_run,
            idempotency_key=idempotency_key,
            extra_headers=extra_headers,
        )

    def openai_transcribe_audio(
        self,
        params: Dict[str, Any],
        *,
        openai_key: Optional[str] = None,
        openai_project: Optional[str] = None,
        openai_organization: Optional[str] = None,
        sign_receipt: bool = False,
        dry_run: bool = False,
        idempotency_key: Optional[str] = None,
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        """OpenAI speech-to-text transcription (`POST /v1/openai/audio/transcriptions`)."""
        return self._openai_post(
            "/v1/openai/audio/transcriptions",
            params,
            openai_key=openai_key,
            openai_project=openai_project,
            openai_organization=openai_organization,
            sign_receipt=sign_receipt,
            dry_run=dry_run,
            idempotency_key=idempotency_key,
            extra_headers=extra_headers,
        )

    def openai_translate_audio(
        self,
        params: Dict[str, Any],
        *,
        openai_key: Optional[str] = None,
        openai_project: Optional[str] = None,
        openai_organization: Optional[str] = None,
        sign_receipt: bool = False,
        dry_run: bool = False,
        idempotency_key: Optional[str] = None,
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        """OpenAI audio translation (`POST /v1/openai/audio/translations`)."""
        return self._openai_post(
            "/v1/openai/audio/translations",
            params,
            openai_key=openai_key,
            openai_project=openai_project,
            openai_organization=openai_organization,
            sign_receipt=sign_receipt,
            dry_run=dry_run,
            idempotency_key=idempotency_key,
            extra_headers=extra_headers,
        )

    def openai_speak_audio(
        self,
        params: Dict[str, Any],
        *,
        openai_key: Optional[str] = None,
        openai_project: Optional[str] = None,
        openai_organization: Optional[str] = None,
        sign_receipt: bool = False,
        dry_run: bool = False,
        idempotency_key: Optional[str] = None,
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        """OpenAI text-to-speech synthesis (`POST /v1/openai/audio/speech`)."""
        return self._openai_post(
            "/v1/openai/audio/speech",
            params,
            openai_key=openai_key,
            openai_project=openai_project,
            openai_organization=openai_organization,
            sign_receipt=sign_receipt,
            dry_run=dry_run,
            idempotency_key=idempotency_key,
            extra_headers=extra_headers,
        )

    def openai_realtime_session(
        self,
        params: Optional[Dict[str, Any]] = None,
        *,
        openai_key: Optional[str] = None,
        openai_project: Optional[str] = None,
        openai_organization: Optional[str] = None,
        sign_receipt: bool = False,
        dry_run: bool = False,
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        """Mint an ephemeral OpenAI Realtime Voice session secret (`POST /v1/openai/realtime/sessions`)."""
        return self._openai_post(
            "/v1/openai/realtime/sessions",
            params or {},
            openai_key=openai_key,
            openai_project=openai_project,
            openai_organization=openai_organization,
            sign_receipt=sign_receipt,
            dry_run=dry_run,
            extra_headers=extra_headers,
        )

    def openai_embeddings(
        self,
        params: Dict[str, Any],
        *,
        openai_key: Optional[str] = None,
        openai_project: Optional[str] = None,
        openai_organization: Optional[str] = None,
        sign_receipt: bool = False,
        dry_run: bool = False,
        idempotency_key: Optional[str] = None,
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        """OpenAI vector embeddings (`POST /v1/openai/embeddings`)."""
        return self._openai_post(
            "/v1/openai/embeddings",
            params,
            openai_key=openai_key,
            openai_project=openai_project,
            openai_organization=openai_organization,
            sign_receipt=sign_receipt,
            dry_run=dry_run,
            idempotency_key=idempotency_key,
            extra_headers=extra_headers,
        )

    def openai_moderations(
        self,
        params: Dict[str, Any],
        *,
        openai_key: Optional[str] = None,
        openai_project: Optional[str] = None,
        openai_organization: Optional[str] = None,
        sign_receipt: bool = False,
        dry_run: bool = False,
        idempotency_key: Optional[str] = None,
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        """OpenAI omni content moderation (`POST /v1/openai/moderations`)."""
        return self._openai_post(
            "/v1/openai/moderations",
            params,
            openai_key=openai_key,
            openai_project=openai_project,
            openai_organization=openai_organization,
            sign_receipt=sign_receipt,
            dry_run=dry_run,
            idempotency_key=idempotency_key,
            extra_headers=extra_headers,
        )

    def openai_data(
        self,
        resource_path: str,
        *,
        method: str = "GET",
        body: Optional[Dict[str, Any]] = None,
        query: Optional[Dict[str, Optional[str]]] = None,
        openai_key: Optional[str] = None,
        openai_project: Optional[str] = None,
        openai_organization: Optional[str] = None,
        confirm_action: bool = False,
        sign_receipt: bool = False,
        dry_run: bool = False,
        idempotency_key: Optional[str] = None,
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        """Tenant-isolated OpenAI Data & Developer APIs under `/v1/openai/{resource_path}`.

        Rejects path traversal (`..`) and protocol prefixes before any network call.
        """
        path_part, query_part = _validate_openai_data_path(resource_path)
        clean_method = str(method or "GET").strip().upper()
        if clean_method not in _OPENAI_DATA_METHODS:
            raise ValueError(f"Unsupported HTTP method {clean_method!r} for openai_data. Allowed: GET, POST, DELETE.")

        q_pairs = urllib.parse.parse_qsl(query_part, keep_blank_values=False) if query_part else []
        q_dict: Dict[str, str] = {k: v for k, v in q_pairs}
        if query:
            for k, v in query.items():
                if v is not None and str(v).strip() != "":
                    q_dict[k] = str(v).strip()
        qs = f"?{urllib.parse.urlencode(q_dict)}" if q_dict else ""
        url = f"{self.base_url}/v1/openai/{path_part}{qs}"

        headers = self._build_openai_headers(
            openai_key=openai_key,
            openai_project=openai_project,
            openai_organization=openai_organization,
            confirm_action=confirm_action,
            idempotency_key=idempotency_key,
            extra_headers=extra_headers,
            include_key=not dry_run,
        )
        req_body: Optional[Dict[str, Any]] = None
        if clean_method == "POST":
            req_body = dict(body) if body else {}
            if sign_receipt:
                req_body["sign_receipt"] = True
            if dry_run:
                req_body["dry_run"] = True
        return self._request(clean_method, url, body=req_body, extra_headers=headers or None)

    # --- First-Class BYOK-Only Anthropic Claude Provider (/v1/anthropic/*; I-27..I-28) ---

    def _build_anthropic_headers(
        self,
        *,
        anthropic_key: Optional[str] = None,
        confirm_action: bool = False,
        confirm_call: Optional[str] = None,
        idempotency_key: Optional[str] = None,
        extra_headers: Optional[Dict[str, str]] = None,
        include_key: bool = True,
    ) -> Dict[str, str]:
        headers = _sanitize_extra_headers(extra_headers)
        if include_key and anthropic_key:
            headers["X-Anthropic-Key"] = _validate_header_string(anthropic_key, "X-Anthropic-Key")
        if confirm_action:
            headers["X-Dexmond-Confirm-Action"] = "true"
        if confirm_call:
            headers["X-Dexmond-Confirm-Call"] = _validate_header_string(confirm_call, "X-Dexmond-Confirm-Call")
        if idempotency_key:
            headers["Idempotency-Key"] = _validate_header_string(idempotency_key, "Idempotency-Key")
        return headers

    def _anthropic_post(
        self,
        path: str,
        params: Optional[Dict[str, Any]] = None,
        *,
        anthropic_key: Optional[str] = None,
        confirm_action: bool = False,
        sign_receipt: bool = False,
        dry_run: bool = False,
        idempotency_key: Optional[str] = None,
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        body: Dict[str, Any] = dict(params) if params else {}
        if sign_receipt:
            body["sign_receipt"] = True
        if dry_run:
            body["dry_run"] = True
        headers = self._build_anthropic_headers(
            anthropic_key=anthropic_key,
            confirm_action=confirm_action,
            idempotency_key=idempotency_key,
            extra_headers=extra_headers,
            include_key=not dry_run,
        )
        return self._request("POST", f"{self.base_url}{path}", body=body, extra_headers=headers or None)

    def anthropic_capabilities(self) -> Dict[str, Any]:
        """Public discovery of Anthropic Claude provider capabilities (`GET /v1/anthropic/capabilities`)."""
        return _http_get_json(f"{self.base_url}/v1/anthropic/capabilities", timeout=self.timeout)

    def anthropic_models(self) -> Dict[str, Any]:
        """Public list of verified Anthropic Claude models (`GET /v1/anthropic/models`)."""
        return _http_get_json(f"{self.base_url}/v1/anthropic/models", timeout=self.timeout)

    def anthropic_health(self) -> Dict[str, Any]:
        """Public Anthropic Claude provider health check (`GET /v1/anthropic/health`)."""
        return _http_get_json(f"{self.base_url}/v1/anthropic/health", timeout=self.timeout)

    def anthropic_messages(
        self,
        params: Dict[str, Any],
        *,
        anthropic_key: Optional[str] = None,
        confirm_action: bool = False,
        sign_receipt: bool = False,
        dry_run: bool = False,
        idempotency_key: Optional[str] = None,
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        """Anthropic Claude Messages API (BYOK-only via `X-Anthropic-Key`, `POST /v1/anthropic/messages`, I-27)."""
        return self._anthropic_post(
            "/v1/anthropic/messages",
            params,
            anthropic_key=anthropic_key,
            confirm_action=confirm_action,
            sign_receipt=sign_receipt,
            dry_run=dry_run,
            idempotency_key=idempotency_key,
            extra_headers=extra_headers,
        )

    def anthropic_messages_stream(
        self,
        params: Dict[str, Any],
        *,
        anthropic_key: Optional[str] = None,
        confirm_action: bool = False,
        sign_receipt: bool = False,
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> Iterator[Dict[str, Any]]:
        """Stream Anthropic Claude Messages SSE events (`POST /v1/anthropic/messages`, `stream=True`, I-27)."""
        body: Dict[str, Any] = dict(params) if params else {}
        body["stream"] = True
        if sign_receipt:
            body["sign_receipt"] = True
        headers = self._build_anthropic_headers(
            anthropic_key=anthropic_key,
            confirm_action=confirm_action,
            extra_headers=extra_headers,
        )
        yield from self._stream_sse_post(
            f"{self.base_url}/v1/anthropic/messages",
            body,
            extra_headers=headers,
            error_prefix="Dexmond Anthropic Stream",
        )

    def anthropic_count_tokens(
        self,
        params: Dict[str, Any],
        *,
        anthropic_key: Optional[str] = None,
        confirm_action: bool = False,
        sign_receipt: bool = False,
        dry_run: bool = False,
        idempotency_key: Optional[str] = None,
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        """Anthropic Claude message token counter (`POST /v1/anthropic/messages/count_tokens`, I-28)."""
        return self._anthropic_post(
            "/v1/anthropic/messages/count_tokens",
            params,
            anthropic_key=anthropic_key,
            confirm_action=confirm_action,
            sign_receipt=sign_receipt,
            dry_run=dry_run,
            idempotency_key=idempotency_key,
            extra_headers=extra_headers,
        )

    # --- First-Class BYOK-Only Google Gemini Provider (/v1/gemini/*; I-29..I-30) ---

    def _build_gemini_headers(
        self,
        *,
        gemini_key: Optional[str] = None,
        confirm_action: bool = False,
        confirm_call: Optional[str] = None,
        idempotency_key: Optional[str] = None,
        extra_headers: Optional[Dict[str, str]] = None,
        include_key: bool = True,
    ) -> Dict[str, str]:
        headers = _sanitize_extra_headers(extra_headers)
        if include_key and gemini_key:
            headers["X-Gemini-Key"] = _validate_header_string(gemini_key, "X-Gemini-Key")
        if confirm_action:
            headers["X-Dexmond-Confirm-Action"] = "true"
        if confirm_call:
            headers["X-Dexmond-Confirm-Call"] = _validate_header_string(confirm_call, "X-Dexmond-Confirm-Call")
        if idempotency_key:
            headers["Idempotency-Key"] = _validate_header_string(idempotency_key, "Idempotency-Key")
        return headers

    def _gemini_post(
        self,
        path: str,
        params: Optional[Dict[str, Any]] = None,
        *,
        gemini_key: Optional[str] = None,
        confirm_action: bool = False,
        sign_receipt: bool = False,
        dry_run: bool = False,
        idempotency_key: Optional[str] = None,
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        body: Dict[str, Any] = dict(params) if params else {}
        if sign_receipt:
            body["sign_receipt"] = True
        if dry_run:
            body["dry_run"] = True
        headers = self._build_gemini_headers(
            gemini_key=gemini_key,
            confirm_action=confirm_action,
            idempotency_key=idempotency_key,
            extra_headers=extra_headers,
            include_key=not dry_run,
        )
        return self._request("POST", f"{self.base_url}{path}", body=body, extra_headers=headers or None)

    def gemini_capabilities(self) -> Dict[str, Any]:
        """Public discovery of Google Gemini provider capabilities (`GET /v1/gemini/capabilities`)."""
        return _http_get_json(f"{self.base_url}/v1/gemini/capabilities", timeout=self.timeout)

    def gemini_models(self) -> Dict[str, Any]:
        """Public list of verified Google Gemini models (`GET /v1/gemini/models`)."""
        return _http_get_json(f"{self.base_url}/v1/gemini/models", timeout=self.timeout)

    def gemini_health(self) -> Dict[str, Any]:
        """Public Google Gemini provider health check (`GET /v1/gemini/health`)."""
        return _http_get_json(f"{self.base_url}/v1/gemini/health", timeout=self.timeout)

    def gemini_generate(
        self,
        params: Dict[str, Any],
        *,
        gemini_key: Optional[str] = None,
        confirm_action: bool = False,
        sign_receipt: bool = False,
        dry_run: bool = False,
        idempotency_key: Optional[str] = None,
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        """Google Gemini GenerateContent API (BYOK-only via `X-Gemini-Key`, `POST /v1/gemini/generate`, I-29)."""
        return self._gemini_post(
            "/v1/gemini/generate",
            params,
            gemini_key=gemini_key,
            confirm_action=confirm_action,
            sign_receipt=sign_receipt,
            dry_run=dry_run,
            idempotency_key=idempotency_key,
            extra_headers=extra_headers,
        )

    def gemini_generate_stream(
        self,
        params: Dict[str, Any],
        *,
        gemini_key: Optional[str] = None,
        confirm_action: bool = False,
        sign_receipt: bool = False,
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> Iterator[Dict[str, Any]]:
        """Stream Google Gemini GenerateContent SSE events (`POST /v1/gemini/generate`, `stream=True`, I-29)."""
        body: Dict[str, Any] = dict(params) if params else {}
        body["stream"] = True
        if sign_receipt:
            body["sign_receipt"] = True
        headers = self._build_gemini_headers(
            gemini_key=gemini_key,
            confirm_action=confirm_action,
            extra_headers=extra_headers,
        )
        yield from self._stream_sse_post(
            f"{self.base_url}/v1/gemini/generate",
            body,
            extra_headers=headers,
            error_prefix="Dexmond Gemini Stream",
        )

    def gemini_embeddings(
        self,
        params: Dict[str, Any],
        *,
        gemini_key: Optional[str] = None,
        confirm_action: bool = False,
        sign_receipt: bool = False,
        dry_run: bool = False,
        idempotency_key: Optional[str] = None,
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        """Google Gemini vector embeddings (single or batch, `POST /v1/gemini/embeddings`, I-30)."""
        return self._gemini_post(
            "/v1/gemini/embeddings",
            params,
            gemini_key=gemini_key,
            confirm_action=confirm_action,
            sign_receipt=sign_receipt,
            dry_run=dry_run,
            idempotency_key=idempotency_key,
            extra_headers=extra_headers,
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
            with _NO_REDIRECT_OPENER.open(req, timeout=self.timeout) as resp:  # nosec B310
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
                "clientInfo": client_info or {"name": "dexmond-sdk-python", "version": "3.11.0"},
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
        extra_headers = {"X-Provider-Key": provider_key} if provider_key else None
        yield from self._stream_sse_post(
            f"{self.base_url}/v1/shield/chat/completions",
            body,
            extra_headers=extra_headers,
            error_prefix="Dexmond Shield Stream",
        )

    def _stream_sse_post(
        self,
        url: str,
        body: Dict[str, Any],
        *,
        extra_headers: Optional[Dict[str, str]] = None,
        error_prefix: str = "Dexmond Stream",
    ) -> Iterator[Dict[str, Any]]:
        if not self.api_key:
            raise DexmondAPIError("Missing Dexmond API key. Set DEXMOND_API_KEY or pass api_key.", status=401)
        headers: Dict[str, str] = {
            "Content-Type": "application/json",
            "Accept": "text/event-stream",
            "User-Agent": _USER_AGENT,
            "X-Dexmond-Key": self.api_key,
            "X-API-Key": self.api_key,
            **(extra_headers or {}),
        }
        validated_url = _validate_http_url(url)
        req = urllib.request.Request(validated_url, data=json.dumps(body).encode("utf-8"), headers=headers, method="POST")
        try:
            with _NO_REDIRECT_OPENER.open(req, timeout=self.timeout) as resp:  # nosec B310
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
            msg = (
                (parsed.get("message") or parsed.get("error"))
                if isinstance(parsed, dict)
                else f"{error_prefix} HTTP {exc.code}"
            )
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
            **_sanitize_extra_headers(extra_headers),
            **({"Content-Type": "application/json"} if body is not None else {}),
            "User-Agent": _USER_AGENT,
            "X-Dexmond-Key": self.api_key,
            "X-API-Key": self.api_key,
        }
        if method.upper() == "DELETE" and body is None:
            headers = {k: v for k, v in headers.items() if k.lower() != "content-type"}
        header_secrets = _collect_header_secrets(headers)
        validated_url = _validate_http_url(url)
        last_err: Optional[Exception] = None
        for attempt in range(self.max_retries + 1):
            req = urllib.request.Request(validated_url, data=data, headers=headers, method=method)
            try:
                with _NO_REDIRECT_OPENER.open(req, timeout=self.timeout) as resp:  # nosec B310
                    return json.loads(_read_bounded_bytes(resp, _DEFAULT_MAX_JSON_BYTES).decode("utf-8"))
            except urllib.error.HTTPError as exc:
                raw = exc.read(_DEFAULT_MAX_JSON_BYTES + 1).decode("utf-8", errors="replace")
                try:
                    parsed = json.loads(raw)
                except Exception:
                    parsed = None
                if exc.code in (429, 503) and attempt < self.max_retries:
                    try:
                        retry_raw = float((parsed or {}).get("retry_after"))
                    except (TypeError, ValueError):
                        retry_raw = float("nan")
                    wait_sec = min(5.0, retry_raw if (math.isfinite(retry_raw) and retry_raw > 0) else float(attempt + 1))
                    time.sleep(wait_sec)
                    continue
                msg = (
                    (parsed.get("message") or parsed.get("error"))
                    if isinstance(parsed, dict)
                    else f"Dexmond Unified API HTTP {exc.code}"
                )
                raise DexmondAPIError(
                    str(_scrub_secret_obj(str(msg), self.api_key, header_secrets)),
                    status=exc.code,
                    payload=_scrub_secret_obj(parsed or raw, self.api_key, header_secrets),
                ) from exc
            except DexmondAPIError:
                raise
            except Exception as exc:
                last_err = exc
                if attempt >= self.max_retries:
                    raise DexmondAPIError(str(_scrub_secret_obj(str(exc), self.api_key, header_secrets))) from exc
                time.sleep(1.0)
        raise DexmondAPIError(str(_scrub_secret_obj(str(last_err or "Request failed"), self.api_key, header_secrets)))
