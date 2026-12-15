"""Strict HTTP/HTTPS URL scheme & SSRF validation helpers (CWE-22 / CWE-918 / Bandit B310 guard)."""

from __future__ import annotations

import ipaddress
import urllib.parse

_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
_BLOCKED_METADATA_HOSTS = frozenset(
    {
        "metadata.google.internal",
        "metadata.goog",
        "metadata",
        "instance-data",
    }
)
_CGNAT_NET = ipaddress.IPv4Network("100.64.0.0/10")


def _is_loopback_host(hostname: str) -> bool:
    host = (hostname or "").strip().lower().strip("[]")
    return host in _LOOPBACK_HOSTS


def _is_blocked_ipv4(ip: ipaddress.IPv4Address) -> bool:
    if ip.is_loopback:
        return False
    if ip.is_private or ip.is_link_local or ip.is_unspecified or ip.is_reserved or ip.is_multicast:
        return True
    if ip in _CGNAT_NET:
        return True
    return False


def _parse_numeric_ipv4(raw: str) -> ipaddress.IPv4Address | None:
    """Parse decimal, hex, octal, or shorthand IPv4 notations (e.g. 2852039166, 0xa9fea9fe, 0251.0376.0251.0376)."""
    import re

    if re.fullmatch(r"(?:0x[0-9a-f]+|\d+)", raw, re.IGNORECASE):
        try:
            if raw.lower().startswith("0x"):
                val = int(raw, 16)
            elif len(raw) > 1 and raw.startswith("0"):
                val = int(raw, 8)
            else:
                val = int(raw, 10)
            if 0 <= val <= 0xFFFFFFFF:
                return ipaddress.IPv4Address(val)
        except ValueError:
            return ipaddress.IPv4Address("0.0.0.0")
        return ipaddress.IPv4Address("0.0.0.0")

    parts = raw.split(".")
    if 2 <= len(parts) <= 4 and all(re.fullmatch(r"(?:0x[0-9a-f]+|0[0-7]*|\d+)", p, re.IGNORECASE) for p in parts):
        nums = []
        for p in parts:
            try:
                if p.lower().startswith("0x"):
                    n = int(p, 16)
                elif len(p) > 1 and p.startswith("0"):
                    n = int(p, 8)
                else:
                    n = int(p, 10)
            except ValueError:
                return ipaddress.IPv4Address("0.0.0.0")
            if n < 0:
                return ipaddress.IPv4Address("0.0.0.0")
            nums.append(n)
        if len(nums) == 4 and all(n <= 255 for n in nums):
            return ipaddress.IPv4Address((nums[0] << 24) | (nums[1] << 16) | (nums[2] << 8) | nums[3])
        if len(nums) == 3 and nums[0] <= 255 and nums[1] <= 255 and nums[2] <= 0xFFFF:
            return ipaddress.IPv4Address((nums[0] << 24) | (nums[1] << 16) | nums[2])
        if len(nums) == 2 and nums[0] <= 255 and nums[1] <= 0xFFFFFF:
            return ipaddress.IPv4Address((nums[0] << 24) | nums[1])
        return ipaddress.IPv4Address("0.0.0.0")
    return None


def _is_blocked_ssrf_host(hostname: str) -> bool:
    raw = (hostname or "").strip().lower().strip("[]").rstrip(".")
    if not raw:
        return True
    if raw in _BLOCKED_METADATA_HOSTS or raw.endswith(".internal") or raw.endswith(".local"):
        return True
    # Strip IPv6 zone identifier if present (e.g. fe80::1%eth0)
    ip_candidate = raw.split("%", 1)[0]
    numeric_v4 = _parse_numeric_ipv4(ip_candidate)
    if numeric_v4 is not None:
        return _is_blocked_ipv4(numeric_v4)
    try:
        ip = ipaddress.ip_address(ip_candidate)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv4Address):
        return _is_blocked_ipv4(ip)
    if ip.ipv4_mapped is not None:
        return _is_blocked_ipv4(ip.ipv4_mapped)
    if ip.is_loopback:
        return False
    if ip.is_private or ip.is_link_local or ip.is_unspecified or ip.is_reserved or ip.is_multicast:
        return True
    return False


def _validate_http_url(url: str) -> str:
    """Validate that *url* uses https:// (or http:// strictly for loopback hosts).

    Rejects file://, ftp://, data://, gopher://, credential-bearing URLs,
    control characters, missing hostnames, private/link-local/cloud-metadata SSRF
    hosts, and cleartext http:// to non-loopback hosts.
    """
    if not isinstance(url, str):
        raise ValueError(f"URL must be a string, received {type(url).__name__}.")
    cleaned = url.strip()
    if not cleaned:
        raise ValueError("URL must not be empty.")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in cleaned):
        raise ValueError("URL contains illegal ASCII control characters.")

    parsed = urllib.parse.urlparse(cleaned)
    scheme = (parsed.scheme or "").lower()
    if scheme not in ("https", "http"):
        raise ValueError(
            f"Unsupported URL scheme {scheme!r}; only https:// (or http:// for loopback) is permitted."
        )
    if parsed.username or parsed.password:
        raise ValueError("URLs with embedded userinfo credentials are not permitted.")
    hostname = (parsed.hostname or "").lower()
    if not hostname:
        raise ValueError(f"URL must include a valid hostname: {cleaned!r}")
    if _is_blocked_ssrf_host(hostname):
        raise ValueError(
            f"SSRF_BLOCKED: Refusing private, link-local, or cloud metadata host {hostname!r}."
        )

    if scheme == "https":
        return cleaned
    if _is_loopback_host(hostname):
        return cleaned
    raise ValueError(
        f"Cleartext http:// is only permitted for loopback hosts ({', '.join(sorted(_LOOPBACK_HOSTS))}); "
        f"refused host {hostname!r}. Use https://."
    )


def _validate_safe_base_url(raw_url: str, flag_name: str = "--base-url") -> str:
    """Validate a CLI base URL flag (https:// remote or http:// loopback, no SSRF, no query/fragment)."""
    if not isinstance(raw_url, str):
        raise ValueError(f"INVALID_URL: {flag_name} must be a valid https:// URL (or http:// loopback).")
    cleaned = raw_url.strip()
    if not cleaned or any(ord(ch) < 32 or ord(ch) == 127 for ch in cleaned):
        raise ValueError(f"INVALID_URL: {flag_name} must be a valid https:// URL (or http:// loopback).")

    parsed = urllib.parse.urlparse(cleaned)
    scheme = (parsed.scheme or "").lower()
    if scheme not in ("https", "http"):
        raise ValueError(
            f"INVALID_URL: {flag_name} only allows https:// (or http:// for loopback), got {scheme!r}."
        )
    if parsed.username or parsed.password:
        raise ValueError(f"INVALID_URL: {flag_name} must not embed credentials.")
    if parsed.query or parsed.fragment:
        raise ValueError(f"INVALID_URL: {flag_name} must not contain query parameters or fragments.")
    hostname = (parsed.hostname or "").lower()
    if not hostname or not parsed.netloc:
        raise ValueError(f"INVALID_URL: {flag_name} is not a valid URL: {cleaned!r}.")
    try:
        _ = parsed.port
    except ValueError as exc:
        raise ValueError(f"INVALID_URL: {flag_name} has invalid port in {cleaned!r}.") from exc

    if _is_blocked_ssrf_host(hostname):
        raise ValueError(
            f"SSRF_BLOCKED: Refusing private, link-local, or cloud metadata host {hostname!r} for {flag_name}."
        )
    if scheme == "http" and not _is_loopback_host(hostname):
        raise ValueError(
            f"INSECURE_URL: {flag_name} requires https:// for non-loopback hosts (got {cleaned!r})."
        )
    clean_path = "" if parsed.path in ("", "/") else parsed.path.rstrip("/")
    return f"{scheme}://{parsed.netloc}{clean_path}"
