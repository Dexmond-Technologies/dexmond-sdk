"""Strict HTTP/HTTPS URL scheme & SSRF validation helpers (CWE-22 / CWE-918 / Bandit B310 guard)."""

from __future__ import annotations

import ipaddress
import re
import urllib.parse
from typing import Optional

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
_BLOCKED_INTERNAL_SUFFIXES = (
    ".internal",
    ".local",
    ".localdomain",
    ".lan",
    ".arpa",
    ".home",
    ".corp",
    ".intranet",
    ".consul",
    ".svc",
    ".private",
    ".onion",
    ".test",
    ".example",
    ".invalid",
)
_BLOCKED_IPV6_NETS = (
    ipaddress.IPv6Network("::/16"),          # unspecified, ::1, IPv4-compat, IPv4-mapped ::ffff:0:0/96, SIIT
    ipaddress.IPv6Network("64:ff9b::/96"),   # NAT64 well-known
    ipaddress.IPv6Network("64:ff9b:1::/48"), # NAT64 local-use
    ipaddress.IPv6Network("100::/64"),       # discard-only
    ipaddress.IPv6Network("2001::/32"),      # Teredo
    ipaddress.IPv6Network("2001:db8::/32"),  # documentation
    ipaddress.IPv6Network("2002::/16"),      # 6to4
    ipaddress.IPv6Network("fc00::/7"),       # ULA
    ipaddress.IPv6Network("fe80::/10"),      # link-local
    ipaddress.IPv6Network("fec0::/10"),      # deprecated site-local
    ipaddress.IPv6Network("ff00::/8"),       # multicast
)


def _is_loopback_host(hostname: str) -> bool:
    host = (hostname or "").strip().lower().strip("[]")
    return host in _LOOPBACK_HOSTS


def _has_blocked_internal_suffix(hostname: str) -> bool:
    raw = (hostname or "").strip().lower().strip("[]").rstrip(".")
    return any(raw == s[1:] or raw.endswith(s) for s in _BLOCKED_INTERNAL_SUFFIXES)


def _is_blocked_ipv4(ip: ipaddress.IPv4Address, *, block_loopback: bool = False) -> bool:
    if ip.is_loopback:
        return block_loopback
    if ip.is_private or ip.is_link_local or ip.is_unspecified or ip.is_reserved or ip.is_multicast:
        return True
    if ip in _CGNAT_NET:
        return True
    return False


def _parse_numeric_ipv4(raw: str) -> Optional[ipaddress.IPv4Address]:
    """Parse decimal, hex, octal, or shorthand IPv4 notations (e.g. 2852039166, 0xa9fea9fe, 0251.0376.0251.0376)."""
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
            return ipaddress.IPv4Address(0)
        return ipaddress.IPv4Address(0)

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
                return ipaddress.IPv4Address(0)
            if n < 0:
                return ipaddress.IPv4Address(0)
            nums.append(n)
        if len(nums) == 4 and all(n <= 255 for n in nums):
            return ipaddress.IPv4Address((nums[0] << 24) | (nums[1] << 16) | (nums[2] << 8) | nums[3])
        if len(nums) == 3 and nums[0] <= 255 and nums[1] <= 255 and nums[2] <= 0xFFFF:
            return ipaddress.IPv4Address((nums[0] << 24) | (nums[1] << 16) | nums[2])
        if len(nums) == 2 and nums[0] <= 255 and nums[1] <= 0xFFFFFF:
            return ipaddress.IPv4Address((nums[0] << 24) | nums[1])
        return ipaddress.IPv4Address(0)
    return None


def _is_blocked_ssrf_host(hostname: str, *, block_loopback: bool = False) -> bool:
    raw = (hostname or "").strip().lower().strip("[]").rstrip(".")
    if not raw:
        return True
    if raw in _BLOCKED_METADATA_HOSTS or raw.endswith(".internal") or raw.endswith(".local"):
        return True
    if block_loopback and (raw == "localhost" or raw.endswith(".localhost") or _has_blocked_internal_suffix(raw)):
        return True
    # Strip IPv6 zone identifier if present (e.g. fe80::1%eth0)
    ip_candidate = raw.split("%", 1)[0]
    numeric_v4 = _parse_numeric_ipv4(ip_candidate)
    if numeric_v4 is not None:
        return _is_blocked_ipv4(numeric_v4, block_loopback=block_loopback)
    try:
        ip = ipaddress.ip_address(ip_candidate)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv4Address):
        return _is_blocked_ipv4(ip, block_loopback=block_loopback)
    if ip.ipv4_mapped is not None:
        if block_loopback:
            return True
        return _is_blocked_ipv4(ip.ipv4_mapped, block_loopback=False)
    if ip.is_loopback:
        return block_loopback
    if any(ip in net for net in _BLOCKED_IPV6_NETS):
        return True
    if block_loopback and not ip.is_global:
        return True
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


DNSSEC_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9](?:[a-z0-9-]{0,57}[a-z0-9])?)$"
)
DNSSEC_COHORT_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
_DNSSEC_RRTYPE_RE = re.compile(r"^[A-Za-z0-9]{1,16}$")
_DNSSEC_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_ENCODED_DNSSEC_BAD_RE = re.compile(r"%2e|%2f|%5c", re.IGNORECASE)


def _validate_dnssec_domain(domain: str) -> str:
    """Strictly validate a DNSSEC FQDN (reject schemes, paths, traversal, encodings, whitespace, control chars, IP literals)."""
    if not isinstance(domain, str) or not domain:
        raise ValueError("INVALID_DOMAIN: DNSSEC domain must be a non-empty string.")
    if any(ord(ch) < 32 or ord(ch) == 127 or ch.isspace() for ch in domain):
        raise ValueError("INVALID_DOMAIN: whitespace or control characters rejected in DNSSEC domain.")
    if (
        "://" in domain
        or "/" in domain
        or "\\" in domain
        or "?" in domain
        or "#" in domain
        or "@" in domain
        or ":" in domain
        or "%" in domain
        or ".." in domain
        or domain.startswith(".")
        or _ENCODED_DNSSEC_BAD_RE.search(domain)
    ):
        raise ValueError("INVALID_DOMAIN: schemes, paths, traversal, encodings, or IP literals rejected.")
    lowered = domain.lower()
    normalized = lowered[:-1] if lowered.endswith(".") else lowered
    if (
        not normalized
        or normalized == "localhost"
        or normalized.endswith(".localhost")
        or normalized in ("metadata.google.internal", "metadata.goog")
        or normalized.endswith(".metadata.goog")
        or _has_blocked_internal_suffix(normalized)
        or not DNSSEC_DOMAIN_RE.fullmatch(normalized)
    ):
        raise ValueError(
            f"INVALID_DOMAIN: {domain!r} is not a valid FQDN (IP literals, schemes, paths, reserved TLDs, and metadata hosts rejected)."
        )
    return normalized


def _validate_dnssec_cohort(cohort_id: str) -> str:
    """Strictly validate a DNSSEC benchmark cohort identifier."""
    if not isinstance(cohort_id, str) or not cohort_id:
        raise ValueError("INVALID_COHORT: DNSSEC cohort must be a non-empty string.")
    if any(ord(ch) < 32 or ord(ch) == 127 or ch.isspace() for ch in cohort_id):
        raise ValueError("INVALID_COHORT: whitespace or control characters rejected in DNSSEC cohort.")
    normalized = cohort_id.lower()
    if ".." in normalized or not DNSSEC_COHORT_RE.fullmatch(normalized):
        raise ValueError("INVALID_COHORT: cohort must match ^[a-z0-9][a-z0-9._-]{0,63}$ without '..'.")
    return normalized


def _validate_dnssec_rrtype(rrtype: str) -> str:
    if not isinstance(rrtype, str) or not rrtype or any(ord(ch) < 32 or ord(ch) == 127 or ch.isspace() for ch in rrtype):
        raise ValueError("INVALID_RRTYPE: DNS rrtype must be 1-16 alphanumeric characters.")
    if not _DNSSEC_RRTYPE_RE.fullmatch(rrtype):
        raise ValueError("INVALID_RRTYPE: DNS rrtype must be 1-16 alphanumeric characters.")
    return rrtype.upper()


def _validate_dnssec_alert_email(email: str) -> str:
    if (
        not isinstance(email, str)
        or not email
        or len(email) > 254
        or any(ord(ch) < 32 or ord(ch) == 127 or ch.isspace() for ch in email)
        or not _DNSSEC_EMAIL_RE.fullmatch(email)
    ):
        raise ValueError("INVALID_ALERT_EMAIL: Invalid alert_email for DNSSEC monitor.")
    return email


def _validate_dnssec_webhook_url(raw_url: str) -> str:
    if (
        not isinstance(raw_url, str)
        or not raw_url
        or any(ord(ch) < 32 or ord(ch) == 127 or ch.isspace() for ch in raw_url)
    ):
        raise ValueError("INVALID_WEBHOOK_URL: webhook_url must be a valid https:// URL.")
    parsed = urllib.parse.urlparse(raw_url)
    if (parsed.scheme or "").lower() != "https":
        raise ValueError("INVALID_WEBHOOK_URL: webhook_url only allows https://.")
    if "@" in (parsed.netloc or "") or parsed.username is not None or parsed.password is not None:
        raise ValueError("INVALID_WEBHOOK_URL: embedded URL credentials are forbidden in webhook_url.")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("INVALID_WEBHOOK_URL: invalid port in webhook_url.") from exc
    if port not in (None, 443):
        raise ValueError("INVALID_WEBHOOK_URL: webhook_url port must be empty or 443.")
    hostname = (parsed.hostname or "").strip().lower().strip("[]").rstrip(".")
    if not hostname or _is_loopback_host(hostname) or _is_blocked_ssrf_host(hostname, block_loopback=True):
        raise ValueError("SSRF_BLOCKED: Refusing private, loopback, link-local, reserved, or metadata webhook_url host.")
    return raw_url
