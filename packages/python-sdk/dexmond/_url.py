"""Strict HTTP/HTTPS URL scheme validation helpers (CWE-22 / Bandit B310 guard)."""

from __future__ import annotations

import urllib.parse

_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


def _validate_http_url(url: str) -> str:
    """Validate that *url* uses https:// (or http:// strictly for loopback hosts).

    Rejects file://, ftp://, data://, gopher://, credential-bearing URLs,
    control characters, missing hostnames, and cleartext http:// to non-loopback hosts.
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
    if parsed.username or parsed.password:
        raise ValueError("URLs with embedded userinfo credentials are not permitted.")
    hostname = (parsed.hostname or "").lower()
    if not hostname:
        raise ValueError(f"URL must include a valid hostname: {cleaned!r}")

    if scheme == "https":
        return cleaned
    if scheme == "http":
        if hostname in _LOOPBACK_HOSTS:
            return cleaned
        raise ValueError(
            f"Cleartext http:// is only permitted for loopback hosts ({', '.join(sorted(_LOOPBACK_HOSTS))}); "
            f"refused host {hostname!r}. Use https://."
        )
    raise ValueError(
        f"Unsupported URL scheme {scheme!r}; only https:// (or http:// for loopback) is permitted."
    )
