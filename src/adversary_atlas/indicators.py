"""Safe parsing and canonicalization of common defensive IOCs."""
from __future__ import annotations

import hashlib
import ipaddress
import re
from urllib.parse import urlsplit, urlunsplit

_SHA256 = re.compile(r"^[a-fA-F0-9]{64}$")
_DOMAIN = re.compile(
    r"^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$"
)
_EMAIL = re.compile(r"^[^\s@]+@[^\s@]+\.[^\s@]+$")


def classify(value: str) -> tuple[str, str]:
    """Return (kind, canonical value); reject ambiguous or malformed input."""
    raw = value.strip()
    if not raw:
        raise ValueError("Indicator is empty")
    if _SHA256.fullmatch(raw):
        return "sha256", raw.lower()
    if _EMAIL.fullmatch(raw):
        local, domain = raw.rsplit("@", 1)
        return "email", f"{local}@{domain.lower()}"
    try:
        address = ipaddress.ip_address(raw)
        if isinstance(address, ipaddress.IPv4Address):
            return "ipv4", str(address)
        raise ValueError("Only IPv4 indicators are currently supported")
    except ValueError as exc:
        if str(exc).startswith("Only IPv4"):
            raise
    candidate = raw if "://" in raw else ""
    if candidate:
        parts = urlsplit(candidate)
        if parts.scheme not in {"http", "https"} or not parts.hostname:
            raise ValueError("URL must use http(s) and include a hostname")
        host = parts.hostname.lower()
        try:
            ipaddress.ip_address(host)
        except ValueError:
            if not _DOMAIN.fullmatch(host):
                raise ValueError("URL hostname is not a valid domain") from None
        port = f":{parts.port}" if parts.port else ""
        netloc = host + port
        path = parts.path or "/"
        return "url", urlunsplit((parts.scheme.lower(), netloc, path, parts.query, ""))
    domain = raw.rstrip(".").lower()
    if _DOMAIN.fullmatch(domain):
        return "domain", domain
    raise ValueError("Could not classify indicator; provide IPv4, domain, URL, SHA-256, or email")


def sha256_text(value: str) -> str:
    """Return a SHA-256 digest for deterministic content fingerprints."""
    return hashlib.sha256(value.encode("utf-8")).hexdigest()
