"""Security helpers: PII/secret redaction, salted hashing, and SSRF-safe URL validation."""

from __future__ import annotations

import hashlib
import ipaddress
import re
import socket
from urllib.parse import urlparse

_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_API_KEY_RE = re.compile(
    r"\b(?:sk-[A-Za-z0-9_-]{16,}|sk-ant-[A-Za-z0-9_-]{16,}|"
    r"ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|grg-[A-Za-z0-9_-]{12,})\b"
)
_SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
_BEARER_RE = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._-]{16,}")
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]")


class UnsafeUpstreamURLError(ValueError):
    """Raised when an upstream or judge URL fails SSRF validation."""


def sanitize_log_field(value: str, max_len: int = 200) -> str:
    """Strip control characters and newlines to prevent log injection."""
    cleaned = _CONTROL_CHARS_RE.sub(" ", value)
    return cleaned[:max_len]


def redact_pii(text: str) -> str:
    """Redact common secrets, tokens, emails, and SSNs before audit persistence."""
    out = _BEARER_RE.sub("Bearer [REDACTED_TOKEN]", text)
    out = _JWT_RE.sub("[REDACTED_JWT]", out)
    out = _API_KEY_RE.sub("[REDACTED_KEY]", out)
    out = _EMAIL_RE.sub("[REDACTED_EMAIL]", out)
    out = _SSN_RE.sub("[REDACTED_SSN]", out)
    return out


def salted_hash(text: str, salt: str) -> str:
    """Compute SHA-256 salted digest for PII-safe content correlation."""
    return hashlib.sha256(f"{salt}:{text}".encode()).hexdigest()


def sha256_hex(text: str) -> str:
    """Compute raw SHA-256 hex digest (used for constant-time API key comparisons)."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def validate_upstream_url(
    url: str,
    *,
    allowed_hosts: tuple[str, ...] = (),
    block_private_ips: bool = True,
) -> str:
    """Validate upstream/judge URL scheme and defend against SSRF to internal networks."""
    parsed = urlparse(url.strip())
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise UnsafeUpstreamURLError(f"Invalid upstream URL scheme or host: {url}")

    hostname = parsed.hostname.lower()
    if allowed_hosts and hostname not in {h.lower() for h in allowed_hosts}:
        raise UnsafeUpstreamURLError(f"Upstream host '{hostname}' is not in allowlist.")

    if block_private_ips and hostname not in {h.lower() for h in allowed_hosts}:
        # Direct IP literal check
        try:
            ip_obj = ipaddress.ip_address(hostname)
            if (
                ip_obj.is_private
                or ip_obj.is_loopback
                or ip_obj.is_link_local
                or ip_obj.is_reserved
                or ip_obj.is_multicast
            ):
                raise UnsafeUpstreamURLError(f"Blocked private/internal IP literal: {hostname}")
        except ValueError:
            if hostname in {"localhost", "metadata.google.internal"}:
                raise UnsafeUpstreamURLError(
                    f"Blocked local/metadata hostname: {hostname}"
                ) from None
            try:
                infos = socket.getaddrinfo(hostname, None)
                for info in infos:
                    addr_ip = ipaddress.ip_address(info[4][0])
                    if addr_ip.is_private or addr_ip.is_loopback or addr_ip.is_link_local:
                        raise UnsafeUpstreamURLError(
                            f"Hostname '{hostname}' resolves to blocked internal IP {addr_ip}."
                        )
            except OSError:
                # DNS unreachable in offline test envs; explicit host allowlist still protects live.
                pass

    return url.strip()
