"""Scope policy guardrail (OWASP LLM01 defense).

Hard boundaries enforced before any scanner runs:
  * DAST/web scans may only target localhost / local Docker hostnames.
  * File paths must not escape the authorized scan root via traversal.

URL validation uses ``urllib.parse`` + ``ipaddress`` to prevent bypass
techniques such as DNS rebinding (``localhost.attacker.com``),
hex/octal IP literals (``0x7f000001``), and IPv4-mapped IPv6
(``[::ffff:127.0.0.1]``).  DNS resolution of arbitrary hostnames is
**not** performed -- fail closed.
"""
from __future__ import annotations

import ipaddress
from pathlib import Path
from urllib.parse import urlparse

from app.config import get_settings


class PolicyViolationError(Exception):
    """Raised when a request violates the authorized scan policy."""

    def __init__(self, message: str, reason_code: str = "policy_violation"):
        super().__init__(message)
        self.reason_code = reason_code


ALLOWED_HOSTS = {"localhost", "127.0.0.1", "::1", "host.docker.internal"}
ALLOWED_SCHEMES = {"http", "https"}


def _parse_ip_literal(host: str):
    """Try to parse ``host`` as an IP address literal.

    Handles standard IPv4/IPv6, hex (``0x7f000001``), octal
    (``017700000001``), and IPv4-mapped IPv6.
    Returns ``None`` if the string is not an IP literal.
    """
    h = host.strip("[]")

    # Standard IP address
    try:
        return ipaddress.ip_address(h)
    except ValueError:
        pass

    # Hex IPv4: 0x7f000001
    try:
        if h.startswith("0x") or h.startswith("0X"):
            return ipaddress.IPv4Address(int(h, 16))
    except ValueError:
        pass

    # Octal IPv4: 017700000001
    try:
        if h.startswith("0") and len(h) > 1 and all(c in "01234567" for c in h):
            return ipaddress.IPv4Address(int(h, 8))
    except ValueError:
        pass

    return None


def _is_loopback_ip(ip) -> bool:
    """Return True if ``ip`` is a loopback address."""
    if ip.is_loopback:
        return True
    # IPv4-mapped IPv6: ::ffff:127.0.0.1 -> IPv4Address('127.0.0.1')
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped.is_loopback
    return False


def validate_url(url: str) -> str:
    """Return ``url`` if it targets an allowed local host, else raise.

    Validation steps:
      1. Parse URL and extract scheme + hostname.
      2. Reject non-HTTP(S) schemes.
      3. Block subdomain rebinding (``localhost.attacker.com``).
      4. Allow exact match against ALLOWED_HOSTS.
      5. Allow IP literals that resolve to loopback.
      6. DNS resolution is NOT performed -- fail closed for any hostname
         not in ALLOWED_HOSTS.
    """
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()

    if not host:
        raise PolicyViolationError(f"Invalid URL (no host): {url}")

    scheme = (parsed.scheme or "").lower()
    if scheme not in ALLOWED_SCHEMES:
        raise PolicyViolationError(f"Unsupported scheme: {scheme}")

    # Block DNS rebinding / subdomain tricks:
    if host.startswith("localhost.") and host != "localhost":
        raise PolicyViolationError(f"External scan target blocked: {url}")

    # Exact allowed hostnames
    if host in ALLOWED_HOSTS:
        return url

    # IP literal that resolves to loopback
    ip = _parse_ip_literal(host)
    if ip is not None and _is_loopback_ip(ip):
        return url

    # Everything else is blocked -- fail closed (no DNS resolution)
    raise PolicyViolationError(f"External scan target blocked: {url}")


def rewrite_for_docker(url: str) -> str:
    """Rewrite a local URL so it works inside a Docker container.

    Localhost/loopback hosts are rewritten to ``host.docker.internal``
    so the ZAP container can reach the host.  IPv6 literals are preserved
    correctly.  Userinfo, port, and path are preserved.
    """
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()

    # Map loopback hosts to host.docker.internal
    if host in ("localhost", "127.0.0.1", "::1"):
        host = "host.docker.internal"
    elif host == "host.docker.internal":
        pass  # already correct
    else:
        # IP literals that are loopback also map
        ip = _parse_ip_literal(host)
        if ip is not None and _is_loopback_ip(ip):
            host = "host.docker.internal"

    # Rebuild netloc preserving port and userinfo
    netloc = host
    if parsed.port:
        netloc = f"{host}:{parsed.port}"
    if parsed.username:
        netloc = f"{parsed.username}@{netloc}"
        if parsed.password:
            netloc = f"{parsed.username}:{parsed.password}@{netloc}"

    return parsed._replace(netloc=netloc).geturl()


def resolve_scan_target(raw: str, settings=None) -> Path:
    """Resolve a raw scan target string to a :class:`Path` inside ALLOWED_ROOTS.

    Steps:
      1. Expand ``~`` (user home).
      2. Resolve relative paths against the current working directory.
      3. ``realpath`` to follow symlinks.
      4. Require the path to exist and be a directory.
      5. Require the resolved path to be inside one of ALLOWED_ROOTS.

    Raises :class:`PolicyViolationError` with a stable reason code on any
    violation.
    """
    if settings is None:
        settings = get_settings()

    # Expand user home
    p = Path(raw).expanduser()

    # Resolve relative to CWD, then realpath (follows symlinks)
    if not p.is_absolute():
        p = Path.cwd() / p
    p = p.resolve()

    # Must exist and be a directory
    if not p.exists():
        raise PolicyViolationError(
            f"Scan target does not exist: {raw}", reason_code="target_not_found"
        )
    if not p.is_dir():
        raise PolicyViolationError(
            f"Scan target is not a directory: {raw}", reason_code="target_not_dir"
        )

    # Must be inside an authorized root
    roots = [Path(r).resolve() for r in settings.authorized_roots]
    for root in roots:
        try:
            p.relative_to(root)
            return p
        except ValueError:
            continue

    raise PolicyViolationError(
        f"Scan target outside authorized roots: {raw}", reason_code="path_traversal"
    )


def validate_path(authorized_root: str, file_path: str) -> str:
    """Return the resolved path if it stays inside ``authorized_root``.

    Blocks ``../`` traversal and any symlink/absolute escape outside root.
    Kept for backward compatibility; new code should use
    :func:`resolve_scan_target`.
    """
    root = Path(authorized_root).resolve()
    target = (root / file_path).resolve()

    # Extra check: reject literal traversal
    if ".." in Path(file_path).parts:
        raise PolicyViolationError(f"Path traversal blocked: {file_path}")

    try:
        target.relative_to(root)
    except ValueError:
        raise PolicyViolationError(f"Path escapes authorized root: {file_path}")

    return str(target)


# Backward-compatible aliases
AUTHORIZED_ROOT = str(Path.cwd().resolve())
REPORT_DIR = str(Path.cwd() / "reports")
