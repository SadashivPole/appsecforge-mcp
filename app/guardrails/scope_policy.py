"""Scope policy guardrail (OWASP LLM01 defense).

Hard boundaries enforced before any scanner runs:
  * DAST/web scans may only target localhost / local Docker hostnames.
  * File paths must not escape the authorized scan root via traversal.

URL validation uses ``urllib.parse`` + ``ipaddress`` + DNS resolution to
prevent bypass techniques such as DNS rebinding (``localhost.attacker.com``),
hex/octal IP literals (``0x7f000001``), and IPv4-mapped IPv6
(``[::ffff:127.0.0.1]``).
"""
from __future__ import annotations

import ipaddress
import os
import socket
from urllib.parse import urlparse


class PolicyViolationError(Exception):
    """Raised when a request violates the authorized scan policy."""


ALLOWED_HOSTS = {"localhost", "127.0.0.1", "::1", "host.docker.internal"}

ALLOWED_SCHEMES = {"http", "https"}


def _parse_ip_literal(host: str):
    """Try to parse ``host`` as an IP address literal.

    Handles standard IPv4/IPv6, hex (``0x7f000001``), octal
    (``017700000001``), and IPv4-mapped IPv6 (via the ``ipv4_mapped``
    property of ``::ffff:127.0.0.1``). Returns ``None`` if the string is
    not an IP literal.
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


def _resolve_with_timeout(host: str, timeout: float = 5.0):
    """Resolve a hostname with a hard timeout.

    Prevents an unresponsive or attacker-controlled hostname from hanging
    the scanner / MCP server indefinitely.
    """
    old_timeout = socket.getdefaulttimeout()
    socket.setdefaulttimeout(timeout)
    try:
        return socket.getaddrinfo(host, None)
    finally:
        socket.setdefaulttimeout(old_timeout)


def _is_loopback(host: str) -> bool:
    """Return True if ``host`` resolves to a loopback address."""
    ip = _parse_ip_literal(host)
    if ip is None:
        return False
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
      6. DNS-resolve remaining hostnames; allow only if ALL resolved
         addresses are loopback. Fail closed on resolution error.
    """
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()

    if not host:
        raise PolicyViolationError(f"Invalid URL (no host): {url}")

    scheme = (parsed.scheme or "").lower()
    if scheme not in ALLOWED_SCHEMES:
        raise PolicyViolationError(f"Unsupported scheme: {scheme}")

    # Block DNS rebinding / subdomain tricks:
    # ``localhost.attacker.com`` is NOT the same host as ``localhost``.
    if host.startswith("localhost.") and host != "localhost":
        raise PolicyViolationError(f"External scan target blocked: {url}")

    # Exact allowed hostnames
    if host in ALLOWED_HOSTS:
        return url

    # IP literal that resolves to loopback
    if _is_loopback(host):
        return url

    # DNS resolution for other hostnames - fail closed
    try:
        infos = _resolve_with_timeout(host)
    except (socket.gaierror, OSError, OSError):
        raise PolicyViolationError(f"External scan target blocked: {url}")

    for info in infos:
        addr = info[4][0]
        try:
            ip = ipaddress.ip_address(addr)
        except ValueError:
            raise PolicyViolationError(f"External scan target blocked: {url}")
        if not ip.is_loopback:
            raise PolicyViolationError(f"External scan target blocked: {url}")

    return url


def validate_path(authorized_root: str, file_path: str) -> str:
    """Return the resolved path if it stays inside ``authorized_root``.

    Blocks ``../`` traversal and any symlink/absolute escape outside root.
    """
    root = os.path.realpath(os.path.abspath(authorized_root))
    # Reject any literal traversal attempt up front.
    if ".." in file_path.replace("\\", "/").split("/"):
        raise PolicyViolationError(f"Path traversal blocked: {file_path}")
    target = os.path.realpath(os.path.abspath(os.path.join(root, file_path)))
    try:
        if os.path.commonpath([root, target]) != root:
            raise PolicyViolationError(f"Path escapes authorized root: {file_path}")
    except ValueError:
        raise PolicyViolationError(f"Path escapes authorized root: {file_path}")
    return target
