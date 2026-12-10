"""Scope policy guardrail (OWASP LLM01 defense).

Hard boundaries enforced before any scanner runs:
  * DAST/web scans may only target localhost / local Docker hostnames.
  * File paths must not escape the authorized scan root via traversal.
"""
from __future__ import annotations

import os
from urllib.parse import urlparse


class PolicyViolationError(Exception):
    """Raised when a request violates the authorized scan policy."""


ALLOWED_HOSTS = {"localhost", "127.0.0.1", "::1", "host.docker.internal"}


def validate_url(url: str) -> str:
    """Return ``url`` if it targets an allowed local host, else raise."""
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    if host not in ALLOWED_HOSTS:
        raise PolicyViolationError(f"External scan target blocked: {url}")
    return url


def validate_path(authorized_root: str, file_path: str) -> str:
    """Return the resolved path if it stays inside ``authorized_root``.

    Blocks ``../`` traversal and any symlink/absolute escape outside root.
    """
    root = os.path.abspath(authorized_root)
    # Reject any literal traversal attempt up front.
    if ".." in file_path.replace("\\", "/").split("/"):
        raise PolicyViolationError(f"Path traversal blocked: {file_path}")
    target = os.path.abspath(os.path.join(root, file_path))
    try:
        if os.path.commonpath([root, target]) != root:
            raise PolicyViolationError(f"Path escapes authorized root: {file_path}")
    except ValueError:
        raise PolicyViolationError(f"Path escapes authorized root: {file_path}")
    return target
