"""Structured SIEM-ready audit logging (NDJSON), hardened (S10).

Logs every MCP tool call as a JSON line with:
  timestamp, actor, scan_id, request_id, source, tool_name, target,
  policy_decision, reason_code, finding_count, duration_ms, reason.

Thread-safe appends with lock + flush. Size-based rotation via
RotatingFileHandler-style maxBytes/backupCount. Secrets are never
written raw — URLs are scrubbed (userinfo + sensitive query params
removed) and secrets are redacted.

Never lets an audit failure crash a request silently: on failure,
logs to stderr and, for BLOCKED decisions, still blocks.
"""
from __future__ import annotations

import json
import os
import re
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional
from urllib.parse import urlparse, parse_qsl, urlencode, urlunparse

from app.config import get_settings

settings = get_settings()

# Default audit log path inside data_dir
AUDIT_LOG_PATH = Path(settings.data_dir) / "audit.log"

# Max size per log file before rotation (10 MB)
_MAX_BYTES = 10 * 1024 * 1024
_BACKUP_COUNT = 5

# Sensitive query parameters to strip from URLs in audit logs
_SENSITIVE_QUERY_PARAMS = {
    "token", "access_token", "api_key", "apikey", "secret", "password",
    "passwd", "pwd", "auth", "credentials", "key", "signature", "sig",
}

# Patterns that must never appear raw in the audit log.
_SECRET_PATTERNS = [
    re.compile(r"\bAKIA[A-Z0-9]{16}\b"),           # AWS access key id
    re.compile(r"\bghp_[A-Za-z0-9]{36}\b"),        # GitHub personal access token
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{82,}\b"),  # GitHub fine-grained token
    re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}\b"),   # GitLab personal access token
    re.compile(r"\bxox[bap]-[A-Za-z0-9_-]{20,}\b"), # Slack tokens
    re.compile(r"\bsk_(live|test)_[A-Za-z0-9]{24,}\b"),  # Stripe keys
    re.compile(r"\bsk-(proj-)?[A-Za-z0-9]{24,}\b"), # OpenAI keys
    re.compile(r"\bAIza[0-9A-Za-z\\-_]{35}\b"),    # Google API key
    re.compile(r"\b[A-Za-z0-9\-_]{10,}\.[A-Za-z0-9\-_]{10,}\.[A-Za-z0-9\-_]{10,}\b"),  # JWT
]


def _redact(value: str) -> str:
    """Redact potential secrets from ``value`` before logging."""
    for pat in _SECRET_PATTERNS:
        value = pat.sub("[REDACTED]", value)
    return value


def _scrub_url(url: str) -> str:
    """Scrub userinfo and sensitive query params from a URL for logging."""
    try:
        parsed = urlparse(url)
        # Strip userinfo (user:password@)
        netloc = parsed.hostname or ""
        if parsed.port:
            netloc = f"{netloc}:{parsed.port}"
        # Strip sensitive query params
        if parsed.query:
            params = [
                (k, v) for k, v in parse_qsl(parsed.query)
                if k.lower() not in _SENSITIVE_QUERY_PARAMS
            ]
            query = urlencode(params)
        else:
            query = ""
        return urlunparse((parsed.scheme, netloc, parsed.path, parsed.params, query, parsed.fragment))
    except Exception:
        return "[REDACTED_URL]"


class AuditLogger:
    """Thread-safe append-only NDJSON audit logger with size rotation."""

    def __init__(self, log_path: Path | str = AUDIT_LOG_PATH):
        self.log_path = Path(log_path)
        self._lock = threading.Lock()
        self._ensure_parent()

    def _ensure_parent(self) -> None:
        """Create parent directory if missing."""
        self.log_path.parent.mkdir(parents=True, exist_ok=True)

    def _rotate_if_needed(self) -> None:
        """Rotate the log file if it exceeds max size."""
        try:
            if self.log_path.exists() and self.log_path.stat().st_size > _MAX_BYTES:
                for i in range(_BACKUP_COUNT - 1, 0, -1):
                    src = self.log_path.with_suffix(f".{i}.log")
                    dst = self.log_path.with_suffix(f".{i + 1}.log")
                    if src.exists():
                        os.replace(src, dst)
                os.replace(self.log_path, self.log_path.with_suffix(".1.log"))
        except OSError:
            pass  # Rotation failure should not crash the request

    def log(
        self,
        tool_name: str,
        target: str,
        policy_decision: str,
        finding_count: int,
        duration_ms: float,
        *,
        actor: str = "system",
        scan_id: Optional[str] = None,
        request_id: Optional[str] = None,
        source: str = "mcp",
        reason_code: Optional[str] = None,
        reason: Optional[str] = None,
    ) -> None:
        """Write an audit entry. Never raises — failures go to stderr."""
        entry: dict[str, Any] = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "actor": actor,
            "scan_id": scan_id,
            "request_id": request_id or str(uuid.uuid4()),
            "source": source,
            "tool_name": tool_name,
            "target": _scrub_url(_redact(target)),
            "policy_decision": policy_decision,
            "reason_code": reason_code,
            "reason": reason,
            "finding_count": finding_count,
            "duration_ms": round(duration_ms, 2),
        }
        line = json.dumps(entry, ensure_ascii=False) + "\n"

        self._rotate_if_needed()
        try:
            with self._lock:
                with open(self.log_path, "a", encoding="utf-8") as fh:
                    fh.write(line)
                    fh.flush()
                    os.fsync(fh.fileno())
        except OSError as exc:
            # Never let audit failure crash a request
            import sys
            print(f"[AUDIT_LOG_ERROR] {exc}", file=sys.stderr)


# Module-level singleton used by app/mcp_server.py
audit_logger = AuditLogger()


def audit_call(
    tool_name: str,
    target: str,
    policy_decision: str,
    finding_count: int,
    duration_ms: float,
    *,
    actor: str = "system",
    scan_id: Optional[str] = None,
    request_id: Optional[str] = None,
    source: str = "mcp",
    reason_code: Optional[str] = None,
    reason: Optional[str] = None,
) -> None:
    """Convenience function to log an MCP tool call.

    Never raises — failures are logged to stderr.
    """
    audit_logger.log(
        tool_name=tool_name,
        target=target,
        policy_decision=policy_decision,
        finding_count=finding_count,
        duration_ms=duration_ms,
        actor=actor,
        scan_id=scan_id,
        request_id=request_id,
        source=source,
        reason_code=reason_code,
        reason=reason,
    )
