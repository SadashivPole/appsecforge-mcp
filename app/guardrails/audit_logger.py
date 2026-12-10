"""Structured SIEM-ready audit logging (NDJSON).

Logs every MCP tool call as a JSON line to ``audit.log`` with:
  timestamp, tool_name, target, policy_decision, finding_count, duration_ms.

Secrets are NEVER written raw to the audit log — detected secret patterns
are redacted before the entry is serialized.
"""
from __future__ import annotations

import json
import os
import re
import time
from datetime import datetime, timezone
from typing import Any, Optional

AUDIT_LOG_PATH = "D:/projects/appsecforge-mcp/audit.log"

# Patterns that must never appear raw in the audit log.
_SECRET_PATTERNS = [
    re.compile(r"\bAKIA[A-Z0-9]{16}\b"),           # AWS access key id
    re.compile(r"\bghp_[A-Za-z0-9]{36}\b"),        # GitHub personal access token
    re.compile(r"\b[A-Za-z0-9+/]{40,}\b"),         # Generic high-entropy token
]


def _redact(value: str) -> str:
    """Redact potential secrets from ``value`` before logging."""
    for pat in _SECRET_PATTERNS:
        value = pat.sub("[REDACTED]", value)
    return value


class AuditLogger:
    """Append-only NDJSON audit logger for MCP tool calls."""

    def __init__(self, log_path: str = AUDIT_LOG_PATH):
        self.log_path = log_path

    def log(
        self,
        tool_name: str,
        target: str,
        policy_decision: str,
        finding_count: int,
        duration_ms: float,
    ) -> None:
        entry: dict[str, Any] = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "tool_name": tool_name,
            "target": _redact(target),
            "policy_decision": policy_decision,
            "finding_count": finding_count,
            "duration_ms": round(duration_ms, 2),
        }
        os.makedirs(os.path.dirname(self.log_path), exist_ok=True)
        with open(self.log_path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry, ensure_ascii=False) + "\n")


# Module-level singleton used by app/mcp_server.py
audit_logger = AuditLogger()


def audit_call(
    tool_name: str,
    target: str,
    policy_decision: str,
    finding_count: int,
    duration_ms: float,
) -> None:
    """Convenience function to log an MCP tool call."""
    audit_logger.log(tool_name, target, policy_decision, finding_count, duration_ms)
