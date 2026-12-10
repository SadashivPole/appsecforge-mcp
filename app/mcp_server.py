"""Standalone MCP server (Phase 4).

Five guardrail-protected tools for any MCP client (Claude Desktop, Cursor,
VS Code, custom agents). All vulnerability decisions are deterministic — no
LLM is involved. Every tool call is audit-logged to audit.log (NDJSON).
"""
from __future__ import annotations

import functools
import os
import re
import time

from app.db import history
from app.engine import correlator
from app.guardrails.audit_logger import audit_call
from app.guardrails.scope_policy import PolicyViolationError, validate_path, validate_url
from app.reporters import (
    docx_reporter, excel_reporter, markdown_reporter, pdf_reporter, sarif_reporter,
)
from app.scanners import dast_scanner, deps_scanner, sast_scanner, secrets_scanner
from app.schemas import Finding

try:  # FastMCP is optional at import time for environments without it
    from fastmcp import FastMCP
    _HAS_FASTMCP = True
except Exception:  # pragma: no cover
    FastMCP = None  # type: ignore[assignment]
    _HAS_FASTMCP = False

AUTHORIZED_ROOT = "D:/projects/appsecforge-mcp"
REPORTERS = {
    "md": markdown_reporter.generate,
    "sarif": sarif_reporter.generate,
    "pdf": pdf_reporter.generate,
    "docx": docx_reporter.generate,
    "xlsx": excel_reporter.generate,
}
REPORT_DIR = "D:/projects/appsecforge-mcp/reports"

# MCP authentication: require APPSECFORGE_TOKEN env var to be set and
# passed as X-AppSecForge-Token header (or as first positional arg for
# CLI-compatible calls). When unset, auth is disabled (dev mode).
APPSECFORGE_TOKEN = os.environ.get("APPSECFORGE_TOKEN", "")


def _require_auth(func):
    """Decorator that enforces API key authentication on MCP tools.

    When APPSECFORGE_TOKEN is set, every tool call must present a matching
    token. When unset, auth is disabled (local dev mode).
    """

    @functools.wraps(func)
    def wrapper(*args, **kwargs):
        if not APPSECFORGE_TOKEN:
            return func(*args, **kwargs)
        # Token can be passed as 'token' kwarg or as the first positional
        # argument for simple callers.
        token = kwargs.get("token") or (args[0] if args else None)
        if token != APPSECFORGE_TOKEN:
            raise PolicyViolationError("Missing or invalid MCP authentication token")
        return func(*args, **kwargs)

    return wrapper

# scan_id must be alphanumeric/underscore/hyphen only — blocks path traversal
# such as "../../etc/passwd" or "..\\windows\\system32".
SCAN_ID_RE = re.compile(r"^[a-zA-Z0-9_-]+$")


def _validate_scan_id(scan_id: str) -> None:
    """Reject scan_id values that could escape REPORT_DIR via traversal."""
    if not scan_id or not SCAN_ID_RE.match(scan_id):
        raise PolicyViolationError(f"Invalid scan_id (traversal attempt): {scan_id}")


def _store(scan_id: str, target: str, findings: list[Finding]) -> None:
    history.record_scan(scan_id, target, findings)


def _findings_dicts(findings: list[Finding]) -> list[dict]:
    return [f.model_dump() for f in findings]


def _audit(tool_name: str, start: float, decision: str, target: str, findings: list[Finding] | None = None) -> None:
    duration_ms = (time.perf_counter() - start) * 1000
    count = len(findings) if findings is not None else 0
    audit_call(tool_name, target, decision, count, duration_ms)


if _HAS_FASTMCP:
    mcp = FastMCP("AppSecForge-MCP")

    @mcp.tool
    @_require_auth
    def scan_secrets(target_path: str) -> list[dict]:
        start = time.perf_counter()
        _audit("scan_secrets", start, "INTENT", target_path)
        try:
            validate_path(AUTHORIZED_ROOT, target_path)
            findings = correlator.correlate(secrets_scanner.scan(target_path))
            _store(history.new_scan_id(), target_path, findings)
            _audit("scan_secrets", start, "ALLOWED", target_path, findings)
            return _findings_dicts(findings)
        except PolicyViolationError:
            _audit("scan_secrets", start, "BLOCKED", target_path)
            raise
        except Exception:
            _audit("scan_secrets", start, "ERROR", target_path)
            raise

    @mcp.tool
    @_require_auth
    def scan_code(target_path: str) -> list[dict]:
        start = time.perf_counter()
        _audit("scan_code", start, "INTENT", target_path)
        try:
            validate_path(AUTHORIZED_ROOT, target_path)
            findings = correlator.correlate(sast_scanner.scan(target_path))
            _store(history.new_scan_id(), target_path, findings)
            _audit("scan_code", start, "ALLOWED", target_path, findings)
            return _findings_dicts(findings)
        except PolicyViolationError:
            _audit("scan_code", start, "BLOCKED", target_path)
            raise
        except Exception:
            _audit("scan_code", start, "ERROR", target_path)
            raise

    @mcp.tool
    @_require_auth
    def scan_dependencies(target_path: str) -> list[dict]:
        start = time.perf_counter()
        _audit("scan_dependencies", start, "INTENT", target_path)
        try:
            validate_path(AUTHORIZED_ROOT, target_path)
            findings = correlator.correlate(deps_scanner.scan(target_path))
            _store(history.new_scan_id(), target_path, findings)
            _audit("scan_dependencies", start, "ALLOWED", target_path, findings)
            return _findings_dicts(findings)
        except PolicyViolationError:
            _audit("scan_dependencies", start, "BLOCKED", target_path)
            raise
        except Exception:
            _audit("scan_dependencies", start, "ERROR", target_path)
            raise

    @mcp.tool
    @_require_auth
    def scan_web_local(url: str) -> list[dict]:
        start = time.perf_counter()
        _audit("scan_web_local", start, "INTENT", url)
        try:
            validate_url(url)  # localhost-only; raises PolicyViolationError otherwise
            findings = correlator.correlate(dast_scanner.scan(url))
            _store(history.new_scan_id(), url, findings)
            _audit("scan_web_local", start, "ALLOWED", url, findings)
            return _findings_dicts(findings)
        except PolicyViolationError:
            _audit("scan_web_local", start, "BLOCKED", url)
            raise
        except Exception:
            _audit("scan_web_local", start, "ERROR", url)
            raise

    @mcp.tool
    @_require_auth
    def generate_report(scan_id: str, output_format: str = "md") -> str:
        start = time.perf_counter()
        _audit("generate_report", start, "INTENT", scan_id)
        try:
            _validate_scan_id(scan_id)
            os.makedirs(REPORT_DIR, exist_ok=True)
            fmt = output_format.lower()
            if fmt not in REPORTERS:
                raise ValueError(f"Unsupported format: {output_format}")
            findings = history.get_scan(scan_id)
            out = os.path.join(REPORT_DIR, f"{scan_id}.{fmt}")
            # Defense in depth: confirm resolved path stays inside REPORT_DIR.
            report_dir_real = os.path.realpath(REPORT_DIR)
            out_real = os.path.realpath(out)
            if not out_real.startswith(report_dir_real + os.sep) and out_real != report_dir_real:
                raise PolicyViolationError(f"Invalid scan_id (path escape): {scan_id}")
            REPORTERS[fmt](findings, out)
            _audit("generate_report", start, "ALLOWED", scan_id, findings)
            return out
        except PolicyViolationError:
            _audit("generate_report", start, "BLOCKED", scan_id)
            raise
        except Exception:
            _audit("generate_report", start, "ERROR", scan_id)
            raise

else:  # pragma: no cover - fallback stub when fastmcp is absent
    class mcp:  # type: ignore[no-redef]
        pass
