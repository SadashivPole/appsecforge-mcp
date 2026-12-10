"""Standalone MCP server (Phase 4).

Five guardrail-protected tools for any MCP client (Claude Desktop, Cursor,
VS Code, custom agents). All vulnerability decisions are deterministic — no
LLM is involved.
"""
from __future__ import annotations

import os

from app.db import history
from app.engine import correlator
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


def _store(scan_id: str, target: str, findings: list[Finding]) -> None:
    history.record_scan(scan_id, target, findings)


def _findings_dicts(findings: list[Finding]) -> list[dict]:
    return [f.model_dump() for f in findings]


if _HAS_FASTMCP:
    mcp = FastMCP("AppSecForge-MCP")

    @mcp.tool
    def scan_secrets(target_path: str) -> list[dict]:
        validate_path(AUTHORIZED_ROOT, target_path)
        findings = correlator.correlate(secrets_scanner.scan(target_path))
        _store(history.new_scan_id(), target_path, findings)
        return _findings_dicts(findings)

    @mcp.tool
    def scan_code(target_path: str) -> list[dict]:
        validate_path(AUTHORIZED_ROOT, target_path)
        findings = correlator.correlate(sast_scanner.scan(target_path))
        _store(history.new_scan_id(), target_path, findings)
        return _findings_dicts(findings)

    @mcp.tool
    def scan_dependencies(target_path: str) -> list[dict]:
        validate_path(AUTHORIZED_ROOT, target_path)
        findings = correlator.correlate(deps_scanner.scan(target_path))
        _store(history.new_scan_id(), target_path, findings)
        return _findings_dicts(findings)

    @mcp.tool
    def scan_web_local(url: str) -> list[dict]:
        validate_url(url)  # localhost-only; raises PolicyViolationError otherwise
        findings = correlator.correlate(dast_scanner.scan(url))
        _store(history.new_scan_id(), url, findings)
        return _findings_dicts(findings)

    @mcp.tool
    def generate_report(scan_id: str, output_format: str = "md") -> str:
        os.makedirs(REPORT_DIR, exist_ok=True)
        fmt = output_format.lower()
        if fmt not in REPORTERS:
            raise ValueError(f"Unsupported format: {output_format}")
        findings = history.get_scan(scan_id)
        out = os.path.join(REPORT_DIR, f"{scan_id}.{fmt}")
        REPORTERS[fmt](findings, out)
        return out

else:  # pragma: no cover - fallback stub when fastmcp is absent
    class mcp:  # type: ignore[no-redef]
        pass
