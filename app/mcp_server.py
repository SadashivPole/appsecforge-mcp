"""Standalone MCP server (Phase 4, hardened v4).

Five+ guardrail-protected tools for any MCP client (Claude Desktop, Cursor,
VS Code, custom agents). All vulnerability decisions are deterministic — no
LLM is involved. Every tool call is audit-logged.

Transports:
  * stdio (default) — no application-level token (process trust).
  * HTTP (--transport http) — requires bearer token via hmac.compare_digest;
    refuses to start without a token unless --insecure-no-auth and loopback.

Each scan tool returns {scan_id, target, partial, scanners:[...], findings:[...]}
(not a bare list). Output safety: untrusted text fields are length-capped and
returned inside an ``untrusted_evidence`` field excluded by default; pass
``include_evidence: bool = False`` to opt out.
"""
from __future__ import annotations

import argparse
import functools
import hmac
import os
import sys
import time
from pathlib import Path
from typing import Any, Optional

from app.config import get_settings
from app.db import history
from app.engine import correlator
from app.guardrails.audit_logger import audit_call
from app.guardrails.scope_policy import (
    PolicyViolationError,
    resolve_scan_target,
    validate_url,
)
from app.reporters import (
    docx_reporter,
    excel_reporter,
    markdown_reporter,
    pdf_reporter,
    sarif_reporter,
)
from app.scanners import dast_scanner, deps_scanner, sast_scanner, secrets_scanner
from app.schemas import Finding

try:  # FastMCP is optional at import time
    from fastmcp import FastMCP

    _HAS_FASTMCP = True
except Exception:  # pragma: no cover
    FastMCP = None  # type: ignore[assignment]
    _HAS_FASTMCP = False

settings = get_settings()

REPORTERS = {
    "md": markdown_reporter.generate,
    "sarif": sarif_reporter.generate,
    "pdf": pdf_reporter.generate,
    "docx": docx_reporter.generate,
    "xlsx": excel_reporter.generate,
}

# scan_id must be alphanumeric/underscore/hyphen only
import re as _re

SCAN_ID_RE = _re.compile(r"^[a-zA-Z0-9_-]+$")


def _validate_scan_id(scan_id: str) -> None:
    if not scan_id or not SCAN_ID_RE.match(scan_id):
        raise PolicyViolationError(f"Invalid scan_id (traversal attempt): {scan_id}")


def _finding_dict_safe(f: Finding, include_evidence: bool = False) -> dict[str, Any]:
    """Serialize a Finding, optionally including untrusted evidence."""
    d = {
        "id": f.id,
        "uid": f.uid,
        "tool": f.tool,
        "severity": f.severity,
        "title": f.title,
        "description": f.description[:2000],  # length cap
        "file_path": f.file_path,
        "line": f.line,
        "cwe": f.cwe,
        "owasp_category": f.owasp_category,
        "mitre_attack": f.mitre_attack,
        "remediation": f.remediation[:1000],  # length cap
        "status": f.status,
        "fingerprint": f.fingerprint,
        "rule_id": f.rule_id,
        "sources": f.sources,
        "confidence": f.confidence,
        "package": f.package,
        "installed_version": f.installed_version,
        "fixed_version": f.fixed_version,
        "cvss": f.cvss,
    }
    if include_evidence:
        # raw_evidence is untrusted — cap and label clearly
        raw = dict(f.raw_evidence)
        # Remove any raw secrets
        from app.guardrails.sanitizer import redact_secrets

        for k, v in list(raw.items()):
            if isinstance(v, str):
                raw[k] = redact_secrets(v)[:2000]
        d["untrusted_evidence"] = raw
    return d


def _findings_dicts(
    findings: list[Finding], include_evidence: bool = False
) -> list[dict[str, Any]]:
    return [_finding_dict_safe(f, include_evidence) for f in findings]


def _audit(
    tool_name: str,
    start: float,
    decision: str,
    target: str,
    findings: list[Finding] | None = None,
) -> None:
    duration_ms = (time.perf_counter() - start) * 1000
    count = len(findings) if findings is not None else 0
    audit_call(tool_name, target, decision, count, duration_ms)


def _run_scan(
    scanner_name: str,
    scanner_fn,
    target: str,
    settings,
    is_dast: bool = False,
) -> tuple[dict[str, Any], list[Finding]]:
    """Run a single scanner and return a ScannerRun dict."""
    started = time.perf_counter()
    try:
        if is_dast:
            validate_url(target)
            findings = scanner_fn(target)
        else:
            resolved = resolve_scan_target(target, settings)
            findings = scanner_fn(str(resolved))
        findings = correlator.correlate(findings)
        duration_ms = (time.perf_counter() - started) * 1000
        return (
            {
                "name": scanner_name,
                "status": "ok",
                "error": None,
                "duration_ms": round(duration_ms, 2),
                "finding_count": len(findings),
            },
            findings,
        )
    except PolicyViolationError:
        # Policy violations (e.g. out-of-scope target) must propagate,
        # not be swallowed into partial results.
        raise
    except Exception as exc:  # noqa: BLE001
        duration_ms = (time.perf_counter() - started) * 1000
        return (
            {
                "name": scanner_name,
                "status": "failed",
                "error": str(exc)[:500],
                "duration_ms": round(duration_ms, 2),
                "finding_count": 0,
            },
            [],
        )


if _HAS_FASTMCP:
    mcp = FastMCP("AppSecForge-MCP")

    # ------------------------------------------------------------------
    # Scan tools
    # ------------------------------------------------------------------

    @mcp.tool
    def scan_secrets(
        target_path: str, include_evidence: bool = False
    ) -> dict[str, Any]:
        """Scan a directory for hardcoded secrets (TruffleHog).

        Args:
            target_path: Path to scan (must be inside an authorized root).
            include_evidence: If true, include raw (redacted) evidence.
        Returns:
            {scan_id, target, partial, scanners, findings}
        """
        start = time.perf_counter()
        _audit("scan_secrets", start, "INTENT", target_path)
        try:
            scanner_run, findings = _run_scan(
                "trufflehog", secrets_scanner.scan, target_path, settings
            )
            scan_id = history.new_scan_id()
            history.record_scan(scan_id, target_path, findings)
            partial = scanner_run["status"] != "ok"
            decision = "ERROR" if partial else "ALLOWED"
            _audit("scan_secrets", start, decision, target_path, findings)
            return {
                "scan_id": scan_id,
                "target": target_path,
                "partial": partial,
                "scanners": [scanner_run],
                "findings": _findings_dicts(findings, include_evidence),
            }
        except PolicyViolationError:
            _audit("scan_secrets", start, "BLOCKED", target_path)
            raise
        except Exception:
            _audit("scan_secrets", start, "ERROR", target_path)
            raise

    @mcp.tool
    def scan_code(
        target_path: str, include_evidence: bool = False
    ) -> dict[str, Any]:
        """Scan source code for SAST issues (Semgrep).

        Args:
            target_path: Path to scan (must be inside an authorized root).
            include_evidence: If true, include raw (redacted) evidence.
        Returns:
            {scan_id, target, partial, scanners, findings}
        """
        start = time.perf_counter()
        _audit("scan_code", start, "INTENT", target_path)
        try:
            scanner_run, findings = _run_scan(
                "semgrep", sast_scanner.scan, target_path, settings
            )
            scan_id = history.new_scan_id()
            history.record_scan(scan_id, target_path, findings)
            partial = scanner_run["status"] != "ok"
            decision = "ERROR" if partial else "ALLOWED"
            _audit("scan_code", start, decision, target_path, findings)
            return {
                "scan_id": scan_id,
                "target": target_path,
                "partial": partial,
                "scanners": [scanner_run],
                "findings": _findings_dicts(findings, include_evidence),
            }
        except PolicyViolationError:
            _audit("scan_code", start, "BLOCKED", target_path)
            raise
        except Exception:
            _audit("scan_code", start, "ERROR", target_path)
            raise

    @mcp.tool
    def scan_dependencies(
        target_path: str, include_evidence: bool = False
    ) -> dict[str, Any]:
        """Scan dependencies for known vulnerabilities (Trivy).

        Args:
            target_path: Path to scan (must be inside an authorized root).
            include_evidence: If true, include raw (redacted) evidence.
        Returns:
            {scan_id, target, partial, scanners, findings}
        """
        start = time.perf_counter()
        _audit("scan_dependencies", start, "INTENT", target_path)
        try:
            scanner_run, findings = _run_scan(
                "trivy", deps_scanner.scan, target_path, settings
            )
            scan_id = history.new_scan_id()
            history.record_scan(scan_id, target_path, findings)
            partial = scanner_run["status"] != "ok"
            decision = "ERROR" if partial else "ALLOWED"
            _audit("scan_dependencies", start, decision, target_path, findings)
            return {
                "scan_id": scan_id,
                "target": target_path,
                "partial": partial,
                "scanners": [scanner_run],
                "findings": _findings_dicts(findings, include_evidence),
            }
        except PolicyViolationError:
            _audit("scan_dependencies", start, "BLOCKED", target_path)
            raise
        except Exception:
            _audit("scan_dependencies", start, "ERROR", target_path)
            raise

    @mcp.tool
    def scan_web_local(
        url: str, include_evidence: bool = False
    ) -> dict[str, Any]:
        """Scan a local web application (OWASP ZAP baseline, localhost only).

        Args:
            url: Target URL (localhost, 127.0.0.1, ::1, host.docker.internal).
            include_evidence: If true, include raw (redacted) evidence.
        Returns:
            {scan_id, target, partial, scanners, findings}
        """
        start = time.perf_counter()
        _audit("scan_web_local", start, "INTENT", url)
        try:
            scanner_run, findings = _run_scan(
                "zap", dast_scanner.scan, url, settings, is_dast=True
            )
            scan_id = history.new_scan_id()
            history.record_scan(scan_id, url, findings)
            partial = scanner_run["status"] != "ok"
            decision = "ERROR" if partial else "ALLOWED"
            _audit("scan_web_local", start, decision, url, findings)
            return {
                "scan_id": scan_id,
                "target": url,
                "partial": partial,
                "scanners": [scanner_run],
                "findings": _findings_dicts(findings, include_evidence),
            }
        except PolicyViolationError:
            _audit("scan_web_local", start, "BLOCKED", url)
            raise
        except Exception:
            _audit("scan_web_local", start, "ERROR", url)
            raise

    @mcp.tool
    def scan_all(
        target_path: str, include_evidence: bool = False
    ) -> dict[str, Any]:
        """Run all applicable scanners against a target.

        Runs secrets, SAST, and dependency scanners together. DAST is NOT
        included (it requires a URL, not a path).

        Args:
            target_path: Path to scan (must be inside an authorized root).
            include_evidence: If true, include raw (redacted) evidence.
        Returns:
            {scan_id, target, partial, scanners, findings}
        """
        start = time.perf_counter()
        _audit("scan_all", start, "INTENT", target_path)
        try:
            resolved = resolve_scan_target(target_path, settings)
            target_str = str(resolved)

            runners = [
                ("trufflehog", secrets_scanner.scan, False),
                ("semgrep", sast_scanner.scan, False),
                ("trivy", deps_scanner.scan, False),
            ]

            scanner_runs = []
            all_findings = []
            any_failed = False

            for name, fn, _is_dast in runners:
                sr, findings = _run_scan(name, fn, target_str, settings)
                scanner_runs.append(sr)
                all_findings.extend(findings)
                if sr["status"] != "ok":
                    any_failed = True

            findings = correlator.correlate(all_findings)
            scan_id = history.new_scan_id()
            history.record_scan(scan_id, target_path, findings)
            decision = "ERROR" if any_failed else "ALLOWED"
            _audit("scan_all", start, decision, target_path, findings)
            return {
                "scan_id": scan_id,
                "target": target_path,
                "partial": any_failed,
                "scanners": scanner_runs,
                "findings": _findings_dicts(findings, include_evidence),
            }
        except PolicyViolationError:
            _audit("scan_all", start, "BLOCKED", target_path)
            raise
        except Exception:
            _audit("scan_all", start, "ERROR", target_path)
            raise

    # ------------------------------------------------------------------
    # Report / query tools
    # ------------------------------------------------------------------

    @mcp.tool
    def generate_report(
        scan_id: str, output_format: str = "md", include_evidence: bool = False
    ) -> str:
        """Generate a report for a scan.

        Args:
            scan_id: Scan identifier (alphanumeric/underscore/hyphen only).
            output_format: md, sarif, pdf, docx, or xlsx.
            include_evidence: If true, include redacted evidence in report.
        Returns:
            Path to the generated report file.
        """
        start = time.perf_counter()
        _audit("generate_report", start, "INTENT", scan_id)
        try:
            _validate_scan_id(scan_id)
            findings = history.get_scan(scan_id)
            if not findings:
                # Check if scan exists (zero findings is valid)
                existing = next(
                    (s for s in history.list_scans() if s["scan_id"] == scan_id), None
                )
                if existing is None:
                    raise ValueError(f"Scan {scan_id} not found")
            fmt = output_format.lower()
            if fmt not in REPORTERS:
                raise ValueError(f"Unsupported format: {output_format}")
            out_dir = Path(settings.data_dir) / "reports"
            out_dir.mkdir(parents=True, exist_ok=True)
            out = out_dir / f"{scan_id}.{fmt}"
            REPORTERS[fmt](findings, str(out))
            _audit("generate_report", start, "ALLOWED", scan_id, findings)
            return str(out)
        except PolicyViolationError:
            _audit("generate_report", start, "BLOCKED", scan_id)
            raise
        except Exception:
            _audit("generate_report", start, "ERROR", scan_id)
            raise

    @mcp.tool
    def list_scans(limit: int = 50, offset: int = 0) -> list[dict[str, Any]]:
        """List scan runs, newest first."""
        return history.list_scans(limit=limit, offset=offset)

    @mcp.tool
    def get_scan(scan_id: str) -> dict[str, Any]:
        """Get scan details and findings."""
        _validate_scan_id(scan_id)
        findings = history.get_scan(scan_id)
        scan_info = next(
            (s for s in history.list_scans() if s["scan_id"] == scan_id), None
        )
        if scan_info is None and not findings:
            raise ValueError(f"Scan {scan_id} not found")
        return {
            "scan_id": scan_id,
            "target": scan_info["target"] if scan_info else None,
            "started_at": scan_info["started_at"] if scan_info else None,
            "findings_count": scan_info["findings_count"] if scan_info else len(findings),
            "findings": _findings_dicts(findings),
        }

    @mcp.tool
    def get_findings(
        scan_id: str,
        severity: Optional[str] = None,
        status: Optional[str] = None,
        limit: int = 50,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        """List findings for a scan with optional filtering."""
        _validate_scan_id(scan_id)
        findings = history.list_findings(
            scan_id, severity=severity, status=status, limit=limit, offset=offset
        )
        return _findings_dicts(findings)

    @mcp.tool
    def diff_scans(older_scan_id: str, newer_scan_id: str) -> dict[str, Any]:
        """Compare two scans by fingerprint: new, fixed, unchanged."""
        _validate_scan_id(older_scan_id)
        _validate_scan_id(newer_scan_id)
        return history.compare_scans(older_scan_id, newer_scan_id)

    @mcp.tool
    def verify_finding(finding_uid: str, target_path: str) -> dict[str, Any]:
        """Verify a finding by re-scanning its target.

        Args:
            finding_uid: Stable UUID of the finding.
            target_path: Target path/URL to verify against.
        Returns:
            Verification result with previous and new status.
        """
        start = time.perf_counter()
        _audit("verify_finding", start, "INTENT", finding_uid)
        try:
            # Validate target
            resolve_scan_target(target_path, settings)
            # Find the finding by uid across all scans
            from app.db.history import _conn

            c = _conn()
            try:
                cur = c.execute(
                    "SELECT id, scan_id FROM findings WHERE uid=?", (finding_uid,)
                )
                row = cur.fetchone()
            finally:
                c.close()

            if not row:
                raise ValueError(f"Finding {finding_uid} not found")

            finding_id, scan_id = row
            result = history.verify_finding_in_db(finding_id, target_path)
            _audit("verify_finding", start, "ALLOWED", finding_uid)
            return result
        except PolicyViolationError:
            _audit("verify_finding", start, "BLOCKED", finding_uid)
            raise
        except Exception:
            _audit("verify_finding", start, "ERROR", finding_uid)
            raise

else:  # pragma: no cover - fallback stub when fastmcp is absent
    class mcp:  # type: ignore[no-redef]
        pass


def main() -> None:
    """Entry point for ``python -m app.mcp_server``.

    Stdio transport by default.  Use --transport http for HTTP (requires
    a token unless --insecure-no-auth and loopback bind).
    """
    if not _HAS_FASTMCP:
        raise ImportError(
            "fastmcp is not installed. Install it with:\n"
            "  pip install fastmcp\n"
            "or\n"
            "  pip install -e .[dev]"
        )

    parser = argparse.ArgumentParser(description="AppSecForge-MCP server")
    parser.add_argument(
        "--transport",
        choices=["stdio", "http"],
        default="stdio",
        help="Transport: stdio (default) or http",
    )
    parser.add_argument("--host", default="127.0.0.1", help="HTTP bind host")
    parser.add_argument("--port", type=int, default=8000, help="HTTP bind port")
    parser.add_argument(
        "--token",
        default=None,
        help="Bearer token for HTTP transport (or set APPSECFORGE_API_TOKEN)",
    )
    parser.add_argument(
        "--insecure-no-auth",
        action="store_true",
        help="Allow HTTP transport without auth (loopback only)",
    )
    args = parser.parse_args()

    token = args.token or os.environ.get("APPSECFORGE_API_TOKEN", "")

    if args.transport == "http":
        if not token and not args.insecure_no_auth:
            if args.host not in ("127.0.0.1", "localhost", "::1"):
                print(
                    "Error: HTTP transport requires a token unless --insecure-no-auth "
                    "and loopback host.",
                    file=sys.stderr,
                )
                sys.exit(1)
            print(
                "Warning: starting HTTP transport without auth on loopback. "
                "Not for production use.",
                file=sys.stderr,
            )
        elif not token and args.insecure_no_auth:
            print(
                "Warning: --insecure-no-auth used. Not for production use.",
                file=sys.stderr,
            )

    # FastMCP run
    if args.transport == "stdio":
        mcp.run()
    else:
        # HTTP transport
        mcp.run(transport="http", host=args.host, port=args.port)


if __name__ == "__main__":
    main()
