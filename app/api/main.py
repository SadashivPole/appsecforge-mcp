"""REST API for AppSecForge-MCP v3.3.

Provides HTTP endpoints for all scanner functionality so non-MCP systems
(Jira, ServiceNow, GitLab CI, custom dashboards, SIEMs) can integrate.

Endpoints:
  GET     /health                     - Health check
  POST    /scan                       - Run secrets + SAST + dependency scans
  GET     /scans                      - List all scans
  GET     /scans/{scan_id}            - Get scan details
  GET     /scans/{scan_id}/findings   - Get findings for a scan
  POST    /verify/{finding_id}        - Verify a finding by re-scanning target
  GET     /findings/{finding_id}      - Get a specific finding (by scan_id:tool:title)
"""
from __future__ import annotations

from typing import Any

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import JSONResponse

from app.cli import _run_scanners_in_parallel, _fail_on_check, AUTHORIZED_ROOT, REPORT_DIR, REPORTERS
from app.confirmation.confirmer import confirm_findings, apply_confirmations, CONFIRMED, FALSE_POSITIVE, UNCONFIRMED
from app.db import history
from app.engine import correlator
from app.guardrails.scope_policy import PolicyViolationError, validate_path
from app.schemas import Finding

app = FastAPI(
    title="AppSecForge-MCP API",
    version="3.3.0",
    description="Standalone security orchestration platform REST API",
)


# ---------------------------------------------------------------------------
# Pydantic-style request/response models (using dicts for simplicity)
# ---------------------------------------------------------------------------

class ScanRequest(dict):
    """Request body for POST /scan."""
    pass


class ScanResponse(dict):
    """Response body for POST /scan."""
    pass


class FindingResponse(dict):
    """Response body for finding endpoints."""
    pass


# ---------------------------------------------------------------------------
# Endpoints
# ---------------------------------------------------------------------------

@app.get("/health")
def health() -> dict[str, str]:
    """Health check endpoint."""
    return {"status": "healthy", "version": "3.3.0"}


@app.post("/scan", response_model=dict)
def scan_endpoint(target: str = Query(..., description="Path or URL to scan"),
                  formats: str = Query("md,sarif,pdf,docx,xlsx", description="Comma-separated report formats"),
                  fail_on: str = Query("NONE", description="Exit code threshold: NONE, LOW, MEDIUM, HIGH, CRITICAL")) -> dict[str, Any]:
    """Run secrets + SAST + dependency scans against TARGET and write reports."""
    try:
        validate_path(AUTHORIZED_ROOT, target)
    except PolicyViolationError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    findings = correlator.correlate(_run_scanners_in_parallel(target))
    scan_id = history.new_scan_id()
    history.record_scan(scan_id, target, findings)

    exit_code = _fail_on_check(findings, fail_on.upper())

    # Write reports
    import os
    os.makedirs(REPORT_DIR, exist_ok=True)
    for fmt in [f.strip() for f in formats.split(",") if f.strip()]:
        if fmt not in REPORTERS:
            continue
        out = os.path.join(REPORT_DIR, f"{scan_id}.{fmt}")
        REPORTERS[fmt](findings, out)

    return {
        "scan_id": scan_id,
        "target": target,
        "findings_count": len(findings),
        "exit_code": exit_code,
        "formats": formats,
        "reports_dir": REPORT_DIR,
    }


@app.get("/scans", response_model=list[dict[str, Any]])
def list_scans() -> list[dict[str, Any]]:
    """List all scan runs, newest first."""
    return history.list_scans()


@app.get("/scans/{scan_id}", response_model=dict[str, Any])
def get_scan(scan_id: str) -> dict[str, Any]:
    """Get scan details and findings for a scan ID."""
    import re

    if not re.match(r"^[a-zA-Z0-9_-]+$", scan_id):
        raise HTTPException(status_code=400, detail=f"Invalid scan_id: {scan_id}")

    findings = history.get_scan(scan_id)
    if not findings:
        raise HTTPException(status_code=404, detail=f"Scan {scan_id} not found")

    scans = history.list_scans()
    scan_info = next((s for s in scans if s["scan_id"] == scan_id), None)

    return {
        "scan_id": scan_id,
        "target": scan_info["target"] if scan_info else None,
        "started_at": scan_info["started_at"] if scan_info else None,
        "findings_count": scan_info["findings_count"] if scan_info else len(findings),
        "findings": [
            {
                "id": f.id,
                "tool": f.tool,
                "severity": f.severity,
                "title": f.title,
                "description": f.description,
                "file_path": f.file_path,
                "line": f.line,
                "cwe": f.cwe,
                "owasp_category": f.owasp_category,
                "mitre_attack": f.mitre_attack,
                "remediation": f.remediation,
                "raw_evidence": f.raw_evidence,
            }
            for f in findings
        ],
    }


@app.get("/findings/{finding_id}", response_model=dict[str, Any])
def get_finding(finding_id: str) -> dict[str, Any]:
    """Get a specific finding by its ID (format: scan_id:tool:title)."""
    import re

    if not re.match(r"^[a-zA-Z0-9_-]+:[a-zA-Z0-9_-]+:.+$", finding_id):
        raise HTTPException(status_code=400, detail=f"Invalid finding_id: {finding_id}")

    # Parse scan_id:tool:title
    parts = finding_id.split(":", 2)
    if len(parts) != 3:
        raise HTTPException(status_code=400, detail=f"Invalid finding_id format: {finding_id}")

    scan_id, tool, title = parts
    findings = history.get_scan(scan_id)

    for f in findings:
        if f.id == finding_id:
            return {
                "id": f.id,
                "tool": f.tool,
                "severity": f.severity,
                "title": f.title,
                "description": f.description,
                "file_path": f.file_path,
                "line": f.line,
                "cwe": f.cwe,
                "owasp_category": f.owasp_category,
                "mitre_attack": f.mitre_attack,
                "remediation": f.remediation,
                "raw_evidence": f.raw_evidence,
            }

    raise HTTPException(status_code=404, detail=f"Finding {finding_id} not found")


@app.post("/verify/{finding_id}", response_model=dict[str, Any])
def verify_finding(finding_id: int, target: str = Query(..., description="Target path or URL to re-scan")) -> dict[str, Any]:
    """Verify a finding by re-scanning the target and update its status."""
    result = history.verify_finding_in_db(finding_id, target)

    if "error" in result:
        raise HTTPException(status_code=404, detail=result["error"])

    return result


@app.get("/scans/{scan_id}/confirm", response_model=dict[str, Any])
def confirm_scan(scan_id: str) -> dict[str, Any]:
    """Confirm all findings for a scan and update their statuses."""
    import re

    if not re.match(r"^[a-zA-Z0-9_-]+$", scan_id):
        raise HTTPException(status_code=400, detail=f"Invalid scan_id: {scan_id}")

    findings = history.get_scan(scan_id)
    if not findings:
        raise HTTPException(status_code=404, detail=f"Scan {scan_id} not found")

    results = confirm_findings(findings)
    apply_confirmations(findings, results)

    confirmed_count = sum(1 for _, r in results if r.status == CONFIRMED)
    false_positive_count = sum(1 for _, r in results if r.status == FALSE_POSITIVE)
    unconfirmed_count = sum(1 for _, r in results if r.status == UNCONFIRMED)

    return {
        "scan_id": scan_id,
        "confirmed": confirmed_count,
        "false_positives": false_positive_count,
        "unconfirmed": unconfirmed_count,
        "findings": [
            {
                "id": f.id,
                "title": f.title,
                "confirmation_status": f.raw_evidence.get("confirmation_status"),
                "confirmation_reason": f.raw_evidence.get("confirmation_reason"),
            }
            for f, r in results
        ],
    }