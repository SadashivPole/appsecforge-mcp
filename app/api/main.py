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

import hmac
import os
import re
from typing import Any, Optional

from fastapi import Depends, FastAPI, HTTPException, Query, status
from fastapi.responses import FileResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from app.cli import _fail_on_check as _cli_fail_on
from app.confirmation.confirmer import (
    CONFIRMED,
    FALSE_POSITIVE,
    UNCONFIRMED,
    apply_confirmations,
    confirm_findings,
)
from app.config import get_settings
from app.db import history
from app.engine import correlator
from app.guardrails.output_filter import scrub_finding
from app.guardrails.scope_policy import (
    PolicyViolationError,
    resolve_scan_target,
    validate_url,
)
from app.reporters import REPORTERS
from app.schemas import Finding

settings = get_settings()

app = FastAPI(
    title="AppSecForge-MCP API",
    version="4.0.0",
    description="Standalone security orchestration platform REST API",
)

# ---------------------------------------------------------------------------
# Authentication
# ---------------------------------------------------------------------------

security = HTTPBearer(auto_error=False)


def _token_from_settings() -> Optional[str]:
    return settings.api_token


def require_auth(
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(security),
) -> None:
    """FastAPI dependency: require Bearer token on all non-health endpoints."""
    token = _token_from_settings()
    if not token:
        return  # Auth disabled (dev mode)
    if credentials is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing authentication token",
            headers={"WWW-Authenticate": "Bearer"},
        )
    if not hmac.compare_digest(credentials.credentials, token):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid authentication token",
            headers={"WWW-Authenticate": "Bearer"},
        )


# ---------------------------------------------------------------------------
# Request models
# ---------------------------------------------------------------------------


from pydantic import BaseModel, Field


class ScanRequest(BaseModel):
    """POST /scan body."""

    target: str
    scanners: Optional[str] = Field(default="secrets,sast,deps")
    formats: Optional[str] = Field(default="md,sarif,pdf,docx,xlsx")
    fail_on: str = Field(default="NONE")
    allow_partial: bool = Field(default=False)
    profile: Optional[str] = Field(default=None)


# ---------------------------------------------------------------------------
# Endpoints
# ---------------------------------------------------------------------------


@app.get("/health")
def health() -> dict[str, str]:
    """Health check endpoint (no auth required)."""
    return {"status": "healthy", "version": "4.0.0"}


@app.post("/scan", response_model=None)
def scan_endpoint(
    body: ScanRequest,
    _auth: None = Depends(require_auth),
) -> dict[str, Any]:
    """Run scanners against TARGET and write reports."""
    try:
        resolved = resolve_scan_target(body.target)
        target_str = str(resolved)
    except PolicyViolationError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    scanner_list = [s.strip() for s in body.scanners.split(",") if s.strip()]
    findings = correlator.correlate(_run_scanners_in_parallel(target_str, scanner_list))
    scan_id = history.new_scan_id()
    history.record_scan(scan_id, target_str, findings)

    exit_code = _cli_fail_on(findings, body.fail_on.upper())

    out_dir = settings.data_dir / "reports"
    out_dir.mkdir(parents=True, exist_ok=True)
    for fmt in [f.strip() for f in body.formats.split(",") if f.strip()]:
        if fmt not in REPORTERS:
            continue
        out = out_dir / f"{scan_id}.{fmt}"
        REPORTERS[fmt](findings, str(out))

    return {
        "scan_id": scan_id,
        "target": target_str,
        "findings_count": len(findings),
        "exit_code": exit_code,
        "formats": body.formats,
        "reports_dir": str(out_dir),
    }


@app.get("/scans", response_model=list[dict[str, Any]])
def list_scans(
    _auth: None = Depends(require_auth),
    limit: int = Query(50, ge=1, le=1000),
    offset: int = Query(0, ge=0),
) -> list[dict[str, Any]]:
    """List all scan runs, newest first."""
    return history.list_scans(limit=limit, offset=offset)


@app.get("/scans/{scan_id}", response_model=dict[str, Any])
def get_scan(
    scan_id: str,
    _auth: None = Depends(require_auth),
) -> dict[str, Any]:
    """Get scan details and findings."""
    if not re.match(r"^[a-zA-Z0-9_-]+$", scan_id):
        raise HTTPException(status_code=400, detail=f"Invalid scan_id: {scan_id}")

    findings = history.get_scan(scan_id)
    scans = history.list_scans()
    scan_info = next((s for s in scans if s["scan_id"] == scan_id), None)
    if scan_info is None and not findings:
        raise HTTPException(status_code=404, detail=f"Scan {scan_id} not found")

    return {
        "scan_id": scan_id,
        "target": scan_info["target"] if scan_info else None,
        "started_at": scan_info["started_at"] if scan_info else None,
        "findings_count": scan_info["findings_count"] if scan_info else len(findings),
        "findings": [_finding_response_dict(f) for f in findings],
    }


@app.get("/findings/{finding_id}", response_model=dict[str, Any])
def get_finding(
    finding_id: str,
    _auth: None = Depends(require_auth),
) -> dict[str, Any]:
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
            return _finding_response_dict(f)

    raise HTTPException(status_code=404, detail=f"Finding {finding_id} not found")


@app.post("/verify/{finding_id}", response_model=dict[str, Any])
def verify_finding(
    finding_id: int,
    target: str = Query(..., description="Target path or URL to re-scan"),
    _auth: None = Depends(require_auth),
) -> dict[str, Any]:
    """Verify a finding by re-scanning the target and update its status."""
    result = history.verify_finding_in_db(finding_id, target)

    if "error" in result:
        raise HTTPException(status_code=404, detail=result["error"])

    return result


@app.get("/scans/{scan_id}/confirm", response_model=dict[str, Any])
def confirm_scan(
    scan_id: str,
    _auth: None = Depends(require_auth),
) -> dict[str, Any]:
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
        "unconfirmed_count": unconfirmed_count,
    }


@app.get("/scans/{scan_id}/findings", response_model=list[dict[str, Any]])
def list_scan_findings(
    scan_id: str,
    _auth: None = Depends(require_auth),
    severity: Optional[str] = Query(None),
    status: Optional[str] = Query(None),
    limit: int = Query(50, ge=1, le=1000),
    offset: int = Query(0, ge=0),
) -> list[dict[str, Any]]:
    """List findings for a scan with optional filtering."""
    if not re.match(r"^[a-zA-Z0-9_-]+$", scan_id):
        raise HTTPException(status_code=400, detail=f"Invalid scan_id: {scan_id}")
    findings = history.list_findings(
        scan_id, severity=severity, status=status, limit=limit, offset=offset
    )
    return [_finding_response_dict(f) for f in findings]


@app.get("/scans/{scan_id}/reports/{fmt}")
def get_report(
    scan_id: str,
    fmt: str,
    _auth: None = Depends(require_auth),
):
    """Stream a generated report file."""
    if not re.match(r"^[a-zA-Z0-9_-]+$", scan_id):
        raise HTTPException(status_code=400, detail=f"Invalid scan_id: {scan_id}")
    if fmt not in REPORTERS:
        raise HTTPException(status_code=400, detail=f"Unsupported format: {fmt}")

    out_dir = settings.data_dir / "reports"
    out = out_dir / f"{scan_id}.{fmt}"
    if not out.exists():
        raise HTTPException(status_code=404, detail=f"Report {scan_id}.{fmt} not found")

    return FileResponse(path=str(out), filename=f"{scan_id}.{fmt}")


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _finding_response_dict(f: Finding) -> dict[str, Any]:
    """Serialize a Finding for API response (redacts secrets via output filter)."""
    scrubbed, _ = scrub_finding(f.model_dump())
    return scrubbed


def _run_scanners_in_parallel(
    target: str, scanner_list: Optional[list[str]] = None
) -> list[Finding]:
    """Run the requested scanners and return findings."""
    from app.scanners import deps_scanner, sast_scanner, secrets_scanner

    runners = {
        "secrets": secrets_scanner.scan,
        "sast": sast_scanner.scan,
        "deps": deps_scanner.scan,
    }

    all_findings = []
    for name in scanner_list or ["secrets", "sast", "deps"]:
        fn = runners.get(name)
        if fn:
            try:
                all_findings.extend(fn(target))
            except Exception:
                pass
    return correlator.correlate(all_findings)