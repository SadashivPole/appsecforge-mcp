"""Service layer for AppSecForge-MCP.

Contains orchestration logic shared by CLI, API, and MCP adapters.
Adapters are thin; all business logic lives here.
"""
from __future__ import annotations

import time
import uuid
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from typing import Any, Optional

from app.config import get_settings
from app.confirmation.confirmer import confirm_findings, apply_confirmations, CONFIRMED, FALSE_POSITIVE, UNCONFIRMED
from app.db import history
from app.engine import correlator
from app.guardrails.output_filter import scrub_finding
from app.guardrails.scope_policy import PolicyViolationError, resolve_scan_target, validate_url
from app.reporters import REPORTERS
from app.scanners import dast_scanner, deps_scanner, sast_scanner, secrets_scanner
from app.schemas import Finding

settings = get_settings()

SCANNER_REGISTRY = {
    "secrets": secrets_scanner.scan,
    "sast": sast_scanner.scan,
    "deps": deps_scanner.scan,
    "zap": dast_scanner.scan,
}

_SEVERITY_ORDER = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


@dataclass
class ScannerRun:
    name: str
    status: str = "ok"  # ok | failed | skipped | blocked
    error: Optional[str] = None
    duration_ms: float = 0.0
    finding_count: int = 0
    tool_version: Optional[str] = None


@dataclass
class ScanResult:
    scan_id: str
    target: str
    started_at: str
    finished_at: Optional[str] = None
    findings: list[Finding] = field(default_factory=list)
    scanners: list[ScannerRun] = field(default_factory=list)
    partial: bool = False


def _fail_on_check(findings: list[Finding], threshold: str) -> int:
    """Return exit code 1 if any finding meets/exceeds threshold."""
    if threshold == "NONE":
        return 0
    min_level = _SEVERITY_ORDER.get(threshold.upper(), 0)
    for f in findings:
        # Ignore false_positive and fixed findings for gate evaluation
        if f.status in ("false_positive", "fixed", "resolved"):
            continue
        if _SEVERITY_ORDER.get(f.severity, 0) >= min_level:
            return 1
    return 0


def run_scan(
    target: str,
    scanners: list[str] | None = None,
    *,
    settings_override: Any | None = None,
    allow_partial: bool = False,
) -> ScanResult:
    """Run the requested scanners against TARGET and return a ScanResult.

    Runs scanners concurrently via ThreadPoolExecutor. Records a ScannerRun
    for each scanner, never swallowing exceptions. Returns a ScanResult with
    per-scanner status and partial flag.

    Args:
        target: Path or URL to scan.
        scanners: List of scanner names (secrets, sast, deps, zap).
                  Defaults to ["secrets", "sast", "deps"].
        settings_override: Optional settings override (for testing).
        allow_partial: If True, partial results are acceptable.

    Returns:
        ScanResult with findings, scanner statuses, and partial flag.

    Raises:
        PolicyViolationError: If target is out of scope.
    """
    settings = settings_override or get_settings()
    started_at = time.time()

    # Validate target
    is_dast = any(s == "zap" for s in (scanners or []))
    if is_dast:
        validate_url(target)
        target_str = target
    else:
        resolved = resolve_scan_target(target, settings)
        target_str = str(resolved)

    scanner_list = scanners or ["secrets", "sast", "deps"]

    # Run scanners concurrently
    scanner_runs: list[ScannerRun] = []
    all_findings: list[Finding] = []
    any_failed = False

    with ThreadPoolExecutor(max_workers=settings.max_concurrent_scans) as pool:
        futures = {}
        for name in scanner_list:
            fn = SCANNER_REGISTRY.get(name)
            if not fn:
                scanner_runs.append(ScannerRun(name=name, status="skipped", error="unknown scanner"))
                continue
            future = pool.submit(_run_single_scanner, name, fn, target_str, settings, is_dast=(name == "zap"))
            futures[future] = name

        for future in as_completed(futures):
            name = futures[future]
            try:
                sr, findings = future.result()
                scanner_runs.append(sr)
                all_findings.extend(findings)
                if sr.status != "ok":
                    any_failed = True
            except Exception as exc:  # noqa: BLE001
                scanner_runs.append(
                    ScannerRun(name=name, status="failed", error=str(exc)[:500])
                )
                any_failed = True

    # Correlate findings
    findings = correlator.correlate(all_findings)

    scan_id = str(uuid.uuid4())
    finished_at = time.time()

    # Record scan in DB
    history.record_scan(scan_id, target_str, findings)

    result = ScanResult(
        scan_id=scan_id,
        target=target_str,
        started_at=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(started_at)),
        finished_at=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(finished_at)),
        findings=findings,
        scanners=scanner_runs,
        partial=any_failed and not allow_partial,
    )
    return result


def _run_single_scanner(
    name: str,
    fn,
    target_str: str,
    settings,
    is_dast: bool = False,
) -> tuple[ScannerRun, list[Finding]]:
    """Run a single scanner and return (ScannerRun, findings)."""
    started = time.perf_counter()
    try:
        if is_dast:
            raw_findings = fn(target_str)
        else:
            raw_findings = fn(target_str)
        duration_ms = (time.perf_counter() - started) * 1000
        return (
            ScannerRun(
                name=name,
                status="ok",
                duration_ms=round(duration_ms, 2),
                finding_count=len(raw_findings),
            ),
            raw_findings,
        )
    except PolicyViolationError as exc:
        duration_ms = (time.perf_counter() - started) * 1000
        return (
            ScannerRun(
                name=name,
                status="blocked",
                error=str(exc)[:500],
                duration_ms=round(duration_ms, 2),
            ),
            [],
        )
    except Exception as exc:  # noqa: BLE001
        duration_ms = (time.perf_counter() - started) * 1000
        return (
            ScannerRun(
                name=name,
                status="failed",
                error=str(exc)[:500],
                duration_ms=round(duration_ms, 2),
            ),
            [],
        )


def run_scan_with_reports(
    target: str,
    scanners: list[str] | None = None,
    formats: list[str] | None = None,
    fail_on: str = "NONE",
    allow_partial: bool = False,
    settings_override: Any | None = None,
) -> ScanResult:
    """Run scan and write reports in all requested formats.

    Convenience wrapper around run_scan() that also generates reports.
    """
    settings = settings_override or get_settings()
    result = run_scan(target, scanners, settings_override=settings, allow_partial=allow_partial)

    exit_code = _fail_on_check(result.findings, fail_on)

    # Write reports
    out_dir = settings.data_dir / "reports"
    out_dir.mkdir(parents=True, exist_ok=True)
    for fmt in (formats or ["md", "sarif", "pdf", "docx", "xlsx"]):
        if fmt not in REPORTERS:
            continue
        out = out_dir / f"{result.scan_id}.{fmt}"
        try:
            REPORTERS[fmt](result.findings, str(out))
        except Exception:
            # Report generation failure should not fail the scan
            pass

    result.__dict__["_exit_code"] = exit_code  # type: ignore[attr-defined]
    return result


def confirm_scan(scan_id: str) -> dict[str, Any]:
    """Confirm all findings for a scan and persist results."""
    findings = history.get_scan(scan_id)
    if not findings:
        return {"scan_id": scan_id, "error": "not found", "confirmed": 0, "false_positives": 0, "unconfirmed": 0}

    results = confirm_findings(findings)
    apply_confirmations(findings, results)

    confirmed_count = sum(1 for r in results if r.status == CONFIRMED)
    false_positive_count = sum(1 for r in results if r.status == FALSE_POSITIVE)
    unconfirmed_count = sum(1 for r in results if r.status == UNCONFIRMED)

    return {
        "scan_id": scan_id,
        "confirmed": confirmed_count,
        "false_positives": false_positive_count,
        "unconfirmed": unconfirmed_count,
    }


def diff_scans(older_scan_id: str, newer_scan_id: str) -> dict[str, Any]:
    """Compare two scans by fingerprint."""
    return history.compare_scans(older_scan_id, newer_scan_id)


def verify_scan(scan_id: str, target_path: str, scanner_names: list[str] | None = None) -> dict[str, Any]:
    """Verify a scan by re-scanning the target once and resolving all findings."""
    from app.confirmation.verifier import verify_scan as _verify_scan
    return _verify_scan(scan_id, target_path, scanner_names)
