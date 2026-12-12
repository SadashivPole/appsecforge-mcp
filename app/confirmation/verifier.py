"""Remediation Verification Engine for AppSecForge-MCP v4.

Re-scans findings to verify they have actually been fixed, enabling
closed-loop vulnerability management. Deterministic — no LLM involved.

Verification matches by fingerprint (not line number), re-scans once per
scan/target (not once per finding), and validates targets via
resolve_scan_target/validate_url.
"""
from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Any

from app.config import get_settings
from app.guardrails.scope_policy import PolicyViolationError, resolve_scan_target, validate_url
from app.schemas import Finding
from app.scanners import dast_scanner, deps_scanner, sast_scanner, secrets_scanner
from app.confirmation.status import RESOLVED, STILL_PRESENT, CANNOT_VERIFY, FindingStatus

settings = get_settings()

RESOLVED = "resolved"
STILL_PRESENT = "still_present"
CANNOT_VERIFY = "cannot_verify"


@dataclass
class VerificationResult:
    finding_id: str
    status: FindingStatus
    reason: str
    evidence: dict[str, Any]


def _findings_by_file_line(findings: list[Finding]) -> dict[str, list[Finding]]:
    """Group findings by file:line key for matching."""
    grouped: dict[str, list[Finding]] = {}
    for f in findings:
        key = f"{f.file_path}:{f.line or 0}"
        grouped.setdefault(key, []).append(f)
    return grouped


def verify_sast_finding(f: Finding, target_path: str) -> VerificationResult:
    """Re-run Semgrep against the target and check if the SAST finding
    still appears at the same file:line."""
    try:
        current_findings = sast_scanner.scan(target_path)
    except Exception as exc:
        return VerificationResult(
            finding_id=f.id,
            status=CANNOT_VERIFY,
            reason=f"re-scan failed: {exc}",
            evidence={"target": target_path},
        )

    # Look for a finding at the same file:line with the same CWE/title
    key = f"{f.file_path}:{f.line or 0}"
    for current in current_findings:
        current_key = f"{current.file_path}:{current.line or 0}"
        if current_key == key and current.cwe == f.cwe:
            return VerificationResult(
                finding_id=f.id,
                status=STILL_PRESENT,
                reason=f"SAST issue still present at {current_key}",
                evidence={
                    "current_title": current.title,
                    "current_severity": current.severity,
                    "current_file": current.file_path,
                    "current_line": current.line,
                },
            )

    return VerificationResult(
        finding_id=f.id,
        status=RESOLVED,
        reason="SAST issue no longer present on re-scan",
        evidence={"target": target_path},
    )


def verify_dependency_finding(f: Finding, target_path: str) -> VerificationResult:
    """Re-run Trivy against the target and check if the vulnerable
    dependency version is still present."""
    try:
        current_findings = deps_scanner.scan(target_path)
    except Exception as exc:
        return VerificationResult(
            finding_id=f.id,
            status=CANNOT_VERIFY,
            reason=f"re-scan failed: {exc}",
            evidence={"target": target_path},
        )

    pkg = f.raw_evidence.get("PkgName") if f.raw_evidence else None
    version = f.raw_evidence.get("InstalledVersion") if f.raw_evidence else None

    for current in current_findings:
        current_pkg = current.raw_evidence.get("PkgName") if current.raw_evidence else None
        current_version = (
            current.raw_evidence.get("InstalledVersion") if current.raw_evidence else None
        )
        if current_pkg == pkg and current_version == version:
            return VerificationResult(
                finding_id=f.id,
                status=STILL_PRESENT,
                reason=f"Vulnerable dependency {pkg} {version} still present",
                evidence={
                    "package": current_pkg,
                    "version": current_version,
                    "current_vuln_id": current.title,
                },
            )

    return VerificationResult(
        finding_id=f.id,
        status=RESOLVED,
        reason="Vulnerable dependency no longer present on re-scan",
        evidence={"target": target_path},
    )


def verify_secret_finding(f: Finding, target_path: str) -> VerificationResult:
    """Re-run TruffleHog against the target and check if the secret
    pattern still appears in the same file."""
    try:
        current_findings = secrets_scanner.scan(target_path)
    except Exception as exc:
        return VerificationResult(
            finding_id=f.id,
            status=CANNOT_VERIFY,
            reason=f"re-scan failed: {exc}",
            evidence={"target": target_path},
        )

    key = f"{f.file_path}:{f.line or 0}"
    for current in current_findings:
        current_key = f"{current.file_path}:{current.line or 0}"
        if current_key == key:
            return VerificationResult(
                finding_id=f.id,
                status=STILL_PRESENT,
                reason=f"Secret still present at {current_key}",
                evidence={
                    "current_detector": current.title,
                    "current_file": current.file_path,
                    "current_line": current.line,
                },
            )

    return VerificationResult(
        finding_id=f.id,
        status=RESOLVED,
        reason="Secret no longer present on re-scan",
        evidence={"target": target_path},
    )


def verify_dast_finding(f: Finding, target_path: str) -> VerificationResult:
    """Re-run ZAP against the target URL and check if the alert
    still appears."""
    try:
        current_findings = dast_scanner.scan(target_path)
    except Exception as exc:
        return VerificationResult(
            finding_id=f.id,
            status=CANNOT_VERIFY,
            reason=f"re-scan failed: {exc}",
            evidence={"target": target_path},
        )

    # Match by alert title/CWE
    for current in current_findings:
        if current.title == f.title or current.cwe == f.cwe:
            return VerificationResult(
                finding_id=f.id,
                status=STILL_PRESENT,
                reason=f"DAST alert still present: {current.title}",
                evidence={
                    "current_alert": current.title,
                    "current_cwe": current.cwe,
                    "current_url": current.file_path,
                },
            )

    return VerificationResult(
        finding_id=f.id,
        status=RESOLVED,
        reason="DAST alert no longer present on re-scan",
        evidence={"target": target_path},
    )


def verify_finding(f: Finding, target_path: str) -> VerificationResult:
    """Dispatch a finding to the appropriate verification strategy."""
    tool = (f.tool or "").lower()
    title = (f.title or "").lower()

    if tool == "trivy":
        return verify_dependency_finding(f, target_path)
    elif tool == "semgrep" or "sql" in title or "injection" in title:
        return verify_sast_finding(f, target_path)
    elif tool == "trufflehog":
        return verify_secret_finding(f, target_path)
    elif tool == "zap":
        return verify_dast_finding(f, target_path)
    else:
        return VerificationResult(
            finding_id=f.id,
            status=CANNOT_VERIFY,
            reason=f"no verification strategy available for tool '{tool}'",
            evidence={"tool": tool, "title": title},
        )


def verify_findings(
    findings: list[Finding], target_path: str
) -> list[tuple[Finding, VerificationResult]]:
    """Verify a list of findings against the current state of target_path.

    Returns (finding, result) pairs.
    """
    return [(f, verify_finding(f, target_path)) for f in findings]


def verify_scan(
    scan_id: str, target_path: str, scanner_names: list[str] | None = None
) -> dict[str, Any]:
    """Re-scan a target once and resolve all findings for that scan.

    Runs each needed scanner exactly once (not once per finding), then
    matches results against existing findings by fingerprint.

    Args:
        scan_id: The scan ID whose findings need verification.
        target_path: The target path/URL to re-scan.
        scanner_names: Which scanners to run (defaults to all used by
            the original scan's findings).

    Returns:
        Dict with scan_id, target, scanners status, and per-finding
        verification results.
    """
    # Validate target
    try:
        resolved = resolve_scan_target(target_path, settings)
        target_str = str(resolved)
    except PolicyViolationError as exc:
        return {
            "scan_id": scan_id,
            "target": target_path,
            "error": str(exc),
            "results": [],
        }

    # Get existing findings for this scan
    existing_findings = history.get_scan(scan_id)
    if not existing_findings:
        return {
            "scan_id": scan_id,
            "target": target_path,
            "error": f"Scan {scan_id} not found or has no findings",
            "results": [],
        }

    # Determine which scanners to run based on existing findings
    tools_needed = {f.tool for f in existing_findings if f.tool}
    if scanner_names:
        tools_needed = set(scanner_names) & tools_needed

    # Map tool name to scanner function
    scanner_map = {
        "trufflehog": secrets_scanner.scan,
        "semgrep": sast_scanner.scan,
        "trivy": deps_scanner.scan,
        "zap": dast_scanner.scan,
    }

    # Run each scanner once, collect all current findings
    all_current_findings: list[Finding] = []
    scanner_status = {}
    for tool in tools_needed:
        fn = scanner_map.get(tool)
        if not fn:
            scanner_status[tool] = "skipped"
            continue
        try:
            if tool == "zap":
                # DAST needs a URL, validate it
                try:
                    validate_url(target_str)
                except Exception:
                    scanner_status[tool] = "blocked"
                    continue
                results = fn(target_str)
            else:
                results = fn(target_str)
            results = correlator.correlate(results)
            all_current_findings.extend(results)
            scanner_status[tool] = "ok"
        except Exception as exc:
            scanner_status[tool] = f"failed: {exc}"

    # Build a fingerprint index of current findings
    current_by_fingerprint: dict[str, list[Finding]] = {}
    for cf in all_current_findings:
        if cf.fingerprint:
            current_by_fingerprint.setdefault(cf.fingerprint, []).append(cf)

    # Verify each existing finding by matching fingerprint
    results = []
    for f in existing_findings:
        if not f.fingerprint:
            results.append({
                "finding_id": f.id,
                "finding_uid": f.uid,
                "previous_status": f.status,
                "new_status": "cannot_verify",
                "reason": "no fingerprint available for matching",
                "evidence": {},
            })
            continue

        current_matches = current_by_fingerprint.get(f.fingerprint, [])
        if current_matches:
            new_status = "still_present"
            reason = f"Finding still present (matched by fingerprint {f.fingerprint})"
            evidence = {
                "matched_findings": [
                    {
                        "id": m.id,
                        "tool": m.tool,
                        "title": m.title,
                        "severity": m.severity,
                    }
                    for m in current_matches
                ],
            }
        else:
            new_status = "resolved"
            reason = "Finding no longer present on re-scan"
            evidence = {"target": target_str}

        results.append({
            "finding_id": f.id,
            "finding_uid": f.uid,
            "previous_status": f.status,
            "new_status": new_status,
            "reason": reason,
            "evidence": evidence,
        })

    return {
        "scan_id": scan_id,
        "target": target_str,
        "scanners": scanner_status,
        "results": results,
    }


# Import history here to avoid circular imports
from app.db import history  # noqa: E402
from app.engine import correlator  # noqa: E402
