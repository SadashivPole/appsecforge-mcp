"""Remediation Verification Engine for AppSecForge-MCP v3.2.

Re-scans findings to verify they have actually been fixed, enabling
closed-loop vulnerability management. Deterministic — no LLM involved.

Verification strategies:
  * SAST (Semgrep SQLi etc.): re-run scanner against the same target file,
    check if the same issue still appears at the same file:line.
  * Dependency (Trivy): re-scan dependencies, check if the vulnerable
    package version is still present.
  * Secrets (TruffleHog): re-scan file, check if the secret pattern
    still appears.
  * DAST (ZAP): re-scan target URL, check if the alert still appears.
  * Unknown scanner types: marked "cannot_verify" with reason.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from app.schemas import Finding
from app.scanners import dast_scanner, deps_scanner, sast_scanner, secrets_scanner

RESOLVED = "resolved"
STILL_PRESENT = "still_present"
CANNOT_VERIFY = "cannot_verify"


@dataclass
class VerificationResult:
    finding_id: str
    status: str  # resolved / still_present / cannot_verify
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
