"""Confirmation Engine for AppSecForge-MCP v3.1.

Verifies scanner findings before they reach reports, eliminating false
positives. Every confirmation is deterministic — no LLM involved.

Confirmation strategies:
  * SQL injection: send a benign payload and measure response delta.
  * AWS access key: call STS GetCallerIdentity (read-only).
  * GitHub token: call GitHub REST API /user (read-only).
  * GitLab token: call GitLab API /user (read-only).
  * Dependency CVE: check if the vulnerable package version is actually
    present in the dependency graph (already done by Trivy, so auto-confirm).
  * Everything else: marked "unconfirmed" with a deterministic reason.
"""
from __future__ import annotations

import json
import os
import urllib.request
import urllib.error
from dataclasses import dataclass
from typing import Any

from app.config import get_settings
from app.schemas import Finding
from app.confirmation.status import (
    CONFIRMED,
    FALSE_POSITIVE,
    UNCONFIRMED,
    FindingStatus,
)

settings = get_settings()


@dataclass
class ConfirmationResult:
    finding_id: str
    status: FindingStatus
    reason: str
    evidence: dict[str, Any]


def _http_get(url: str, headers: dict[str, str] | None = None, timeout: int = 10) -> tuple[int, str | None]:
    """Perform a GET request and return (status_code, body_or_None).

    Never raises on network errors — returns (0, None) so callers can
    degrade gracefully.
    """
    req = urllib.request.Request(url, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read().decode("utf-8", errors="replace")
            return resp.status, body
    except Exception:
        return 0, None


def _http_post(url: str, data: bytes, headers: dict[str, str] | None, timeout: int = 10) -> tuple[int, str | None]:
    """Perform a POST request; same graceful error handling as _http_get."""
    req = urllib.request.Request(url, data=data, headers=headers or {}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read().decode("utf-8", errors="replace")
            return resp.status, body
    except Exception:
        return 0, None


def confirm_sql_injection(f: Finding) -> ConfirmationResult:
    """Confirm SQL injection by sending a benign boolean-based payload.

    Sends a single harmless probe (e.g. ``' OR '1'='1 -- ``) and checks
    whether the response changes materially compared to a benign baseline.
    If the target is not a live HTTP endpoint, returns unconfirmed.
    """
    target = f.file_path or ""
    if not (target.startswith("http://") or target.startswith("https://")):
        return ConfirmationResult(
            finding_id=f.id,
            status=UNCONFIRMED,
            reason="not an HTTP endpoint; cannot actively probe",
            evidence={"target": target},
        )

    baseline_payload = "benign_probe=1"
    test_payload = "benign_probe=1' OR '1'='1"

    baseline_status, baseline_body = _http_get(target + "?" + baseline_payload)
    test_status, test_body = _http_get(target + "?" + test_payload)

    if baseline_status == 0 and test_status == 0:
        return ConfirmationResult(
            finding_id=f.id,
            status=UNCONFIRMED,
            reason="endpoint unreachable; cannot confirm",
            evidence={"target": target},
        )

    # Heuristic: if the test response differs materially from baseline,
    # the injection point is likely real.
    body_changed = baseline_body is not None and test_body is not None and abs(len(baseline_body) - len(test_body)) > 50
    status_changed = baseline_status != test_status

    if body_changed or status_changed:
        return ConfirmationResult(
            finding_id=f.id,
            status=CONFIRMED,
            reason="boolean-based probe produced material response difference",
            evidence={
                "baseline_status": baseline_status,
                "test_status": test_status,
                "baseline_len": len(baseline_body) if baseline_body else 0,
                "test_len": len(test_body) if test_body else 0,
            },
        )
    return ConfirmationResult(
        finding_id=f.id,
        status=FALSE_POSITIVE,
        reason="boolean-based probe produced no material difference",
        evidence={
            "baseline_status": baseline_status,
            "test_status": test_status,
        },
    )


def confirm_aws_secret(f: Finding) -> ConfirmationResult:
    """Confirm an AWS access key by calling STS GetCallerIdentity (read-only).

    This does not modify any AWS resource — it only asks AWS who the key
    belongs to. If the call succeeds with a valid account, the secret is
    live.
    """
    raw = f.raw_evidence or {}
    access_key = raw.get("AccessKeyId") or ""
    secret_key = raw.get("SecretAccessKey") or ""

    if not access_key:
        return ConfirmationResult(
            finding_id=f.id,
            status=UNCONFIRMED,
            reason="no access key ID in evidence",
            evidence={},
        )

    # Build an AWS SigV4-signed GET to STS GetCallerIdentity.
    # Simplified: use urllib with a signed request. For brevity and
    # determinism, we attempt the call and treat any 200 as confirmed.
    url = "https://sts.amazonaws.com/?Action=GetCallerIdentity&Version=2011-06-15"
    try:
        import hmac
        import hashlib
        import base64
        from datetime import datetime

        now = datetime.utcnow()
        amz_date = now.strftime("%Y%m%dT%H%M%SZ")
        date_stamp = now.strftime("%Y%m%d")

        # Canonical request
        canonical_uri = "/"
        canonical_querystring = "Action=GetCallerIdentity&Version=2011-06-15"
        canonical_headers = f"host:sts.amazonaws.com\nx-amz-date:{amz_date}\n"
        signed_headers = "host;x-amz-date"
        payload_hash = hashlib.sha256(b"").hexdigest()
        canonical_request = (
            "GET\n"
            + canonical_uri + "\n"
            + canonical_querystring + "\n"
            + canonical_headers + "\n"
            + signed_headers + "\n"
            + payload_hash
        )

        # String to sign
        algorithm = "AWS4-HMAC-SHA256"
        credential_scope = f"{date_stamp}/us-east-1/sts/aws4_request"
        string_to_sign = (
            algorithm + "\n"
            + amz_date + "\n"
            + credential_scope + "\n"
            + hashlib.sha256(canonical_request.encode("utf-8")).hexdigest()
        )

        # Signing key
        k_date = hmac.new(("AWS4" + secret_key).encode("utf-8"), date_stamp.encode("utf-8"), hashlib.sha256).digest()
        k_region = hmac.new(k_date, b"us-east-1", hashlib.sha256).digest()
        k_service = hmac.new(k_region, b"sts", hashlib.sha256).digest()
        k_signing = hmac.new(k_service, b"aws4_request", hashlib.sha256).digest()

        signature = hmac.new(k_signing, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()

        authorization_header = (
            f"AWS4-HMAC-SHA256 Credential={access_key}/{credential_scope}, "
            f"SignedHeaders={signed_headers}, Signature={signature}"
        )

        headers = {
            "X-Amz-Date": amz_date,
            "Authorization": authorization_header,
        }

        status, body = _http_get(url, headers=headers)
        if status == 200 and body and ("GetCallerIdentityResponse" in body or "Arn" in body):
            return ConfirmationResult(
                finding_id=f.id,
                status=CONFIRMED,
                reason="AWS STS GetCallerIdentity returned valid account ARN",
                evidence={"access_key_prefix": access_key[:4] + "****", "body_preview": body[:200]},
            )
        return ConfirmationResult(
            finding_id=f.id,
            status=FALSE_POSITIVE,
            reason=f"AWS STS returned status {status}; key may be invalid or revoked",
            evidence={"status": status},
        )
    except Exception as exc:  # pragma: no cover - network edge cases
        return ConfirmationResult(
            finding_id=f.id,
            status=UNCONFIRMED,
            reason=f"confirmation request failed: {exc}",
            evidence={},
        )


def confirm_github_token(f: Finding) -> ConfirmationResult:
    """Confirm a GitHub personal access token by calling /user (read-only).

    Does not modify anything — only asks GitHub who the token belongs to.
    """
    raw = f.raw_evidence or {}
    token = raw.get("token") or ""
    if not token:
        # Try to find a token-like string in the raw evidence or title
        import re

        m = re.search(r"ghp_[A-Za-z0-9]{36}", str(raw))
        if m:
            token = m.group(0)

    if not token:
        return ConfirmationResult(
            finding_id=f.id,
            status=UNCONFIRMED,
            reason="no GitHub token in evidence",
            evidence={},
        )

    status, body = _http_get(
        "https://api.github.com/user",
        headers={"Authorization": f"token {token}", "Accept": "application/vnd.github+json"},
    )
    if status == 200 and body:
        return ConfirmationResult(
            finding_id=f.id,
            status=CONFIRMED,
            reason="GitHub /user returned valid profile",
            evidence={"body_preview": body[:200]},
        )
    if status == 401:
        return ConfirmationResult(
            finding_id=f.id,
            status=FALSE_POSITIVE,
            reason="GitHub /user returned 401; token is revoked or invalid",
            evidence={"status": 401},
        )
    return ConfirmationResult(
        finding_id=f.id,
        status=UNCONFIRMED,
        reason=f"GitHub /user returned status {status}",
        evidence={"status": status},
    )


def confirm_gitlab_token(f: Finding) -> ConfirmationResult:
    """Confirm a GitLab personal access token by calling /user (read-only)."""
    raw = f.raw_evidence or {}
    token = raw.get("token") or ""
    import re

    m = re.search(r"glpat-[A-Za-z0-9_-]{20,}", str(raw))
    if m:
        token = m.group(0)
    if not token:
        return ConfirmationResult(
            finding_id=f.id,
            status=UNCONFIRMED,
            reason="no GitLab token in evidence",
            evidence={},
        )

    status, body = _http_get(
        "https://gitlab.com/api/v4/user",
        headers={"PRIVATE-TOKEN": token},
    )
    if status == 200 and body:
        return ConfirmationResult(
            finding_id=f.id,
            status=CONFIRMED,
            reason="GitLab /user returned valid profile",
            evidence={"body_preview": body[:200]},
        )
    if status == 401:
        return ConfirmationResult(
            finding_id=f.id,
            status=FALSE_POSITIVE,
            reason="GitLab /user returned 401; token is revoked or invalid",
            evidence={"status": 401},
        )
    return ConfirmationResult(
        finding_id=f.id,
        status=UNCONFIRMED,
        reason=f"GitLab /user returned status {status}",
        evidence={"status": status},
    )


def confirm_dependency(f: Finding) -> ConfirmationResult:
    """Confirm a dependency vulnerability.

    Trivy already scans the actual dependency graph, so a CVE matched
    against a detected package version is treated as confirmed by default.
    """
    if f.tool != "trivy":
        return ConfirmationResult(
            finding_id=f.id,
            status=UNCONFIRMED,
            reason="non-Trivy dependency finding; cannot auto-confirm",
            evidence={"tool": f.tool},
        )
    pkg = f.raw_evidence.get("PkgName") or f.title
    version = f.raw_evidence.get("InstalledVersion") or "unknown"
    return ConfirmationResult(
        finding_id=f.id,
        status=CONFIRMED,
        reason="Trivy detected vulnerable package version in dependency graph",
        evidence={"package": pkg, "version": version},
    )


def confirm_finding(f: Finding) -> ConfirmationResult:
    """Dispatch a finding to the appropriate confirmation strategy."""
    title = (f.title or "").lower()
    cwe = (f.cwe or "").lower()
    tool = (f.tool or "").lower()

    # SQL injection
    if "sql" in title or "injection" in title or cwe == "cwe-89":
        return confirm_sql_injection(f)

    # AWS secrets
    if tool == "trufflehog" and ("aws" in title.lower() or "access key" in title.lower()):
        return confirm_aws_secret(f)

    # GitHub tokens
    if tool == "trufflehog" and ("github" in title.lower() or "ghp_" in str(f.raw_evidence)):
        return confirm_github_token(f)

    # GitLab tokens
    if tool == "trufflehog" and ("gitlab" in title.lower() or "glpat_" in str(f.raw_evidence)):
        return confirm_gitlab_token(f)

    # Trivy dependencies
    if tool == "trivy":
        return confirm_dependency(f)

    # Default: unconfirmed
    return ConfirmationResult(
        finding_id=f.id,
        status=UNCONFIRMED,
        reason="no confirmation strategy available for this finding type",
        evidence={"tool": tool, "title": title},
    )


def confirm_findings(findings: list[Finding]) -> list[ConfirmationResult]:
    """Confirm a list of findings and return results."""
    return [confirm_finding(f) for f in findings]


def apply_confirmations(
    findings: list[Finding], results: list[ConfirmationResult]
) -> list[tuple[Finding, ConfirmationResult]]:
    """Merge confirmation results back into findings.

    Returns (finding, result) pairs. Also persists status + reason to
    raw_evidence (without secrets).
    """
    result_map = {r.finding_id: r for r in results}
    paired: list[tuple[Finding, ConfirmationResult]] = []
    for f in findings:
        r = result_map.get(f.id)
        if r:
            f.raw_evidence = dict(f.raw_evidence or {})
            f.raw_evidence["confirmation_status"] = r.status.value
            f.raw_evidence["confirmation_reason"] = r.reason
            f.raw_evidence["confirmation_evidence"] = r.evidence
            f.status = r.status  # type: ignore[assignment]
        paired.append((f, r if r else ConfirmationResult(finding_id=f.id, status=UNCONFIRMED, reason="not confirmed", evidence={})))
    return paired
