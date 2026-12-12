"""Unified finding schema for AppSecForge-MCP (Phase 1).

Every scanner normalizes its raw output into this single deterministic model.
No LLM is involved in any field.
"""
from __future__ import annotations

from typing import Any, Literal, Optional

from pydantic import BaseModel, Field

Severity = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
Confidence = Literal["low", "medium", "high"]
FindingStatus = Literal[
    "open", "confirmed", "false_positive", "fixed", "resolved", "still_present",
    "unconfirmed", "cannot_verify",
]


class Finding(BaseModel):
    """A single normalized security finding.

    All fields are populated deterministically from scanner output; no LLM
    is involved in any field.
    """
    id: str
    tool: str
    severity: Severity
    title: str
    description: str
    file_path: str
    line: Optional[int] = None
    cwe: Optional[str] = None
    owasp_category: Optional[str] = None
    mitre_attack: Optional[str] = None
    remediation: str
    raw_evidence: dict[str, Any] = Field(default_factory=dict)

    # --- Extended fields (v3.2+) ---
    #: Stable UUID for cross-scan correlation and API references.
    uid: Optional[str] = None
    #: Rule / check identifier (e.g. Semgrep rule id, Trivy CVE).
    rule_id: Optional[str] = None
    #: Deterministic fingerprint for cross-scanner deduplication.
    fingerprint: Optional[str] = None
    #: Tools that reported this finding (after dedup, may be one or more).
    sources: list[str] = Field(default_factory=list)
    #: Analyst/analyst-tool confidence: low / medium / high.
    confidence: Confidence = "medium"
    #: Current lifecycle status.
    status: FindingStatus = "open"
    #: Structured fields extracted from raw_evidence.
    package: Optional[str] = None
    installed_version: Optional[str] = None
    fixed_version: Optional[str] = None
    cvss: Optional[float] = None
    #: Keyed HMAC of a detected secret (never the plaintext secret).
    secret_fingerprint: Optional[str] = None

    model_config = {
        "populate_by_name": True,
    }