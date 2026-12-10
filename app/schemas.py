"""Unified finding schema for AppSecForge-MCP (Phase 1).

Every scanner normalizes its raw output into this single deterministic model.
No LLM is involved in any field.
"""
from __future__ import annotations

from typing import Any, Literal, Optional

from pydantic import BaseModel, Field

Severity = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]


class Finding(BaseModel):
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
