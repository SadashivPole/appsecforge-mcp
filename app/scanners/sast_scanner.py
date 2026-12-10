"""Semgrep SAST scanner wrapper (Docker).

Maps findings to OWASP Top 10 / CWE from Semgrep rule metadata.

Windows Docker path-mounting: the host target directory is bind-mounted into
the container at ``/target`` so Semgrep can scan it.

Image pinned to digest for supply-chain integrity (no `:latest`).
"""
from __future__ import annotations

import os
from typing import Any, Optional

from app.scanners.base import ScannerError, _parse_json_output, _run_docker
from app.schemas import Finding, Severity

TOOL = "semgrep"
CONTAINER_TARGET = "/target"
# Pinned to semgrep 1.186.0 (verified locally via docker inspect digest).
SEMGREP_IMAGE = "returntocorp/semgrep@sha256:6e1b04340e60e910fbb4ddbf3c857ab0918f064417ad5ac530014ccb3cf8c8f1"

_SEVERITY_MAP = {"ERROR": "HIGH", "WARNING": "MEDIUM", "INFO": "LOW"}


def _normalize_severity(value: Any) -> Severity:
    return _SEVERITY_MAP.get(str(value).upper(), "MEDIUM")


def _first(items: Any) -> Optional[str]:
    if isinstance(items, list) and items:
        return str(items[0])
    if items is not None:
        return str(items)
    return None


def _normalize_path(container_path: str) -> str:
    """Map a container path like /target/sub/file.py back to host-relative."""
    if container_path.startswith(CONTAINER_TARGET + "/"):
        return container_path[len(CONTAINER_TARGET) + 1 :]
    return container_path


def _cwe_from(metadata: dict) -> Optional[str]:
    cwe = _first(metadata.get("cwe"))
    if cwe:
        return cwe.split(":")[0].strip()
    return None


def _parse(raw: str) -> list[Finding]:
    findings: list[Finding] = []
    # Semgrep may emit a single JSON object or NDJSON (one JSON per line).
    for data in _parse_json_output(raw):
        for res in data.get("results", []) if isinstance(data, dict) else []:
            extra = res.get("extra", {}) or {}
            metadata = extra.get("metadata", {}) or {}
            cwe = _cwe_from(metadata)
            owasp = _first(metadata.get("owasp"))
            start = res.get("start", {}) or {}
            cpath = str(res.get("path") or "")
            rule_id = str(res.get("rule_id") or "semgrep-rule")
            findings.append(
                Finding(
                    id=f"{rule_id}:{cpath}:{start.get('line')}",
                    tool=TOOL,
                    severity=_normalize_severity(extra.get("severity")),
                    title=rule_id,
                    description=str(extra.get("message") or ""),
                    file_path=_normalize_path(cpath),
                    line=start.get("line"),
                    cwe=cwe,
                    owasp_category=owasp,
                    mitre_attack=None,
                    remediation="Review and fix the flagged code according to the matched rule.",
                    raw_evidence=res,
                )
            )
    return findings


def scan(target_path: str) -> list[Finding]:
    """Run Semgrep against ``target_path`` and return normalized findings."""
    host_root = os.path.abspath(target_path)
    stdout = _run_docker(
        [
            "docker",
            "run",
            "--rm",
            "-v",
            f"{host_root}:{CONTAINER_TARGET}",
            SEMGREP_IMAGE,
            "semgrep",
            "--json",
            "--config",
            "auto",
            CONTAINER_TARGET,
        ],
        timeout=300,
    )
    return _parse(stdout)
