"""Trivy dependency scanner wrapper (Docker).

Maps every finding to MITRE ATT&CK T1195 (Supply Chain Compromise).

Windows Docker path-mounting: the host target directory is bind-mounted into
the container at ``/target`` so Trivy can scan it.

Image pinned to digest for supply-chain integrity (no `:latest`).
"""
from __future__ import annotations

import os
import uuid
from typing import Any

from app.config import get_settings
from app.scanners.base import (
    ScannerError,
    _parse_json_output,
    _run_docker,
    build_docker_cmd,
)
from app.schemas import Finding, Severity

TOOL = "trivy"
MITRE_ATTACK = "T1195"
CONTAINER_TARGET = "/target"
# Pinned to trivy 0.76.2 (verified locally via docker inspect digest).
TRIVY_IMAGE = "aquasec/trivy@sha256:8f6bb947dbc528902e11f2f5be52f7b519f6a39d5d148f41166f2040499768fb"

_SEVERITY_MAP = {
    "CRITICAL": "CRITICAL",
    "HIGH": "HIGH",
    "MEDIUM": "MEDIUM",
    "LOW": "LOW",
    "UNKNOWN": "INFO",
    "NONE": "INFO",
}


def _normalize_severity(value: Any) -> Severity:
    return _SEVERITY_MAP.get(str(value).upper(), "INFO")


def _normalize_path(container_path: str) -> str:
    """Map a container path like /target/sub/file.py back to host-relative."""
    if container_path.startswith(CONTAINER_TARGET + "/"):
        return container_path[len(CONTAINER_TARGET) + 1 :]
    return container_path


def _parse(raw: str) -> list[Finding]:
    findings: list[Finding] = []
    # Trivy may emit a single pretty-printed JSON object or NDJSON.
    # Try single object first, then line-by-line NDJSON.
    for data in _parse_json_output(raw):
        for result in data.get("Results", []) if isinstance(data, dict) else []:
            target = str(result.get("Target") or "")
            for vuln in result.get("Vulnerabilities", []) or []:
                findings.append(
                    Finding(
                        id=f"{vuln.get('VulnerabilityID')}:{target}",
                        tool=TOOL,
                        severity=_normalize_severity(vuln.get("Severity")),
                        title=str(vuln.get("VulnerabilityID") or "Dependency vulnerability"),
                        description=str(vuln.get("Title") or vuln.get("Description") or ""),
                        file_path=_normalize_path(target),
                        line=None,
                        cwe=None,
                        owasp_category=None,
                        mitre_attack=MITRE_ATTACK,
                        remediation=(
                            f"Upgrade {vuln.get('PkgName')} from "
                            f"{vuln.get('InstalledVersion')} to {vuln.get('FixedVersion') or 'a fixed version'}."
                        ),
                        raw_evidence=vuln,
                    )
                )
    return findings


def scan(target_path: str) -> list[Finding]:
    """Run Trivy filesystem scan against ``target_path`` and return normalized findings."""
    settings = get_settings()
    host_root = os.path.abspath(target_path)
    container_name = f"appsecforge-trivy-{uuid.uuid4().hex[:12]}"
    cmd = build_docker_cmd(
        image=TRIVY_IMAGE,
        args=[
            arg for arg in [
                "fs",
                "--quiet",
                "--format",
                "json",
                "--scanners",
                settings.trivy_scanners,
                "--no-progress",
                "--skip-db-update" if settings.trivy_skip_db_update else None,
                CONTAINER_TARGET,
            ] if arg
        ],
        mounts=[(host_root, CONTAINER_TARGET, True)],
        network="none",
        read_only=True,
        cap_drop_all=True,
        no_new_privs=True,
        pids_limit=settings.docker_pids_limit,
        memory_limit=settings.docker_memory_limit,
        cpu_limit=settings.docker_cpu_limit,
        container_name=container_name,
        tmpfs=["/tmp"],
    )
    stdout = _run_docker(cmd, timeout=settings.scanner_timeout_deps)
    return _parse(stdout)
