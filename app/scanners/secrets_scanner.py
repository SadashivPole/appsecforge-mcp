"""TruffleHog secrets scanner wrapper (Docker).

Maps every finding to MITRE ATT&CK T1552 (Unsecured Credentials).

Windows Docker path-mounting: the host target directory is bind-mounted into
the container at ``/target`` so the Linux filesystem scanner can read it.
Finding ``file_path`` values are normalized back to host-relative paths.

Image pinned to digest for supply-chain integrity (no `:latest`).
"""
from __future__ import annotations

import json
import os
import subprocess
from typing import Any

from app.schemas import Finding, Severity

TOOL = "trufflehog"
MITRE_ATTACK = "T1552"
CONTAINER_TARGET = "/target"
# Pinned to trufflehog 3.100.1 (verified locally via docker inspect digest).
TRUFFLEHOG_IMAGE = "trufflesecurity/trufflehog@sha256:9c7a8325d43a4af2960d3f21d61a08981d8a1bf0542e007efa2e47097e386452"

_SEVERITY_MAP = {
    "CRITICAL": "CRITICAL",
    "HIGH": "HIGH",
    "MEDIUM": "MEDIUM",
    "LOW": "MEDIUM",
    "VERIFIED": "HIGH",
    "UNKNOWN": "MEDIUM",
}


def _normalize_severity(value: Any) -> Severity:
    return _SEVERITY_MAP.get(str(value).upper(), "MEDIUM")


def _filesystem(ev: dict[str, Any]) -> dict[str, Any]:
    return (
        ev.get("SourceMetadata", {})
        .get("Data", {})
        .get("Filesystem", {})
        if isinstance(ev.get("SourceMetadata"), dict)
        else {}
    )


def _normalize_path(container_path: str) -> str:
    """Map a container path like /target/sub/file.py back to host-relative."""
    if container_path.startswith(CONTAINER_TARGET + "/"):
        return container_path[len(CONTAINER_TARGET) + 1 :]
    if container_path == CONTAINER_TARGET:
        return ""
    return container_path


def _parse(raw: str) -> list[Finding]:
    findings: list[Finding] = []
    for line in raw.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            ev = json.loads(line)
        except Exception:
            continue
        fs = _filesystem(ev)
        cpath = str(fs.get("file") or "")
        findings.append(
            Finding(
                id=str(ev.get("SourceMetadata", {}).get("Data", {}).get("Filesystem", {}).get("path") or cpath),
                tool=TOOL,
                severity=_normalize_severity(ev.get("Severity")),
                title=str(ev.get("DetectorName") or "Secret detected"),
                description=str(ev.get("Description") or ""),
                file_path=_normalize_path(cpath),
                line=fs.get("line"),
                cwe=None,
                owasp_category=None,
                mitre_attack=MITRE_ATTACK,
                remediation="Remove the secret from the codebase and rotate the credential.",
                raw_evidence=ev,
            )
        )
    return findings


def scan(target_path: str) -> list[Finding]:
    """Run TruffleHog against ``target_path`` and return normalized findings."""
    host_root = os.path.abspath(target_path)
    try:
        proc = subprocess.run(
            [
                "docker",
                "run",
                "--rm",
                "-v",
                f"{host_root}:{CONTAINER_TARGET}",
                TRUFFLEHOG_IMAGE,
                "filesystem",
                "--json",
                CONTAINER_TARGET,
            ],
            capture_output=True,
            text=True,
            timeout=300,
        )
    except Exception:
        return []
    return _parse(proc.stdout)
