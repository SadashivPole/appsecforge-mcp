"""Semgrep SAST scanner wrapper (Docker).

Maps findings to OWASP Top 10 / CWE from Semgrep rule metadata.

Windows Docker path-mounting: the host target directory is bind-mounted into
the container at ``/target`` so Semgrep can scan it.

Image pinned to digest for supply-chain integrity (no `:latest`).
"""
from __future__ import annotations

import os
import uuid
from typing import Any, Optional

from app.config import get_settings
from app.scanners.base import (
    ScannerError,
    _parse_json_output,
    _run_docker,
    build_docker_cmd,
)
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
        if not isinstance(data, dict):
            continue
        # Surface parse errors
        for err in data.get("errors", []) or []:
            err_msg = str(err)
            findings.append(
                Finding(
                    id=f"semgrep-error:{err_msg[:50]}",
                    tool=TOOL,
                    severity="MEDIUM",
                    title="Semgrep parse error",
                    description=err_msg,
                    file_path="",
                    line=None,
                    cwe=None,
                    owasp_category=None,
                    mitre_attack=None,
                    remediation="Review Semgrep output for errors.",
                    raw_evidence={"error": err_msg},
                )
            )
        for res in data.get("results", []) or []:
            extra = res.get("extra", {}) or {}
            metadata = extra.get("metadata", {}) or {}
            cwe = _cwe_from(metadata)
            owasp = _first(metadata.get("owasp"))
            start = res.get("start", {}) or {}
            cpath = str(res.get("path") or "")
            # Use check_id (preferred) with rule_id fallback
            check_id = str(res.get("check_id") or res.get("rule_id") or "semgrep-rule")
            # Title: last segment of check_id, or human title from metadata
            title = check_id.split(".")[-1] if "." in check_id else check_id
            human_title = _first(metadata.get("title")) or _first(metadata.get("short_description"))
            if human_title:
                title = human_title
            findings.append(
                Finding(
                    id=f"{check_id}:{cpath}:{start.get('line')}",
                    tool=TOOL,
                    severity=_normalize_severity(extra.get("severity")),
                    title=title,
                    description=str(extra.get("message") or ""),
                    file_path=_normalize_path(cpath),
                    line=start.get("line"),
                    cwe=cwe,
                    owasp_category=owasp,
                    mitre_attack=None,
                    remediation="Review and fix the flagged code according to the matched rule.",
                    raw_evidence=res,
                    rule_id=check_id,
                )
            )
    return findings


def scan(target_path: str) -> list[Finding]:
    """Run Semgrep against ``target_path`` and return normalized findings."""
    settings = get_settings()
    host_root = os.path.abspath(target_path)
    container_name = f"appsecforge-semgrep-{uuid.uuid4().hex[:12]}"
    cmd = build_docker_cmd(
        image=SEMGREP_IMAGE,
        args=[
            "semgrep",
            "--json",
            "--config",
            settings.semgrep_config,
            "--metrics=off",
            "--disable-version-check",
            CONTAINER_TARGET,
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
        tmpfs=["/tmp", "/root/.semgrep"],
    )
    stdout = _run_docker(cmd, timeout=settings.scanner_timeout_sast)
    return _parse(stdout)
