"""OWASP ZAP DAST scanner wrapper (Docker).

Strictly localhost-only (enforced by guardrails in Phase 2). Maps findings to
MITRE ATT&CK T1190 (Exploit Public-Facing Application).

Windows Docker networking: ``localhost``/``127.0.0.1`` targets are rewritten
to ``host.docker.internal`` so the ZAP container can reach the host.

ZAP baseline JSON is written to a temp file mounted into the container.

Image pinned to digest for supply-chain integrity (no `:latest`).

DAST exit codes: 0 = clean, 1 = FAIL rules fired, 2 = WARN only, 3 = real error.
"""
from __future__ import annotations

import os
import tempfile
import uuid
from typing import Any, Optional
from urllib.parse import urlparse

from app.config import get_settings
from app.guardrails.scope_policy import rewrite_for_docker
from app.scanners.base import (
    ScannerError,
    _parse_json_output,
    _run_docker,
    build_docker_cmd,
)
from app.schemas import Finding, Severity

TOOL = "zap"
MITRE_ATTACK = "T1190"
# Pinned to verified local digest (version tag not reliably determinable).
ZAP_IMAGE = "zaproxy/zap-stable@sha256:9624669db72f54d86c4b46a7064518bd9bf79d8c61a4c31befa9923489f328af"

_RISK_MAP = {
    "high": "CRITICAL",
    "medium": "HIGH",
    "low": "MEDIUM",
    "informational": "LOW",
    "info": "LOW",
}

DEFAULT_SPIDER_MINUTES = 1


def _normalize_severity(value: Any) -> Severity:
    return _RISK_MAP.get(str(value).lower(), "LOW")


def _normalize_cwe(value: Any) -> Optional[str]:
    """Normalize ZAP cweid: None when missing, empty, 0, or -1."""
    if value is None:
        return None
    s = str(value).strip()
    if not s or s in ("0", "-1", "None", "none"):
        return None
    return s


def _parse(raw: str) -> list[Finding]:
    findings: list[Finding] = []
    for data in _parse_json_output(raw):
        if not isinstance(data, dict):
            continue
        for site in data.get("site", []) or []:
            if not isinstance(site, dict):
                continue
            for alert in site.get("alerts", []) or []:
                if not isinstance(alert, dict):
                    continue
                url = str(alert.get("url") or "")
                plugin_id = str(alert.get("pluginid") or "")
                cwe = _normalize_cwe(alert.get("cweid"))
                findings.append(
                    Finding(
                        id=f"{plugin_id}:{url}",
                        tool=TOOL,
                        severity=_normalize_severity(alert.get("risk")),
                        title=str(alert.get("alert") or "DAST finding"),
                        description=str(alert.get("description") or ""),
                        file_path=urlparse(url).path or url,
                        line=None,
                        cwe=cwe,
                        owasp_category=None,
                        mitre_attack=MITRE_ATTACK,
                        remediation=str(alert.get("solution") or "Review the exposed endpoint."),
                        raw_evidence=alert,
                    )
                )
    return findings


def scan(target_url: str, spider_minutes: int = DEFAULT_SPIDER_MINUTES) -> list[Finding]:
    """Run ZAP baseline scan against ``target_url`` (localhost only).

    The report is read **inside** the temporary directory block so that
    a missing or unreadable report raises :class:`ScannerError` instead of
    silently returning ``[]``.
    """
    settings = get_settings()
    docker_url = rewrite_for_docker(target_url)

    with tempfile.TemporaryDirectory() as td:
        # Make the temp dir writable by the ZAP container user.
        os.chmod(td, 0o777)
        report_path = os.path.join(td, "report.json")

        container_name = f"appsecforge-zap-{uuid.uuid4().hex[:12]}"
        add_host = None
        if os.name != "nt":
            add_host = "host.docker.internal:host-gateway"

        cmd = build_docker_cmd(
            image=ZAP_IMAGE,
            args=[
                "zap-baseline.py",
                "--autooff",
                "-t",
                docker_url,
                "-m",
                str(spider_minutes),
                "-J",
                "/zap/wrk/report.json",
            ],
            mounts=[(td, "/zap/wrk", False)],
            network=None,  # ZAP needs network access
            read_only=False,  # Needs to write report
            cap_drop_all=True,
            no_new_privs=True,
            pids_limit=settings.docker_pids_limit,
            memory_limit=settings.docker_memory_limit,
            cpu_limit=settings.docker_cpu_limit,
            container_name=container_name,
            add_host=add_host,
        )
        stdout = _run_docker(
            cmd,
            timeout=settings.scanner_timeout_dast,
            ok_exit_codes=(0, 1, 2),
        )

        # Read the report INSIDE the with block so the temp dir still exists.
        try:
            with open(report_path, encoding="utf-8") as fh:
                raw = fh.read()
        except FileNotFoundError as exc:
            raise ScannerError(
                f"ZAP report not written to {report_path}; "
                f"scanner may have failed. Stdout: {stdout[-200:] if stdout else ''}"
            ) from exc
        except Exception as exc:
            raise ScannerError(
                f"ZAP report unreadable: {exc}"
            ) from exc

    if not raw.strip():
        raise ScannerError("ZAP report is empty")
    return _parse(raw)
