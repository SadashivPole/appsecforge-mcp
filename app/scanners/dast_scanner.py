"""OWASP ZAP DAST scanner wrapper (Docker).

Strictly localhost-only (enforced by guardrails in Phase 2). Maps findings to
MITRE ATT&CK T1190 (Exploit Public-Facing Application).

Windows Docker networking: ``localhost``/``127.0.0.1`` targets are rewritten
to ``host.docker.internal`` so the ZAP container can reach the host.

ZAP baseline JSON is written to a temp file mounted into the container
(``zap-baseline.py -J -`` stdout output is not supported by this image).

Image pinned to digest for supply-chain integrity (no `:latest`).
"""
from __future__ import annotations

import json
import os
import subprocess
import tempfile
from typing import Any
from urllib.parse import urlparse, urlunparse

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


def _normalize_severity(value: Any) -> Severity:
    return _RISK_MAP.get(str(value).lower(), "LOW")


def _rewrite_for_docker(url: str) -> str:
    """Rewrite localhost/127.0.0.1 to host.docker.internal for Docker networking."""
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    if host in ("localhost", "127.0.0.1", "::1"):
        parsed = parsed._replace(netloc=parsed.netloc.replace(host, "host.docker.internal"))
    return urlunparse(parsed)


def _parse(raw: str) -> list[Finding]:
    findings: list[Finding] = []
    try:
        data = json.loads(raw)
    except Exception:
        return findings
    for site in data.get("site", []) if isinstance(data, dict) else []:
        for alert in site.get("alerts", []) or []:
            url = str(alert.get("url") or "")
            findings.append(
                Finding(
                    id=f"{alert.get('pluginid')}:{url}",
                    tool=TOOL,
                    severity=_normalize_severity(alert.get("risk")),
                    title=str(alert.get("alert") or "DAST finding"),
                    description=str(alert.get("description") or ""),
                    file_path=urlparse(url).path or url,
                    line=None,
                    cwe=str(alert.get("cweid") or None),
                    owasp_category=None,
                    mitre_attack=MITRE_ATTACK,
                    remediation=str(alert.get("solution") or "Review the exposed endpoint."),
                    raw_evidence=alert,
                )
            )
    return findings


def scan(target_url: str) -> list[Finding]:
    """Run ZAP baseline scan against ``target_url`` (localhost only) and return normalized findings."""
    docker_url = _rewrite_for_docker(target_url)
    try:
        with tempfile.TemporaryDirectory() as td:
            report_path = os.path.join(td, "report.json")
            proc = subprocess.run(
                [
                    "docker",
                    "run",
                    "--rm",
                    "-v",
                    f"{td}:/zap/wrk",
                    ZAP_IMAGE,
                    "zap-baseline.py",
                    "--autooff",
                    "-t",
                    docker_url,
                    "-m",
                    "0",
                    "-J",
                    "/zap/wrk/report.json",
                ],
                capture_output=True,
                text=True,
                timeout=300,
            )
            try:
                raw = open(report_path, encoding="utf-8").read()
            except Exception:
                return []
            return _parse(raw)
    except Exception:
        return []
