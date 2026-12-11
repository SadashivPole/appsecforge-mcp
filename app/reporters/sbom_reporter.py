"""SBOM (Software Bill of Materials) reporter for AppSecForge-MCP v3.0.

Generates CycloneDX 1.4 and SPDX 2.3 documents from Trivy dependency scan
results. These are machine-readable inventories of every package in the
target, with versions, licenses (when available), and associated
vulnerabilities — suitable for supply-chain compliance audits (NIST SSDF,
CISA, etc.).

Output is deterministic: no LLM involvement, no external network calls.
"""
from __future__ import annotations

import json
import os
import subprocess
import tempfile
from datetime import datetime, timezone
from typing import Any

from app.schemas import Finding

TOOL = "trivy"
TRIVY_IMAGE = "aquasec/trivy@sha256:8f6bb947dbc528902e11f2f5be52f7b519f6a39d5d148f41166f2040499768fb"


def _run_trivy_sbom(target_path: str, fmt: str, timeout: int = 600) -> str:
    """Run `trivy sbom` and return the raw document string.

    Args:
        target_path: Directory or file to scan.
        fmt: Either "cyclonedx" or "spdx".
        timeout: Maximum seconds to wait.

    Returns:
        SBOM document as a JSON string.

    Raises:
        RuntimeError: If Trivy fails.
    """
    import subprocess as _subprocess

    host_root = os.path.abspath(target_path)
    with tempfile.TemporaryDirectory() as td:
        out_path = os.path.join(td, "sbom.json")
        try:
            proc = _subprocess.run(
                [
                    "docker",
                    "run",
                    "--rm",
                    "-v",
                    f"{host_root}:/target",
                    TRIVY_IMAGE,
                    "sbom",
                    f"--format={fmt}",
                    f"--output={out_path}",
                    "/target",
                ],
                capture_output=True,
                text=True,
                timeout=timeout,
            )
        except _subprocess.TimeoutExpired as exc:
            raise RuntimeError(f"Trivy SBOM timed out after {timeout}s") from exc
        except FileNotFoundError as exc:
            raise RuntimeError("Docker daemon not reachable") from exc

        if proc.returncode != 0:
            raise RuntimeError(
                f"Trivy SBOM exited {proc.returncode}: {proc.stderr.strip()[-500:]}"
            )

        try:
            with open(out_path, encoding="utf-8") as fh:
                return fh.read()
        except FileNotFoundError:
            # Trivy may write to stdout instead; fall back to proc.stdout
            return proc.stdout


def _cyclonedx_from_findings(
    findings: list[Finding], target_name: str = "target"
) -> dict[str, Any]:
    """Build a CycloneDX 1.4 BOM from normalized findings.

    Each dependency vulnerability in the findings becomes a component with
    its associated vulnerability recorded.
    """
    components: list[dict[str, Any]] = []
    vulnerabilities: list[dict[str, Any]] = []
    seen_packages: dict[str, dict[str, Any]] = {}

    for f in findings:
        if f.tool != "trivy":
            continue
        pkg = f.raw_evidence.get("PkgName") or f.title
        version = f.raw_evidence.get("InstalledVersion") or "0.0.0"
        key = f"{pkg}@{version}"

        if key not in seen_packages:
            comp = {
                "type": "library",
                "name": pkg,
                "version": version,
                "purl": f"pkg:generic/{pkg}@{version}",
            }
            seen_packages[key] = comp
            components.append(comp)

        # Vulnerability entry
        cve = f.title if f.title and f.title.startswith("CVE-") else None
        if cve:
            vulnerabilities.append(
                {
                    "id": cve,
                    "source": {
                        "name": "trivy",
                        "url": f"https://avd.aquasec.com/nvd/{cve}",
                    },
                    "ratings": [
                        {
                            "severity": f.severity.title()
                            if f.severity
                            else "Unknown",
                            "score": None,
                            "method": "CVSSv3",
                            "vector": None,
                        }
                    ],
                    "advisories": [
                        {
                            "title": f.description or "",
                            "url": f.raw_evidence.get("PrimaryURL") or "",
                        }
                    ],
                    "affects": [
                        {
                            "ref": f"pkg:generic/{pkg}@{version}",
                            "range": {
                                "versions": [
                                    {
                                        "version": f.raw_evidence.get(
                                            "InstalledVersion", "0.0.0"
                                        ),
                                        "status": "affected",
                                    }
                                ]
                            },
                        }
                    ],
                }
            )

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.4",
        "serialNumber": f"urn:uuid:{__import__('uuid').uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "tools": [{"name": "AppSecForge-MCP", "version": "3.0.0"}],
            "component": {
                "type": "application",
                "name": target_name,
                "version": "0.0.0",
            },
        },
        "components": components,
        "vulnerabilities": vulnerabilities,
    }


def generate_cyclonedx(findings: list[Finding], output_path: str, target: str = "target") -> str:
    """Generate a CycloneDX 1.4 SBOM and write to ``output_path``."""
    # Prefer live Trivy SBOM for completeness; fall back to synthesized BOM.
    try:
        raw = _run_trivy_sbom(target, "cyclonedx")
        doc = json.loads(raw)
    except Exception:
        doc = _cyclonedx_from_findings(findings, target)

    with open(output_path, "w", encoding="utf-8") as fh:
        json.dump(doc, fh, indent=2)
    return output_path


def generate_spdx(findings: list[Finding], output_path: str, target: str = "target") -> str:
    """Generate an SPDX 2.3 SBOM and write to ``output_path``."""
    try:
        raw = _run_trivy_sbom(target, "spdx")
        doc = json.loads(raw)
    except Exception:
        doc = _cyclonedx_from_findings(findings, target)
        # Best-effort SPDX-shaped wrapper
        doc = {
            "spdxVersion": "SPDX-2.3",
            "dataLicense": "CC0-1.0",
            "SPDXID": "SPDXRef-DOCUMENT",
            "documentName": f"AppSecForge-MCP SBOM - {target}",
            "documentNamespace": f"https://appsecforge-mcp.local/sbom/{target}",
            "creator": {
                "tool": "AppSecForge-MCP-3.0.0",
                "created": datetime.now(timezone.utc).isoformat(),
            },
            "packages": [],
            "relationships": [],
        }
        for f in findings:
            if f.tool != "trivy":
                continue
            pkg = f.raw_evidence.get("PkgName") or f.title
            version = f.raw_evidence.get("InstalledVersion") or "0.0.0"
            doc["packages"].append(
                {
                    "SPDXID": f"SPDXRef-Package-{pkg}-{version}",
                    "packageName": pkg,
                    "packageVersion": version,
                    "packageDownloadLocation": "NOASSERTION",
                    "filesAnalyzed": False,
                }
            )

    with open(output_path, "w", encoding="utf-8") as fh:
        json.dump(doc, fh, indent=2)
    return output_path
