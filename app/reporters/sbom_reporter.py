"""SBOM (Software Bill of Materials) reporter for AppSecForge-MCP v4.

Generates CycloneDX 1.4 and SPDX 2.3 documents using Trivy's native SBOM
output (`trivy fs --format cyclonedx|spdx --output`). Reads the output file
inside the temporary directory block so a missing/unreadable report raises
SbomError instead of silently succeeding.

No silent fallback: on any failure, raises SbomError. A degraded mode is
available only via ``allow_degraded=True`` and carries an explicit
``"degraded": true`` property.
"""
from __future__ import annotations

import json
import os
import tempfile
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from app.config import get_settings
from app.scanners.base import ScannerError, build_docker_cmd, _run_docker

settings = get_settings()

TOOL = "trivy"
TRIVY_IMAGE = "aquasec/trivy@sha256:8f6bb947dbc528902e11f2f5be52f7b519f6a39d5d148f41166f2040499768fb"


class SbomError(Exception):
    """Raised when SBOM generation fails and degraded mode is not enabled."""


def _validate_cyclonedx(doc: dict[str, Any]) -> None:
    """Validate that a CycloneDX document has required top-level keys."""
    if doc.get("bomFormat") != "CycloneDX":
        raise SbomError("Invalid CycloneDX: missing bomFormat")
    if "specVersion" not in doc:
        raise SbomError("Invalid CycloneDX: missing specVersion")
    if "components" not in doc:
        raise SbomError("Invalid CycloneDX: missing components")


def _validate_spdx(doc: dict[str, Any]) -> None:
    """Validate that an SPDX document has required top-level keys."""
    if "spdxVersion" not in doc:
        raise SbomError("Invalid SPDX: missing spdxVersion")
    if "packages" not in doc:
        raise SbomError("Invalid SPDX: missing packages")


def generate_sbom(
    target_path: str,
    fmt: str,
    output_path: str,
    *,
    allow_degraded: bool = False,
) -> str:
    """Generate an SBOM using Trivy and write to ``output_path``.

    Args:
        target_path: Directory or file to scan.
        fmt: Either "cyclonedx" or "spdx".
        output_path: Path to write the SBOM document.
        allow_degraded: If True, write a degraded SBOM with
            ``"degraded": true`` on failure instead of raising.

    Returns:
        The output path.

    Raises:
        SbomError: If Trivy fails and degraded mode is not enabled.
    """
    if fmt not in ("cyclonedx", "spdx"):
        raise SbomError(f"Unsupported SBOM format: {fmt}")

    host_root = str(Path(target_path).resolve())
    container_name = f"appsecforge-sbom-{uuid.uuid4().hex[:12]}"

    with tempfile.TemporaryDirectory() as td:
        # Make temp dir writable by container user
        os.chmod(td, 0o777)
        out_name = "sbom.json"
        out_path_in_container = f"/out/{out_name}"

        cmd = build_docker_cmd(
            image=TRIVY_IMAGE,
            args=[
                "fs",
                "--quiet",
                "--no-progress",
                "--skip-db-update",
                f"--format={fmt}",
                f"--output={out_path_in_container}",
                "/target",
            ],
            mounts=[(host_root, "/target", True), (td, "/out", False)],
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

        try:
            _run_docker(cmd, timeout=settings.scanner_timeout_sbom)
        except ScannerError as exc:
            if allow_degraded:
                _write_degraded_sbom(output_path, fmt, target_path, str(exc))
                return output_path
            raise SbomError(f"Trivy SBOM generation failed: {exc}") from exc

        # Read output inside the with block
        actual_out = os.path.join(td, out_name)
        if not os.path.exists(actual_out):
            if allow_degraded:
                _write_degraded_sbom(output_path, fmt, target_path, "report not written")
                return output_path
            raise SbomError(f"SBOM report not written to {actual_out}")

        with open(actual_out, encoding="utf-8") as fh:
            raw = fh.read()

    if not raw.strip():
        if allow_degraded:
            _write_degraded_sbom(output_path, fmt, target_path, "empty report")
            return output_path
        raise SbomError("SBOM report is empty")

    try:
        doc = json.loads(raw)
    except json.JSONDecodeError as exc:
        if allow_degraded:
            _write_degraded_sbom(output_path, fmt, target_path, f"invalid JSON: {exc}")
            return output_path
        raise SbomError(f"Invalid SBOM JSON: {exc}") from exc

    # Validate document structure
    if fmt == "cyclonedx":
        _validate_cyclonedx(doc)
    else:
        _validate_spdx(doc)

    # Write validated output
    with open(output_path, "w", encoding="utf-8") as fh:
        json.dump(doc, fh, indent=2)

    return output_path


def _write_degraded_sbom(
    output_path: str, fmt: str, target_path: str, reason: str
) -> None:
    """Write a degraded SBOM with explicit ``degraded: true`` marker."""
    if fmt == "cyclonedx":
        doc: dict[str, Any] = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.4",
            "serialNumber": f"urn:uuid:{uuid.uuid4()}",
            "version": 1,
            "degraded": True,
            "degraded_reason": reason,
            "metadata": {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "tools": [{"name": "AppSecForge-MCP", "version": "4.0.0"}],
                "component": {
                    "type": "application",
                    "name": target_path,
                    "version": "0.0.0",
                },
            },
            "components": [],
            "vulnerabilities": [],
        }
    else:
        doc = {
            "spdxVersion": "SPDX-2.3",
            "dataLicense": "CC0-1.0",
            "SPDXID": "SPDXRef-DOCUMENT",
            "documentName": f"AppSecForge-MCP SBOM - {target_path}",
            "documentNamespace": f"https://appsecforge-mcp.local/sbom/{target_path}",
            "creator": {
                "tool": "AppSecForge-MCP-4.0.0",
                "created": datetime.now(timezone.utc).isoformat(),
            },
            "degraded": True,
            "degraded_reason": reason,
            "packages": [],
            "relationships": [],
        }

    os.makedirs(os.path.dirname(os.path.abspath(output_path)), exist_ok=True)
    with open(output_path, "w", encoding="utf-8") as fh:
        json.dump(doc, fh, indent=2)


# Backward-compatible aliases
def generate_cyclonedx(
    findings: list, output_path: str, target: str = "target"
) -> str:
    """Generate CycloneDX SBOM (backward-compatible wrapper).

    Note: ``findings`` parameter is ignored; SBOM is generated from Trivy's
    native output for completeness.
    """
    return generate_sbom(target, "cyclonedx", output_path)


def generate_spdx(
    findings: list, output_path: str, target: str = "target"
) -> str:
    """Generate SPDX SBOM (backward-compatible wrapper)."""
    return generate_sbom(target, "spdx", output_path)
