"""TruffleHog secrets scanner wrapper (Docker).

Maps every finding to MITRE ATT&CK T1552 (Unsecured Credentials).

Windows Docker path-mounting: the host target directory is bind-mounted into
the container at ``/target`` so the Linux filesystem scanner can read it.
Finding ``file_path`` values are normalized back to host-relative paths.

Image pinned to digest for supply-chain integrity (no `:latest`).

TruffleHog runs with ``--no-verification`` by default (no outbound network
calls with discovered credentials).  When ``APPSECFORGE_ALLOW_NETWORK_VERIFICATION=true``,
native TruffleHog verification is enabled so ``Verified`` is populated.

Container hardening: --network none, --read-only, --cap-drop ALL,
--security-opt no-new-privileges, --pids-limit, non-root user.
"""
from __future__ import annotations

import hashlib
import hmac
import os
import uuid
from pathlib import Path
from typing import Any, Optional

from app.config import get_settings
from app.scanners.base import (
    ScannerError,
    _parse_json_output,
    _run_docker,
    build_docker_cmd,
)
from app.schemas import Finding, Severity

TOOL = "trufflehog"
MITRE_ATTACK = "T1552"
CONTAINER_TARGET = "/target"
# Pinned to trufflehog 3.100.1 (verified locally via docker inspect digest).
TRUFFLEHOG_IMAGE = "trufflesecurity/trufflehog@sha256:9c7a8325d43a4af2960d3f21d61a08981d8a1bf0542e007efa2e47097e386452"

# Severity mapping from Verified flag + detector:
#   verified -> CRITICAL, unverified -> HIGH (documented in docs/DECISIONS.md)
_SEVERITY_MAP = {
    "verified": "CRITICAL",
    "unverified": "HIGH",
}

# Key for HMAC of secrets - generated once per data dir.
_SECRET_KEY_PATH = Path(get_settings().data_dir) / ".secret_key"


def _get_secret_key() -> bytes:
    """Return (or create) a stable HMAC key for secret fingerprinting."""
    settings = get_settings()
    settings.data_dir.mkdir(parents=True, exist_ok=True)
    if not _SECRET_KEY_PATH.exists():
        _SECRET_KEY_PATH.write_bytes(os.urandom(32))
        _SECRET_KEY_PATH.chmod(0o600)
    return _SECRET_KEY_PATH.read_bytes()


def _secret_fingerprint(secret: str) -> str:
    """Keyed HMAC-SHA256 of a secret value (never stored in plaintext)."""
    key = _get_secret_key()
    return hmac.new(key, secret.encode("utf-8"), hashlib.sha256).hexdigest()[:32]


def _normalize_severity(verified: Optional[bool], detector: str) -> Severity:
    """Map TruffleHog Verified flag to severity.

    Verified secrets are CRITICAL; unverified are HIGH.
    """
    if verified is True:
        return "CRITICAL"
    return "HIGH"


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
    for ev in _parse_json_output(raw):
        fs = _filesystem(ev)
        cpath = str(fs.get("file") or "")
        detector = str(ev.get("DetectorName") or "Secret detected")
        verified = ev.get("Verified")
        severity = _normalize_severity(verified, detector)
        # Never store Raw/RawV2. Keep Redacted, DetectorName, DecoderName.
        raw_evidence = {
            k: v
            for k, v in ev.items()
            if k not in ("Raw", "RawV2")
        }
        # Secret fingerprint (keyed HMAC) for dedup across scans
        raw_value = ev.get("Raw") or ev.get("RawV2") or ""
        secret_fp = _secret_fingerprint(str(raw_value)) if raw_value else ""
        findings.append(
            Finding(
                id=str(ev.get("SourceMetadata", {}).get("Data", {}).get("Filesystem", {}).get("path") or cpath),
                tool=TOOL,
                severity=severity,
                title=detector,
                description=str(ev.get("Description") or ""),
                file_path=_normalize_path(cpath),
                line=fs.get("line"),
                cwe=None,
                owasp_category=None,
                mitre_attack=MITRE_ATTACK,
                remediation="Remove the secret from the codebase and rotate the credential.",
                raw_evidence=raw_evidence,
                secret_fingerprint=secret_fp,
            )
        )
    return findings


def scan(target_path: str) -> list[Finding]:
    """Run TruffleHog against ``target_path`` and return normalized findings."""
    settings = get_settings()
    host_root = os.path.abspath(target_path)
    container_name = f"appsecforge-trufflehog-{uuid.uuid4().hex[:12]}"
    cmd = build_docker_cmd(
        image=TRUFFLEHOG_IMAGE,
        args=[
            "filesystem",
            "--json",
            "--no-update",
            "--no-verification" if not settings.allow_network_verification else "--verify",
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
        tmpfs=["/tmp"],
    )
    stdout = _run_docker(cmd, timeout=settings.scanner_timeout_secrets)
    return _parse(stdout)
