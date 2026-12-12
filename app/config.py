"""Application configuration for AppSecForge-MCP.

All settings are sourced from environment variables with the ``APPSECFORGE_``
prefix.  Defaults are chosen to be safe for local development; production
deployments should override as needed.

The configuration object is created lazily via :func:`get_settings`, cached,
and overridable in tests via :func:`reset_settings`.
"""
from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Any, List, Literal, Optional

from pydantic import Field
from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    """Application configuration.

    All fields are read from environment variables prefixed with
    ``APPSECFORGE_``.  Defaults are chosen for local development; production
    deployments should override as needed.
    """

    # --- Paths -----------------------------------------------------------------
    #: Authorized scan root(s).  All scan targets must resolve to a path inside
    #: one of these directories.
    authorized_roots: List[str] = Field(
        default_factory=lambda: [str(Path.cwd().resolve())],
        description="Authorized scan root directories",
    )
    #: Directory for SQLite DB, audit log, reports, etc.
    data_dir: Path = Field(
        default_factory=lambda: Path.cwd() / ".appsecforge",
        description="Data directory (DB, audit log, reports)",
    )
    #: Maximum concurrent scans.
    max_concurrent_scans: int = Field(
        default=3, ge=1, description="Maximum concurrent scans"
    )
    #: Whether network verification (e.g. AWS STS, GitHub /user) is allowed.
    allow_network_verification: bool = Field(
        default=False,
        description="Allow outbound network verification of secrets",
    )

    # --- API / MCP -----------------------------------------------------------
    api_host: str = Field(default="127.0.0.1", description="API bind host")
    api_port: int = Field(default=8000, ge=1, le=65535, description="API bind port")
    api_token: Optional[str] = Field(
        default=None,
        description="Required API token for HTTP API (unset = auth disabled)",
    )
    mcp_token: Optional[str] = Field(
        default=None,
        description="Required token for MCP HTTP transport (unset = no auth)",
    )
    mcp_transport: Literal["stdio", "http"] = Field(
        default="stdio", description="MCP transport: stdio or http"
    )
    mcp_insecure_no_auth: bool = Field(
        default=False,
        description="Allow MCP HTTP transport without auth (loopback only)",
    )

    # --- Scanner timeouts (seconds) -------------------------------------------
    scanner_timeout_secrets: int = Field(
        default=300, ge=1, description="TruffleHog scan timeout (seconds)"
    )
    scanner_timeout_sast: int = Field(
        default=300, ge=1, description="Semgrep scan timeout (seconds)"
    )
    scanner_timeout_deps: int = Field(
        default=600, ge=1, description="Trivy scan timeout (seconds)"
    )
    scanner_timeout_dast: int = Field(
        default=300, ge=1, description="ZAP scan timeout (seconds)"
    )
    scanner_timeout_sbom: int = Field(
        default=600, ge=1, description="Trivy SBOM scan timeout (seconds)"
    )

    # --- Docker ---------------------------------------------------------------
    docker_network_none: bool = Field(
        default=True,
        description="Run TruffleHog/Semgrep/Trivy with --network none",
    )
    docker_read_only: bool = Field(
        default=True,
        description="Run containers with --read-only",
    )
    docker_cap_drop_all: bool = Field(
        default=True,
        description="Run containers with --cap-drop ALL",
    )
    docker_no_new_privs: bool = Field(
        default=True,
        description="Run containers with --security-opt no-new-privileges",
    )
    docker_pids_limit: int = Field(
        default=50, ge=1, description="Container PID limit"
    )
    docker_memory_limit: Optional[str] = Field(
        default=None, description="Container memory limit (e.g. '512m')"
    )
    docker_cpu_limit: Optional[str] = Field(
        default=None, description="Container CPU limit (e.g. '1.5')"
    )

    # --- Semgrep --------------------------------------------------------------
    # Semgrep ruleset to use.  ``auto`` enables network access; a local path
    # runs offline.
    semgrep_config: str = Field(
        default="p/owasp-top-ten",
        description="Semgrep ruleset (e.g. 'auto', 'p/owasp-top-ten', or a path)",
    )

    # --- Trivy ----------------------------------------------------------------
    trivy_scanners: str = Field(
        default="vuln",
        description="Trivy scanner types (vuln,secret,config,misconfig)",
    )
    trivy_skip_db_update: bool = Field(
        default=True,
        description="Skip Trivy DB update (use cached DB)",
    )

    model_config = {
        "env_prefix": "APPSECFORGE_",
        "env_file": ".env",
        "env_file_encoding": "utf-8",
    }


@lru_cache()
def get_settings() -> Settings:
    """Return the cached :class:`Settings` instance.

    Use :func:`reset_settings` to clear the cache (e.g. in tests).
    """
    return Settings()


def reset_settings() -> None:
    """Clear the settings cache (primarily for testing)."""
    get_settings.cache_clear()


def reset_settings_for_test(
    *,
    authorized_roots: Optional[List[str]] = None,
    data_dir: Optional[Path] = None,
    **kwargs: Any,
) -> Settings:
    """Create a fresh :class:`Settings` for testing.

    Allows overriding any field; ``authorized_roots`` and ``data_dir`` default
    to ``tmp_path``-safe values.
    """
    get_settings.cache_clear()
    kwargs.setdefault("authorized_roots", authorized_roots or [str(Path.cwd().resolve())])
    kwargs.setdefault("data_dir", data_dir or Path.cwd() / ".appsecforge_test")
    return Settings(**kwargs)