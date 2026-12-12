"""Base scanner infrastructure for AppSecForge-MCP.

Provides shared primitives for all Docker-backed scanner wrappers:
  * ScannerError - raised when a scanner infrastructure failure occurs.
    Never silently swallowed: forces callers to confront broken scanners
    instead of reporting a false "clean" scan.
  * _run_docker() - executes a Docker container with timeout and error
    propagation. Raises ScannerError on non-zero exit, timeout, or when
    the Docker daemon is unreachable.
  * _parse_json_output() - robust JSON / NDJSON parsing for scanner stdout.
    Handles both single JSON objects and one-JSON-per-line streams.
"""
from __future__ import annotations

import json
import os
import signal
import subprocess
import uuid
from typing import Any

from app.config import get_settings

settings = get_settings()


class ScannerError(Exception):
    """Raised when a scanner container or parse operation fails.

    Unlike the previous silent-return-empty behavior, this ensures that
    infrastructure failures (Docker down, image missing, scanner crash,
    timeout) are visible in logs, audit trails, and CLI exit codes.
    """


def build_docker_cmd(
    image: str,
    args: list[str],
    mounts: list[tuple[str, str, bool]] | None = None,
    network: str | None = "none",
    read_only: bool = True,
    cap_drop_all: bool = True,
    no_new_privs: bool = True,
    pids_limit: int = 50,
    memory_limit: str | None = None,
    cpu_limit: str | None = None,
    user: str | None = None,
    container_name: str | None = None,
    add_host: str | None = None,
    env: dict[str, str] | None = None,
    tmpfs: list[str] | None = None,
) -> list[str]:
    """Build a hardened ``docker run`` command.

    Args:
        image: Container image reference (pinned digest preferred).
        args: Arguments to pass to the container entrypoint.
        mounts: List of (src, dst, readonly) tuples for bind mounts.
        network: Docker network mode. ``"none"`` isolates the container;
            ``None`` uses default networking (needed for ZAP).
        read_only: Run with --read-only filesystem.
        cap_drop_all: Drop all Linux capabilities.
        no_new_privs: Set --security-opt no-new-privileges.
        pids_limit: Maximum PID count inside the container.
        memory_limit: Memory limit (e.g. "512m").
        cpu_limit: CPU limit (e.g. "1.5").
        user: UID:GID to run as (non-root preferred).
        container_name: Unique container name for cleanup on timeout.
        add_host: Extra --add-host entry (e.g. "host.docker.internal:host-gateway").
        env: Environment variables to pass.
        tmpfs: tmpfs mounts (e.g. ["/tmp"] for --read-only containers).

    Returns:
        A list of strings suitable for subprocess.run().
    """
    cmd: list[str] = ["docker", "run", "--rm"]

    # Container name for cleanup on timeout
    if container_name:
        cmd.extend(["--name", container_name])

    # Network isolation
    if network is not None:
        cmd.extend(["--network", network])

    # Read-only rootfs
    if read_only:
        cmd.append("--read-only")

    # Capability dropping
    if cap_drop_all:
        cmd.extend(["--cap-drop", "ALL"])

    # No new privileges
    if no_new_privs:
        cmd.extend(["--security-opt", "no-new-privileges"])

    # PID limit
    cmd.extend(["--pids-limit", str(pids_limit)])

    # Memory limit
    if memory_limit:
        cmd.extend(["--memory", memory_limit])

    # CPU limit
    if cpu_limit:
        cmd.extend(["--cpus", cpu_limit])

    # User (non-root)
    if user:
        cmd.extend(["--user", user])

    # Extra host mapping (e.g. ZAP reaching host via host-gateway)
    if add_host:
        cmd.extend(["--add-host", add_host])

    # Environment variables
    if env:
        for k, v in env.items():
            cmd.extend(["-e", f"{k}={v}"])

    # tmpfs mounts (needed for --read-only containers that write to /tmp)
    if tmpfs:
        for t in tmpfs:
            cmd.extend(["--tmpfs", t])

    # Bind mounts
    if mounts:
        for src, dst, readonly in mounts:
            ro = ",ro" if readonly else ""
            cmd.extend(["--mount", f"type=bind,src={src},dst={dst}{ro}"])

    # Image and args
    cmd.append(image)
    cmd.extend(args)

    return cmd


def _run_docker_container(
    cmd: list[str],
    timeout: int = 300,
    ok_exit_codes: tuple[int, ...] = (0,),
    container_name: str | None = None,
) -> str:
    """Run a Docker container with timeout and container cleanup.

    On timeout, kills the container by name (not just the client process)
    to avoid orphaned containers.

    Args:
        cmd: Full docker run command as a list of strings.
        timeout: Maximum seconds to wait for the container.
        ok_exit_codes: Exit codes considered successful.
        container_name: Container name to kill on timeout.

    Returns:
        Decoded stdout text from the container.

    Raises:
        ScannerError: On non-zero exit, timeout, missing docker binary,
            or any other invocation failure.
    """
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired as exc:
        # Kill the container by name on timeout to avoid orphans
        if container_name:
            subprocess.run(
                ["docker", "kill", container_name],
                capture_output=True,
                timeout=10,
            )
        raise ScannerError(f"Scanner timed out after {timeout}s") from exc
    except FileNotFoundError as exc:
        raise ScannerError(
            "Docker daemon not reachable or `docker` not on PATH"
        ) from exc
    except Exception as exc:  # pragma: no cover - defensive catch-all
        raise ScannerError(f"Docker invocation failed: {exc}") from exc

    if proc.returncode not in ok_exit_codes:
        stderr_tail = proc.stderr.strip()[-500:] if proc.stderr else ""
        raise ScannerError(
            f"Scanner exited {proc.returncode}: {stderr_tail}"
        )
    return proc.stdout


def _run_docker(
    cmd: list[str],
    timeout: int = 300,
    ok_exit_codes: tuple[int, ...] = (0,),
) -> str:
    """Run a Docker container and return its stdout.

    Backward-compatible wrapper around _run_docker_container.

    Args:
        cmd: Full docker run command as a list of strings.
        timeout: Maximum seconds to wait for the container.
        ok_exit_codes: Exit codes considered successful.

    Returns:
        Decoded stdout text from the container.

    Raises:
        ScannerError: On non-zero exit, timeout, missing docker binary,
            or any other invocation failure.
    """
    # Extract container name from cmd if present for cleanup
    container_name = None
    if "--name" in cmd:
        idx = cmd.index("--name")
        if idx + 1 < len(cmd):
            container_name = cmd[idx + 1]

    return _run_docker_container(
        cmd, timeout=timeout, ok_exit_codes=ok_exit_codes,
        container_name=container_name,
    )


def _parse_json_output(raw: str) -> list[dict[str, Any]]:
    """Parse scanner JSON output that may be a single object or NDJSON.

    Returns a list of parsed JSON objects. Malformed lines are skipped.
    A completely unparseable stream returns an empty list.
    """
    records: list[dict[str, Any]] = []

    # Try single JSON object first
    try:
        data = json.loads(raw)
        if isinstance(data, dict):
            return [data]
        if isinstance(data, list):
            return [item for item in data if isinstance(item, dict)]
    except json.JSONDecodeError:
        pass

    # Fall back to NDJSON (one JSON object per line)
    for line in raw.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            records.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return records
