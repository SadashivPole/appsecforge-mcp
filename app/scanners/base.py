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
import subprocess
from typing import Any


class ScannerError(Exception):
    """Raised when a scanner container or parse operation fails.

    Unlike the previous silent-return-empty behavior, this ensures that
    infrastructure failures (Docker down, image missing, scanner crash,
    timeout) are visible in logs, audit trails, and CLI exit codes.
    """


def _run_docker(cmd: list[str], timeout: int = 300, ok_exit_codes: tuple[int, ...] = (0,)) -> str:
    """Run a Docker container and return its stdout.

    Args:
        cmd: Full docker run command as a list of strings.
        timeout: Maximum seconds to wait for the container.
        ok_exit_codes: Exit codes considered successful (default: only 0).
            ZAP baseline uses exit code 1 (FAIL rules) and 2 (WARN only),
            so callers pass ``ok_exit_codes=(0, 1, 2)`` for ZAP.

    Returns:
        Decoded stdout text from the container.

    Raises:
        ScannerError: On non-zero exit (not in ok_exit_codes), timeout,
            missing docker binary, or any other invocation failure.
    """
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired as exc:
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
