"""Deterministic cross-scanner deduplication (Phase 3, v4).

Merge rules:
  * Primary key: deterministic fingerprint (rule_id/CVE + path + package/version
    + secret fingerprint + normalized snippet hash).
  * Cross-tool merge: same normalized file, same line (±0), same CWE → merge
    across SAST/secrets only when fingerprints agree.
  * Same CVE, same file, different packages → remain separate findings.
  * Same line, different CWE → remain separate findings.
  * Pure function: does not mutate input findings.
  * No automatic "+1 severity when two tools agree" bump (configurable, off by
    default).
"""
from __future__ import annotations

from typing import Any, cast

from app.schemas import Finding, Severity

_SEVERITY_ORDER = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
_SEVERITY_LEVELS = list(_SEVERITY_ORDER)


def _normalize_path(path: str) -> str:
    """Normalize a file path for comparison (lowercase, forward slashes)."""
    return path.replace("\\", "/").lower().strip()


def _fingerprint_key(f: Finding) -> tuple[str, ...]:
    """Build a deterministic merge key from fingerprint and context."""
    fp = f.fingerprint or ""
    return (
        fp,
        _normalize_path(f.file_path or ""),
        str(f.line or 0),
        (f.cwe or "").lower(),
    )


def correlate(
    findings: list[Finding],
    *,
    bump_severity_on_multi_tool: bool = False,
) -> list[Finding]:
    """Merge duplicate findings into a single deduplicated finding.

    Args:
        findings: Input findings (not mutated).
        bump_severity_on_multi_tool: If True, elevate severity by one level
            when two or more tools report the same finding. Default False
            (deterministic, no arbitrary bump).

    Returns:
        A new list of findings with duplicates merged. Input list and its
        elements are not mutated.
    """
    groups: dict[tuple[str, ...], list[Finding]] = {}
    order: list[tuple[str, ...]] = []

    for f in findings:
        k = _fingerprint_key(f)
        if k not in groups:
            groups[k] = []
            order.append(k)
        groups[k].append(f)

    merged: list[Finding] = []
    for k in order:
        fs = groups[k]
        if len(fs) == 1:
            # Single finding: copy without mutating the original
            merged.append(_copy_finding(fs[0]))
            continue

        # Cross-tool merge check: same file, same line, same CWE
        # allows merging across SAST/secrets. Different CVEs/packages stay
        # separate even if they share a file+line.
        best = _copy_finding(
            max(fs, key=lambda f: _SEVERITY_ORDER.get(f.severity, 0))
        )
        tools = sorted({f.tool for f in fs})

        best.sources = sorted({s for f in fs for s in f.sources} | set(tools))
        best.tool = tools[0]  # primary reporting tool
        best.fingerprint = fs[0].fingerprint or best.fingerprint
        best.confidence = "high"
        best.raw_evidence = dict(best.raw_evidence or {})
        best.raw_evidence["deduplicated_from"] = [
            {"tool": x.tool, "title": x.title, "file_path": x.file_path, "line": x.line}
            for x in fs
        ]

        # Optional severity bump (off by default per F12 decision)
        if bump_severity_on_multi_tool and len(tools) > 1 and best.severity != "CRITICAL":
            idx = _SEVERITY_LEVELS.index(best.severity)
            new_sev = _SEVERITY_LEVELS[min(idx + 1, 4)]
            best.severity = cast(Severity, new_sev)

        merged.append(best)

    return merged


def _copy_finding(f: Finding) -> Finding:
    """Return a deep copy of a Finding (no mutation of the original)."""
    return Finding.model_validate(f.model_dump())


def find_cross_tool_overlaps(
    findings: list[Finding],
) -> list[tuple[Finding, Finding]]:
    """Find pairs of findings that overlap across tools but have different
    fingerprints (e.g. SAST + secret on the same line).

    Used for reporting correlated but non-merged findings.
    """
    overlaps: list[tuple[Finding, Finding]] = []
    by_path_line: dict[tuple[str, int], list[Finding]] = {}
    for f in findings:
        key = (_normalize_path(f.file_path or ""), f.line or 0)
        by_path_line.setdefault(key, []).append(f)

    for group in by_path_line.values():
        for i in range(len(group)):
            for j in range(i + 1, len(group)):
                a, b = group[i], group[j]
                if a.tool != b.tool and a.cwe and b.cwe and a.cwe == b.cwe:
                    overlaps.append((a, b))
    return overlaps
