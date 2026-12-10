"""Deterministic cross-scanner deduplication (Phase 3)."""
from __future__ import annotations

from app.schemas import Finding, Severity

_SEVERITY_ORDER = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
_SEVERITY_LEVELS = list(_SEVERITY_ORDER)


def _key(f: Finding):
    return (f.file_path or "", f.line or 0, (f.title or "").strip().lower())


def correlate(findings: list[Finding]) -> list[Finding]:
    """Merge duplicates (same file/line/issue) into one finding with elevated confidence."""
    groups: dict[tuple, list[Finding]] = {}
    order: list[tuple] = []
    for f in findings:
        k = _key(f)
        if k not in groups:
            groups[k] = []
            order.append(k)
        groups[k].append(f)

    merged: list[Finding] = []
    for k in order:
        fs = groups[k]
        if len(fs) == 1:
            merged.append(fs[0])
            continue
        best = max(fs, key=lambda f: _SEVERITY_ORDER.get(f.severity, 0))
        tools = sorted({f.tool for f in fs})
        sev = best.severity
        if len(tools) > 1 and sev != "CRITICAL":
            idx = _SEVERITY_LEVELS.index(sev)
            sev = _SEVERITY_LEVELS[min(idx + 1, 4)]
        best.tool = "+".join(tools)
        best.severity = sev  # type: ignore[assignment]
        best.raw_evidence["deduplicated_from"] = [
            {x.tool: x.title} for x in fs
        ]
        best.raw_evidence["confidence"] = "high"
        merged.append(best)
    return merged
