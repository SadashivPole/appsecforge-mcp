"""Markdown reporter (Phase 3)."""
from __future__ import annotations

from app.schemas import Finding

_SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]


def generate(findings: list[Finding], output_path: str) -> str:
    by_sev = {s: [f for f in findings if f.severity == s] for s in _SEVERITY_ORDER}
    lines = [
        "# AppSecForge-MCP Scan Report",
        "",
        f"Total findings: {len(findings)}",
        "",
    ]
    for sev in _SEVERITY_ORDER:
        items = by_sev[sev]
        lines.append(f"## {sev} ({len(items)})")
        if not items:
            lines.append("")
            continue
        for f in items:
            lines.append(f"- **{f.title}** — `{f.file_path}:{f.line}` [{f.tool}]")
            lines.append(f"  - CWE: {f.cwe or '-'} | MITRE: {f.mitre_attack or '-'}")
            lines.append(f"  - {f.description}")
            lines.append(f"  - Remediation: {f.remediation}")
        lines.append("")
    content = "\n".join(lines)
    with open(output_path, "w", encoding="utf-8") as fh:
        fh.write(content)
    return output_path
