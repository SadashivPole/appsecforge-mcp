"""Markdown reporter (Phase 3, hardened S8).

Escapes Markdown/HTML in dynamic fields to prevent markup injection.
No raw HTML is emitted.
"""
from __future__ import annotations

from pathlib import Path
import tempfile
import os
from typing import Any

from app.schemas import Finding
from xml.sax.saxutils import escape

_SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]


def _escape_md(text: Any) -> str:
    """Escape dynamic text for safe Markdown rendering."""
    return escape(str(text), {"&": "&amp;", "<": "&lt;", ">": "&gt;"}).replace(
        "`", "&#96;"
    ).replace("|", "&#124;")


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
            lines.append(
                f"- **{_escape_md(f.title)}** — `{_escape_md(f.file_path)}:{_escape_md(str(f.line or '-'))}` [{_escape_md(f.tool)}]"
            )
            lines.append(
                f"  - CWE: {_escape_md(f.cwe or '-')} | MITRE: {_escape_md(f.mitre_attack or '-')}"
            )
            lines.append(f"  - {_escape_md(f.description)}")
            lines.append(f"  - Remediation: {_escape_md(f.remediation)}")
        lines.append("")
    content = "\n".join(lines)

    # Atomic write
    out_path = Path(output_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=str(out_path.parent), suffix=".md")
    os.close(fd)
    try:
        with open(tmp, "w", encoding="utf-8") as fh:
            fh.write(content)
        os.replace(tmp, str(out_path))
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    return str(out_path)
