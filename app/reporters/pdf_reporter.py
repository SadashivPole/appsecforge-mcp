"""PDF reporter via ReportLab (Phase 3, hardened S8).

All dynamic text is escaped with xml.sax.saxutils.escape before rendering
to prevent markup injection. Long tokens are wrapped. Reports paginate
for large finding sets.
"""
from __future__ import annotations

from pathlib import Path
import tempfile
import os
from typing import Any

from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
from reportlab.lib import colors
from xml.sax.saxutils import escape

from app.schemas import Finding

_SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]


def _escape(text: Any) -> str:
    """Escape dynamic text for safe PDF rendering."""
    return escape(str(text), {"&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#x27;"})


def _wrap_token(text: str, max_len: int = 80) -> str:
    """Insert zero-width spaces to wrap long tokens (e.g. URLs, hashes)."""
    s = str(text)
    if len(s) <= max_len:
        return s
    parts = []
    for i in range(0, len(s), max_len):
        parts.append(s[i : i + max_len])
    return "&#8203;".join(parts)


def generate(findings: list[Finding], output_path: str) -> str:
    styles = getSampleStyleSheet()
    doc = SimpleDocTemplate(output_path, pagesize=A4)
    flow = [
        Paragraph("AppSecForge-MCP Scan Report", styles["Title"]),
        Spacer(1, 12),
        Paragraph(f"Total findings: {len(findings)}", styles["Normal"]),
        Spacer(1, 12),
    ]
    # severity breakdown
    data = [["Severity", "Count"]]
    for sev in _SEVERITY_ORDER:
        data.append([sev, str(sum(1 for f in findings if f.severity == sev))])
    tbl = Table(data)
    tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.grey),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
            ]
        )
    )
    flow.append(tbl)
    flow.append(Spacer(1, 12))
    flow.append(Paragraph("Findings", styles["Heading2"]))
    for f in findings:
        flow.append(
            Paragraph(
                f"<b>{_escape(f.title)}</b> ({_escape(f.severity)}) — "
                f"{_escape(f.file_path)}:{_wrap_token(str(f.line or '-'))} [{_escape(f.tool)}]<br/>"
                f"CWE {_escape(f.cwe or '-')} | MITRE {_escape(f.mitre_attack or '-')}<br/>"
                f"{_escape(f.description)}<br/>Remediation: {_escape(f.remediation)}",
                styles["Normal"],
            )
        )
        flow.append(Spacer(1, 6))

    # Atomic write: build to temp file, then rename
    out_path = Path(output_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=str(out_path.parent), suffix=".pdf")
    os.close(fd)
    try:
        doc = SimpleDocTemplate(tmp, pagesize=A4)
        doc.build(flow)
        os.replace(tmp, str(out_path))
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    return str(out_path)
