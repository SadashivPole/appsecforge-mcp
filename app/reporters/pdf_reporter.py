"""PDF reporter via ReportLab (Phase 3)."""
from __future__ import annotations

from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
from reportlab.lib import colors

from app.schemas import Finding

_SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]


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
                f"<b>{f.title}</b> ({f.severity}) — {f.file_path}:{f.line} [{f.tool}]<br/>"
                f"CWE {f.cwe or '-'} | MITRE {f.mitre_attack or '-'}<br/>"
                f"{f.description}<br/>Remediation: {f.remediation}",
                styles["Normal"],
            )
        )
        flow.append(Spacer(1, 6))
    doc.build(flow)
    return output_path
