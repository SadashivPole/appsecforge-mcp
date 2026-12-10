"""DOCX reporter via python-docx (Phase 3)."""
from __future__ import annotations

from docx import Document

from app.schemas import Finding

_SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]


def generate(findings: list[Finding], output_path: str) -> str:
    doc = Document()
    doc.add_heading("AppSecForge-MCP Scan Report", 0)
    doc.add_paragraph(f"Total findings: {len(findings)}")
    for sev in _SEVERITY_ORDER:
        items = [f for f in findings if f.severity == sev]
        doc.add_heading(f"{sev} ({len(items)})", level=1)
        for f in items:
            p = doc.add_paragraph()
            p.add_run(f"{f.title} ").bold = True
            p.add_run(f"({f.severity}) — {f.file_path}:{f.line} [{f.tool}]\n")
            p.add_run(f"CWE {f.cwe or '-'} | MITRE {f.mitre_attack or '-'}\n")
            p.add_run(f"{f.description}\n")
            p.add_run(f"Remediation: {f.remediation}")
    doc.save(output_path)
    return output_path
