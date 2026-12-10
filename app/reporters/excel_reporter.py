"""Excel reporter via openpyxl (Phase 3)."""
from __future__ import annotations

from openpyxl import Workbook

from app.schemas import Finding


def generate(findings: list[Finding], output_path: str) -> str:
    wb = Workbook()
    ws = wb.active
    ws.title = "Findings"
    headers = ["ID", "Tool", "Severity", "Title", "File", "Line", "CWE", "OWASP", "MITRE", "Remediation", "Description"]
    ws.append(headers)
    for f in findings:
        ws.append(
            [
                f.id, f.tool, f.severity, f.title, f.file_path, f.line or "",
                f.cwe or "", f.owasp_category or "", f.mitre_attack or "",
                f.remediation, f.description,
            ]
        )
    ws2 = wb.create_sheet("Summary")
    ws2.append(["Severity", "Count"])
    for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]:
        ws2.append([sev, sum(1 for f in findings if f.severity == sev)])
    wb.save(output_path)
    return output_path
