"""Excel reporter via openpyxl (Phase 3, hardened S8).

Neutralizes formula injection, strips illegal XML characters, caps cell
length at 32,767. All dynamic cell values are treated as untrusted data.
"""
from __future__ import annotations

import re
from typing import Any

from openpyxl import Workbook
from openpyxl.cell.cell import ILLEGAL_CHARACTERS_RE

from app.schemas import Finding

_SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]

# Characters that start a formula in Excel
_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def _safe_cell(value: Any) -> Any:
    """Return a cell-safe value: neutralize formula injection, strip
    illegal XML chars, cap length at 32,767."""
    if value is None:
        return ""
    s = str(value)
    # Neutralize formula injection
    if s and s[0] in _FORMULA_PREFIXES:
        s = "'" + s
    # Strip illegal XML 1.0 characters
    s = ILLEGAL_CHARACTERS_RE.sub("", s)
    # Cap cell length (Excel limit is 32,767)
    if len(s) > 32767:
        s = s[:32767]
    return s


def generate(findings: list[Finding], output_path: str) -> str:
    from pathlib import Path
    import tempfile
    import os

    wb = Workbook()
    ws = wb.active
    ws.title = "Findings"
    headers = [
        "ID", "Tool", "Severity", "Title", "File", "Line",
        "CWE", "OWASP", "MITRE", "Remediation", "Description",
    ]
    ws.append(headers)
    for f in findings:
        ws.append(
            [
                _safe_cell(f.id),
                _safe_cell(f.tool),
                _safe_cell(f.severity),
                _safe_cell(f.title),
                _safe_cell(f.file_path),
                _safe_cell(f.line or ""),
                _safe_cell(f.cwe or ""),
                _safe_cell(f.owasp_category or ""),
                _safe_cell(f.mitre_attack or ""),
                _safe_cell(f.remediation),
                _safe_cell(f.description),
            ]
        )
    ws2 = wb.create_sheet("Summary")
    ws2.append(["Severity", "Count"])
    for sev in _SEVERITY_ORDER:
        ws2.append([sev, sum(1 for f in findings if f.severity == sev)])

    # Atomic write: temp file + rename
    out_path = Path(output_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=str(out_path.parent), suffix=".xlsx")
    try:
        os.close(fd)
        wb.save(tmp)
        os.replace(tmp, str(out_path))
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    return str(out_path)
