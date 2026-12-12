"""DOCX reporter via python-docx (Phase 3, hardened S8).

Strips characters illegal in XML 1.0 before adding runs. All dynamic
text is treated as untrusted data.
"""
from __future__ import annotations

from pathlib import Path
import tempfile
import os
import re
from typing import Any

from docx import Document

from app.schemas import Finding

_SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]

# XML 1.0 illegal characters regex
_ILLEGAL_XML_RE = re.compile(
    r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x84\x86-\x9f\ud800-\udfff\ufdd0-\ufddf\ufefe-\uffff]"
)


def _safe_text(text: Any) -> str:
    """Strip characters illegal in XML 1.0."""
    s = str(text)
    s = _ILLEGAL_XML_RE.sub("", s)
    return s


def generate(findings: list[Finding], output_path: str) -> str:
    doc = Document()
    doc.add_heading("AppSecForge-MCP Scan Report", 0)
    doc.add_paragraph(f"Total findings: {len(findings)}")
    for sev in _SEVERITY_ORDER:
        items = [f for f in findings if f.severity == sev]
        doc.add_heading(f"{sev} ({len(items)})", level=1)
        for f in items:
            p = doc.add_paragraph()
            p.add_run(_safe_text(f.title) + " ").bold = True
            p.add_run(
                f"({_safe_text(f.severity)}) — {_safe_text(f.file_path)}:{_safe_text(f.line or '-')} [{_safe_text(f.tool)}]\n"
            )
            p.add_run(f"CWE {_safe_text(f.cwe or '-')} | MITRE {_safe_text(f.mitre_attack or '-')}\n")
            p.add_run(f"{_safe_text(f.description)}\n")
            p.add_run(f"Remediation: {_safe_text(f.remediation)}")

    # Atomic write
    out_path = Path(output_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=str(out_path.parent), suffix=".docx")
    os.close(fd)
    try:
        doc.save(tmp)
        os.replace(tmp, str(out_path))
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    return str(out_path)
