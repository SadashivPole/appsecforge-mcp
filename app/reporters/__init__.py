"""AppSecForge-MCP reporters package."""
from app.reporters import (
    docx_reporter,
    excel_reporter,
    markdown_reporter,
    pdf_reporter,
    sarif_reporter,
)

REPORTERS = {
    "md": markdown_reporter.generate,
    "sarif": sarif_reporter.generate,
    "pdf": pdf_reporter.generate,
    "docx": docx_reporter.generate,
    "xlsx": excel_reporter.generate,
}

__all__ = ["REPORTERS", "markdown_reporter", "sarif_reporter", "pdf_reporter", "docx_reporter", "excel_reporter"]
