"""SARIF 2.1.0 reporter (Phase 3)."""
from __future__ import annotations

import json

from app.schemas import Finding

_LEVEL_MAP = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note", "INFO": "note"}


def generate(findings: list[Finding], output_path: str) -> str:
    results = []
    for idx, f in enumerate(findings):
        results.append(
            {
                "ruleId": f"{f.tool}:{f.cwe or f.title}",
                "ruleIndex": idx,
                "level": _LEVEL_MAP.get(f.severity, "note"),
                "message": {"text": f.description or f.title},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.file_path},
                            "region": {"startLine": f.line or 1},
                        }
                    }
                ],
            }
        )
    sarif = {
        "$schema": "https://docs.oasis-open.org/sarif/sarif-2.1.0/csprd01/schemas/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "AppSecForge-MCP"}}, "results": results}],
    }
    with open(output_path, "w", encoding="utf-8") as fh:
        json.dump(sarif, fh, indent=2)
    return output_path
