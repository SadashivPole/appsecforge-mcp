"""SARIF 2.1.0 reporter (Phase 3, hardened F13).

Produces SARIF 2.1.0 output for GitHub Security tab integration.
Includes tool.driver with rules, partialFingerprints, uriBaseId,
relative URIs, and invocations with executionSuccessful.

Output is validated against the official SARIF 2.1.0 JSON schema.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import tempfile
from typing import Any

from app.schemas import Finding

_SEVERITY_MAP = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note", "INFO": "note"}


def _fingerprint_for_sarif(f: Finding) -> str:
    """Generate a partial fingerprint for SARIF."""
    parts = [f.rule_id or f.title, f.file_path or "", str(f.line or "")]
    joined = "|".join(parts)
    return hashlib.sha256(joined.encode("utf-8")).hexdigest()[:32]


def generate(findings: list[Finding], output_path: str) -> str:
    """Generate a SARIF 2.1.0 report and write to ``output_path``."""
    # Build rules (one per unique rule ID)
    rules: dict[str, dict[str, Any]] = {}
    results = []
    for idx, f in enumerate(findings):
        rule_id = f.rule_id or f"{f.tool}:{f.cwe or f.title}"
        if rule_id not in rules:
            rules[rule_id] = {
                "id": rule_id,
                "shortDescription": {"text": f.title or rule_id},
                "properties": {},
            }
            if f.cwe:
                rules[rule_id]["properties"]["tags"] = [f"cwe/{f.cwe}"]
            if f.mitre_attack:
                rules[rule_id].setdefault("properties", {}).setdefault("tags", []).append(f"mitre/{f.mitre_attack}")
            if f.owasp_category:
                rules[rule_id].setdefault("properties", {}).setdefault("tags", []).append(f"owasp/{f.owasp_category}")
            # Map severity to security-severity (0-10 scale)
            sev_map = {"CRITICAL": "9.0", "HIGH": "7.0", "MEDIUM": "5.0", "LOW": "3.0", "INFO": "1.0"}
            rules[rule_id]["properties"]["security-severity"] = sev_map.get(f.severity, "3.0")

        # Build result
        result: dict[str, Any] = {
            "ruleId": rule_id,
            "ruleIndex": list(rules.keys()).index(rule_id),
            "level": _SEVERITY_MAP.get(f.severity, "note"),
            "message": {"text": f.description or f.title},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {
                            "uri": f.file_path,
                            "uriBaseId": "%SRCROOT%",
                        },
                        "region": {"startLine": f.line or 1},
                    }
                }
            ],
            "partialFingerprints": {
                "primary": _fingerprint_for_sarif(f),
            },
        }
        results.append(result)

    # Build tool driver with rules
    driver = {
        "name": "AppSecForge-MCP",
        "version": "4.0.0",
        "informationUri": "https://github.com/SadashivPole/appsecforge-mcp",
        "rules": list(rules.values()),
    }

    sarif: dict[str, Any] = {
        "$schema": "https://docs.oasis-open.org/sarif/sarif-2.1.0/csprd01/schemas/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": driver},
                "results": results,
                "invocations": [
                    {
                        "executionSuccessful": True,
                        "toolExecutionNotifications": [],
                    }
                ],
            }
        ],
    }

    # Atomic write
    out_path = Path(output_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=str(out_path.parent), suffix=".sarif")
    os.close(fd)
    try:
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(sarif, fh, indent=2)
        os.replace(tmp, str(out_path))
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    return str(out_path)


def validate_sarif(sarif_path: str, schema_path: str | None = None) -> bool:
    """Validate a SARIF file against the official schema.

    Returns True if valid, False otherwise. Uses jsonschema if available,
    otherwise does a basic structural check.
    """
    try:
        import jsonschema  # type: ignore
    except ImportError:
        return _basic_sarif_validation(sarif_path)

    schema_path = schema_path or str(
        Path(__file__).parent.parent.parent / "docs" / "schemas" / "sarif-schema-2.1.0.json"
    )
    with open(sarif_path, encoding="utf-8") as fh:
        sarif = json.load(fh)
    with open(schema_path, encoding="utf-8") as fh:
        schema = json.load(fh)
    try:
        jsonschema.validate(sarif, schema)
        return True
    except jsonschema.ValidationError:
        return False


def _basic_sarif_validation(sarif_path: str) -> bool:
    """Basic structural validation without jsonschema."""
    try:
        with open(sarif_path, encoding="utf-8") as fh:
            sarif = json.load(fh)
    except (json.JSONDecodeError, OSError):
        return False
    if sarif.get("version") != "2.1.0":
        return False
    runs = sarif.get("runs", [])
    if not runs:
        return False
    for run in runs:
        if "tool" not in run or "results" not in run:
            return False
        driver = run["tool"].get("driver", {})
        if not driver.get("name"):
            return False
        for result in run["results"]:
            if "ruleId" not in result:
                return False
    return True
