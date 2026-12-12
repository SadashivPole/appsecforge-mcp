"""Phase 3 integration tests: dedup, SQLite history, all 5 report formats."""
import os
import tempfile

from app.db import history
from app.engine import correlator
from app.schemas import Finding
from app.reporters import (
    docx_reporter, excel_reporter, markdown_reporter, pdf_reporter, sarif_reporter,
)


def _finding(tool, sev, title, file_path, line, cwe=None, mitre=None):
    return Finding(
        id=f"{tool}:{title}",
        tool=tool,
        severity=sev,
        title=title,
        description="d",
        file_path=file_path,
        line=line,
        cwe=cwe,
        owasp_category=None,
        mitre_attack=mitre,
        remediation="fix it",
        raw_evidence={},
    )


def test_correlator_merges_duplicates_and_elevates():
    findings = [
        _finding("semgrep", "HIGH", "SQL injection", "a.py", 10, "CWE-89"),
        _finding("trufflehog", "MEDIUM", "SQL injection", "a.py", 10, "CWE-89"),
    ]
    merged = correlator.correlate(findings)
    assert len(merged) == 1
    assert merged[0].tool == "semgrep"  # primary tool, not joined
    assert "trufflehog" in merged[0].sources
    assert merged[0].severity == "HIGH"  # no auto-bump (default off)
    assert merged[0].confidence == "high"
    assert "deduplicated_from" in merged[0].raw_evidence

    # With bump_severity_on_multi_tool=True, severity elevates
    merged2 = correlator.correlate(findings, bump_severity_on_multi_tool=True)
    assert len(merged2) == 1
    assert merged2[0].severity == "CRITICAL"


def test_correlator_keeps_unique():
    findings = [_finding("semgrep", "HIGH", "X", "a.py", 1), _finding("trivy", "HIGH", "Y", "b.py", 2)]
    assert len(correlator.correlate(findings)) == 2


def test_correlator_same_cve_different_packages_stay_separate():
    """Same CVE, same file, different packages → two findings (F12)."""
    findings = [
        _finding("trivy", "HIGH", "CVE-2023-1234", "req.txt", 1, "CWE-1104"),
        _finding("trivy", "HIGH", "CVE-2023-1234", "req.txt", 1, "CWE-1104"),
    ]
    # Different packages means different fingerprints → stay separate
    findings[0].package = "django"
    findings[0].installed_version = "1.11.0"
    findings[0].fingerprint = "cve:django:1.11.0"
    findings[1].package = "flask"
    findings[1].installed_version = "2.0.0"
    findings[1].fingerprint = "cve:flask:2.0.0"
    merged = correlator.correlate(findings)
    assert len(merged) == 2


def test_correlator_same_line_different_cwe_stays_separate():
    """Same line, different CWE → remain separate (F12)."""
    findings = [
        _finding("semgrep", "HIGH", "SQLi", "a.py", 10, "CWE-89"),
        _finding("semgrep", "HIGH", "XSS", "a.py", 10, "CWE-79"),
    ]
    merged = correlator.correlate(findings)
    assert len(merged) == 2


def test_correlator_no_input_mutation():
    """Correlator must not mutate input findings (F12)."""
    findings = [
        _finding("semgrep", "HIGH", "SQL injection", "a.py", 10, "CWE-89"),
        _finding("trufflehog", "MEDIUM", "SQL injection", "a.py", 10, "CWE-89"),
    ]
    original_tool = findings[0].tool
    original_severity = findings[0].severity
    correlator.correlate(findings)
    assert findings[0].tool == original_tool
    assert findings[0].severity == original_severity


def test_correlator_cross_tool_overlap():
    """Cross-tool overlap detection for SAST+secrets on same line."""
    findings = [
        _finding("semgrep", "HIGH", "SQLi", "a.py", 10, "CWE-89"),
        _finding("trufflehog", "HIGH", "AWS key", "a.py", 10, "CWE-89"),
    ]
    overlaps = correlator.find_cross_tool_overlaps(findings)
    assert len(overlaps) == 1
    assert overlaps[0][0].tool != overlaps[0][1].tool


def test_history_record_and_compare(tmp_path):
    # use a temp db to avoid polluting the real one during tests
    history.DB_PATH = str(tmp_path / "test.db")
    history.init_db()
    sid = history.new_scan_id()
    findings = [_finding("trivy", "HIGH", "Django old", "req.txt", 1)]
    history.record_scan(sid, "tests/dummy_vuln_app", findings)
    assert len(history.get_scan(sid)) == 1
    assert len(history.list_scans()) == 1
    sid2 = history.new_scan_id()
    history.record_scan(sid2, "tests/dummy_vuln_app", [])
    comp = history.compare_scans(sid, sid2)
    assert len(comp["fixed"]) == 1
    assert comp["new"] == []


def _write_all(findings, tmp_path):
    paths = {}
    for name, mod in [
        ("md", markdown_reporter),
        ("sarif", sarif_reporter),
        ("pdf", pdf_reporter),
        ("docx", docx_reporter),
        ("xlsx", excel_reporter),
    ]:
        p = os.path.join(tmp_path, f"report.{name}")
        mod.generate(findings, p)
        paths[name] = p
    return paths


def test_all_report_formats_generated(tmp_path):
    findings = [
        _finding("trufflehog", "CRITICAL", "AWS key", "vulnerable.py", 10, mitre="T1552"),
        _finding("semgrep", "HIGH", "SQL injection", "vulnerable.py", 18, cwe="CWE-89"),
        _finding("trivy", "HIGH", "Django old", "req.txt", 1, mitre="T1195"),
    ]
    paths = _write_all(findings, tmp_path)
    for name, p in paths.items():
        assert os.path.isfile(p), f"{name} report missing"
        assert os.path.getsize(p) > 0, f"{name} report empty"
    # sarif is valid json
    import json
    with open(paths["sarif"], encoding="utf-8") as fh:
        sarif = json.load(fh)
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) == 3


# --- Finding lifecycle tests ---

def test_finding_lifecycle_status_update(tmp_path):
    history.DB_PATH = str(tmp_path / "lifecycle.db")
    history.init_db()
    sid = history.new_scan_id()
    findings = [
        _finding("trivy", "HIGH", "Django old", "req.txt", 1, mitre="T1195"),
    ]
    history.record_scan(sid, "tests/dummy_vuln_app", findings)

    # The finding was inserted; find its SQLite row id
    scan_findings = history.get_scan(sid)
    assert len(scan_findings) == 1
    # Getting the row id requires querying the DB directly
    import sqlite3
    c = sqlite3.connect(history.DB_PATH)
    cur = c.execute("SELECT id FROM findings WHERE scan_id=?", (sid,))
    row = cur.fetchone()
    c.close()
    assert row is not None
    finding_row_id = row[0]

    # Default status is 'open'
    assert history.get_finding_status(finding_row_id) == "open"

    # Update to 'confirmed'
    assert history.update_finding_status(finding_row_id, "confirmed") is True
    assert history.get_finding_status(finding_row_id) == "confirmed"

    # Update to 'false_positive'
    assert history.update_finding_status(finding_row_id, "false_positive") is True
    assert history.get_finding_status(finding_row_id) == "false_positive"

    # Update to 'fixed'
    assert history.update_finding_status(finding_row_id, "fixed") is True
    assert history.get_finding_status(finding_row_id) == "fixed"

    # Invalid status raises ValueError
    try:
        history.update_finding_status(finding_row_id, "bogus")
        assert False, "Should have raised ValueError"
    except ValueError:
        pass

    # Non-existent finding id returns False
    assert history.update_finding_status(999999, "open") is False
    assert history.get_finding_status(999999) is None


# --- SARIF validation tests (F13) ---

def test_sarif_report_validates_against_schema(tmp_path):
    """SARIF output validates against the official 2.1.0 schema (F13)."""
    from app.reporters.sarif_reporter import generate, validate_sarif
    from app.schemas import Finding

    findings = [
        Finding(
            id="semgrep:SECURITY:1:a.py:10",
            tool="semgrep",
            severity="HIGH",
            title="SQL Injection",
            description="Unsanitized input in SQL query",
            file_path="a.py",
            line=10,
            cwe="CWE-89",
            owasp_category="A03:2021",
            mitre_attack="T1190",
            remediation="Use parameterized queries",
            raw_evidence={},
            rule_id="security.sqli",
            fingerprint="fp-sqli-001",
        ),
        Finding(
            id="trufflehog:2:b.py:5",
            tool="trufflehog",
            severity="CRITICAL",
            title="AWS Access Key",
            description="Hardcoded AWS credential",
            file_path="b.py",
            line=5,
            cwe=None,
            mitre_attack="T1552",
            remediation="Rotate the credential",
            raw_evidence={},
            rule_id="detector.aws",
            fingerprint="fp-aws-002",
        ),
    ]
    out = tmp_path / "test.sarif"
    generate(findings, str(out))

    # Validate with basic checker (jsonschema may not be installed)
    assert validate_sarif(str(out)) is True

    # Validate structure manually
    import json
    with open(out, encoding="utf-8") as fh:
        sarif = json.load(fh)
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"]) == 1
    run = sarif["runs"][0]
    assert "tool" in run
    assert "driver" in run["tool"]
    assert run["tool"]["driver"]["name"] == "AppSecForge-MCP"
    assert "rules" in run["tool"]["driver"]
    assert len(run["tool"]["driver"]["rules"]) == 2
    assert len(run["results"]) == 2
    assert run["results"][0]["ruleId"] == "security.sqli"
    assert run["results"][1]["ruleId"] == "detector.aws"
    assert "partialFingerprints" in run["results"][0]
    assert "primary" in run["results"][0]["partialFingerprints"]
    assert "invocations" in run
    assert run["invocations"][0]["executionSuccessful"] is True


def test_sarif_invalid_rejected(tmp_path):
    """Invalid SARIF is rejected by validator (F13)."""
    from app.reporters.sarif_reporter import validate_sarif

    out = tmp_path / "invalid.sarif"
    out.write_text('{"version": "2.0.0", "runs": []}', encoding="utf-8")
    assert validate_sarif(str(out)) is False

