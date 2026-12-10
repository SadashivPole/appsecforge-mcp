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
        _finding("trufflehog", "MEDIUM", "SQL injection", "a.py", 10),
    ]
    merged = correlator.correlate(findings)
    assert len(merged) == 1
    assert merged[0].tool == "semgrep+trufflehog"
    assert merged[0].severity == "CRITICAL"
    assert merged[0].raw_evidence.get("confidence") == "high"


def test_correlator_keeps_unique():
    findings = [_finding("semgrep", "HIGH", "X", "a.py", 1), _finding("trivy", "HIGH", "Y", "b.py", 2)]
    assert len(correlator.correlate(findings)) == 2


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
