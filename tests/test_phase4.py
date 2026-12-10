"""Phase 4 tests: MCP tool guardrails + report generation."""
import os

from app.db import history
from app.mcp_server import REPORTERS, generate_report, scan_code, scan_secrets, scan_web_local
from app.schemas import Finding


def test_mcp_external_url_blocked():
    try:
        scan_web_local("https://google.com")
    except Exception as exc:
        assert "blocked" in str(exc).lower() or "External" in str(exc)
        return
    raise AssertionError("external URL was not blocked")


def test_mcp_localhost_allowed_but_no_docker():
    # ZAP needs Docker; expect graceful empty result, not a crash.
    res = scan_web_local("http://127.0.0.1:8080/")
    assert isinstance(res, list)


def test_generate_report_all_formats(tmp_path):
    history.DB_PATH = str(tmp_path / "hist.db")
    history.init_db()
    sid = history.new_scan_id()
    findings = [
        Finding(
            id="t:1", tool="trufflehog", severity="HIGH", title="AWS key",
            description="d", file_path="vulnerable.py", line=10,
            cwe=None, owasp_category=None, mitre_attack="T1552",
            remediation="rotate", raw_evidence={},
        )
    ]
    history.record_scan(sid, "tests/dummy_vuln_app", findings)
    for fmt, mod in REPORTERS.items():
        out = os.path.join(str(tmp_path), f"r.{fmt}")
        mod(findings, out)
        assert os.path.isfile(out) and os.path.getsize(out) > 0


def test_generate_report_tool(tmp_path):
    history.DB_PATH = str(tmp_path / "hist.db")
    history.init_db()
    sid = history.new_scan_id()
    history.record_scan(sid, "tests/dummy_vuln_app", [])
    out = generate_report(sid, "md")
    assert out.endswith(".md") and os.path.isfile(out)
