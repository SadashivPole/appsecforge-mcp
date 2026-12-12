"""Phase 4 tests: MCP tool guardrails + report generation."""
import os

from app.db import history
from app.guardrails.scope_policy import PolicyViolationError
from app.mcp_server import REPORTERS, generate_report, scan_code, scan_secrets, scan_web_local
from app.schemas import Finding


def test_mcp_external_url_blocked():
    try:
        scan_web_local("https://google.com")
    except PolicyViolationError as exc:
        assert "External" in str(exc) or "blocked" in str(exc).lower()
        return
    except Exception as exc:
        assert "blocked" in str(exc).lower() or "External" in str(exc)
        return
    raise AssertionError("external URL was not blocked")


def test_mcp_localhost_allowed_but_no_docker(monkeypatch):
    # ZAP needs Docker; mock the scanner to avoid hanging without Docker daemon.
    import app.scanners.dast_scanner as ds
    monkeypatch.setattr(ds, "scan", lambda url: [])
    res = scan_web_local("http://127.0.0.1:8080/")
    assert isinstance(res, dict)
    assert "scan_id" in res
    assert "findings" in res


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


# --- CLI --fail-on gate tests ---

def test_cli_fail_on_none_always_exits_0(monkeypatch):
    from click.testing import CliRunner
    from app.cli import cli
    from app.schemas import Finding

    # Monkey-patch scanners to return no findings (no Docker needed)
    import app.cli as cli_module
    orig = {
        "secrets": cli_module.secrets_scanner.scan,
        "sast": cli_module.sast_scanner.scan,
        "deps": cli_module.deps_scanner.scan,
    }
    cli_module.secrets_scanner.scan = lambda t: []
    cli_module.sast_scanner.scan = lambda t: []
    cli_module.deps_scanner.scan = lambda t: []
    try:
        runner = CliRunner()
        result = runner.invoke(cli, ["scan", "tests/dummy_vuln_app", "--fail-on", "NONE"])
        assert result.exit_code == 0
    finally:
        cli_module.secrets_scanner.scan = orig["secrets"]
        cli_module.sast_scanner.scan = orig["sast"]
        cli_module.deps_scanner.scan = orig["deps"]


def test_cli_fail_on_high_blocks(monkeypatch):
    from click.testing import CliRunner
    from app.cli import cli
    from app.schemas import Finding

    high_finding = Finding(
        id="t:1", tool="semgrep", severity="HIGH", title="SQL injection",
        description="d", file_path="vulnerable.py", line=19,
        cwe="CWE-89", owasp_category=None, mitre_attack=None,
        remediation="fix", raw_evidence={},
    )

    import app.cli as cli_module
    orig = {
        "secrets": cli_module.secrets_scanner.scan,
        "sast": cli_module.sast_scanner.scan,
        "deps": cli_module.deps_scanner.scan,
    }
    cli_module.secrets_scanner.scan = lambda t: []
    cli_module.sast_scanner.scan = lambda t: [high_finding]
    cli_module.deps_scanner.scan = lambda t: []
    try:
        runner = CliRunner()
        result = runner.invoke(cli, ["scan", "tests/dummy_vuln_app", "--fail-on", "HIGH"])
        assert result.exit_code == 1
        assert "CI gate" in result.output

        # Same findings but higher threshold -> exit 0
        result2 = runner.invoke(cli, ["scan", "tests/dummy_vuln_app", "--fail-on", "CRITICAL"])
        assert result2.exit_code == 0
    finally:
        cli_module.secrets_scanner.scan = orig["secrets"]
        cli_module.sast_scanner.scan = orig["sast"]
        cli_module.deps_scanner.scan = orig["deps"]
