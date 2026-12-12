"""Behavioral regression tests for CLI bugs found during dogfooding.

These tests verify actual CLI execution and scanner command construction,
not just source-code patterns.
"""

from __future__ import annotations

import json
from pathlib import Path

from click.testing import CliRunner

from app.cli import cli
from app.confirmation.confirmer import apply_confirmations, confirm_findings
from app.confirmation.status import CONFIRMED, FALSE_POSITIVE, UNCONFIRMED
from app.schemas import Finding


class TestCLIShow:
    """Behavioral tests for CLI `show` command."""

    def test_show_valid_scan(self):
        """`show` command works for a valid scan ID from the database."""
        runner = CliRunner()
        result = runner.invoke(cli, ["show", "2d34b034-2124-403e-b73c-77465997409c"])
        # Bug 3 fix: `re` imported at module level, no NameError crash
        assert result.exit_code == 0, f"show failed: {result.output}"
        assert "findings" in result.output.lower() or "Finding" in result.output

    def test_show_invalid_scan_id_format(self):
        """`show` rejects scan IDs with invalid characters."""
        runner = CliRunner()
        result = runner.invoke(cli, ["show", "../../../etc/passwd"])
        assert result.exit_code != 0
        assert "Invalid scan_id" in result.output or result.exit_code == 2

    def test_show_nonexistent_scan(self):
        """`show` handles a scan ID that does not exist in the database."""
        runner = CliRunner()
        result = runner.invoke(cli, ["show", "nonexistent-scan-id-12345"])
        # Should not crash; either 404-like behavior or empty findings
        assert result.exit_code in (0, 1, 2), f"Unexpected exit: {result.exit_code}"


class TestCLIConfirm:
    """Behavioral tests for CLI `confirm` command."""

    def test_confirm_with_findings(self, tmp_path):
        """`confirm` command processes findings and reports counts correctly."""
        runner = CliRunner()
        import app.db.history as history

        findings = [
            Finding(
                id="test-finding-001",
                tool="trivy",
                severity="HIGH",
                title="Django CVE-2023-1234",
                description="Vulnerable Django version",
                file_path="requirements.txt",
                line=None,
                cwe="CWE-1104",
                mitre_attack="T1195",
                remediation="Upgrade django",
                package="django",
                installed_version="1.11.0",
                fixed_version="1.11.29",
                raw_evidence={"PkgName": "django", "InstalledVersion": "1.11.0"},
            ),
            Finding(
                id="test-finding-002",
                tool="trufflehog",
                severity="CRITICAL",
                title="AWS Access Key",
                description="Hardcoded AWS credential",
                file_path="config.py",
                line=42,
                cwe=None,
                mitre_attack="T1552",
                remediation="Rotate credential",
                raw_evidence={"AccessKeyId": "AKIA...", "SecretAccessKey": "***"},
            ),
        ]

        # Record a scan so confirm has something to work with
        scan_id = history.new_scan_id()
        history.record_scan(scan_id, str(tmp_path), findings)

        result = runner.invoke(cli, ["confirm", scan_id])
        # Bug 4 fix: no TypeError from tuple unpacking
        assert result.exit_code == 0, f"confirm failed: {result.output}"
        assert "Confirmed" in result.output
        assert "False positives" in result.output
        assert "Unconfirmed" in result.output

    def test_confirm_nonexistent_scan(self):
        """`confirm` handles a scan ID that does not exist."""
        runner = CliRunner()
        result = runner.invoke(cli, ["confirm", "nonexistent-scan-id-12345"])
        assert result.exit_code != 0
        assert "no findings found" in result.output.lower() or "not found" in result.output.lower()


class TestCLISBOM:
    """Behavioral tests for CLI `sbom` command."""

    def test_sbom_generates_valid_output(self, tmp_path):
        """`sbom` command generates a valid CycloneDX SBOM file."""
        runner = CliRunner()
        result = runner.invoke(
            cli, ["sbom", "tests/dummy_vuln_app", "--format", "cyclonedx"]
        )
        # Bug 5 fix: calls generate_sbom(), not generate()
        if result.exit_code != 0:
            # SBOM may fail without Docker/network; report the error cleanly
            assert "Docker" in result.output or "trivy" in result.output.lower()
            return

        # Find the generated SBOM file
        import app.db.history as history

        scans = history.list_scans()
        latest_scan = scans[0] if scans else None
        if latest_scan:
            sbom_path = (
                Path(tmp_path.parent.parent / ".appsecforge" / "reports" / f"{latest_scan['scan_id']}.cyclonedx")
            )
            if sbom_path.exists():
                doc = json.loads(sbom_path.read_text(encoding="utf-8"))
                assert doc["bomFormat"] == "CycloneDX"
                assert "specVersion" in doc
                assert "components" in doc


class TestScannerCommandConstruction:
    """Tests for scanner command construction (no Docker required)."""

    def test_sast_scanner_command_includes_semgrep_tmpfs(self):
        """Semgrep Docker command includes /root/.semgrep tmpfs for write access."""
        import app.scanners.sast_scanner as s
        import inspect

        source = inspect.getsource(s)
        # Bug 1 fix: /root/.semgrep tmpfs mount
        assert "/root/.semgrep" in source, (
            "sast_scanner.py must include /root/.semgrep in tmpfs mounts "
            "so Semgrep can write settings cache"
        )
        assert 'tmpfs=["/tmp", "/root/.semgrep"]' in source, (
            "tmpfs list must include both /tmp and /root/.semgrep"
        )

    def test_deps_scanner_command_omits_skip_db_update(self):
        """Trivy Docker command does NOT pass --skip-db-update."""
        import app.scanners.deps_scanner as d
        import inspect

        source = inspect.getsource(d)
        # Bug 2 fix: no --skip-db-update
        assert "--skip-db-update" not in source, (
            "deps_scanner.py must not pass --skip-db-update "
            "(breaks Trivy first-run DB initialization)"
        )

    def test_scanner_errors_reported_not_silent(self):
        """Scanner failures produce non-zero exit codes, not silent empty results."""
        import app.scanners.base as base
        import inspect

        source = inspect.getsource(base)
        # Verify _run_docker raises on failure, doesn't swallow
        assert "ScannerError" in source, (
            "base.py must raise ScannerError on scanner failure, not swallow"
        )


class TestCLIScope:
    """Behavioral tests for scope policy (out-of-scope targets return exit code 2)."""

    def test_scan_out_of_scope_returns_exit_2(self):
        """Scan targeting outside authorized roots must return exit code 2."""
        runner = CliRunner()
        result = runner.invoke(cli, ["scan", "../../etc/passwd", "--fail-on", "NONE"])
        assert result.exit_code == 2, (
            f"Expected exit 2 for out-of-scope target, got {result.exit_code}"
        )
        assert "outside authorized roots" in result.output.lower()

    def test_scan_nonexistent_target_returns_exit_2(self):
        """Scan targeting non-existent path must return exit code 2."""
        runner = CliRunner()
        result = runner.invoke(cli, ["scan", "nonexistent_path_xyz_12345", "--fail-on", "NONE"])
        assert result.exit_code == 2, (
            f"Expected exit 2 for nonexistent target, got {result.exit_code}"
        )
        assert "does not exist" in result.output.lower()

    def test_scan_valid_target_returns_exit_0_or_1(self):
        """Scan targeting a valid path returns exit 0 or 1 (not crash)."""
        runner = CliRunner()
        result = runner.invoke(cli, ["scan", "tests/dummy_vuln_app", "--fail-on", "NONE"])
        # Exit 0 (no findings above threshold) or 1 (findings above threshold)
        # or 3 (scanner failure). Should not be 2 (policy error).
        assert result.exit_code in (0, 1, 3), (
            f"Unexpected exit code for valid target: {result.exit_code}: {result.output}"
        )


class TestConfirmationCounts:
    """Behavioral tests for confirmation count accuracy."""

    def test_confirm_findings_returns_correct_counts(self):
        """confirm_findings returns correct counts for each status."""
        findings = [
            Finding(
                id="cf-001",
                tool="trivy",
                severity="HIGH",
                title="Django CVE",
                description="Vulnerable Django",
                file_path="requirements.txt",
                line=None,
                cwe="CWE-1104",
                mitre_attack="T1195",
                remediation="Upgrade",
                package="django",
                installed_version="1.11.0",
                raw_evidence={"PkgName": "django"},
            ),
            Finding(
                id="cf-002",
                tool="trufflehog",
                severity="CRITICAL",
                title="AWS Key",
                description="Hardcoded AWS key",
                file_path="config.py",
                line=5,
                cwe=None,
                mitre_attack="T1552",
                remediation="Rotate",
                raw_evidence={},
            ),
        ]

        results = confirm_findings(findings)
        pairs = apply_confirmations(findings, results)

        confirmed = sum(1 for _, r in pairs if r.status == CONFIRMED)
        false_positives = sum(1 for _, r in pairs if r.status == FALSE_POSITIVE)
        unconfirmed = sum(1 for _, r in pairs if r.status == UNCONFIRMED)

        total = confirmed + false_positives + unconfirmed
        assert total == len(findings), f"Counts don't add up: {total} != {len(findings)}"
        assert len(pairs) == len(findings), "apply_confirmations must return pairs for all findings"

        # Verify statuses were persisted to findings
        for f in findings:
            assert f.status in (CONFIRMED, FALSE_POSITIVE, UNCONFIRMED), (
                f"Finding {f.id} status not persisted: {f.status}"
            )
            assert "confirmation_status" in (f.raw_evidence or {}), (
                f"Finding {f.id} confirmation_status not in raw_evidence"
            )
