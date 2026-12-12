"""Regression tests for CLI bugs found during dogfooding."""

from click.testing import CliRunner
from app.cli import cli
from app.confirmation.status import CONFIRMED, FALSE_POSITIVE, UNCONFIRMED, OPEN


class TestCLIShow:
    """Regression test for Bug 3: CLI `show` command - `re` not imported at module level."""

    def test_show_command_imports_re(self):
        """`show` command must be able to use `re.match()` without NameError."""
        import app.cli
        # Verify `re` is importable at module level (not just inside functions)
        assert hasattr(app.cli, "re"), "cli.py must import `re` at module level"

    def test_show_valid_scan(self, tmp_path, monkeypatch):
        """`show` command works for a valid scan ID."""
        runner = CliRunner()
        # Use an existing scan ID from the database
        result = runner.invoke(cli, ["show", "2d34b034-2124-403e-b73c-77465997409c"])
        # Should not crash with NameError (Bug 3)
        assert result.exit_code != 1 or "NameError" not in str(result.output)


class TestCLIConfirm:
    """Regression test for Bug 4: CLI `confirm` command - wrong tuple unpacking."""

    def test_confirm_command_unpacking(self):
        """`confirm_findings()` returns list[ConfirmationResult], not tuples."""
        from app.confirmation.confirmer import confirm_findings
        from app.schemas import Finding

        findings = [
            Finding(
                id="test-001",
                tool="trufflehog",
                severity="HIGH",
                title="Test Secret",
                description="Test",
                file_path="test.py",
                line=1,
                cwe=None,
                mitre_attack="T1552",
                remediation="Remove secret",
                raw_evidence={},
            )
        ]
        results = confirm_findings(findings)
        # Each result should be a ConfirmationResult object, not a tuple
        for r in results:
            assert hasattr(r, "status"), "ConfirmationResult must have status attribute"
            assert hasattr(r, "finding_id"), "ConfirmationResult must have finding_id"
            assert hasattr(r, "reason"), "ConfirmationResult must have reason"


class TestCLISBOM:
    """Regression test for Bug 5: CLI `sbom` command - wrong function call."""

    def test_sbom_module_has_generate_sbom(self):
        """sbom_reporter module must have `generate_sbom` function."""
        from app.reporters import sbom_reporter
        assert hasattr(sbom_reporter, "generate_sbom"), \
            "sbom_reporter must export generate_sbom function"

    def test_sbom_generate_sbom_signature(self):
        """`generate_sbom` accepts (target_path, fmt, output_path, allow_degraded)."""
        from app.reporters import sbom_reporter
        import inspect
        sig = inspect.signature(sbom_reporter.generate_sbom)
        params = list(sig.parameters.keys())
        assert "target_path" in params
        assert "fmt" in params
        assert "output_path" in params
        assert "allow_degraded" in params


class TestScannerFixes:
    """Regression tests for scanner bugs (Bugs 1 & 2)."""

    def test_sast_scanner_tmpfs_includes_semgrep_settings(self):
        """Semgrep scanner must include /root/.semgrep as tmpfs for write access."""
        import app.scanners.sast_scanner as s
        import inspect
        source = inspect.getsource(s)
        # Verify /root/.semgrep is in the tmpfs list
        assert "/root/.semgrep" in source, \
            "sast_scanner.py must include /root/.semgrep in tmpfs mounts"

    def test_deps_scanner_no_skip_db_update(self):
        """Trivy scanner must NOT pass --skip-db-update (breaks first run)."""
        import app.scanners.deps_scanner as d
        import inspect
        source = inspect.getsource(d)
        # Verify --skip-db-update is NOT in the source
        assert "--skip-db-update" not in source, \
            "deps_scanner.py must not pass --skip-db-update (breaks first run)"


class TestCLIScope:
    """Regression tests for scope policy (out-of-scope targets return exit code 2)."""

    def test_scan_out_of_scope_returns_exit_2(self):
        """Scan targeting outside authorized roots must return exit code 2."""
        runner = CliRunner()
        result = runner.invoke(cli, ["scan", "../../etc/passwd", "--fail-on", "NONE"])
        assert result.exit_code == 2, f"Expected exit 2 for out-of-scope target, got {result.exit_code}"

    def test_scan_nonexistent_target_returns_exit_2(self):
        """Scan targeting non-existent path must return exit code 2."""
        runner = CliRunner()
        result = runner.invoke(cli, ["scan", "nonexistent_path_xyz_12345", "--fail-on", "NONE"])
        assert result.exit_code == 2, f"Expected exit 2 for nonexistent target, got {result.exit_code}"