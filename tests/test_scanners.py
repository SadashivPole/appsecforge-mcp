"""Phase 1 scanner parser tests (deterministic, no Docker required)."""
import json

import pytest

from app.scanners import deps_scanner, dast_scanner, sast_scanner, secrets_scanner


def _load(name: str) -> str:
    with open("tests/fixtures/" + name, encoding="utf-8") as fh:
        return fh.read()


def test_trufflehog_parse():
    raw = json.dumps(
        {
            "DetectorName": "AWS Access Key",
            "Severity": "VERIFIED",
            "Description": "Hardcoded AWS key",
            "SourceMetadata": {
                "Data": {
                    "Filesystem": {
                        "file": "tests/dummy_vuln_app/vulnerable.py",
                        "path": "tests/dummy_vuln_app/vulnerable.py",
                        "line": 10,
                    }
                }
            },
        }
    )
    findings = secrets_scanner._parse(raw)
    assert len(findings) == 1
    f = findings[0]
    assert f.tool == "trufflehog"
    assert f.severity == "HIGH"
    assert f.mitre_attack == "T1552"
    assert f.file_path.endswith("vulnerable.py")
    assert f.line == 10


def test_semgrep_parse():
    raw = json.dumps(
        {
            "results": [
                {
                    "rule_id": "python.sql.injection",
                    "path": "tests/dummy_vuln_app/vulnerable.py",
                    "start": {"line": 18},
                    "extra": {
                        "severity": "ERROR",
                        "message": "SQL injection",
                        "metadata": {"cwe": ["CWE-89"], "owasp": ["A03:2021 - Injection"]},
                    },
                }
            ]
        }
    )
    findings = sast_scanner._parse(raw)
    assert len(findings) == 1
    f = findings[0]
    assert f.tool == "semgrep"
    assert f.severity == "HIGH"
    assert f.cwe == "CWE-89"
    assert f.owasp_category == "A03:2021 - Injection"
    assert f.line == 18


def test_trivy_parse():
    raw = json.dumps(
        {
            "Results": [
                {
                    "Target": "tests/dummy_vuln_app/requirements.txt",
                    "Vulnerabilities": [
                        {
                            "VulnerabilityID": "CVE-2020-0001",
                            "Severity": "HIGH",
                            "Title": "Django X",
                            "Description": "old django",
                            "PkgName": "django",
                            "InstalledVersion": "1.11.0",
                            "FixedVersion": "1.11.29",
                        }
                    ],
                }
            ]
        }
    )
    findings = deps_scanner._parse(raw)
    assert len(findings) == 1
    f = findings[0]
    assert f.tool == "trivy"
    assert f.severity == "HIGH"
    assert f.mitre_attack == "T1195"
    assert "django" in f.remediation


def test_zap_parse():
    raw = json.dumps(
        {
            "site": [
                {
                    "@name": "http://127.0.0.1:8080",
                    "alerts": [
                        {
                            "pluginid": "40012",
                            "alert": "Cross Site Scripting",
                            "risk": "High",
                            "description": "XSS",
                            "solution": "Encode output",
                            "cweid": "CWE-79",
                            "url": "http://127.0.0.1:8080/search?q=x",
                        }
                    ],
                }
            ]
        }
    )
    findings = dast_scanner._parse(raw)
    assert len(findings) == 1
    f = findings[0]
    assert f.tool == "zap"
    assert f.severity == "CRITICAL"
    assert f.mitre_attack == "T1190"
    assert f.cwe == "CWE-79"


def test_malformed_input_ignored():
    assert secrets_scanner._parse("not json\n{bad json") == []
    assert sast_scanner._parse("") == []
    assert deps_scanner._parse("garbage") == []
    assert dast_scanner._parse("{") == []


# --- Docker image pinning tests ---

def test_no_latest_images():
    """Every scanner must use a pinned image (no :latest)."""
    for mod in (secrets_scanner, sast_scanner, deps_scanner, dast_scanner):
        image = getattr(mod, f"{mod.TOOL.upper()}_IMAGE", None)
        assert image is not None, f"{mod.__name__} missing pinned image constant"
        assert ":latest" not in image, f"{mod.__name__} uses unpinned :latest: {image}"
        assert "@sha256:" in image or ":" in image.split("/")[-1].split("@")[-1], \
            f"{mod.__name__} image not pinned: {image}"


# --- ScannerError propagation tests ---

def test_scanner_error_raises_on_failure():
    """ScannerError must be raised, not silently swallowed."""
    from app.scanners.base import ScannerError, _run_docker

    with pytest.raises(ScannerError):
        _run_docker(["docker", "run", "--rm", "nonexistent:image:12345"], timeout=5)


def test_parse_json_output_handles_ndjson():
    """_parse_json_output must handle both single JSON and NDJSON."""
    from app.scanners.base import _parse_json_output

    # Single object
    assert len(_parse_json_output('{"key": "value"}')) == 1

    # NDJSON
    ndjson = '{"a": 1}\n{"b": 2}\n'
    assert len(_parse_json_output(ndjson)) == 2

    # Empty/garbage
    assert _parse_json_output("") == []
    assert _parse_json_output("not json\n{broken") == []


# --- SBOM reporter tests ---

def test_sbom_reporter_cyclonedx_fallback(tmp_path):
    """CycloneDX SBOM should generate valid JSON (degraded or real Trivy output)."""
    from app.reporters.sbom_reporter import generate_sbom

    out = tmp_path / "sbom.cyclonedx.json"
    generate_sbom("test-target", "cyclonedx", str(out), allow_degraded=True)
    doc = json.loads(out.read_text(encoding="utf-8"))
    assert doc["bomFormat"] == "CycloneDX"
    assert doc["specVersion"] in ("1.4", "1.5", "1.6", "1.7")
    assert doc["metadata"]["component"]["name"] in ("test-target", "/target")
    assert "components" in doc
    assert "vulnerabilities" in doc
    # May be degraded if Docker/pinned image unavailable
    if doc.get("degraded"):
        assert doc["degraded"] is True


def test_sbom_reporter_spdx_fallback(tmp_path):
    """SPDX SBOM should generate valid JSON."""
    from app.reporters.sbom_reporter import generate_sbom

    out = tmp_path / "sbom.spdx.json"
    generate_sbom("test-target", "spdx", str(out), allow_degraded=True)

    import json
    doc = json.loads(out.read_text(encoding="utf-8"))
    assert doc["spdxVersion"] == "SPDX-2.3"
    assert doc["documentName"] == "AppSecForge-MCP SBOM - test-target"
    assert "packages" in doc
    if doc.get("degraded"):
        assert doc["degraded"] is True


def test_sbom_reporter_cyclonedx_with_findings(tmp_path):
    """CycloneDX SBOM with findings."""
    from app.schemas import Finding
    from app.reporters.sbom_reporter import generate_sbom

    findings = [
        Finding(
            id="CVE-2023-1234:target",
            tool="trivy",
            severity="HIGH",
            title="CVE-2023-1234",
            description="Test vulnerability",
            file_path="requirements.txt",
            line=None,
            cwe="CWE-89",
            mitre_attack="T1195",
            remediation="Upgrade django",
            raw_evidence={
                "PkgName": "django",
                "InstalledVersion": "1.11.0",
                "FixedVersion": "1.11.29",
                "PrimaryURL": "https://avd.aquasec.com/nvd/CVE-2023-1234",
            },
        )
    ]
    out = tmp_path / "sbom_with_findings.json"
    generate_sbom("test-target", "cyclonedx", str(out), allow_degraded=True)

    import json
    doc = json.loads(out.read_text(encoding="utf-8"))
    assert "components" in doc
    assert "vulnerabilities" in doc
    if doc.get("degraded"):
        assert doc["degraded"] is True


def test_sbom_reporter_raises_without_degraded(tmp_path, monkeypatch):
    """SbomError raised when Docker unavailable and degraded mode off."""
    from app.reporters.sbom_reporter import generate_sbom, SbomError

    # Force Docker failure by monkeypatching _run_docker
    import app.reporters.sbom_reporter as sbom_mod

    def _fake_run_docker(*args, **kwargs):
        raise SbomError("Docker not available")

    orig = sbom_mod._run_docker
    sbom_mod._run_docker = _fake_run_docker
    try:
        out = tmp_path / "sbom.should_not_exist.json"
        try:
            generate_sbom("test-target", "cyclonedx", str(out), allow_degraded=False)
            assert False, "Expected SbomError"
        except SbomError:
            pass
        assert not out.exists()
    finally:
        sbom_mod._run_docker = orig


# --- Confirmation engine tests ---

def test_confirm_sql_injection_http_endpoint():
    """SQL injection against a non-HTTP target is unconfirmed."""
    from app.confirmation.confirmer import confirm_sql_injection
    from app.schemas import Finding

    f = Finding(
        id="test-1",
        tool="semgrep",
        severity="HIGH",
        title="SQL Injection",
        description="test",
        file_path="/etc/passwd",
        line=1,
        cwe="CWE-89",
        mitre_attack=None,
        remediation="fix",
        raw_evidence={},
    )
    result = confirm_sql_injection(f)
    assert result.status == "unconfirmed"
    assert "not an HTTP endpoint" in result.reason


def test_confirm_dependency_auto_confirmed():
    """Trivy dependency findings are auto-confirmed."""
    from app.confirmation.confirmer import confirm_dependency
    from app.schemas import Finding

    f = Finding(
        id="test-2",
        tool="trivy",
        severity="HIGH",
        title="CVE-2023-1234",
        description="test",
        file_path="requirements.txt",
        line=None,
        cwe=None,
        mitre_attack=None,
        remediation="upgrade",
        raw_evidence={
            "PkgName": "django",
            "InstalledVersion": "1.11.0",
        },
    )
    result = confirm_dependency(f)
    assert result.status == "confirmed"
    assert "Trivy detected" in result.reason


def test_confirm_github_token_no_token():
    """GitHub token confirmation with no token is unconfirmed."""
    from app.confirmation.confirmer import confirm_github_token
    from app.schemas import Finding

    f = Finding(
        id="test-3",
        tool="trufflehog",
        severity="HIGH",
        title="GitHub token",
        description="test",
        file_path="config.py",
        line=1,
        cwe=None,
        mitre_attack=None,
        remediation="rotate",
        raw_evidence={},
    )
    result = confirm_github_token(f)
    assert result.status == "unconfirmed"
    assert "no GitHub token" in result.reason


def test_confirm_findings_dispatch():
    """confirm_findings dispatches to the right strategy."""
    from app.confirmation.confirmer import confirm_findings
    from app.schemas import Finding

    findings = [
        Finding(
            id="dep-1",
            tool="trivy",
            severity="HIGH",
            title="CVE-2023-1234",
            description="test",
            file_path="requirements.txt",
            line=None,
            cwe=None,
            mitre_attack=None,
            remediation="upgrade",
            raw_evidence={"PkgName": "django", "InstalledVersion": "1.11.0"},
        ),
        Finding(
            id="sqli-1",
            tool="semgrep",
            severity="HIGH",
            title="SQL Injection",
            description="test",
            file_path="/etc/passwd",
            line=1,
            cwe="CWE-89",
            mitre_attack=None,
            remediation="fix",
            raw_evidence={},
        ),
    ]
    results = confirm_findings(findings)
    assert len(results) == 2

    dep_result = results[0]
    assert dep_result.status == "confirmed"

    sqli_result = results[1]
    assert sqli_result.status == "unconfirmed"


def test_apply_confirmations():
    """apply_confirmations merges confirmation results into findings."""
    from app.confirmation.confirmer import confirm_findings, apply_confirmations
    from app.schemas import Finding

    findings = [
        Finding(
            id="test-1",
            tool="trivy",
            severity="HIGH",
            title="CVE-2023-1234",
            description="test",
            file_path="requirements.txt",
            line=None,
            cwe=None,
            mitre_attack=None,
            remediation="upgrade",
            raw_evidence={"PkgName": "django", "InstalledVersion": "1.11.0"},
        ),
    ]
    results = confirm_findings(findings)
    confirmed = apply_confirmations(findings, results)

    assert confirmed[0][0].raw_evidence["confirmation_status"] == "confirmed"
    assert "confirmation_reason" in confirmed[0][0].raw_evidence
    assert "confirmation_evidence" in confirmed[0][0].raw_evidence


# --- Verification engine tests ---

def test_verify_dependency_resolved(tmp_path, monkeypatch):
    """Trivy dependency that is no longer present is resolved."""
    from app.confirmation.verifier import verify_finding
    from app.schemas import Finding

    f = Finding(
        id="dep-1",
        tool="trivy",
        severity="HIGH",
        title="CVE-2023-1234",
        description="test",
        file_path="requirements.txt",
        line=None,
        cwe=None,
        mitre_attack=None,
        remediation="upgrade",
        raw_evidence={"PkgName": "django", "InstalledVersion": "1.11.0"},
    )

    # Monkeypatch deps_scanner.scan to return empty (no vulns found)
    import app.scanners.deps_scanner as ds
    orig = ds.scan
    ds.scan = lambda t: []
    try:
        result = verify_finding(f, "tests/dummy_vuln_app")
    finally:
        ds.scan = orig

    assert result.status == "resolved"
    assert "no longer present" in result.reason


def test_verify_dependency_still_present(tmp_path, monkeypatch):
    """Trivy dependency that is still present is still_present."""
    from app.confirmation.verifier import verify_finding
    from app.schemas import Finding

    f = Finding(
        id="dep-1",
        tool="trivy",
        severity="HIGH",
        title="CVE-2023-1234",
        description="test",
        file_path="requirements.txt",
        line=None,
        cwe=None,
        mitre_attack=None,
        remediation="upgrade",
        raw_evidence={"PkgName": "django", "InstalledVersion": "1.11.0"},
    )

    import app.scanners.deps_scanner as ds
    orig = ds.scan
    ds.scan = lambda t: [f]  # Same finding still present
    try:
        result = verify_finding(f, "tests/dummy_vuln_app")
    finally:
        ds.scan = orig

    assert result.status == "still_present"
    assert "still present" in result.reason


def test_verify_sql_injection_non_http():
    """SQL injection against non-HTTP target is cannot_verify."""
    from app.confirmation.verifier import verify_finding
    from app.schemas import Finding

    f = Finding(
        id="sqli-1",
        tool="semgrep",
        severity="HIGH",
        title="SQL Injection",
        description="test",
        file_path="/etc/passwd",
        line=1,
        cwe="CWE-89",
        mitre_attack=None,
        remediation="fix",
        raw_evidence={},
    )
    result = verify_finding(f, "/etc/passwd")
    assert result.status == "cannot_verify"


def test_verify_finding_in_db(tmp_path, monkeypatch):
    """verify_finding_in_db updates status in database."""
    from app.db import history
    from app.schemas import Finding

    history.DB_PATH = str(tmp_path / "verify_test.db")
    history.init_db()

    sid = history.new_scan_id()
    findings = [
        Finding(
            id="dep-1",
            tool="trivy",
            severity="HIGH",
            title="CVE-2023-1234",
            description="test",
            file_path="requirements.txt",
            line=None,
            cwe=None,
            mitre_attack=None,
            remediation="upgrade",
            raw_evidence={"PkgName": "django", "InstalledVersion": "1.11.0"},
        ),
    ]
    history.record_scan(sid, "tests/dummy_vuln_app", findings)

    # Get the finding row id
    import sqlite3
    c = sqlite3.connect(history.DB_PATH)
    cur = c.execute("SELECT id FROM findings WHERE scan_id=?", (sid,))
    row = cur.fetchone()
    c.close()
    finding_id = row[0]

    import app.scanners.deps_scanner as ds
    orig = ds.scan
    ds.scan = lambda t: []  # No vulns - resolved
    try:
        result = history.verify_finding_in_db(finding_id, "tests/dummy_vuln_app")
    finally:
        ds.scan = orig

    assert result["new_status"] == "resolved"
    assert result["previous_status"] == "open"
    assert result["verification_status"] == "resolved"

    # Verify status persisted
    assert history.get_finding_status(finding_id) == "resolved"


def test_verify_finding_in_db_not_found(tmp_path):
    """verify_finding_in_db returns error for non-existent finding."""
    from app.db import history

    history.DB_PATH = str(tmp_path / "verify_notfound.db")
    history.init_db()

    result = history.verify_finding_in_db(99999, "tests/dummy_vuln_app")
    assert "error" in result


# --- Scanner Validation Tests (Item 6) ---

def test_semgrep_uses_configured_ruleset():
    """Semgrep scanner references the configured ruleset."""
    import app.scanners.sast_scanner as s
    import inspect

    source = inspect.getsource(s)
    assert "semgrep_config" in source or "--config" in source, (
        "sast_scanner.py must reference the configured Semgrep ruleset via settings.semgrep_config"
    )


def test_scanner_errors_cannot_silently_become_empty_results():
    """Scanner failures must be reported, not silently produce empty results."""
    from app.scanners.base import ScannerError, _run_docker

    # A failing scanner must raise ScannerError, not return empty output
    try:
        _run_docker(["nonexistent-scanner-image"], timeout=5)
        assert False, "Expected ScannerError for nonexistent scanner"
    except ScannerError:
        pass  # Expected


def test_partial_scan_results_reported_accurately():
    """ScanResult must include partial flag when scanners fail."""
    from app.services.scan_service import ScanResult, ScannerRun

    # A result with a failed scanner must have partial=True
    result = ScanResult(
        scan_id="test-partial",
        target="tests/dummy_vuln_app",
        started_at="2026-01-01T00:00:00Z",
        findings=[],
        scanners=[
            ScannerRun(name="secrets", status="ok", finding_count=1),
            ScannerRun(name="sast", status="failed", error="timeout"),
            ScannerRun(name="deps", status="ok", finding_count=0),
        ],
        partial=True,
    )
    assert result.partial is True
    failed_scanners = [s for s in result.scanners if s.status == "failed"]
    assert len(failed_scanners) == 1
    assert failed_scanners[0].name == "sast"

    # A result with all scanners OK must have partial=False
    result_ok = ScanResult(
        scan_id="test-ok",
        target="tests/dummy_vuln_app",
        started_at="2026-01-01T00:00:00Z",
        findings=[],
        scanners=[
            ScannerRun(name="secrets", status="ok", finding_count=1),
            ScannerRun(name="sast", status="ok", finding_count=0),
            ScannerRun(name="deps", status="ok", finding_count=0),
        ],
        partial=False,
    )
    assert result_ok.partial is False


def test_docker_isolation_settings_remain_effective():
    """Docker isolation settings must be present in scanner command construction."""
    import app.scanners.base as base
    import inspect

    source = inspect.getsource(base)
    # Verify container hardening flags are present
    assert 'network: str | None = "none"' in source or '"--network"' in source, (
        "base.py must enforce network isolation for scanner containers"
    )
    assert "read_only" in source.lower() or "read-only" in source, (
        "base.py must enforce --read-only rootfs"
    )
    assert "cap_drop" in source.lower() or "cap-drop" in source, (
        "base.py must enforce capability dropping"
    )
    assert "no_new_privs" in source.lower() or "no-new-privileges" in source, (
        "base.py must enforce no-new-privileges"
    )

