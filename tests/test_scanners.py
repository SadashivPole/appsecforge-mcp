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

