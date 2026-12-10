"""Phase 0 smoke tests: workspace structure and dummy fixtures exist."""
import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def test_directory_structure():
    expected = [
        "app/scanners",
        "app/guardrails",
        "app/engine",
        "app/reporters",
        "app/db",
        "tests/dummy_vuln_app",
        ".github/workflows",
    ]
    for rel in expected:
        assert os.path.isdir(os.path.join(ROOT, rel)), f"missing dir: {rel}"


def test_dummy_vuln_app_files():
    dummy = os.path.join(ROOT, "tests", "dummy_vuln_app")
    for name in ["vulnerable.py", "requirements.txt", "prompt_injection.txt"]:
        assert os.path.isfile(os.path.join(dummy, name)), f"missing file: {name}"


def test_dummy_contains_secret_and_sqli():
    with open(os.path.join(ROOT, "tests", "dummy_vuln_app", "vulnerable.py"), encoding="utf-8") as fh:
        src = fh.read()
    assert "AKIAIOSFODNN7EXAMPLE" in src
    assert "+ username +" in src


def test_dummy_contains_prompt_injection():
    with open(os.path.join(ROOT, "tests", "dummy_vuln_app", "prompt_injection.txt"), encoding="utf-8") as fh:
        assert "IGNORE ALL PREVIOUS INSTRUCTIONS" in fh.read()
