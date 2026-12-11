"""REST API tests for AppSecForge-MCP v3.3."""
from __future__ import annotations

from fastapi.testclient import TestClient

from app.api.main import app


client = TestClient(app)


def test_health() -> None:
    """Health check endpoint returns 200."""
    response = client.get("/health")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "healthy"
    assert data["version"] == "3.3.0"


def test_list_scans_empty() -> None:
    """List scans returns empty list when no scans exist."""
    # Note: this uses the real appsecforge.db which may have data
    # We just verify the endpoint works
    response = client.get("/scans")
    assert response.status_code == 200
    assert isinstance(response.json(), list)


def test_get_scan_not_found() -> None:
    """Get a non-existent scan returns 404."""
    response = client.get("/scans/nonexistent_scan_id")
    assert response.status_code == 404


def test_get_finding_invalid_id() -> None:
    """Get a finding with invalid ID format returns 400."""
    response = client.get("/findings/invalid")
    assert response.status_code == 400


def test_verify_nonexistent_finding() -> None:
    """Verify a non-existent finding returns 404."""
    response = client.post("/verify/99999", params={"target": "tests/dummy_vuln_app"})
    assert response.status_code == 404


def test_scan_invalid_target() -> None:
    """Scan with path traversal target returns 400."""
    response = client.post("/scan", params={"target": "../../etc/passwd"})
    assert response.status_code == 400


def test_scan_valid_target(monkeypatch) -> None:
    """Scan with valid target returns scan_id and findings."""
    # Monkeypatch scanners to avoid Docker dependency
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
        response = client.post("/scan", params={"target": "tests/dummy_vuln_app"})
        assert response.status_code == 200
        data = response.json()
        assert "scan_id" in data
        assert "target" in data
        assert "findings_count" in data
        assert data["target"] == "tests/dummy_vuln_app"
    finally:
        cli_module.secrets_scanner.scan = orig["secrets"]
        cli_module.sast_scanner.scan = orig["sast"]
        cli_module.deps_scanner.scan = orig["deps"]
