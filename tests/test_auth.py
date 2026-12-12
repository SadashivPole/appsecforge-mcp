"""Authentication tests for AppSecForge-MCP REST API.

Tests that APPSECFORGE_API_TOKEN authentication works correctly:
- Missing token returns 401
- Invalid token returns 401
- Valid token permits authorized requests
- /health remains intentionally unauthenticated
"""

from __future__ import annotations

import os
from unittest.mock import patch

from fastapi.testclient import TestClient

# Set auth token before importing app
os.environ["APPSECFORGE_API_TOKEN"] = "test-secret-token-123"

from app.api.main import app  # noqa: E402

os.environ.pop("APPSECFORGE_API_TOKEN", None)


class TestAuthentication:
    """Tests for API authentication behavior."""

    def test_health_endpoint_unauthenticated(self):
        """/health must be accessible without authentication."""
        client = TestClient(app)
        response = client.get("/health")
        assert response.status_code == 200
        assert response.json()["status"] == "healthy"

    def test_protected_endpoint_missing_token_returns_401(self):
        """Protected endpoints must return 401 without a Bearer token."""
        client = TestClient(app)
        response = client.get("/scans")
        assert response.status_code == 401
        assert "Missing authentication token" in response.json()["detail"]

    def test_protected_endpoint_invalid_token_returns_401(self):
        """Protected endpoints must return 401 with an invalid Bearer token."""
        client = TestClient(app)
        response = client.get(
            "/scans", headers={"Authorization": "Bearer wrong-token"}
        )
        assert response.status_code == 401
        assert "Invalid authentication token" in response.json()["detail"]

    def test_protected_endpoint_valid_token_returns_200(self):
        """Protected endpoints must return 200 with a valid Bearer token."""
        client = TestClient(app)
        response = client.get(
            "/scans",
            headers={"Authorization": "Bearer test-secret-token-123"},
        )
        assert response.status_code == 200
        assert isinstance(response.json(), list)

    def test_scan_endpoint_requires_auth(self):
        """POST /scan must require authentication."""
        client = TestClient(app)
        response = client.post(
            "/scan", json={"target": "tests/dummy_vuln_app"}
        )
        assert response.status_code == 401

    def test_scan_endpoint_valid_token_allows_access(self):
        """POST /scan with valid token allows access (scanners mocked)."""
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
            client = TestClient(app)
            response = client.post(
                "/scan",
                json={"target": "tests/dummy_vuln_app"},
                headers={"Authorization": "Bearer test-secret-token-123"},
            )
            assert response.status_code == 200
            data = response.json()
            assert "scan_id" in data
        finally:
            cli_module.secrets_scanner.scan = orig["secrets"]
            cli_module.sast_scanner.scan = orig["sast"]
            cli_module.deps_scanner.scan = orig["deps"]

    def test_auth_disabled_when_token_unset(self):
        """When APPSECFORGE_API_TOKEN is unset, auth is disabled (dev mode)."""
        from app.config import reset_settings

        # Clear the cached settings
        reset_settings()

        # Remove the token from env
        os.environ.pop("APPSECFORGE_API_TOKEN", None)

        # Re-import app to pick up the new settings
        import importlib
        import app.api.main as api_main

        importlib.reload(api_main)
        # Settings should have api_token = None
        assert api_main.settings.api_token is None
        client = TestClient(api_main.app)
        response = client.get("/scans")
        assert response.status_code == 200


class TestAuthorizedRoots:
    """Tests for APPSECFORGE_AUTHORIZED_ROOTS path validation."""

    def test_scan_blocks_outside_authorized_roots(self):
        """Scan targeting outside authorized roots returns 400."""
        client = TestClient(app)
        response = client.post(
            "/scan",
            json={"target": "../../etc/passwd"},
            headers={"Authorization": "Bearer test-secret-token-123"},
        )
        assert response.status_code == 400

    def test_scan_allows_inside_authorized_roots(self):
        """Scan targeting inside authorized roots returns 200 (scanners mocked)."""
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
            client = TestClient(app)
            response = client.post(
                "/scan",
                json={"target": "tests/dummy_vuln_app"},
                headers={"Authorization": "Bearer test-secret-token-123"},
            )
            assert response.status_code == 200
        finally:
            cli_module.secrets_scanner.scan = orig["secrets"]
            cli_module.sast_scanner.scan = orig["sast"]
            cli_module.deps_scanner.scan = orig["deps"]
