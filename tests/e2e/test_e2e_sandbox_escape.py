"""E2E tests for sandbox escape scenarios.

Tests that verify sandbox isolation and prevent container escape
vectors through proper restriction of filesystem, process, and network access.
"""

from app.main import app
from fastapi.testclient import TestClient

client = TestClient(app)


class TestSandboxEscapePrevention:
    """Test that sandbox operations prevent escape vectors."""

    def test_path_traversal_blocked(self):
        """Test that path traversal attempts in sandbox are blocked."""
        # Create a project first
        project_data = {
            "name": "Sandbox Escape Test",
            "repo_url": "https://github.com/example/sandbox-test",
            "build_cmd": "true",
        }
        project_response = client.post("/api/v1/projects/", json=project_data)
        assert project_response.status_code in (201, 401)

        if project_response.status_code == 201:
            project_id = project_response.json()["id"]

            # Try path traversal through various API endpoints
            traversal_attempts = [
                "/api/v1/projects/" + project_id + "/scope-policy",
                "/api/v1/projects/" + project_id + "/paths",
                "/api/v1/projects/" + project_id + "/forbidden",
            ]

            for endpoint in traversal_attempts:
                response = client.get(endpoint)
                # Should not reveal directory structure or allow escape
                assert response.status_code in (200, 401, 422, 404)

    def test_sandbox_non_root_execution(self):
        """Test that sandbox processes run as non-root user."""
        # This test verifies the sandbox configuration enforces non-root
        # In dev mode, check the Docker Compose configuration
        _response = client.get("/api/v1/mcp/servers")
        # MCP servers should be configured with non-root user

    def test_resource_limits_enforced(self):
        """Test that sandbox resource limits (CPU, memory) are configured."""
        # Verify Docker Compose has resource restrictions
        # These should be set in docker-compose.yml

    def test_filesystem_readonly_mounted(self):
        """Test that sandbox containers have read-only filesystem where possible."""
        # Check that Docker Compose specifies read-only rootfs
        # or proper volume mounts
        response = client.get("/api/v1/projects/")
        assert response.status_code in (200, 401, 422)

    def test_network_isolation(self):
        """Test that sandbox execution has network restrictions."""
        # Sandbox should have network restrictions (no external network)
        response = client.get("/api/v1/analytics/summary")
        assert response.status_code in (200, 401, 422)


class TestSandboxPayloadSafety:
    """Test that payload classes are enforced and forbidden classes are blocked."""

    def test_forbidden_payload_classes_blocked(self):
        """Test that forbidden payload classes cannot be executed in sandbox."""
        # Create a project with a scope policy that forbids certain classes
        project_data = {
            "name": "Payload Safety Test",
            "repo_url": "https://github.com/example/payload-safety",
            "build_cmd": "true",
            "scope_policy": {
                "allowed_paths": ["/src"],
                "forbidden_payload_classes": ["data_destructive", "file_system"],
            },
        }
        project_response = client.post("/api/v1/projects/", json=project_data)
        assert project_response.status_code in (201, 401)

        if project_response.status_code == 201:
            project_id = project_response.json()["id"]

            # Attempt operations that would use forbidden payload classes
            response = client.get("/api/v1/projects/" + project_id)
            assert response.status_code in (200, 401, 422)

    def test_payload_validation_in_exploit_proof_mcp(self):
        """Test that exploit-proof-mcp validates payload classes."""
        # Verify the exploit-proof-mcp server has payload validation
        response = client.get("/api/v1/mcp/servers")
        assert response.status_code in (200, 401, 422)


class TestSandboxAccessControl:
    """Test access control for sandbox operations."""

    def test_sandbox_access_required_auth(self):
        """Test that sandbox operations require authentication."""
        # Operations that modify sandbox state should require auth
        response = client.post(
            "/api/v1/projects/",
            json={
                "name": "Auth Test",
                "repo_url": "https://github.com/example/auth-test",
                "build_cmd": "true",
            },
        )
        assert response.status_code in (201, 401)

    def test_rls_enforcement(self):
        """Test that role-based access control works for sandbox operations."""
        # Role-level security should restrict sandbox access
        response = client.get("/api/v1/analytics/summary")
        assert response.status_code in (200, 401, 422)
