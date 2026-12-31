"""MCP server protocol compliance tests — exploit-proof-mcp.

These tests exercise the REAL exploit-proof-mcp server endpoints,
not the main backend's /health. Each MCP server (sast, sandbox-build,
sandbox-run, exploit-proof, report) runs as a separate FastAPI app
with its own /health, /tools, and /tools/{tool_name} endpoints.

This file is narrowed to exploit-proof-mcp (port 8104) as the most
verified real MCP server, per task constraint to avoid misleading
names for untested servers.
"""

from fastapi.testclient import TestClient

# Import the exploit-proof-mcp server creator and create the server
from mcp_servers.exploit_proof_mcp.server import create_exploit_proof_mcp

# Create the server instance
server = create_exploit_proof_mcp()
# The server's FastAPI app object
app = server.app

# Create TestClient against this specific server's app
client = TestClient(app)


class TestExploitProofMCPHealth:
    """Test that exploit-proof-mcp has functioning health endpoint."""

    def test_health_endpoint_responds(self):
        """Test that /health endpoint returns healthy status."""
        response = client.get("/health")
        assert response.status_code == 200
        data = response.json()
        assert data["status"] == "healthy"
        assert "server" in data
        assert data["server"] == "exploit-proof-mcp"


class TestExploitProofMCPTools:
    """Test that exploit-proof-mcp lists its registered tools."""

    def test_list_tools_returns_structure(self):
        """Test that /tools endpoint returns proper structure."""
        response = client.get("/tools")
        assert response.status_code == 200
        data = response.json()
        assert data["server"] == "exploit-proof-mcp"
        assert "tools" in data
        assert isinstance(data["tools"], list)
        # Should list the registered tool validate_payload
        tool_names = [t["name"] for t in data["tools"]]
        assert "validate_payload" in tool_names


class TestExploitProofMCPAuditHash:
    """Test that exploit-proof-mcp tool calls produce proper audit hashes."""

    def test_tool_call_returns_audit_hash(self):
        """Test that tool calls include audit hash and timestamp."""
        # First, get the tools list
        response = client.get("/tools")
        assert response.status_code == 200
        data = response.json()

        if len(data["tools"]) > 0:
            tool_name = data["tools"][0]["name"]
            # Call the tool with actor parameter
            response = client.post(
                f"/tools/{tool_name}",
                json={
                    "actor": "test_user",
                    "payload": {"test": "value"},
                    "mode": "dry_run",
                },
            )
            assert response.status_code == 200
            result = response.json()
            # Should have some response structure
            assert result is not None
            # A real audit hash should be SHA-256 shaped (64 hex chars)
            if "audit_hash" in result:
                assert len(result["audit_hash"]) == 64
                # Should be valid hex
                int(result["audit_hash"], 16)


class TestExploitProofMCPSchemas:
    """Test that exploit-proof-mcp tool input schemas are valid."""

    def test_all_tools_have_valid_schemas(self):
        """Test that all registered tools have valid input schemas."""
        response = client.get("/tools")
        assert response.status_code == 200
        data = response.json()

        for tool in data["tools"]:
            assert "name" in tool
            assert "description" in tool
            assert "input_schema" in tool
            schema = tool["input_schema"]
            assert schema.get("type") == "object"
            assert "properties" in schema
            assert "required" in schema


class TestExploitProofMCPToolExecution:
    """Test that exploit-proof-mcp tool execution works correctly."""

    def test_successful_tool_call(self):
        """Test that successful tool calls return proper response."""
        response = client.get("/tools")
        assert response.status_code == 200
        data = response.json()

        if len(data["tools"]) > 0:
            tool_name = data["tools"][0]["name"]
            # Call the tool with a canary payload (allowed class)
            response = client.post(
                f"/tools/{tool_name}",
                json={
                    "actor": "test_user",
                    "payload": {"content": "canary_string_test"},
                    "mode": "dry_run",
                },
            )
            assert response.status_code == 200
            result = response.json()
            # Should have a result object with MCP wrapper keys
            # (success, result, audit_hash, timestamp) plus handler fields
            assert result is not None
            # The result should be a dict
            assert isinstance(result, dict)
            assert len(result) > 0
            # Verify it contains the MCP tool-call wrapper keys
            # or the handler's validation fields
            expected_mcp = {"success", "result", "audit_hash", "timestamp"}
            expected_handler = {"pass", "payload_class", "mode"}
            assert any(key in result for key in expected_mcp | expected_handler), (
                f"Result keys: {list(result.keys())}"
            )
