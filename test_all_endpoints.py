import sys

sys.path.insert(0, "backend")
from fastapi.testclient import TestClient
from app.main import app

client = TestClient(app)

# Test various endpoints
endpoints = [
    "/health",
    "/health/db",
    "/tools",
    "/mcp/health",
    "/api/v1/mcp/health",
    "/api/v1/mcp/tools",
]
for ep in endpoints:
    try:
        resp = client.get(ep)
        print(f"GET {ep} -> status={resp.status_code}")
    except Exception as e:
        print(f"GET {ep} -> ERROR: {e}")
