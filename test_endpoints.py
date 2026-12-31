import sys

sys.path.insert(0, "backend")
from fastapi.testclient import TestClient
from app.main import app

client = TestClient(app)

# Test root health endpoint
resp = client.get("/health")
print(f"GET /health -> status={resp.status_code}, body={resp.json()}")

# Test /mcp/health
resp2 = client.get("/mcp/health")
print(f"GET /mcp/health -> status={resp2.status_code}")

# Test /api/v1/mcp/health
resp3 = client.get("/api/v1/mcp/health")
print(f"GET /api/v1/mcp/health -> status={resp3.status_code}")
