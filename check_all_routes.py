import sys

sys.path.insert(0, "backend")
from app.main import app

print("=== All routes ===")
for route in app.routes:
    try:
        path = getattr(route, "path", "")
        print(
            f"  path={path!r:40}  name={getattr(route, 'name', 'none'):15}  methods={getattr(route, 'methods', 'N/A')}"
        )
    except:
        print(f"  (error) {route}")

print("\n=== Looking for /mcp or /api/v1/mcp ===")
for route in app.routes:
    try:
        path = getattr(route, "path", "")
        if "mcp" in str(path).lower():
            print(f"  path={path!r:40}  name={getattr(route, 'name', 'none'):15}")
    except:
        pass
