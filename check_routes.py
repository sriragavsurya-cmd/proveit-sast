import sys

sys.path.insert(0, "backend")
from app.main import app

print("=== FastAPI App Routes ===")
for route in app.routes:
    try:
        if hasattr(route, "methods"):
            print(f"  {route.methods} {route.path} -> {route.name}")
        else:
            print(f"  (no methods) {route.path} -> {route.name}")
    except AttributeError:
        print(f"  (IncludedRouter) {route}")

print(f"\nTotal routes: {len(app.routes)}")
