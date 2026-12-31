import sys

sys.path.insert(0, "backend")
from app.main import app

# Find the MCP included router
for route in app.routes:
    try:
        if hasattr(route, "prefix") and route.prefix == "/api/v1/mcp":
            print(f"=== MCP Router at prefix: {route.prefix} ===")
            for sub_route in route.include_router.original_router.routes:
                try:
                    if hasattr(sub_route, "methods"):
                        print(
                            f"  {sub_route.methods} {sub_route.path} -> {sub_route.name}"
                        )
                    else:
                        print(f"  (no methods) {sub_route.path} -> {sub_route.name}")
                except:
                    print(f"  (IncludedRouter) {sub_route}")
    except AttributeError:
        pass

print("\n=== All routes with 'mcp' in path ===")
for route in app.routes:
    try:
        path = getattr(route, "path", "")
        if "mcp" in str(path).lower():
            print(f"  {path} -> {getattr(route, 'name', 'none')}")
    except:
        pass
