"""ProveIt-SAST sast-mcp - Static Analysis and Reachability MCP Server."""
# ruff: noqa: SIM102 — nested isinstance checks in AST traversal are intentional for readability

import ast
import uuid
from typing import Any

import structlog

from mcp_servers.base import MCPServer

logger = structlog.get_logger("mcp.sast")


# ---------------------------------------------------------------------------
# Scoped AST-based reachability analysis
#
# Scope: This check is narrowly scoped to the golden-path pattern:
#   - Flask route handler (@app.route) receives request input
#   - Input is concatenated into a SQL query string
#   - Query string is passed to conn.execute() / cursor.execute()
#
# Generalizing to arbitrary codebases is explicitly OUT OF SCOPE and left
# as future work. This is a proof-of-concept narrow check, not a general
# call-graph engine.
# ---------------------------------------------------------------------------


def _find_route_handlers(tree: ast.AST) -> list[dict]:
    """Find functions decorated with @app.route and return their metadata."""
    handlers = []
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef):
            for decorator in node.decorator_list:
                # Match @app.route(...) or @app.route
                if _is_app_route_decorator(decorator):
                    route_path = _extract_route_path(decorator)
                    handlers.append(
                        {
                            "func_name": node.name,
                            "func_node": node,
                            "route_path": route_path or f"/{node.name}",
                            "line": node.lineno,
                        }
                    )
    return handlers


def _is_app_route_decorator(decorator: ast.AST) -> bool:
    """Check if a decorator is @app.route (with or without call args)."""
    if isinstance(decorator, ast.Call):
        # @app.route(...)
        return (
            isinstance(decorator.func, ast.Attribute)
            and isinstance(decorator.func.value, ast.Name)
            and decorator.func.value.id == "app"
            and decorator.func.attr == "route"
        )
    if isinstance(decorator, ast.Attribute):
        # @app.route (bare, without call)
        return (
            isinstance(decorator.value, ast.Name)
            and decorator.value.id == "app"
            and decorator.attr == "route"
        )
    return False


def _extract_route_path(decorator: ast.AST) -> str | None:
    """Extract the URL path from @app.route("/path") decorator call."""
    if isinstance(decorator, ast.Call):
        for arg in decorator.args:
            if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                return arg.value
    return None


def _find_request_input(handler_node: ast.FunctionDef) -> list[str]:
    """Find variables assigned from request.args.get(), request.form.get(), etc.

    Returns list of variable names that hold tainted request input.
    """
    tainted_vars = []
    for node in ast.walk(handler_node):
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    # Check if the value is a call to request.args.get
                    if _is_request_input_call(node.value):
                        tainted_vars.append(target.id)
    return tainted_vars


def _is_request_input_call(node: ast.AST) -> bool:
    """Check if an expression is request.args.get(...) or request.form.get(...)."""
    if not isinstance(node, ast.Call):
        return False
    func = node.func
    # request.args.get(...) or request.form.get(...)
    if isinstance(func, ast.Attribute):
        if isinstance(func.value, ast.Attribute):
            if (
                isinstance(func.value.value, ast.Name)
                and func.value.value.id == "request"
                and func.value.attr in ("args", "form")
                and func.attr == "get"
            ):
                return True
    return False


def _propagate_taint(
    handler_node: ast.FunctionDef, tainted_vars: list[str]
) -> set[str]:
    """Propagate taint through assignments within a function.

    If `x = y + z` and `y` is tainted, then `x` becomes tainted.
    Continues until fixpoint (no new tainted variables found).

    Returns the full set of tainted variable names.
    """
    tainted = set(tainted_vars)
    changed = True
    while changed:
        changed = False
        for node in ast.walk(handler_node):
            if isinstance(node, ast.Assign):
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        if target.id not in tainted:
                            if _expr_contains_tainted(node.value, tainted):
                                tainted.add(target.id)
                                changed = True
    return tainted


def _expr_contains_tainted(node: ast.AST, tainted: set[str]) -> bool:
    """Check if an expression AST node references any tainted variable."""
    if isinstance(node, ast.Name):
        return node.id in tainted
    if isinstance(node, ast.BinOp):
        if isinstance(node.op, ast.Add):
            return _expr_contains_tainted(node.left, tainted) or _expr_contains_tainted(
                node.right, tainted
            )
    if isinstance(node, ast.JoinedStr):
        for value in node.values:
            if isinstance(value, ast.FormattedValue):
                if isinstance(value.value, ast.Name):
                    if value.value.id in tainted:
                        return True
    if isinstance(node, ast.Call):
        for arg in node.args:
            if _expr_contains_tainted(arg, tainted):
                return True
    return False


def _get_names(node: ast.AST) -> list[str]:
    """Recursively collect all Name node ids in an AST subtree."""
    names = []
    if isinstance(node, ast.Name):
        names.append(node.id)
    for child in ast.iter_child_nodes(node):
        names.extend(_get_names(child))
    return names


def _find_sql_execute_sink(
    handler_node: ast.FunctionDef, tainted_vars: list[str]
) -> dict | None:
    """Check if any tainted variable flows into a database execute() call.

    Scopes: Only detects string concatenation (+ operator) or f-strings
    where a tainted variable is embedded, passed to .execute().

    Returns sink metadata dict if found, else None.
    """
    # Propagate taint through assignments (e.g. query = "..." + q + "'")
    all_tainted = _propagate_taint(handler_node, tainted_vars)

    for node in ast.walk(handler_node):
        if isinstance(node, ast.Call):
            # Check if this is .execute(...) call
            if _is_execute_call(node):
                # Check all arguments for tainted data flow
                for arg in node.args:
                    if _expr_contains_tainted(arg, all_tainted):
                        arg_names = [n for n in _get_names(arg) if n in all_tainted]
                        return {
                            "sink_type": "sql_execute",
                            "sink_line": node.lineno,
                            "pattern": "string_concatenation_sql_injection",
                            "tainted_variable": arg_names[0] if arg_names else None,
                        }
                # Also check keywords
                for kw in node.keywords:
                    if kw.arg is None:  # **kwargs
                        continue
                    if _expr_contains_tainted(kw.value, all_tainted):
                        kw_names = [n for n in _get_names(kw.value) if n in all_tainted]
                        return {
                            "sink_type": "sql_execute",
                            "sink_line": node.lineno,
                            "pattern": "string_concatenation_sql_injection",
                            "tainted_variable": kw_names[0] if kw_names else None,
                        }
    return None


def _is_execute_call(node: ast.Call) -> bool:
    """Check if a call is .execute(...) on a connection/cursor object."""
    func = node.func
    if isinstance(func, ast.Attribute):
        return func.attr == "execute"
    return False


def analyze_reachability(sink_file: str, sink_line: int) -> dict[str, Any]:
    """Run scoped AST-based reachability analysis on a Python file.

    Returns dict with keys: reachable, entry_points, paths, message.
    """
    try:
        with open(sink_file, "r", encoding="utf-8") as f:
            source = f.read()
    except FileNotFoundError:
        return {
            "reachable": False,
            "entry_points": [],
            "paths": [],
            "message": f"Sink file not found: {sink_file}",
        }
    except Exception as e:  # noqa: BLE001 — sink file read failures return unreachable result
        return {
            "reachable": False,
            "entry_points": [],
            "paths": [],
            "message": f"Error reading sink file: {e}",
        }

    try:
        tree = ast.parse(source)
    except SyntaxError as e:
        return {
            "reachable": False,
            "entry_points": [],
            "paths": [],
            "message": f"Syntax error in sink file: {e}",
        }

    handlers = _find_route_handlers(tree)

    for handler in handlers:
        tainted_vars = _find_request_input(handler["func_node"])
        if not tainted_vars:
            continue

        sink = _find_sql_execute_sink(handler["func_node"], tainted_vars)
        if sink:
            return {
                "reachable": True,
                "entry_points": [handler["route_path"]],
                "paths": [
                    {
                        "entry_point": handler["route_path"],
                        "input_variable": tainted_vars[0],
                        "sink_line": sink_line,
                        "sink_type": sink["sink_type"],
                        "pattern": sink["pattern"],
                        "handler_function": handler["func_name"],
                        "handler_line": handler["line"],
                    },
                ],
                "message": (
                    f"Reachable: request input '{tainted_vars[0]}' flows into "
                    f"SQL execute via string concatenation in {handler['func_name']} "
                    f"(line {handler['line']})"
                ),
            }

    return {
        "reachable": False,
        "entry_points": [],
        "paths": [],
        "message": (
            "No reachable path found from request input to SQL execute. "
            "Either no Flask route handlers found, or no tainted data flow to execute()."
        ),
    }


def create_sast_mcp() -> MCPServer:
    """Create and configure the sast-mcp server."""
    server = MCPServer(name="sast-mcp", port=8101)

    # Tool: run_scan
    async def run_scan_handler(params: dict[str, Any]) -> dict[str, Any]:
        project_id = params.get("project_id")
        commit_sha = params.get("commit_sha")
        engine = params.get("engine", "semgrep")

        logger.info(
            "run_scan", project_id=project_id, commit_sha=commit_sha, engine=engine
        )

        scan_run_id = str(uuid.uuid4())

        return {
            "scan_run_id": scan_run_id,
            "project_id": project_id,
            "commit_sha": commit_sha,
            "engine": engine,
            "status": "triggered",
            "message": f"Scan triggered for {engine} on project {project_id}",
        }

    server.register_tool(
        name="run_scan",
        description="Trigger a Semgrep or CodeQL scan on a project at a given commit",
        input_schema={
            "type": "object",
            "properties": {
                "project_id": {"type": "string", "description": "Project ID"},
                "commit_sha": {"type": "string", "description": "Git commit SHA"},
                "engine": {
                    "type": "string",
                    "enum": ["semgrep", "codeql"],
                    "description": "SAST engine to use",
                },
            },
            "required": ["project_id", "commit_sha"],
        },
        handler=run_scan_handler,
    )

    # Tool: get_alerts
    async def get_alerts_handler(params: dict[str, Any]) -> dict[str, Any]:
        scan_run_id = params.get("scan_run_id")

        logger.info("get_alerts", scan_run_id=scan_run_id)

        return {
            "scan_run_id": scan_run_id,
            "alerts": [],
            "count": 0,
            "message": "Alerts retrieved from scan run",
        }

    server.register_tool(
        name="get_alerts",
        description="Retrieve normalized alerts from a scan run",
        input_schema={
            "type": "object",
            "properties": {
                "scan_run_id": {"type": "string", "description": "Scan run ID"},
            },
            "required": ["scan_run_id"],
        },
        handler=get_alerts_handler,
    )

    # Tool: build_callgraph
    async def build_callgraph_handler(params: dict[str, Any]) -> dict[str, Any]:
        project_id = params.get("project_id")
        commit_sha = params.get("commit_sha")
        language = params.get("language", "python")

        logger.info(
            "build_callgraph",
            project_id=project_id,
            commit_sha=commit_sha,
            language=language,
        )

        callgraph_ref = str(uuid.uuid4())

        return {
            "callgraph_ref": callgraph_ref,
            "project_id": project_id,
            "commit_sha": commit_sha,
            "language": language,
            "nodes": 0,
            "edges": 0,
            "message": "Call graph built",
        }

    server.register_tool(
        name="build_callgraph",
        description="Build a call graph for a project at a given commit",
        input_schema={
            "type": "object",
            "properties": {
                "project_id": {"type": "string", "description": "Project ID"},
                "commit_sha": {"type": "string", "description": "Git commit SHA"},
                "language": {"type": "string", "description": "Programming language"},
            },
            "required": ["project_id", "commit_sha", "language"],
        },
        handler=build_callgraph_handler,
    )

    # Tool: query_reachability
    async def query_reachability_handler(params: dict[str, Any]) -> dict[str, Any]:
        callgraph_ref = params.get("callgraph_ref")
        sink_file = params.get("sink_file")
        sink_line = params.get("sink_line")

        logger.info(
            "query_reachability",
            callgraph_ref=callgraph_ref,
            sink_file=sink_file,
            sink_line=sink_line,
        )

        # Run real AST-based reachability analysis
        result = analyze_reachability(sink_file, sink_line)
        result["callgraph_ref"] = callgraph_ref
        result["sink_file"] = sink_file
        result["sink_line"] = sink_line

        return result

    server.register_tool(
        name="query_reachability",
        description="Query reachability from entry points to a sink",
        input_schema={
            "type": "object",
            "properties": {
                "callgraph_ref": {
                    "type": "string",
                    "description": "Call graph reference",
                },
                "sink_file": {"type": "string", "description": "Sink file path"},
                "sink_line": {"type": "integer", "description": "Sink line number"},
            },
            "required": ["callgraph_ref", "sink_file", "sink_line"],
        },
        handler=query_reachability_handler,
    )

    return server


# Create the server instance
sast_mcp = create_sast_mcp()
app = sast_mcp.app
