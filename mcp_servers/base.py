"""ProveIt-SAST MCP Server Base Class."""

import hashlib
import json
import uuid
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

import structlog
from databases import Database
from fastapi import FastAPI, HTTPException, Request
from pydantic import BaseModel


class MCPTool(BaseModel):
    name: str
    description: str
    input_schema: dict[str, Any]
    handler: Callable


class MCPServer:
    """Base class for ProveIt-SAST MCP servers."""

    def __init__(
        self, name: str, port: int, version: str = "1.0.0", db: Database | None = None
    ):
        self.name = name
        self.port = port
        self.version = version
        self.tools: dict[str, MCPTool] = {}
        self.app = FastAPI(title=f"{name} MCP Server", version=version)
        self.logger = structlog.get_logger(f"mcp.{name}")
        self.db = db
        self._prev_hash: str | None = None
        self._setup_routes()

    def register_tool(
        self,
        name: str,
        description: str,
        input_schema: dict[str, Any],
        handler: Callable,
    ):
        """Register a tool on this MCP server."""
        self.tools[name] = MCPTool(
            name=name,
            description=description,
            input_schema=input_schema,
            handler=handler,
        )
        self.logger.info("tool_registered", tool=name)

    async def _get_previous_hash(self) -> str | None:
        """Get the hash of the most recent audit_log entry for hash chaining."""
        db = self.db or await self._get_default_db()
        if db is None:
            return self._prev_hash
        try:
            row = await db.fetch_one(
                "SELECT hash FROM audit_log ORDER BY created_at DESC LIMIT 1"
            )
            if row:
                return row["hash"]
        except Exception:  # noqa: BLE001, S110 — audit log table may not exist yet
            # Table may not exist yet or DB may be unavailable
            pass
        return self._prev_hash

    async def _persist_audit_log(
        self,
        actor: str,
        action: str,
        target_table: str,
        target_id: str | None,
        prev_hash: str | None,
        hash: str,
        details: dict[str, Any],
    ):
        """Persist an audit log entry with hash chaining."""
        db = self.db or await self._get_default_db()
        if db is None:
            return
        try:
            await db.execute(
                """
                INSERT INTO audit_log (id, actor, action, target_table, target_id,
                                       prev_hash, hash, details, created_at)
                VALUES (:id, :actor, :action, :target_table, :target_id,
                        :prev_hash, :hash, :details, now())
                """,
                values={
                    "id": str(uuid.uuid4()),
                    "actor": actor,
                    "action": action,
                    "target_table": target_table,
                    "target_id": target_id,
                    "prev_hash": prev_hash,
                    "hash": hash,
                    "details": json.dumps(details, default=str),
                },
            )
        except Exception as e:  # noqa: BLE001 — audit log persistence failures are logged
            self.logger.error("audit_log_persistence_failed", error=str(e))

    @staticmethod
    async def _get_default_db() -> Database | None:
        """Lazily create a default database connection for audit log persistence."""
        try:
            db = Database("postgresql://postgres:postgres@localhost:5432/proveit_sast")
            await db.connect()
            return db
        except Exception:  # noqa: BLE001 — default DB connection failures return None
            return None

    def _setup_routes(self):
        @self.app.get("/health")
        async def health():
            return {
                "status": "healthy",
                "server": self.name,
                "version": self.version,
                "tools": list(self.tools.keys()),
            }

        @self.app.get("/tools")
        async def list_tools():
            return {
                "server": self.name,
                "tools": [
                    {
                        "name": t.name,
                        "description": t.description,
                        "input_schema": t.input_schema,
                    }
                    for t in self.tools.values()
                ],
            }

        @self.app.post("/tools/{tool_name}")
        async def call_tool(tool_name: str, request: Request):
            if tool_name not in self.tools:
                raise HTTPException(
                    status_code=404, detail=f"Tool {tool_name} not found"
                )
            tool = self.tools[tool_name]
            body = await request.json()

            # Audit log the call
            actor = body.get("actor", "unknown")
            tool_input = {k: v for k, v in body.items() if k != "actor"}

            self.logger.info(
                "mcp_tool_called",
                server=self.name,
                tool=tool_name,
                actor=actor,
                input=tool_input,
            )

            try:
                result = tool.handler(tool_input)
                if hasattr(result, "__await__"):
                    result = await result

                # Get previous hash for chaining
                prev_hash = await self._get_previous_hash()

                # Compute audit hash incorporating previous hash
                audit_data = {
                    "server": self.name,
                    "tool": tool_name,
                    "actor": actor,
                    "input": tool_input,
                    "output": result,
                    "prev_hash": prev_hash,
                    "timestamp": datetime.now(UTC).isoformat(),
                }
                audit_hash = hashlib.sha256(
                    json.dumps(audit_data, sort_keys=True, default=str).encode()
                ).hexdigest()

                # Persist to audit_log table if database is available
                db = self.db or await self._get_default_db()
                if db is not None:
                    await self._persist_audit_log(
                        actor=actor,
                        action=tool_name,
                        target_table="mcp_tool_call",
                        target_id=None,
                        prev_hash=prev_hash,
                        hash=audit_hash,
                        details=audit_data,
                    )
                self._prev_hash = audit_hash

                self.logger.info(
                    "mcp_tool_completed",
                    server=self.name,
                    tool=tool_name,
                    actor=actor,
                    audit_hash=audit_hash,
                )

                return {
                    "success": True,
                    "result": result,
                    "audit_hash": audit_hash,
                    "timestamp": datetime.now(UTC).isoformat(),
                }
            except Exception as e:  # noqa: BLE001 — MCP tool execution errors are logged and re-raised
                self.logger.error(
                    "mcp_tool_error",
                    server=self.name,
                    tool=tool_name,
                    actor=actor,
                    error=str(e),
                )
                raise HTTPException(status_code=500, detail=str(e))

    def run(self):
        """Run the MCP server."""
        import uvicorn

        uvicorn.run(self.app, host="0.0.0.0", port=self.port)
