from __future__ import annotations

from typing import Any

from . import __version__
from .audit import AuditLog
from .security import redact_text
from .tools import ToolError, ToolRegistry

PROTOCOL_VERSION = "2024-11-05"


class MCPProcessor:
    def __init__(self, registry: ToolRegistry, audit: AuditLog):
        self.registry = registry
        self.audit = audit

    def _result(self, request_id: Any, result: Any) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": request_id, "result": result}

    def _error(self, request_id: Any, code: int, message: str) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": request_id, "error": {"code": code, "message": redact_text(message)}}

    def handle(self, message: Any) -> dict[str, Any] | None:
        if not isinstance(message, dict):
            return self._error(None, -32600, "Invalid Request")
        request_id = message.get("id")
        has_id = "id" in message
        method = message.get("method")
        if message.get("jsonrpc") != "2.0" or not isinstance(method, str):
            return self._error(request_id if has_id else None, -32600, "Invalid Request")
        self.audit.record("mcp_request", method=method, request_id=request_id if has_id else None)
        if method.startswith("notifications/"):
            return None
        try:
            if method == "initialize":
                response = self._result(
                    request_id,
                    {
                        "protocolVersion": PROTOCOL_VERSION,
                        "capabilities": {"tools": {"listChanged": False}},
                        "serverInfo": {"name": "bridge-app", "version": __version__},
                        "instructions": "Local private-network MCP bridge. Protected tools require confirmation in the app UI.",
                    },
                )
            elif method == "ping":
                response = self._result(request_id, {})
            elif method == "tools/list":
                response = self._result(request_id, {"tools": self.registry.list_tools()})
            elif method == "tools/call":
                params = message.get("params")
                if not isinstance(params, dict) or not isinstance(params.get("name"), str):
                    response = self._error(request_id, -32602, "Invalid params: tool name is required")
                else:
                    name = params["name"]
                    arguments = params.get("arguments", {})
                    try:
                        result = self.registry.call(name, arguments)
                        response = self._result(request_id, result)
                    except ToolError as exc:
                        response = self._error(request_id, -32602, str(exc))
            else:
                response = self._error(request_id, -32601, f"Method not found: {method}")
        except Exception as exc:
            response = self._error(request_id, -32603, f"Internal error: {redact_text(str(exc))}")
        self.audit.record("mcp_response", method=method, request_id=request_id if has_id else None)
        return response if has_id else None
