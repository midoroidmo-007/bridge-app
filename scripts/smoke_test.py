from __future__ import annotations

import http.client
import json
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from bridge_app.audit import AuditLog
from bridge_app.confirmations import ConfirmationManager
from bridge_app.mcp import MCPProcessor
from bridge_app.server import BridgeServer, ServerConfig
from bridge_app.tools import ToolContext, build_tool_registry


def post(port: int, payload: dict) -> tuple[int, dict]:
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    connection.request(
        "POST",
        "/mcp",
        body=json.dumps(payload),
        headers={"Content-Type": "application/json", "X-Bridge-Token": "smoke-test-token"},
    )
    response = connection.getresponse()
    body = response.read()
    connection.close()
    return response.status, json.loads(body) if body else {}


def main() -> None:
    with tempfile.TemporaryDirectory() as tempdir:
        audit = AuditLog()
        context = ToolContext(
            audit=audit,
            confirmations=ConfirmationManager(lambda _request: True),
            allowed_roots=[Path(tempdir)],
            platform_name="linux",
        )
        server = BridgeServer(
            ServerConfig("127.0.0.1", 0, "smoke-test-token", ["127.0.0.1"]),
            MCPProcessor(build_tool_registry(context), audit),
            audit,
        )
        server.start()
        try:
            port = server.config.port
            checks = [
                ("initialize", {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
                ("tools/list", {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}),
                ("tools/call screen_info", {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "screen_info", "arguments": {}}}),
            ]
            for name, payload in checks:
                status, body = post(port, payload)
                print(f"=== {name} ===")
                print(f"HTTP {status}")
                print(json.dumps(body, ensure_ascii=False, indent=2))
                if status != 200 or "error" in body:
                    raise SystemExit(1)
            screen = post(port, checks[-1][1])[1]
            if screen.get("result", {}).get("isError"):
                raise SystemExit(1)
            print("SMOKE TEST PASSED")
        finally:
            server.stop()


if __name__ == "__main__":
    main()
