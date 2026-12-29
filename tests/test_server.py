import http.client
import json
import re
import socket
import tempfile
import unittest
from pathlib import Path

from bridge_app.audit import AuditLog
from bridge_app.confirmations import ConfirmationManager
from bridge_app.mcp import MCPProcessor
from bridge_app.server import BridgeServer, ServerConfig
from bridge_app.tools import ToolContext, build_tool_registry


class ServerTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        audit = AuditLog()
        context = ToolContext(
            audit=audit,
            confirmations=ConfirmationManager(lambda _request: True),
            allowed_roots=[Path(self.tempdir.name)],
            platform_name="linux",
        )
        self.server = BridgeServer(
            ServerConfig("127.0.0.1", 0, "test-token", ["127.0.0.1"]),
            MCPProcessor(build_tool_registry(context), audit),
            audit,
        )
        self.server.start()
        self.port = self.server.config.port

    def tearDown(self):
        self.server.stop()
        self.tempdir.cleanup()

    def post(self, path, payload, token="test-token"):
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        headers = {"Content-Type": "application/json"}
        if token is not None:
            headers["X-Bridge-Token"] = token
        connection.request("POST", path, body=json.dumps(payload), headers=headers)
        response = connection.getresponse()
        body = response.read()
        connection.close()
        return response.status, json.loads(body) if body else None

    def test_initialize_tools_and_screen_info(self):
        status, initialize = self.post("/mcp", {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        self.assertEqual(status, 200)
        self.assertEqual(initialize["result"]["serverInfo"]["name"], "bridge-app")
        status, tools = self.post("/mcp", {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
        self.assertEqual(status, 200)
        names = {tool["name"] for tool in tools["result"]["tools"]}
        self.assertIn("screen_info", names)
        status, screen = self.post("/mcp", {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "screen_info", "arguments": {}}})
        self.assertEqual(status, 200)
        self.assertFalse(screen["result"]["isError"])
        self.assertIn("device_model", screen["result"]["content"][0]["text"])

    def test_auth_and_ip_allowlist(self):
        status, _ = self.post("/mcp", {"jsonrpc": "2.0", "id": 1, "method": "ping"}, token="wrong")
        self.assertEqual(status, 401)
        self.server.config.allowed_ips = ["10.0.0.1"]
        status, _ = self.post("/mcp", {"jsonrpc": "2.0", "id": 1, "method": "ping"})
        self.assertEqual(status, 403)
        self.server.config.allowed_ips = ["127.0.0.1"]

    def test_legacy_sse_and_message(self):
        client = socket.create_connection(("127.0.0.1", self.port), timeout=5)
        client.settimeout(5)
        stream = client.makefile("rb")
        client.sendall(
            b"GET /sse HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Bridge-Token: test-token\r\n\r\n"
        )
        while True:
            line = stream.readline()
            self.assertTrue(line)
            if line in {b"\r\n", b"\n"}:
                break
        endpoint = stream.readline()
        self.assertIn(b"event: endpoint", endpoint)
        data = stream.readline().decode("utf-8")
        match = re.search(r"sessionId=([a-f0-9]+)", data)
        self.assertIsNotNone(match)
        session_id = match.group(1)
        self.assertEqual(stream.readline(), b"\n")
        status, _ = self.post(
            f"/message?sessionId={session_id}",
            {"jsonrpc": "2.0", "id": 9, "method": "ping"},
        )
        self.assertEqual(status, 202)
        event = stream.readline()
        self.assertIn(b"event: message", event)
        payload = json.loads(stream.readline().decode("utf-8").removeprefix("data: ").strip())
        self.assertEqual(payload["id"], 9)
        self.assertEqual(payload["result"], {})
        stream.close()
        client.close()


if __name__ == "__main__":
    unittest.main()
