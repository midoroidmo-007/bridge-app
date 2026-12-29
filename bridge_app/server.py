from __future__ import annotations

import json
import queue
import threading
import uuid
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, urlsplit

from .audit import AuditLog
from .mcp import MCPProcessor
from .security import is_allowed_ip, parse_networks, verify_token

MAX_BODY_BYTES = 1024 * 1024


@dataclass
class ServerConfig:
    bind_ip: str
    port: int = 8765
    token: str = ""
    allowed_ips: list[str] = field(default_factory=list)


class SSEHub:
    def __init__(self):
        self._clients: dict[str, queue.Queue] = {}
        self._lock = threading.Lock()

    def create(self) -> tuple[str, queue.Queue]:
        session_id = uuid.uuid4().hex
        client_queue: queue.Queue = queue.Queue()
        with self._lock:
            self._clients[session_id] = client_queue
        return session_id, client_queue

    def has(self, session_id: str) -> bool:
        with self._lock:
            return session_id in self._clients

    def publish(self, session_id: str, message: dict[str, Any]) -> None:
        with self._lock:
            client_queue = self._clients.get(session_id)
        if client_queue is not None:
            client_queue.put(message)

    def remove(self, session_id: str) -> None:
        with self._lock:
            self._clients.pop(session_id, None)

    def close_all(self) -> None:
        with self._lock:
            clients = list(self._clients.values())
            self._clients.clear()
        for client_queue in clients:
            client_queue.put(None)


class BridgeHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class BridgeServer:
    def __init__(self, config: ServerConfig, processor: MCPProcessor, audit: AuditLog):
        self.config = config
        self.processor = processor
        self.audit = audit
        self.hub = SSEHub()
        self.httpd: BridgeHTTPServer | None = None
        self.thread: threading.Thread | None = None
        self._running = threading.Event()

    @property
    def running(self) -> bool:
        return self._running.is_set()

    def start(self) -> None:
        if self.running:
            return
        if not self.config.token:
            raise ValueError("A non-empty token is required")
        if not parse_networks(self.config.allowed_ips):
            raise ValueError("At least one allowed IP or CIDR is required")
        self.httpd = BridgeHTTPServer((self.config.bind_ip, self.config.port), BridgeRequestHandler)
        self.httpd.bridge_server = self
        self.config.port = self.httpd.server_address[1]
        self._running.set()
        self.thread = threading.Thread(target=self.httpd.serve_forever, name="bridge-http", daemon=True)
        self.thread.start()
        self.audit.record("server_started", ip=self.config.bind_ip, port=self.config.port)

    def stop(self) -> None:
        if not self.running:
            return
        self._running.clear()
        self.hub.close_all()
        if self.httpd is not None:
            self.httpd.shutdown()
            self.httpd.server_close()
        if self.thread is not None:
            self.thread.join(timeout=5)
        self.httpd = None
        self.thread = None
        self.audit.record("server_stopped", ip=self.config.bind_ip, port=self.config.port)

    def status(self) -> dict[str, Any]:
        base = f"http://{self.config.bind_ip}:{self.config.port}"
        return {
            "running": self.running,
            "ip": self.config.bind_ip,
            "port": self.config.port,
            "allowed_ips": list(self.config.allowed_ips),
            "mcp_urls": {"streamable_http": base + "/mcp", "sse": base + "/sse", "message": base + "/message"},
        }


class BridgeRequestHandler(BaseHTTPRequestHandler):
    server_version = "BridgeApp/1.0"
    protocol_version = "HTTP/1.1"

    @property
    def bridge(self) -> BridgeServer:
        return self.server.bridge_server

    def log_message(self, format: str, *args: Any) -> None:
        return

    def _path(self) -> str:
        return urlsplit(self.path).path

    def _query(self) -> dict[str, list[str]]:
        return parse_qs(urlsplit(self.path).query)

    def _client_ip(self) -> str:
        return self.client_address[0]

    def _log(self, status: int) -> None:
        self.bridge.audit.record(
            "http_request",
            method=self.command,
            path=self._path(),
            client_ip=self._client_ip(),
            status=status,
        )

    def _send_json(self, status: int, value: Any) -> None:
        body = json.dumps(value, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass
        self._log(status)

    def _send_empty(self, status: int) -> None:
        self.send_response(status)
        self.send_header("Content-Length", "0")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self._log(status)

    def _provided_token(self) -> str:
        header_token = self.headers.get("X-Bridge-Token")
        if header_token:
            return header_token
        authorization = self.headers.get("Authorization", "")
        if authorization.lower().startswith("bearer "):
            return authorization[7:].strip()
        if self._path() in {"/sse", "/message"}:
            return self._query().get("token", [""])[0]
        return ""

    def _check_auth(self) -> bool:
        networks = parse_networks(self.bridge.config.allowed_ips)
        if not is_allowed_ip(self._client_ip(), networks):
            self._send_json(403, {"error": "Client IP is not allowed"})
            return False
        if not verify_token(self._provided_token(), self.bridge.config.token):
            self._send_json(401, {"error": "Invalid or missing token"})
            return False
        return True

    def _read_json(self) -> Any:
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError as exc:
            raise ValueError("Invalid Content-Length") from exc
        if length <= 0:
            raise ValueError("Request body is required")
        if length > MAX_BODY_BYTES:
            raise ValueError("Request body is too large")
        body = self.rfile.read(length)
        try:
            return json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError("Invalid JSON body") from exc

    def do_POST(self) -> None:
        path = self._path()
        if path not in {"/mcp", "/message"}:
            self._send_json(404, {"error": "Not found"})
            return
        if not self._check_auth():
            return
        try:
            message = self._read_json()
        except ValueError as exc:
            self._send_json(400, {"error": str(exc)})
            return
        if path == "/mcp":
            response = self.bridge.processor.handle(message)
            if response is None:
                self._send_empty(202)
            else:
                self._send_json(200, response)
            return
        session_id = self._query().get("sessionId", [""])[0]
        if not session_id or not self.bridge.hub.has(session_id):
            self._send_json(404, {"error": "Unknown SSE session"})
            return
        response = self.bridge.processor.handle(message)
        if response is not None:
            self.bridge.hub.publish(session_id, response)
        self._send_empty(202)

    def do_GET(self) -> None:
        path = self._path()
        if path == "/mcp":
            self._send_json(405, {"error": "Use POST /mcp"})
            return
        if path != "/sse":
            self._send_json(404, {"error": "Not found"})
            return
        if not self._check_auth():
            return
        session_id, client_queue = self.bridge.hub.create()
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "keep-alive")
        self.end_headers()
        self._log(200)
        try:
            self.wfile.write(f"event: endpoint\ndata: /message?sessionId={session_id}\n\n".encode("utf-8"))
            self.wfile.flush()
            while self.bridge.running:
                try:
                    item = client_queue.get(timeout=15)
                except queue.Empty:
                    self.wfile.write(b": keepalive\n\n")
                    self.wfile.flush()
                    continue
                if item is None:
                    break
                payload = json.dumps(item, ensure_ascii=False)
                self.wfile.write(f"event: message\ndata: {payload}\n\n".encode("utf-8"))
                self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError):
            pass
        finally:
            self.bridge.hub.remove(session_id)
