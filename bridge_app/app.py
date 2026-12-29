from __future__ import annotations

import threading
from pathlib import Path

from kivy.app import App
from kivy.clock import Clock
from kivy.metrics import dp
from kivy.uix.boxlayout import BoxLayout
from kivy.uix.button import Button
from kivy.uix.label import Label
from kivy.uix.popup import Popup
from kivy.uix.textinput import TextInput

from .audit import AuditLog
from .confirmations import ConfirmationManager, ConfirmationRequest
from .mcp import MCPProcessor
from .platform_info import current_platform, resolve_tailscale_ip
from .security import validate_tailscale_config
from .server import BridgeServer, ServerConfig
from .tools import ToolContext, build_tool_registry


class BridgeApp(App):
    def build(self):
        self.title = "Bridge App"
        self.server: BridgeServer | None = None
        self.audit: AuditLog | None = None
        self.last_status = None
        root = BoxLayout(orientation="vertical", padding=dp(12), spacing=dp(8))
        self.status_label = Label(text="Status: stopped", size_hint_y=None, height=dp(210))
        root.add_widget(self.status_label)
        self.token_input = TextInput(hint_text="Secret token (memory only)", password=True, size_hint_y=None, height=dp(42))
        root.add_widget(self.token_input)
        self.allowed_input = TextInput(hint_text="Allowed Tailscale IPs or CIDR, comma separated", size_hint_y=None, height=dp(42))
        root.add_widget(self.allowed_input)
        self.port_input = TextInput(text="8765", input_filter="int", size_hint_y=None, height=dp(42))
        root.add_widget(self.port_input)
        buttons = BoxLayout(size_hint_y=None, height=dp(42), spacing=dp(8))
        start_button = Button(text="Start")
        start_button.bind(on_press=self.start_server)
        stop_button = Button(text="Stop")
        stop_button.bind(on_press=self.stop_server)
        buttons.add_widget(start_button)
        buttons.add_widget(stop_button)
        root.add_widget(buttons)
        self.log_input = TextInput(readonly=True, multiline=True, hint_text="Audit log")
        root.add_widget(self.log_input)
        Clock.schedule_interval(self.refresh, 2)
        return root

    def _allowed_roots(self) -> list[Path]:
        data_dir = Path(self.user_data_dir)
        roots = [data_dir / "files"]
        if current_platform() == "windows":
            roots.append(Path.home() / "Documents" / "BridgeApp")
        elif current_platform() == "android":
            roots.append(Path("/storage/emulated/0/Android/data/org.bridgeapp/files"))
        existing = []
        for root in roots:
            try:
                root.mkdir(parents=True, exist_ok=True)
                existing.append(root)
            except OSError:
                continue
        return existing or [data_dir]

    def start_server(self, *_args) -> None:
        token = self.token_input.text
        allowed_ips = [item.strip() for item in self.allowed_input.text.split(",") if item.strip()]
        try:
            port = int(self.port_input.text)
        except ValueError:
            self._show_error("Port must be an integer")
            return
        if not token:
            self._show_error("Enter a secret token")
            return
        bind_ip = resolve_tailscale_ip()
        if not bind_ip:
            self._show_error("Tailscale IP not found. Connect Tailscale and try again.")
            return
        try:
            validate_tailscale_config(bind_ip, allowed_ips)
        except ValueError as exc:
            self._show_error(str(exc))
            return
        try:
            data_dir = Path(self.user_data_dir)
            audit = AuditLog(data_dir / "bridge.log")
            confirmations = ConfirmationManager(self._confirm)
            context = ToolContext(
                audit=audit,
                confirmations=confirmations,
                allowed_roots=self._allowed_roots(),
                platform_name=current_platform(),
            )
            processor = MCPProcessor(build_tool_registry(context), audit)
            server = BridgeServer(ServerConfig(bind_ip, port, token, allowed_ips), processor, audit)
            server.start()
        except Exception as exc:
            self._show_error(str(exc))
            return
        self.server = server
        self.audit = audit
        self.last_status = server.status()
        self.token_input.text = ""
        self._update_status()

    def stop_server(self, *_args) -> None:
        if self.server is not None:
            self.server.stop()
            self.last_status = self.server.status()
            self.server = None
        self.token_input.text = ""
        self._update_status()

    def _update_status(self) -> None:
        status = self.last_status or {"running": False}
        lines = [f"Status: {'running' if status.get('running') else 'stopped'}"]
        if status.get("ip"):
            lines.append(f"Bind IP: {status['ip']}")
            lines.append(f"Port: {status['port']}")
            lines.append(f"Allowed IPs: {', '.join(status.get('allowed_ips', []))}")
            urls = status.get("mcp_urls", {})
            lines.append(f"POST {urls.get('streamable_http', '')}")
            lines.append(f"GET {urls.get('sse', '')}")
            lines.append(f"POST {urls.get('message', '')}")
        self.status_label.text = "\n".join(lines)

    def refresh(self, *_args) -> None:
        if self.server is not None:
            self.last_status = self.server.status()
        self._update_status()
        if self.audit is not None:
            self.log_input.text = "\n".join(self.audit.recent_lines())

    def _show_error(self, message: str) -> None:
        content = BoxLayout(orientation="vertical", padding=dp(12), spacing=dp(8))
        content.add_widget(Label(text=message))
        ok_button = Button(text="OK", size_hint_y=None, height=dp(42))
        content.add_widget(ok_button)
        popup = Popup(title="Bridge App", content=content, size_hint=(0.8, 0.4))
        ok_button.bind(on_press=popup.dismiss)
        popup.open()

    def _confirm(self, request: ConfirmationRequest) -> bool:
        finished = threading.Event()
        result = {"approved": False}

        def show_popup(_dt) -> None:
            content = BoxLayout(orientation="vertical", padding=dp(12), spacing=dp(8))
            title = "Dangerous operation warning" if request.dangerous else "Confirmation required"
            content.add_widget(Label(text=request.summary))
            if request.details:
                content.add_widget(Label(text=request.details))
            buttons = BoxLayout(size_hint_y=None, height=dp(42), spacing=dp(8))
            approve_text = "I understand and allow" if request.dangerous else "Allow"
            approve_button = Button(text=approve_text)
            deny_button = Button(text="Deny")

            def approve(*_args) -> None:
                result["approved"] = True
                finished.set()
                popup.dismiss()

            def deny(*_args) -> None:
                result["approved"] = False
                finished.set()
                popup.dismiss()

            approve_button.bind(on_press=approve)
            deny_button.bind(on_press=deny)
            buttons.add_widget(approve_button)
            buttons.add_widget(deny_button)
            content.add_widget(buttons)
            popup = Popup(title=title, content=content, size_hint=(0.9, 0.5))
            popup.bind(on_dismiss=lambda *_args: finished.set())
            popup.open()

        Clock.schedule_once(show_popup)
        finished.wait(timeout=120)
        return result["approved"]

    def on_stop(self) -> None:
        if self.server is not None:
            self.server.stop()
            self.server = None


def main() -> None:
    BridgeApp().run()
