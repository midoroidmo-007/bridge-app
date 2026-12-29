from __future__ import annotations

import base64
import json
import re
import subprocess
from typing import Any

from .security import contains_secret, redact_text
from .tools import ToolContext, ToolError, ToolRegistry, _object_schema, text_content


def _powershell(context: ToolContext, operation: str, script: str) -> str:
    context.audit.record("command_start", operation=operation, platform="windows")
    try:
        result = subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script],
            capture_output=True,
            text=True,
            errors="replace",
            timeout=15,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise ToolError(f"PowerShell failed: {redact_text(str(exc))}") from exc
    context.audit.record("command_finished", operation=operation, platform="windows", exit_code=result.returncode)
    if result.returncode != 0:
        raise ToolError(f"PowerShell failed: {redact_text(result.stderr.strip())}")
    return result.stdout


def _encoded_text(value: str) -> str:
    return base64.b64encode(value.encode("utf-16le")).decode("ascii")


def windows_list_processes(arguments: dict[str, Any], context: ToolContext) -> list[dict[str, str]]:
    del arguments
    try:
        import psutil

        processes = [
            {"pid": process.info["pid"], "name": process.info["name"]}
            for process in psutil.process_iter(["pid", "name"])
            if process.info.get("pid") is not None and process.info.get("name")
        ][:500]
        return text_content({"processes": processes, "count": len(processes)})
    except (ImportError, OSError):
        output = _powershell(
            context,
            "list_processes",
            "Get-Process | Select-Object Id,ProcessName | ConvertTo-Json -Compress",
        )
        try:
            parsed = json.loads(output)
            if isinstance(parsed, dict):
                parsed = [parsed]
            processes = [
                {"pid": item.get("Id"), "name": item.get("ProcessName")}
                for item in parsed[:500]
            ]
            return text_content({"processes": processes, "count": len(processes)})
        except (ValueError, TypeError) as exc:
            raise ToolError("Could not parse the process list") from exc


def windows_open_app(arguments: dict[str, Any], context: ToolContext) -> list[dict[str, str]]:
    target = arguments.get("target")
    if not isinstance(target, str) or not target.strip():
        raise ToolError("target must be a non-empty string")
    if not context.confirmations.require_operation("open_app", f"Open application: {target}"):
        raise ToolError("Opening the application was not confirmed")
    encoded = _encoded_text(target)
    script = f"$p=[System.Text.Encoding]::Unicode.GetString([Convert]::FromBase64String('{encoded}')); Start-Process -FilePath $p"
    _powershell(context, "open_app", script)
    return text_content({"opened": target})


def windows_clipboard_read(arguments: dict[str, Any], context: ToolContext) -> list[dict[str, str]]:
    del arguments
    if not context.confirmations.require_operation(
        "clipboard_read",
        "Read the Windows clipboard",
        "Clipboard contents may contain private information.",
    ):
        raise ToolError("Clipboard read was not confirmed")
    value = _powershell(context, "clipboard_read", "Get-Clipboard -Raw")
    if contains_secret(value):
        raise ToolError("Refusing to return possible secret clipboard content")
    return text_content({"content": value})


def windows_clipboard_write(arguments: dict[str, Any], context: ToolContext) -> list[dict[str, str]]:
    content = arguments.get("content")
    if not isinstance(content, str):
        raise ToolError("content must be a string")
    if len(content.encode("utf-8")) > 1024 * 1024:
        raise ToolError("Clipboard content exceeds the size limit")
    if contains_secret(content):
        raise ToolError("Refusing to write possible secret clipboard content")
    if not context.confirmations.require_operation("clipboard_write", "Write the Windows clipboard"):
        raise ToolError("Clipboard write was not confirmed")
    encoded = _encoded_text(content)
    script = f"$c=[System.Text.Encoding]::Unicode.GetString([Convert]::FromBase64String('{encoded}')); Set-Clipboard -Value $c"
    _powershell(context, "clipboard_write", script)
    context.audit.record("clipboard_written", platform="windows", bytes=len(content.encode("utf-8")))
    return text_content({"written": True, "bytes": len(content.encode("utf-8"))})


def _android_input(context: ToolContext, operation: str, arguments: list[str], details: dict | None = None) -> None:
    context.audit.record("command_start", operation=operation, platform="android", details=details or {})
    try:
        result = subprocess.run(["input", *arguments], capture_output=True, text=True, errors="replace", timeout=10)
    except (OSError, subprocess.SubprocessError) as exc:
        raise ToolError(f"Android input command failed: {redact_text(str(exc))}") from exc
    context.audit.record("command_finished", operation=operation, platform="android", exit_code=result.returncode)
    if result.returncode != 0:
        raise ToolError(f"Android input command failed: {redact_text(result.stderr.strip())}")


def _integer(arguments: dict[str, Any], name: str, default: int | None = None) -> int:
    value = arguments.get(name, default)
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ToolError(f"{name} must be a non-negative integer")
    return value


def android_tap(arguments: dict[str, Any], context: ToolContext) -> list[dict[str, str]]:
    x = _integer(arguments, "x")
    y = _integer(arguments, "y")
    if not context.confirmations.require_operation("tap", f"Tap screen at ({x}, {y})"):
        raise ToolError("Tap was not confirmed")
    _android_input(context, "tap", ["tap", str(x), str(y)], {"x": x, "y": y})
    return text_content({"tapped": {"x": x, "y": y}})


def android_swipe(arguments: dict[str, Any], context: ToolContext) -> list[dict[str, str]]:
    x1 = _integer(arguments, "x1")
    y1 = _integer(arguments, "y1")
    x2 = _integer(arguments, "x2")
    y2 = _integer(arguments, "y2")
    duration = _integer(arguments, "duration", 300)
    if not context.confirmations.require_operation("swipe", f"Swipe from ({x1}, {y1}) to ({x2}, {y2})"):
        raise ToolError("Swipe was not confirmed")
    _android_input(context, "swipe", ["swipe", str(x1), str(y1), str(x2), str(y2), str(duration)], {"x1": x1, "y1": y1, "x2": x2, "y2": y2, "duration": duration})
    return text_content({"swiped": True})


def android_key(arguments: dict[str, Any], context: ToolContext) -> list[dict[str, str]]:
    key = arguments.get("key")
    if isinstance(key, bool) or not isinstance(key, (int, str)):
        raise ToolError("key must be an integer key code or KEYCODE name")
    key_text = str(key)
    if not re.fullmatch(r"(?:[0-9]+|KEYCODE_[A-Z0-9_]+)", key_text):
        raise ToolError("Invalid Android key code")
    if not context.confirmations.require_operation("key", f"Send key: {key_text}"):
        raise ToolError("Key event was not confirmed")
    _android_input(context, "key", ["keyevent", key_text], {"key": key_text})
    return text_content({"key": key_text})


def android_text_input(arguments: dict[str, Any], context: ToolContext) -> list[dict[str, str]]:
    text = arguments.get("text")
    if not isinstance(text, str):
        raise ToolError("text must be a string")
    if contains_secret(text):
        raise ToolError("Refusing to input possible secret text")
    if not context.confirmations.require_operation("text_input", "Input text into the focused Android field"):
        raise ToolError("Text input was not confirmed")
    _android_input(context, "text_input", ["text", text])
    return text_content({"input": True, "characters": len(text)})


def android_notifications(arguments: dict[str, Any], context: ToolContext) -> list[dict[str, str]]:
    del arguments
    if not context.confirmations.require_operation(
        "notifications",
        "Read recent Android notification titles",
        "Notification titles may contain private information.",
    ):
        raise ToolError("Reading notifications was not confirmed")
    try:
        result = subprocess.run(["dumpsys", "notification"], capture_output=True, text=True, errors="replace", timeout=10)
    except (OSError, subprocess.SubprocessError) as exc:
        raise ToolError(f"Could not read notifications: {redact_text(str(exc))}") from exc
    if result.returncode != 0:
        raise ToolError("Could not read notifications")
    titles = [line.strip() for line in result.stdout.splitlines() if "title" in line.lower()][:50]
    joined = "\n".join(titles)
    if contains_secret(joined):
        raise ToolError("Refusing to return possible secret notification content")
    context.audit.record("notifications_read", platform="android", count=len(titles))
    return text_content({"notifications": titles})


def android_open_app(arguments: dict[str, Any], context: ToolContext) -> list[dict[str, str]]:
    package = arguments.get("package")
    if not isinstance(package, str) or not re.fullmatch(r"[A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)+", package):
        raise ToolError("package must be a valid Android package name")
    if not context.confirmations.require_operation("open_app", f"Open Android app: {package}"):
        raise ToolError("Opening the application was not confirmed")
    context.audit.record("command_start", operation="open_app", platform="android", package=package)
    try:
        result = subprocess.run(
            ["monkey", "-p", package, "-c", "android.intent.category.LAUNCHER", "1"],
            capture_output=True,
            text=True,
            errors="replace",
            timeout=15,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise ToolError(f"Could not open app: {redact_text(str(exc))}") from exc
    context.audit.record("command_finished", operation="open_app", platform="android", exit_code=result.returncode)
    if result.returncode != 0:
        raise ToolError("Could not open app")
    return text_content({"opened": package})


def register_platform_tools(registry: ToolRegistry, platform_name: str) -> None:
    if platform_name == "windows":
        registry.register("list_processes", "List Windows processes with PID and name.", _object_schema({}), windows_list_processes)
        registry.register("open_app", "Open a Windows application after confirmation.", _object_schema({"target": {"type": "string"}}, ["target"]), windows_open_app)
        registry.register("clipboard_read", "Read the Windows clipboard after confirmation, with secret-content protection.", _object_schema({}), windows_clipboard_read)
        registry.register("clipboard_write", "Write the Windows clipboard after confirmation, with secret-content protection.", _object_schema({"content": {"type": "string"}}, ["content"]), windows_clipboard_write)
    elif platform_name == "android":
        registry.register("tap", "Tap the Android screen after confirmation.", _object_schema({"x": {"type": "integer", "minimum": 0}, "y": {"type": "integer", "minimum": 0}}, ["x", "y"]), android_tap)
        registry.register(
            "swipe",
            "Swipe on the Android screen after confirmation.",
            _object_schema(
                {
                    "x1": {"type": "integer", "minimum": 0},
                    "y1": {"type": "integer", "minimum": 0},
                    "x2": {"type": "integer", "minimum": 0},
                    "y2": {"type": "integer", "minimum": 0},
                    "duration": {"type": "integer", "minimum": 0, "default": 300},
                },
                ["x1", "y1", "x2", "y2"],
            ),
            android_swipe,
        )
        registry.register("key", "Send an Android key event after confirmation.", _object_schema({"key": {"type": ["integer", "string"]}}, ["key"]), android_key)
        registry.register("text_input", "Input text into the focused Android field after confirmation.", _object_schema({"text": {"type": "string"}}, ["text"]), android_text_input)
        registry.register("notifications", "Read recent Android notification titles after confirmation.", _object_schema({}), android_notifications)
        registry.register("open_app", "Open an Android app by package name after confirmation.", _object_schema({"package": {"type": "string"}}, ["package"]), android_open_app)
