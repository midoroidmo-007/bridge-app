from __future__ import annotations

import base64
import json
import os
import shutil
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from . import platform_info
from .audit import AuditLog
from .confirmations import ConfirmationManager
from .security import contains_secret, is_dangerous_command, is_sensitive_path, redact_text


class ToolError(Exception):
    pass


def text_content(value: Any) -> list[dict[str, str]]:
    if isinstance(value, str):
        text = value
    else:
        text = json.dumps(value, ensure_ascii=False, indent=2, default=str)
    return [{"type": "text", "text": text}]


def image_content(data: bytes, mime_type: str = "image/png") -> list[dict[str, str]]:
    return [{"type": "image", "data": base64.b64encode(data).decode("ascii"), "mimeType": mime_type}]


@dataclass
class ToolContext:
    audit: AuditLog
    confirmations: ConfirmationManager
    allowed_roots: list[Path]
    platform_name: str
    max_file_bytes: int = 1024 * 1024
    max_exec_output: int = 64 * 1024
    max_screenshot_bytes: int = 10 * 1024 * 1024


@dataclass
class Tool:
    name: str
    description: str
    input_schema: dict[str, Any]
    handler: Callable[[dict[str, Any], ToolContext], list[dict[str, str]]]


class ToolRegistry:
    def __init__(self, context: ToolContext):
        self.context = context
        self._tools: dict[str, Tool] = {}

    def register(self, name: str, description: str, input_schema: dict[str, Any], handler: Callable[[dict[str, Any], ToolContext], list[dict[str, str]]]) -> None:
        self._tools[name] = Tool(name=name, description=description, input_schema=input_schema, handler=handler)

    def list_tools(self) -> list[dict[str, Any]]:
        return [
            {
                "name": tool.name,
                "description": tool.description,
                "inputSchema": tool.input_schema,
            }
            for tool in self._tools.values()
        ]

    def call(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        tool = self._tools.get(name)
        if tool is None:
            raise ToolError(f"Unknown tool: {name}")
        if not isinstance(arguments, dict):
            raise ToolError("Tool arguments must be an object")
        self.context.audit.record("tool_call", tool=name, argument_keys=sorted(arguments.keys()))
        try:
            content = tool.handler(arguments, self.context)
            return {"content": content, "isError": False}
        except ToolError as exc:
            message = redact_text(str(exc))
            self.context.audit.record("tool_error", tool=name, error=message)
            return {"content": text_content(message), "isError": True}
        except Exception as exc:
            message = redact_text(str(exc)) or exc.__class__.__name__
            self.context.audit.record("tool_error", tool=name, error=message)
            return {"content": text_content(message), "isError": True}


def _object_schema(properties: dict[str, Any], required: list[str] | None = None) -> dict[str, Any]:
    return {
        "type": "object",
        "properties": properties,
        "required": required or [],
        "additionalProperties": False,
    }


def _resolve_path(raw_path: Any, context: ToolContext) -> Path:
    if not isinstance(raw_path, str) or not raw_path.strip():
        raise ToolError("A non-empty path is required")
    candidate = Path(raw_path).expanduser()
    roots = [root.resolve() for root in context.allowed_roots]
    if not candidate.is_absolute():
        if not roots:
            raise ToolError("No allowed file roots are configured")
        candidate = roots[0] / candidate
    resolved = candidate.resolve()
    for root in roots:
        try:
            resolved.relative_to(root)
            return resolved
        except ValueError:
            continue
    raise ToolError("Path is outside the allowed file roots")


def _require_safe_file_path(path: Path) -> None:
    if is_sensitive_path(path):
        raise ToolError("Refusing to access a sensitive file")


def _output_text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return str(value)


def _truncate(value: str, limit: int) -> str:
    if len(value) <= limit:
        return value
    return value[:limit] + "\n[truncated]"


def screen_info_tool(arguments: dict[str, Any], context: ToolContext) -> list[dict[str, str]]:
    del arguments
    return text_content(
        {
            "platform": context.platform_name,
            "device_model": platform_info.device_model(),
            "os_version": platform_info.platform.platform(),
            "battery": platform_info.battery_info(),
            "storage": platform_info.storage_info(),
            "network": platform_info.network_info(),
            "uptime_seconds": platform_info.uptime_seconds(),
        }
    )


def exec_tool(arguments: dict[str, Any], context: ToolContext) -> list[dict[str, str]]:
    command = arguments.get("command")
    if not isinstance(command, str) or not command.strip():
        raise ToolError("command must be a non-empty string")
    timeout_ms = arguments.get("timeout_ms", 10000)
    if isinstance(timeout_ms, bool) or not isinstance(timeout_ms, int):
        raise ToolError("timeout_ms must be an integer")
    timeout_ms = max(100, min(30000, timeout_ms))
    dangerous = is_dangerous_command(command)
    if not context.confirmations.require_exec(command, dangerous):
        raise ToolError("Execution was not confirmed")
    context.audit.record("command_start", command=command, dangerous=dangerous)
    if context.platform_name == "windows":
        process_command = ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", command]
    elif context.platform_name == "android":
        process_command = ["sh", "-c", command]
    else:
        process_command = ["/bin/sh", "-c", command]
    timed_out = False
    try:
        completed = subprocess.run(
            process_command,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=timeout_ms / 1000,
        )
        exit_code = completed.returncode
        stdout = completed.stdout
        stderr = completed.stderr
    except subprocess.TimeoutExpired as exc:
        timed_out = True
        exit_code = None
        stdout = _output_text(exc.stdout)
        stderr = _output_text(exc.stderr)
    except OSError as exc:
        raise ToolError(f"Could not start command: {redact_text(str(exc))}") from exc
    stdout = _truncate(stdout, context.max_exec_output)
    stderr = _truncate(stderr, context.max_exec_output)
    context.audit.record("command_finished", command=command, exit_code=exit_code, timed_out=timed_out)
    return text_content(
        {
            "stdout": stdout,
            "stderr": stderr,
            "exit_code": exit_code,
            "timed_out": timed_out,
            "dangerous": dangerous,
        }
    )


def file_list_tool(arguments: dict[str, Any], context: ToolContext) -> list[dict[str, str]]:
    path = _resolve_path(arguments.get("path", "."), context)
    if not path.exists():
        raise ToolError("Path does not exist")
    if not path.is_dir():
        raise ToolError("Path is not a directory")
    entries = []
    with os.scandir(path) as scanner:
        for entry in scanner:
            try:
                stat = entry.stat(follow_symlinks=False)
                entries.append(
                    {
                        "name": entry.name,
                        "type": "directory" if entry.is_dir(follow_symlinks=False) else "file",
                        "size": stat.st_size,
                        "modified": stat.st_mtime,
                    }
                )
            except OSError:
                continue
            if len(entries) >= 500:
                break
    entries.sort(key=lambda item: item["name"].lower())
    return text_content({"path": str(path), "entries": entries, "truncated": len(entries) >= 500})


def file_read_tool(arguments: dict[str, Any], context: ToolContext) -> list[dict[str, str]]:
    path = _resolve_path(arguments.get("path"), context)
    _require_safe_file_path(path)
    if not path.is_file():
        raise ToolError("Path is not a file")
    max_bytes = arguments.get("max_bytes", 65536)
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int):
        raise ToolError("max_bytes must be an integer")
    max_bytes = max(1, min(context.max_file_bytes, max_bytes))
    if path.stat().st_size > context.max_file_bytes:
        raise ToolError("File exceeds the configured size limit")
    with path.open("rb") as handle:
        data = handle.read(max_bytes + 1)
    truncated = len(data) > max_bytes
    data = data[:max_bytes]
    text = data.decode("utf-8", errors="replace")
    if contains_secret(text):
        raise ToolError("Refusing to return possible secret content")
    return text_content({"path": str(path), "content": text, "truncated": truncated, "bytes_read": len(data)})


def file_write_tool(arguments: dict[str, Any], context: ToolContext) -> list[dict[str, str]]:
    path = _resolve_path(arguments.get("path"), context)
    _require_safe_file_path(path)
    content = arguments.get("content")
    if not isinstance(content, str):
        raise ToolError("content must be a string")
    if len(content.encode("utf-8")) > context.max_file_bytes:
        raise ToolError("Content exceeds the configured size limit")
    if contains_secret(content):
        raise ToolError("Refusing to write possible secret content")
    if not context.confirmations.require_operation(
        "file_write",
        f"Write file: {path}",
        "An existing file will be preserved as a backup before replacement.",
    ):
        raise ToolError("File write was not confirmed")
    path.parent.mkdir(parents=True, exist_ok=True)
    backup = None
    if path.exists():
        backup = path.with_name(path.name + ".bak")
        if backup.exists():
            backup = path.with_name(path.name + f".bak.{int(time.time())}")
        shutil.copy2(path, backup)
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(content, encoding="utf-8")
    os.replace(temporary, path)
    context.audit.record("file_written", path=str(path), backup=str(backup) if backup else None, bytes=len(content.encode("utf-8")))
    return text_content({"path": str(path), "backup": str(backup) if backup else None, "bytes_written": len(content.encode("utf-8"))})


def screenshot_tool(arguments: dict[str, Any], context: ToolContext) -> list[dict[str, str]]:
    del arguments
    if not context.confirmations.require_operation(
        "screenshot",
        "Capture the current screen",
        "The image will contain whatever is visible on the device.",
    ):
        raise ToolError("Screenshot was not confirmed")
    try:
        data = platform_info.capture_screenshot()
    except Exception as exc:
        raise ToolError(f"Screenshot failed: {redact_text(str(exc))}") from exc
    if len(data) > context.max_screenshot_bytes:
        raise ToolError("Screenshot exceeds the configured size limit")
    context.audit.record("screenshot_captured", bytes=len(data))
    return image_content(data)


def build_tool_registry(context: ToolContext) -> ToolRegistry:
    registry = ToolRegistry(context)
    registry.register(
        "screen_info",
        "Return device model, OS version, battery, storage, network IPs, and uptime.",
        _object_schema({}),
        screen_info_tool,
    )
    registry.register(
        "exec",
        "Run a shell command on Android or a PowerShell command on Windows. Requires confirmation; dangerous commands require a second warning confirmation.",
        _object_schema(
            {
                "command": {"type": "string"},
                "timeout_ms": {"type": "integer", "minimum": 100, "maximum": 30000, "default": 10000},
            },
            ["command"],
        ),
        exec_tool,
    )
    registry.register(
        "file_list",
        "List files in an allowed directory.",
        _object_schema({"path": {"type": "string", "default": "."}}),
        file_list_tool,
    )
    registry.register(
        "file_read",
        "Read a UTF-8 text file within an allowed root, with size and secret-content limits.",
        _object_schema({"path": {"type": "string"}, "max_bytes": {"type": "integer", "minimum": 1}}, ["path"]),
        file_read_tool,
    )
    registry.register(
        "file_write",
        "Write a text file within an allowed root after confirmation. Existing files are backed up.",
        _object_schema({"path": {"type": "string"}, "content": {"type": "string"}}, ["path", "content"]),
        file_write_tool,
    )
    registry.register(
        "screenshot",
        "Capture the current screen as a PNG image after confirmation.",
        _object_schema({}),
        screenshot_tool,
    )
    from .platform_tools import register_platform_tools

    register_platform_tools(registry, context.platform_name)
    return registry
