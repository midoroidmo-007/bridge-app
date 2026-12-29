from __future__ import annotations

import json
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .security import contains_secret, redact_text

SENSITIVE_FIELDS = {"token", "authorization", "secret", "password", "api_key", "apikey"}


class AuditLog:
    def __init__(self, path: str | Path | None = None, max_entries: int = 2000):
        self.path = Path(path) if path else None
        self.max_entries = max_entries
        self.entries: list[dict[str, Any]] = []
        self._lock = threading.Lock()
        if self.path:
            self.path.parent.mkdir(parents=True, exist_ok=True)

    def record(self, event: str, **fields: Any) -> dict[str, Any]:
        safe_fields = {}
        for key, value in fields.items():
            if key.lower() in SENSITIVE_FIELDS:
                continue
            if isinstance(value, str):
                safe_fields[key] = redact_text(value)
            else:
                safe_fields[key] = value
        entry = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "event": event,
            **safe_fields,
        }
        line = json.dumps(entry, ensure_ascii=False, default=str)
        if contains_secret(line):
            entry = {
                "timestamp": entry["timestamp"],
                "event": event,
                "redacted": True,
            }
            line = json.dumps(entry, ensure_ascii=False)
        with self._lock:
            self.entries.append(entry)
            if len(self.entries) > self.max_entries:
                self.entries = self.entries[-self.max_entries:]
            if self.path:
                with self.path.open("a", encoding="utf-8") as handle:
                    handle.write(line + "\n")
        return entry

    def recent_lines(self, limit: int = 200) -> list[str]:
        with self._lock:
            entries = self.entries[-limit:]
        return [json.dumps(entry, ensure_ascii=False, default=str) for entry in entries]
