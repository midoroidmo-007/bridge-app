from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

from .security import redact_text


@dataclass(frozen=True)
class ConfirmationRequest:
    operation: str
    summary: str
    details: str = ""
    dangerous: bool = False
    level: str = "standard"


class ConfirmationManager:
    def __init__(self, handler: Callable[[ConfirmationRequest], bool] | None = None):
        self.handler = handler

    def require(self, request: ConfirmationRequest) -> bool:
        if self.handler is None:
            return False
        return bool(self.handler(request))

    def require_operation(self, operation: str, summary: str, details: str = "") -> bool:
        return self.require(ConfirmationRequest(operation=operation, summary=summary, details=details))

    def require_exec(self, command: str, dangerous: bool) -> bool:
        safe_command = redact_text(command)
        standard = ConfirmationRequest(
            operation="exec",
            summary=f"Run command: {safe_command}",
            details="The command will run on this device.",
        )
        if not self.require(standard):
            return False
        if not dangerous:
            return True
        warning = ConfirmationRequest(
            operation="exec-dangerous",
            summary=f"DANGEROUS OPERATION: {safe_command}",
            details="This can delete data, change system settings, or shut down the device. Confirm only if you understand the risk.",
            dangerous=True,
            level="dangerous",
        )
        return self.require(warning)
