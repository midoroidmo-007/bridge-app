from __future__ import annotations

import hmac
import ipaddress
import re
from pathlib import Path
from typing import Iterable

TAILSCALE_NETWORK = ipaddress.ip_network("100.64.0.0/10")

SENSITIVE_NAMES = {
    ".env",
    ".env.local",
    ".env.production",
    ".npmrc",
    ".pypirc",
    ".netrc",
    "id_rsa",
    "id_dsa",
    "id_ecdsa",
    "id_ed25519",
    "credentials",
    "credentials.json",
    "secrets.json",
    "secret.key",
}

SENSITIVE_SUFFIXES = {
    ".pem",
    ".key",
    ".p12",
    ".pfx",
    ".jks",
    ".keystore",
    ".kdbx",
}

REDACTION_PATTERNS = [
    (re.compile(r"(?i)(authorization\s*:\s*bearer\s+)\S+"), lambda match: match.group(1) + "[REDACTED]"),
    (re.compile(r"(?i)(x-bridge-token\s*:\s*)\S+"), lambda match: match.group(1) + "[REDACTED]"),
    (re.compile(r"(?i)(token|password|passwd|secret|api[_-]?key|access[_-]?key)(\s*[:=]\s*)(\"[^\"]*\"|'[^']*'|\S+)"), lambda match: match.group(1) + match.group(2) + "[REDACTED]"),
    (re.compile(r"(?i)(--?(?:password|passwd|token|secret|api-key|api_key)\s+)(\"[^\"]*\"|'[^']*'|\S+)"), lambda match: match.group(1) + "[REDACTED]"),
]

SECRET_PATTERNS = [
    re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bsk-[A-Za-z0-9]{20,}\b"),
    re.compile(r"(?i)(password|passwd|api[_-]?key|access[_-]?key)\s*[:=]\s*[^\s]{8,}"),
]

DANGEROUS_PATTERNS = [
    re.compile(r"(?i)\brm\s+-[a-z]*rf [a-z]*/?"),
    re.compile(r"(?i)\bdel\s+/[sq]\b"),
    re.compile(r"(?i)\bformat\b"),
    re.compile(r"(?i)\bmkfs(?:\.\w+)?\b"),
    re.compile(r"(?i)\bdd\s+if="),
    re.compile(r"(?i)\bdiskpart\b"),
    re.compile(r"(?i)\bshutdown\b"),
    re.compile(r"(?i)\brestart\b"),
    re.compile(r"(?i)\breboot\b"),
    re.compile(r"(?i)\breg(?:istry)?\s+(?:delete|add)\b"),
    re.compile(r"(?i)\breg\s+(?:delete|add)\b"),
    re.compile(r"(?i)\bSet-ItemProperty\b"),
    re.compile(r"(?i)\bRemove-Item\b"),
    re.compile(r"(?i)\bbcdedit\b"),
    re.compile(r"(?i)\bicacls\b"),
    re.compile(r"(?i)\btaskkill\b"),
    re.compile(r"(?i)\bkill\s+-9\b"),
    re.compile(r"(?i)\bchmod\s+777\b"),
]


def redact_text(text: str) -> str:
    if not text:
        return text
    redacted = text
    for pattern, replacement in REDACTION_PATTERNS:
        redacted = pattern.sub(replacement, redacted)
    return redacted


def contains_secret(text: str) -> bool:
    if not text:
        return False
    return any(pattern.search(text) for pattern in SECRET_PATTERNS)


def is_sensitive_path(path: str | Path) -> bool:
    target = Path(path)
    name = target.name.lower()
    if name in SENSITIVE_NAMES or name.startswith(".env"):
        return True
    return target.suffix.lower() in SENSITIVE_SUFFIXES


def is_dangerous_command(command: str) -> bool:
    return any(pattern.search(command) for pattern in DANGEROUS_PATTERNS)


def verify_token(provided: str, expected: str) -> bool:
    if not provided or not expected:
        return False
    return hmac.compare_digest(provided.encode("utf-8"), expected.encode("utf-8"))


def parse_networks(values: Iterable[str]):
    networks = []
    for value in values:
        item = value.strip()
        if not item:
            continue
        if "/" in item:
            networks.append(ipaddress.ip_network(item, strict=False))
        else:
            address = ipaddress.ip_address(item)
            networks.append(ipaddress.ip_network(f"{address}/32" if address.version == 4 else f"{address}/128"))
    return networks


def is_allowed_ip(client_ip: str, networks) -> bool:
    try:
        address = ipaddress.ip_address(client_ip)
    except ValueError:
        return False
    return any(address.version == network.version and address in network for network in networks)


def validate_tailscale_config(bind_ip: str, allowed_ips: Iterable[str]) -> None:
    try:
        bind_address = ipaddress.ip_address(bind_ip)
    except ValueError as exc:
        raise ValueError("Bind IP is invalid") from exc
    if bind_address.version != 4 or bind_address not in TAILSCALE_NETWORK:
        raise ValueError("Bind IP must be a Tailscale IPv4 address in 100.64.0.0/10")
    networks = parse_networks(allowed_ips)
    if not networks:
        raise ValueError("At least one allowed IP or CIDR is required")
    for network in networks:
        if network.version != 4 or not network.subnet_of(TAILSCALE_NETWORK):
            raise ValueError("Allowed IPs must be Tailscale addresses or CIDR ranges in 100.64.0.0/10")
