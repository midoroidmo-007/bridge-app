from __future__ import annotations

import io
import os
import platform
import shutil
import subprocess
import sys
import time
from pathlib import Path

from .security import TAILSCALE_NETWORK

PROCESS_STARTED = time.time()


def current_platform() -> str:
    if os.environ.get("ANDROID_ROOT") or sys.platform == "android":
        return "android"
    if os.name == "nt" or sys.platform == "win32":
        return "windows"
    return sys.platform or "unknown"


def _run(arguments: list[str], timeout: float = 3.0) -> subprocess.CompletedProcess:
    return subprocess.run(arguments, capture_output=True, text=True, errors="replace", timeout=timeout)


def resolve_tailscale_ip() -> str | None:
    try:
        result = _run(["tailscale", "ip", "-4"], timeout=2.0)
        if result.returncode == 0:
            for line in result.stdout.splitlines():
                candidate = line.strip()
                if candidate:
                    return candidate
    except (OSError, subprocess.SubprocessError):
        pass
    try:
        import psutil

        for name, addresses in psutil.net_if_addrs().items():
            if "tailscale" not in name.lower():
                continue
            for address in addresses:
                if address.family.name != "AF_INET":
                    continue
                candidate = address.address
                try:
                    import ipaddress

                    if ipaddress.ip_address(candidate) in TAILSCALE_NETWORK:
                        return candidate
                except ValueError:
                    continue
    except (ImportError, OSError):
        pass
    return None


def device_model() -> str:
    if current_platform() == "android":
        try:
            result = _run(["getprop", "ro.product.model"])
            if result.returncode == 0 and result.stdout.strip():
                return result.stdout.strip()
        except (OSError, subprocess.SubprocessError):
            pass
    if current_platform() == "windows":
        value = os.environ.get("PROCESSOR_IDENTIFIER") or platform.processor()
        if value:
            return value
    return platform.node() or platform.machine() or "unknown"


def battery_info() -> dict:
    try:
        import psutil

        battery = psutil.sensors_battery()
        if battery is not None:
            return {
                "percent": battery.percent,
                "plugged": battery.power_plugged,
                "status": "charging" if battery.power_plugged else "on_battery",
            }
    except (ImportError, OSError, AttributeError):
        pass
    if current_platform() == "android":
        try:
            result = _run(["dumpsys", "battery"])
            values = {}
            for line in result.stdout.splitlines():
                line = line.strip()
                if line.startswith("level:"):
                    values["percent"] = int(line.split(":", 1)[1].strip())
                elif line.startswith("status:"):
                    values["status"] = line.split(":", 1)[1].strip()
            if values:
                return values
        except (OSError, subprocess.SubprocessError, ValueError):
            pass
    if current_platform() == "windows":
        script = "$b=Get-CimInstance Win32_Battery -ErrorAction SilentlyContinue | Select-Object -First 1; if ($b) { [pscustomobject]@{percent=[int]$b.EstimatedChargeRemaining; status=$b.BatteryStatus} | ConvertTo-Json -Compress }"
        try:
            import json

            result = _run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script])
            if result.returncode == 0 and result.stdout.strip():
                return json.loads(result.stdout)
        except (OSError, subprocess.SubprocessError, ValueError):
            pass
    return {"percent": None, "status": "unknown"}


def storage_info() -> dict:
    if current_platform() == "windows":
        root = "C:\\"
    elif current_platform() == "android":
        root = "/storage/emulated/0" if Path("/storage/emulated/0").exists() else "/data"
    else:
        root = str(Path.home().anchor or "/")
    try:
        usage = shutil.disk_usage(root)
        return {"path": root, "total": usage.total, "used": usage.used, "free": usage.free}
    except OSError:
        return {"path": root, "total": None, "used": None, "free": None}


def uptime_seconds() -> float:
    if current_platform() == "android":
        try:
            return float(Path("/proc/uptime").read_text(encoding="utf-8").split()[0])
        except (OSError, ValueError, IndexError):
            pass
    if current_platform() == "windows":
        script = "[int](((Get-Date)-[Management.ManagementDateTimeConverter]::ToDateTime((Get-CimInstance Win32_OperatingSystem).LastBootUpTime)).TotalSeconds)"
        try:
            result = _run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script])
            if result.returncode == 0:
                return float(result.stdout.strip())
        except (OSError, subprocess.SubprocessError, ValueError):
            pass
    return max(0.0, time.time() - PROCESS_STARTED)


def network_info() -> dict:
    addresses = []
    try:
        import psutil

        for name, interface_addresses in psutil.net_if_addrs().items():
            for address in interface_addresses:
                if address.family.name == "AF_INET" and not address.address.startswith("127."):
                    addresses.append({"interface": name, "ip": address.address})
    except (ImportError, OSError):
        pass
    return {"tailscale_ip": resolve_tailscale_ip(), "addresses": addresses}


def capture_screenshot() -> bytes:
    if current_platform() == "windows":
        from PIL import ImageGrab

        image = ImageGrab.grab()
        output = io.BytesIO()
        image.save(output, format="PNG")
        return output.getvalue()
    if current_platform() == "android":
        result = subprocess.run(["screencap", "-p"], capture_output=True, timeout=10)
        if result.returncode != 0:
            raise RuntimeError("screencap failed")
        return result.stdout
    raise RuntimeError("Screenshot is only supported on Android and Windows")
