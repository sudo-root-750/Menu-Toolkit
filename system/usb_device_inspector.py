#!/usr/bin/env python3
"""
USB Device Inspector
Cross-platform, read-only USB device inventory for Linux and Windows.

Python: 3.9+
No third-party Python packages required.

Run:
    python usb_device_inspector.py

The tool lists USB devices and can monitor connect/disconnect events.
It does not read files from USB storage devices or modify device settings.
"""

from __future__ import annotations

import json
import platform
import re
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


APP_NAME = "USB Device Inspector"
REPORT_DIR = Path(__file__).resolve().parent / "reports"


def run_command(command: List[str], timeout: int = 15) -> Tuple[int, str, str]:
    """Run a system command safely and return (return_code, stdout, stderr)."""
    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=timeout,
            errors="replace",
            check=False,
        )
        return result.returncode, result.stdout, result.stderr
    except FileNotFoundError:
        return 127, "", f"Command not found: {command[0]}"
    except subprocess.TimeoutExpired:
        return 124, "", f"Command timed out after {timeout} seconds"
    except Exception as exc:
        return 1, "", str(exc)


def read_text(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace").strip()
    except (OSError, PermissionError):
        return ""


def parse_vid_pid(value: str) -> Tuple[Optional[str], Optional[str]]:
    """Extract four-digit vendor and product IDs from common USB ID strings."""
    vid_match = re.search(r"(?:VID[_:=]|idVendor[=:])([0-9A-Fa-f]{4})", value, re.I)
    pid_match = re.search(r"(?:PID[_:=]|idProduct[=:])([0-9A-Fa-f]{4})", value, re.I)
    return (
        vid_match.group(1).upper() if vid_match else None,
        pid_match.group(1).upper() if pid_match else None,
    )


def inspect_linux() -> List[Dict[str, Any]]:
    """Read USB device metadata from Linux sysfs."""
    root = Path("/sys/bus/usb/devices")
    devices: List[Dict[str, Any]] = []

    if not root.is_dir():
        print("Linux USB sysfs directory was not found.")
        return devices

    for item in sorted(root.iterdir(), key=lambda p: p.name):
        # USB device nodes have idVendor/idProduct; interface nodes generally do not.
        vendor_id = read_text(item / "idVendor")
        product_id = read_text(item / "idProduct")
        if not vendor_id or not product_id:
            continue

        bus = read_text(item / "busnum")
        device_number = read_text(item / "devnum")
        speed = read_text(item / "speed")
        manufacturer = read_text(item / "manufacturer")
        product = read_text(item / "product")
        serial = read_text(item / "serial")
        version = read_text(item / "version")
        device_class = read_text(item / "bDeviceClass")

        devices.append({
            "name": product or "Unknown USB device",
            "manufacturer": manufacturer or "Unknown",
            "vendor_id": vendor_id.upper(),
            "product_id": product_id.upper(),
            "serial_number": serial or "Unavailable",
            "bus": bus or "Unknown",
            "device_number": device_number or "Unknown",
            "speed": f"{speed} Mbps" if speed else "Unknown",
            "usb_version": version or "Unknown",
            "device_class": device_class or "Unknown",
            "status": "Present",
            "instance_id": item.name,
            "platform": "Linux",
        })

    return devices


def inspect_windows() -> List[Dict[str, Any]]:
    """Query present USB Plug-and-Play devices through PowerShell."""
    # Get-PnpDevice is available on supported Windows PowerShell installations.
    ps_script = r"""
$ErrorActionPreference = 'Stop'
$items = Get-PnpDevice -PresentOnly |
    Where-Object { $_.InstanceId -like 'USB*' -or $_.Class -eq 'USB' } |
    ForEach-Object {
        [PSCustomObject]@{
            Name = $_.FriendlyName
            Status = $_.Status
            Class = $_.Class
            InstanceId = $_.InstanceId
        }
    }
$items | ConvertTo-Json -Depth 3 -Compress
"""
    command = [
        "powershell",
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy", "Bypass",
        "-Command", ps_script,
    ]
    return_code, stdout, stderr = run_command(command, timeout=25)

    if return_code != 0:
        print(f"Could not query Windows devices: {stderr.strip() or 'PowerShell query failed'}")
        print("Try running PowerShell on a supported Windows version.")
        return []

    if not stdout.strip():
        return []

    try:
        raw = json.loads(stdout)
    except json.JSONDecodeError:
        print("Could not parse PowerShell output.")
        return []

    if isinstance(raw, dict):
        raw = [raw]

    devices: List[Dict[str, Any]] = []
    for item in raw if isinstance(raw, list) else []:
        instance_id = str(item.get("InstanceId") or "")
        vid, pid = parse_vid_pid(instance_id)
        devices.append({
            "name": item.get("Name") or "Unknown USB device",
            "manufacturer": "Not exposed by this query",
            "vendor_id": vid or "Unknown",
            "product_id": pid or "Unknown",
            "serial_number": "Not exposed by this query",
            "bus": "Unknown",
            "device_number": "Unknown",
            "speed": "Unknown",
            "usb_version": "Unknown",
            "device_class": item.get("Class") or "Unknown",
            "status": item.get("Status") or "Unknown",
            "instance_id": instance_id or "Unknown",
            "platform": "Windows",
        })
    return devices


def inspect_devices() -> List[Dict[str, Any]]:
    system = platform.system().lower()
    if system == "linux":
        return inspect_linux()
    if system == "windows":
        return inspect_windows()
    print(f"Unsupported operating system: {platform.system()}")
    print("Supported platforms: Linux and Windows.")
    return []


def print_devices(devices: List[Dict[str, Any]]) -> None:
    if not devices:
        print("\nNo USB devices found (or device enumeration is unavailable).")
        return

    print(f"\nFound {len(devices)} USB device(s):\n")
    for index, device in enumerate(devices, start=1):
        print(f"[{index}] {device['name']}")
        print(f"    Manufacturer : {device['manufacturer']}")
        print(f"    VID:PID      : {device['vendor_id']}:{device['product_id']}")
        print(f"    Serial       : {device['serial_number']}")
        print(f"    Status       : {device['status']}")
        print(f"    Instance     : {device['instance_id']}")
        if device["platform"] == "Linux":
            print(f"    Bus/device   : {device['bus']}/{device['device_number']}")
            print(f"    Speed        : {device['speed']}")
            print(f"    USB version  : {device['usb_version']}")
        print()


def save_report(devices: List[Dict[str, Any]], file_format: str) -> Optional[Path]:
    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    report_path = REPORT_DIR / f"usb_report_{timestamp}.{file_format}"

    if file_format == "json":
        payload = {
            "generated_at": datetime.now().astimezone().isoformat(),
            "platform": platform.platform(),
            "device_count": len(devices),
            "devices": devices,
        }
        report_path.write_text(
            json.dumps(payload, indent=4, ensure_ascii=False),
            encoding="utf-8",
        )
    elif file_format == "txt":
        lines = [
            APP_NAME,
            f"Generated: {datetime.now().astimezone().isoformat()}",
            f"Platform: {platform.platform()}",
            f"Device count: {len(devices)}",
            "",
        ]
        for index, device in enumerate(devices, start=1):
            lines.append(f"[{index}] {device['name']}")
            for key, value in device.items():
                if key != "name":
                    lines.append(f"  {key}: {value}")
            lines.append("")
        report_path.write_text("\n".join(lines), encoding="utf-8")
    else:
        raise ValueError("Unsupported report format")

    return report_path


def device_snapshot() -> Dict[str, Dict[str, Any]]:
    """Return devices keyed by stable-ish instance identifier."""
    devices = inspect_devices()
    snapshot: Dict[str, Dict[str, Any]] = {}
    for device in devices:
        key = str(device.get("instance_id") or "")
        if key:
            snapshot[key] = device
    return snapshot


def monitor_devices(interval: int = 2) -> None:
    print(f"\nMonitoring USB devices every {interval} seconds.")
    print("Connect or disconnect a device to see events. Press Ctrl+C to stop.\n")
    previous = device_snapshot()
    try:
        while True:
            time.sleep(interval)
            current = device_snapshot()

            for key in sorted(current.keys() - previous.keys()):
                device = current[key]
                print(f"[CONNECTED] {device.get('name')} ({key})")

            for key in sorted(previous.keys() - current.keys()):
                device = previous[key]
                print(f"[DISCONNECTED] {device.get('name')} ({key})")

            previous = current
    except KeyboardInterrupt:
        print("\nMonitoring stopped.")


def show_menu() -> None:
    print("=" * 48)
    print(f"          {APP_NAME}")
    print("=" * 48)
    print("1. List USB devices")
    print("2. Monitor connect/disconnect events")
    print("3. Export report as JSON")
    print("4. Export report as TXT")
    print("0. Exit")
    print("-" * 48)


def run_usb_inspector() -> None:
    """Public entry point for importing this tool into another Python project."""
    while True:
        show_menu()
        choice = input("Select an option: ").strip()

        if choice == "1":
            print_devices(inspect_devices())
        elif choice == "2":
            monitor_devices()
        elif choice == "3":
            devices = inspect_devices()
            try:
                path = save_report(devices, "json")
                print(f"JSON report saved: {path}")
            except OSError as exc:
                print(f"Could not save report: {exc}")
        elif choice == "4":
            devices = inspect_devices()
            try:
                path = save_report(devices, "txt")
                print(f"TXT report saved: {path}")
            except OSError as exc:
                print(f"Could not save report: {exc}")
        elif choice == "0":
            print("Goodbye.")
            break
        else:
            print("Invalid option. Please choose 0-4.")

        input("\nPress Enter to continue...")


if __name__ == "__main__":
    try:
        run_usb_inspector()
    except (EOFError, KeyboardInterrupt):
        print("\nExiting.")
