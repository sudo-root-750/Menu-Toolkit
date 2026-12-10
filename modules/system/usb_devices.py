#!/usr/bin/env python3
"""
USB Devices: see what is plugged into this computer, get warned about suspicious devices, and watch for new ones.

Read-only. It never reads files from a USB drive and never changes a device or any setting.
Needs only the Python standard library (Python 3.9+). Linux and Windows are tested; macOS uses system_profiler.

Use it inside your menu program (put this file in the system/ folder):

    from system.usb_devices import usb_devices
    ...
    case "7":
        usb_devices()

Or run it alone:   python usb_devices.py

What it does
    1. Shows every device with name, maker (looked up from VID:PID), serial number, speed, what it does
       (storage, keyboard, camera ...) and, for flash drives, the drive letter / mount point and size.
    2. Security check: flags a flash drive that also acts as a keyboard (the "BadUSB" trick), devices that
       Windows reports as faulty, and devices that are not in YOUR trusted list.
    3. Watch mode: prints a line when a device is plugged in or removed (and can write a log file).
    4. Trusted list: save the devices you own once; everything else is then shown as "not trusted".
    5. Export a report as JSON, TXT or CSV, with serial numbers hidden if you will share it.
"""
from __future__ import annotations

import base64
import csv
import io
import json
import os
import platform
import re
import subprocess
import sys
import time
from dataclasses import asdict, dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Callable, Dict, List, Optional, Tuple

APP_NAME = "USB Devices"
SYSFS_USB = Path("/sys/bus/usb/devices")
SYS_BLOCK = Path("/sys/block")
PROC_MOUNTS = Path("/proc/mounts")
TRUST_FILE = Path.home() / ".terminal_toolkit" / "usb_trusted.json"
USB_IDS_PATHS = ["/usr/share/hwdata/usb.ids", "/usr/share/misc/usb.ids", "/var/lib/usbutils/usb.ids",
                 "/usr/share/usb.ids", "/opt/homebrew/share/usb.ids", "/usr/local/share/usb.ids"]
NO_SERIAL = ("", "unavailable", "not exposed", "unknown", "0", "000000000000")
HIDDEN = "<hidden>"

# USB class codes -> readable names (used for devices and for their interfaces)
CLASS_NAMES = {
    "00": "Defined per interface", "01": "Audio", "02": "Communications (modem / network)",
    "03": "Keyboard / mouse / HID", "05": "Physical", "06": "Camera / images", "07": "Printer",
    "08": "Storage (flash drive / disk)", "09": "Hub", "0a": "CDC data", "0b": "Smart card", "0e": "Webcam / video",
    "dc": "Diagnostic", "e0": "Wireless (Bluetooth / Wi-Fi)", "ef": "Miscellaneous", "fe": "Application specific",
    "ff": "Vendor specific",
}

# A small built-in vendor list, used when the system has no usb.ids file
BUILTIN_VENDORS = {
    "0781": "SanDisk", "0951": "Kingston", "046D": "Logitech", "04E8": "Samsung", "05AC": "Apple", "8087": "Intel",
    "0BDA": "Realtek", "045E": "Microsoft", "05E3": "Genesys Logic", "058F": "Alcor Micro", "05DC": "Lexar",
    "8564": "Transcend", "090C": "Silicon Motion", "1D6B": "Linux Foundation (root hub)", "03F0": "HP",
    "413C": "Dell", "17EF": "Lenovo", "1532": "Razer", "1B1C": "Corsair", "1050": "Yubico", "18D1": "Google",
    "0B05": "ASUS", "0A5C": "Broadcom", "05C6": "Qualcomm", "12D1": "Huawei", "2717": "Xiaomi", "04F2": "Chicony",
    "0C45": "Microdia", "13FE": "Kingston (Phison)", "1307": "USBest", "154B": "PNY", "0930": "Toshiba",
    "1058": "Western Digital", "0BC2": "Seagate", "174C": "ASMedia", "152D": "JMicron", "2109": "VIA Labs",
    "0424": "Microchip (SMSC)", "1A86": "QinHeng (CH340)", "10C4": "Silicon Labs", "0403": "FTDI",
    "067B": "Prolific", "2341": "Arduino", "239A": "Adafruit", "2E8A": "Raspberry Pi", "1209": "Generic / open hardware",
    "04D9": "Holtek", "093A": "Pixart", "0E8F": "GreenAsia", "1BCF": "Sunplus", "046A": "Cherry", "04CA": "Lite-On",
}

# Windows device classes -> USB class code (only so that Windows gets the same security check as Linux)
WINDOWS_CLASS_CODES = {"hidclass": "03", "diskdrive": "08", "cdrom": "08", "mtd": "08", "media": "01",
                       "image": "06", "camera": "06", "net": "02", "printer": "07", "bluetooth": "e0",
                       "smartcardreader": "0b", "wpd": "06", "scsiadapter": "08"}

POWERSHELL_SCRIPT = r"""
$ErrorActionPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$pnp = @(Get-PnpDevice -PresentOnly | Where-Object { $_.InstanceId -like 'USB\*' } | ForEach-Object {
    [PSCustomObject]@{ Name = $_.FriendlyName; Status = [string]$_.Status; Class = [string]$_.Class
                       InstanceId = [string]$_.InstanceId; Problem = [string]$_.Problem }
})
$disks = @(Get-CimInstance Win32_DiskDrive | Where-Object { $_.InterfaceType -eq 'USB' -or $_.PNPDeviceID -like 'USBSTOR*' } | ForEach-Object {
    $disk = $_
    $letters = @(Get-CimAssociatedInstance -InputObject $disk -ResultClassName Win32_DiskPartition |
        ForEach-Object { Get-CimAssociatedInstance -InputObject $_ -ResultClassName Win32_LogicalDisk } |
        ForEach-Object { $_.DeviceID })
    [PSCustomObject]@{ Model = [string]$disk.Model; Size = $disk.Size; PnpId = [string]$disk.PNPDeviceID; Letters = $letters }
})
[PSCustomObject]@{ Devices = $pnp; Disks = $disks } | ConvertTo-Json -Depth 4 -Compress
"""


# --------------------------------------------------------------------------- data model

@dataclass
class UsbDevice:
    name: str
    vendor_id: str
    product_id: str
    vendor_name: str = "Unknown"
    manufacturer: str = "Unknown"
    serial: str = "Unavailable"
    bus: str = ""
    address: str = ""
    speed: str = "Unknown"
    usb_version: str = "Unknown"
    power: str = "Unknown"
    device_class: str = "Unknown"
    functions: List[str] = field(default_factory=list)
    function_codes: List[str] = field(default_factory=list)
    storage: List[dict] = field(default_factory=list)
    status: str = "Present"
    instance_id: str = ""
    platform: str = ""
    is_hub: bool = False
    trusted: Optional[bool] = None

    @property
    def is_root_hub(self) -> bool:
        return self.is_hub and self.vendor_id == "1D6B"

    @property
    def has_serial(self) -> bool:
        return self.serial.strip().lower() not in NO_SERIAL

    @property
    def kind(self) -> str:
        """Short description of what the device does."""
        return ", ".join(self.functions) if self.functions else self.device_class

    def to_dict(self) -> dict:
        return asdict(self)


# --------------------------------------------------------------------------- small helpers

def run_command(command: List[str], timeout: int = 20) -> Tuple[int, str, str]:
    """Run a program (never through a shell) and return (return_code, stdout, stderr)."""
    try:
        done = subprocess.run(command, capture_output=True, text=True, encoding="utf-8", errors="replace",
                              timeout=timeout, check=False)
        return done.returncode, done.stdout, done.stderr
    except FileNotFoundError:
        return 127, "", f"Command not found: {command[0]}"
    except subprocess.TimeoutExpired:
        return 124, "", f"Command timed out after {timeout} seconds"
    except OSError as error:
        return 1, "", str(error)


def read_text(path) -> str:
    try:
        return Path(path).read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return ""


def class_name(code: str) -> str:
    return CLASS_NAMES.get((code or "").strip().lower(), "Unknown")


def format_size(number: Optional[float]) -> str:
    if not number:
        return "unknown size"
    value = float(number)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if value < 1024 or unit == "TB":
            return f"{value:.0f} {unit}" if unit == "B" else f"{value:.1f} {unit}"
        value /= 1024
    return "?"


def as_list(value) -> list:
    """PowerShell prints a single item as an object and several as a list: always give a list."""
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def parse_vid_pid(text: str) -> Tuple[Optional[str], Optional[str]]:
    """Four-digit vendor and product IDs from strings such as 'USB\\VID_046D&PID_C52B\\...'."""
    vid = re.search(r"(?:VID[_:=]|idVendor[=:])([0-9A-Fa-f]{4})", text, re.IGNORECASE)
    pid = re.search(r"(?:PID[_:=]|idProduct[=:])([0-9A-Fa-f]{4})", text, re.IGNORECASE)
    return (vid.group(1).upper() if vid else None, pid.group(1).upper() if pid else None)


# --------------------------------------------------------------------------- vendor / product names

def parse_usb_ids(text: str) -> Tuple[Dict[str, str], Dict[Tuple[str, str], str]]:
    """Parse the standard usb.ids database into ({vid: vendor}, {(vid, pid): product})."""
    vendors: Dict[str, str] = {}
    products: Dict[Tuple[str, str], str] = {}
    current = None
    for line in text.splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        if line.startswith("\t\t"):
            continue  # interface-level lines
        if line.startswith("\t"):
            if current:
                pid, _, name = line.strip().partition("  ")
                if len(pid) == 4:
                    products[(current, pid.upper())] = name.strip()
        elif re.match(r"^[0-9a-fA-F]{4}\s", line):
            vid, _, name = line.partition("  ")
            current = vid.strip().upper()
            vendors[current] = name.strip()
        else:
            current = None  # a later section of the file (classes, languages ...)
    return vendors, products


_IDS_CACHE: List[object] = []


def load_usb_ids() -> Tuple[Dict[str, str], Dict[Tuple[str, str], str]]:
    """Read the system's usb.ids once (if there is one); otherwise use the small built-in vendor list."""
    if _IDS_CACHE:
        return _IDS_CACHE[0]  # type: ignore[return-value]
    result: Tuple[Dict[str, str], Dict[Tuple[str, str], str]] = ({}, {})
    for path in USB_IDS_PATHS:
        text = read_text(path)
        if text:
            result = parse_usb_ids(text)
            break
    _IDS_CACHE.append(result)
    return result


def resolve_names(vid: str, pid: str) -> Tuple[str, str]:
    """(vendor name, product name). Empty strings when nothing is known."""
    vendors, products = load_usb_ids()
    return (vendors.get(vid) or BUILTIN_VENDORS.get(vid, ""), products.get((vid, pid), ""))


def enrich(device: UsbDevice) -> UsbDevice:
    """Fill in vendor / product names from the VID:PID database."""
    vendor, product = resolve_names(device.vendor_id, device.product_id)
    if vendor:
        device.vendor_name = vendor
    if device.manufacturer in ("Unknown", "", "Not exposed") and vendor:
        device.manufacturer = vendor
    if device.name in ("Unknown USB device", "") and product:
        device.name = product
    return device


# --------------------------------------------------------------------------- Linux

def parse_mounts(text: str) -> Dict[str, List[str]]:
    """/proc/mounts -> {'/dev/sdb1': ['/media/me/KINGSTON']} (spaces are stored as \\040)."""
    mounts: Dict[str, List[str]] = {}
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0].startswith("/dev/"):
            point = re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), parts[1])
            mounts.setdefault(parts[0], []).append(point)
    return mounts


def linux_storage(sys_block: Path = SYS_BLOCK, mounts_text: Optional[str] = None) -> Dict[str, List[dict]]:
    """Disks that hang off a USB port: {usb port name: [{'node','size_bytes','mounts'}]}."""
    mounts = parse_mounts(read_text(PROC_MOUNTS) if mounts_text is None else mounts_text)
    port_pattern = re.compile(r"/(\d+-\d+(?:\.\d+)*)/\d+-\d+(?:\.\d+)*:\d+\.\d+/")
    found: Dict[str, List[dict]] = {}
    try:
        blocks = sorted(Path(sys_block).iterdir(), key=lambda p: p.name)
    except OSError:
        return found
    for block in blocks:
        real = os.path.realpath(block / "device")
        match = port_pattern.search(real + "/")
        if not match:
            continue
        own = re.compile(rf"^{re.escape(block.name)}p?\d*$")
        points = [p for dev, lst in mounts.items() if own.match(os.path.basename(dev)) for p in lst]
        sectors = read_text(block / "size")
        found.setdefault(match.group(1), []).append({
            "node": block.name, "size_bytes": int(sectors) * 512 if sectors.isdigit() else 0, "mounts": sorted(points)})
    return found


def inspect_linux(root: Path = SYSFS_USB, sys_block: Path = SYS_BLOCK,
                  mounts_text: Optional[str] = None) -> Tuple[List[UsbDevice], str]:
    """USB devices from sysfs. Device folders hold idVendor/idProduct; their interfaces are the 'name:1.0' folders."""
    root = Path(root)
    if not root.is_dir():
        return [], "The Linux USB folder (/sys/bus/usb/devices) was not found (container or WSL?)."
    disks = linux_storage(sys_block, mounts_text)
    devices: List[UsbDevice] = []
    for item in sorted(root.iterdir(), key=lambda p: p.name):
        vendor, product = read_text(item / "idVendor"), read_text(item / "idProduct")
        if not vendor or not product:
            continue  # an interface folder, not a device
        codes = sorted({read_text(i / "bInterfaceClass").lower() for i in root.glob(f"{item.name}:*")} - {""})
        dev_code = read_text(item / "bDeviceClass").lower()
        speed = read_text(item / "speed")
        storage = disks.get(item.name, [])
        if storage and "08" not in codes:
            codes.append("08")
        device = UsbDevice(
            name=read_text(item / "product") or "Unknown USB device",
            vendor_id=vendor.upper(), product_id=product.upper(),
            manufacturer=read_text(item / "manufacturer") or "Unknown", serial=read_text(item / "serial") or "Unavailable",
            bus=read_text(item / "busnum"), address=read_text(item / "devnum"),
            speed=f"{speed} Mbps" if speed else "Unknown", usb_version=read_text(item / "version") or "Unknown",
            power=read_text(item / "bMaxPower") or "Unknown", device_class=class_name(dev_code),
            functions=[class_name(c) for c in codes], function_codes=codes, storage=storage,
            instance_id=item.name, platform="Linux", is_hub=dev_code == "09" or codes == ["09"])
        devices.append(enrich(device))
    return devices, ""


# --------------------------------------------------------------------------- Windows

PHYSICAL_RE = re.compile(r"^USB\\VID_([0-9A-F]{4})&PID_([0-9A-F]{4})\\(.+)$", re.IGNORECASE)
INTERFACE_RE = re.compile(r"^USB\\VID_([0-9A-F]{4})&PID_([0-9A-F]{4})&MI_\d+\\", re.IGNORECASE)


def windows_serial(instance_id: str) -> str:
    """The real serial is the last part of the id; a '&' in it means Windows made the number up."""
    last = instance_id.rsplit("\\", 1)[-1]
    return "Unavailable" if "&" in last or not last else last


def parse_windows(text: str) -> List[UsbDevice]:
    """PowerShell JSON -> devices. Interfaces (…&MI_00) are folded into their device by VID:PID."""
    data = json.loads(text.lstrip("﻿"))
    items = as_list(data.get("Devices") if isinstance(data, dict) else data)
    disks = as_list(data.get("Disks") if isinstance(data, dict) else None)
    interface_codes: Dict[Tuple[str, str], set] = {}
    for item in items:
        match = INTERFACE_RE.match(str(item.get("InstanceId") or ""))
        code = WINDOWS_CLASS_CODES.get(str(item.get("Class") or "").lower())
        if match and code:
            interface_codes.setdefault((match.group(1).upper(), match.group(2).upper()), set()).add(code)

    disk_by_serial: Dict[str, dict] = {}
    for disk in disks:
        tail = re.search(r"\\([^\\]+?)(?:&\d+)?$", str(disk.get("PnpId") or ""))
        if tail:
            disk_by_serial[tail.group(1).lower()] = disk

    devices: List[UsbDevice] = []
    used_disks: set = set()
    for item in items:
        instance_id = str(item.get("InstanceId") or "")
        match = PHYSICAL_RE.match(instance_id)
        if not match:
            continue
        vid, pid = match.group(1).upper(), match.group(2).upper()
        serial = windows_serial(instance_id)
        codes = set(interface_codes.get((vid, pid), set()))
        storage: List[dict] = []
        disk = disk_by_serial.get(serial.lower()) if serial != "Unavailable" else None
        if disk:
            used_disks.add(serial.lower())
            codes.add("08")
            storage.append({"node": str(disk.get("Model") or "disk"), "size_bytes": disk.get("Size") or 0,
                            "mounts": [str(x) for x in as_list(disk.get("Letters"))]})
        name = str(item.get("Name") or "Unknown USB device")
        problem = str(item.get("Problem") or "")
        status = str(item.get("Status") or "Unknown")
        if problem and problem.upper() not in ("CM_PROB_NONE", "NONE"):
            status = f"{status} ({problem})"
        ordered = sorted(codes)
        devices.append(enrich(UsbDevice(
            name=name, vendor_id=vid, product_id=pid, serial=serial, device_class=str(item.get("Class") or "Unknown"),
            functions=[class_name(c) for c in ordered], function_codes=ordered, storage=storage, status=status,
            instance_id=instance_id, platform="Windows", is_hub="hub" in name.lower())))
    for key, disk in disk_by_serial.items():  # disks we could not tie to a USB entry
        if key not in used_disks:
            devices.append(UsbDevice(
                name=str(disk.get("Model") or "USB disk"), vendor_id="Unknown", product_id="Unknown",
                serial=key.upper(), device_class="Disk", functions=[class_name("08")], function_codes=["08"],
                storage=[{"node": str(disk.get("Model") or "disk"), "size_bytes": disk.get("Size") or 0,
                          "mounts": [str(x) for x in as_list(disk.get("Letters"))]}],
                instance_id=str(disk.get("PnpId") or key), platform="Windows"))
    return devices


def inspect_windows() -> Tuple[List[UsbDevice], str]:
    encoded = base64.b64encode(POWERSHELL_SCRIPT.encode("utf-16le")).decode("ascii")
    code, out, err = run_command(["powershell", "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded], timeout=40)
    if code != 0:
        return [], f"Could not query Windows devices: {err.strip()[:200] or 'PowerShell failed'}"
    if not out.strip():
        return [], ""
    try:
        return parse_windows(out), ""
    except (json.JSONDecodeError, AttributeError, TypeError):
        return [], "Could not understand the PowerShell output."


# --------------------------------------------------------------------------- macOS

MAC_SPEEDS = {"low_speed": "1.5 Mbps", "full_speed": "12 Mbps", "high_speed": "480 Mbps",
              "super_speed": "5000 Mbps", "super_speed_plus": "10000 Mbps"}


def parse_macos(text: str) -> List[UsbDevice]:
    """`system_profiler SPUSBDataType -json` -> devices (the tree of '_items' is walked recursively)."""
    devices: List[UsbDevice] = []

    def hex4(value: str) -> str:
        match = re.search(r"0x([0-9a-fA-F]{1,4})", str(value or ""))
        return match.group(1).upper().rjust(4, "0") if match else ""

    def walk(nodes):
        for node in nodes or []:
            vid, pid = hex4(node.get("vendor_id")), hex4(node.get("product_id"))
            if vid and pid:
                storage = []
                for media in as_list(node.get("Media")):
                    mounts = [v.get("mount_point") for v in as_list(media.get("volumes")) if v.get("mount_point")]
                    storage.append({"node": media.get("bsd_name", ""), "size_bytes": media.get("size_in_bytes") or 0,
                                    "mounts": mounts})
                codes = ["08"] if storage else []
                name = str(node.get("_name") or "Unknown USB device")
                devices.append(enrich(UsbDevice(
                    name=name, vendor_id=vid, product_id=pid, manufacturer=str(node.get("manufacturer") or "Unknown"),
                    serial=str(node.get("serial_num") or "Unavailable"), speed=MAC_SPEEDS.get(node.get("device_speed", ""), "Unknown"),
                    usb_version=str(node.get("bcd_device") or "Unknown"), device_class="Unknown",
                    functions=[class_name(c) for c in codes], function_codes=codes, storage=storage,
                    instance_id=str(node.get("location_id") or f"{vid}:{pid}"), platform="macOS", is_hub="hub" in name.lower())))
            walk(node.get("_items"))

    walk(json.loads(text).get("SPUSBDataType"))
    return devices


def inspect_macos() -> Tuple[List[UsbDevice], str]:
    code, out, err = run_command(["system_profiler", "SPUSBDataType", "-json"], timeout=40)
    if code != 0:
        return [], f"Could not run system_profiler: {err.strip()[:200]}"
    try:
        return parse_macos(out), ""
    except (json.JSONDecodeError, AttributeError, TypeError):
        return [], "Could not understand the system_profiler output."


def inspect_devices() -> Tuple[List[UsbDevice], str]:
    """(devices, problem). `problem` is an empty string when everything worked."""
    system = platform.system().lower()
    if system == "linux":
        return inspect_linux()
    if system == "windows":
        return inspect_windows()
    if system == "darwin":
        return inspect_macos()
    return [], f"Unsupported operating system: {platform.system()} (Linux, Windows and macOS are supported)."


# --------------------------------------------------------------------------- trusted list and checks

def device_key(device: UsbDevice) -> str:
    """Identity used by the trusted list: VID:PID:serial (a device without a serial matches by VID:PID only)."""
    return f"{device.vendor_id}:{device.product_id}:{device.serial if device.has_serial else 'no-serial'}".lower()


def load_trusted(path: Path = TRUST_FILE) -> Optional[Dict[str, dict]]:
    """The saved trusted devices, or None if the person has not made a list yet."""
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        return dict(data["devices"])
    except (OSError, ValueError, KeyError, TypeError):
        return None


def save_trusted(devices: List[UsbDevice], path: Path = TRUST_FILE) -> int:
    """Replace the trusted list with these devices (root hubs are not stored). Returns how many were saved."""
    entries = {device_key(d): {"name": d.name, "vendor_id": d.vendor_id, "product_id": d.product_id,
                               "serial": d.serial if d.has_serial else "", "saved": datetime.now().isoformat(timespec="seconds")}
               for d in devices if not d.is_root_hub}
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps({"devices": entries}, indent=2), encoding="utf-8")
    try:
        os.chmod(tmp, 0o600)
    except OSError:
        pass
    os.replace(tmp, path)
    return len(entries)


def apply_trust(devices: List[UsbDevice], trusted: Optional[Dict[str, dict]]) -> None:
    for device in devices:
        device.trusted = None if trusted is None or device.is_root_hub else (device_key(device) in trusted)


def assess(device: UsbDevice) -> List[Tuple[str, str]]:
    """Notes worth a second look: [(level 'fail'|'warn'|'info', text)]."""
    notes: List[Tuple[str, str]] = []
    codes = set(device.function_codes)
    if "08" in codes and "03" in codes:
        notes.append(("fail", "It is a storage device AND a keyboard/mouse. A normal flash drive never types: "
                              "this is the 'BadUSB' trick. Unplug it unless you built it."))
    if device.status.split(" ")[0].lower() not in ("present", "ok", "unknown"):
        notes.append(("warn", f"The system reports a problem with this device ({device.status})."))
    if "08" in codes and not device.has_serial:
        notes.append(("info", "Storage without a serial number: it cannot be told apart from other drives of the same model."))
    if device.trusted is False and not device.is_root_hub:
        notes.append(("warn", "Not in your trusted list."))
    return notes


# --------------------------------------------------------------------------- output

def paint(text: str, color: str) -> str:
    codes = {"red": "31", "yellow": "33", "green": "32", "cyan": "36", "grey": "90"}
    return f"\033[{codes[color]}m{text}\033[0m" if sys.stdout.isatty() and color in codes else text


def collect(show_hubs: bool = False, trust_path: Path = TRUST_FILE) -> Tuple[List[UsbDevice], str, int]:
    """(devices to show, problem, number of root hubs hidden), with the trusted list applied."""
    devices, problem = inspect_devices()
    apply_trust(devices, load_trusted(trust_path))
    hidden = [d for d in devices if d.is_root_hub]
    shown = devices if show_hubs else [d for d in devices if not d.is_root_hub]
    return shown, problem, len(hidden) if not show_hubs else 0


def summary_table(devices: List[UsbDevice]) -> str:
    rows = [("#", "VID:PID", "Name", "Does", "Trust")]
    for index, d in enumerate(devices, start=1):
        trust = {True: "trusted", False: "NOT trusted", None: "-"}[d.trusted]
        rows.append((str(index), f"{d.vendor_id}:{d.product_id}", d.name[:34], d.kind[:34], trust))
    widths = [max(len(r[i]) for r in rows) for i in range(5)]
    return "\n".join("  " + "  ".join(cell.ljust(widths[i]) for i, cell in enumerate(row)).rstrip() for row in rows)


def format_device(index: int, device: UsbDevice, show_serial: bool = True) -> str:
    lines = [f"[{index}] {device.name}",
             f"    Maker        : {device.manufacturer}" + (f"  ({device.vendor_name})" if device.vendor_name not in ("Unknown", device.manufacturer) else ""),
             f"    VID:PID      : {device.vendor_id}:{device.product_id}",
             f"    Serial       : {device.serial if show_serial else HIDDEN}",
             f"    Does         : {device.kind}"]
    if device.platform in ("Linux", "macOS") and device.speed != "Unknown":
        lines.append(f"    Speed / USB  : {device.speed}  /  USB {device.usb_version}")
    if device.power != "Unknown":
        lines.append(f"    Max power    : {device.power}")
    if device.bus:
        lines.append(f"    Bus / address: {device.bus} / {device.address}")
    for disk in device.storage:
        where = ", ".join(disk["mounts"]) if disk["mounts"] else "not mounted"
        lines.append(f"    Drive        : {disk['node']}  {format_size(disk['size_bytes'])}  ->  {where}")
    lines.append(f"    Status       : {device.status}")
    lines.append(f"    Instance     : {device.instance_id}")
    marks = {"fail": "[-]", "warn": "[!]", "info": "[i]"}
    colors = {"fail": "red", "warn": "yellow", "info": "grey"}
    lines += [paint(f"    {marks[level]} {text}", colors[level]) for level, text in assess(device)]
    return "\n".join(lines)


def print_devices(devices: List[UsbDevice], problem: str = "", hidden_hubs: int = 0) -> None:
    if problem:
        print(f"[!] {problem}")
    if not devices:
        print("\nNo USB devices found (or the system does not allow listing them).")
        return
    print(f"\n{len(devices)} USB device(s):\n")
    print(summary_table(devices))
    print()
    for index, device in enumerate(devices, start=1):
        print(format_device(index, device))
        print()
    if hidden_hubs:
        print(f"[i] {hidden_hubs} internal root hub(s) hidden (menu option 6 shows them).")


def security_check(devices: List[UsbDevice], has_trusted_list: bool) -> None:
    problems = [(d, notes) for d in devices for notes in [assess(d)] if any(level in ("fail", "warn") for level, _ in notes)]
    if not devices:
        print("\nNo USB devices to check.")
        return
    print(f"\nChecked {len(devices)} device(s).")
    marks = {"fail": "[-]", "warn": "[!]", "info": "[i]"}
    for device, notes in problems:
        print(f"\n{device.name}  ({device.vendor_id}:{device.product_id})")
        for level, text in notes:
            print(f"  {marks[level]} {text}")
    if not problems:
        print(paint("[+] Nothing suspicious found.", "green"))
    if not has_trusted_list:
        print("\n[i] You have no trusted list yet. Save your own devices (menu option 4) and every other device "
              "will be flagged the next time.")
    print("[i] A check cannot prove a device is safe. Treat unknown USB devices as untrusted.")


# --------------------------------------------------------------------------- watch mode

def quick_signature() -> Optional[tuple]:
    """A very cheap fingerprint of the USB ports (Linux only). None means 'always do a full scan'."""
    if platform.system().lower() != "linux" or not SYSFS_USB.is_dir():
        return None
    try:
        return tuple(sorted(os.listdir(SYSFS_USB)))
    except OSError:
        return None


def snapshot() -> Dict[str, UsbDevice]:
    devices, _ = inspect_devices()
    apply_trust(devices, load_trusted())
    return {d.instance_id: d for d in devices if d.instance_id and not d.is_root_hub}


def diff_snapshots(previous: Dict[str, UsbDevice], current: Dict[str, UsbDevice]):
    """(connected, disconnected) device lists between two snapshots."""
    return ([current[k] for k in sorted(current.keys() - previous.keys())],
            [previous[k] for k in sorted(previous.keys() - current.keys())])


def describe_event(kind: str, device: UsbDevice, stamp: str) -> List[str]:
    label = "CONNECTED   " if kind == "in" else "DISCONNECTED"
    lines = [f"[{stamp}] {label} {device.name}  ({device.vendor_id}:{device.product_id})  {device.kind}"]
    if kind == "in":
        lines += [f"           {'[-]' if level == 'fail' else '[!]' if level == 'warn' else '[i]'} {text}" for level, text in assess(device)]
    return lines


def watch(interval: int, log_path: Optional[Path] = None, sleep: Callable[[float], None] = time.sleep,
          snapshot_fn: Callable[[], Dict[str, UsbDevice]] = snapshot,
          signature_fn: Callable[[], Optional[tuple]] = quick_signature) -> None:
    """Print a line whenever a USB device appears or disappears. Ctrl+C stops it."""
    print(f"\nWatching USB ports (every {interval}s). Plug in or remove a device. Press Ctrl+C to stop.\n")
    previous = snapshot_fn()
    last_signature = signature_fn()
    try:
        while True:
            sleep(interval)
            signature = signature_fn()
            if signature is not None and signature == last_signature:
                continue  # nothing changed at the ports: skip the expensive scan
            last_signature = signature
            current = snapshot_fn()
            connected, disconnected = diff_snapshots(previous, current)
            stamp = time.strftime("%H:%M:%S")
            lines = [line for d in connected for line in describe_event("in", d, stamp)]
            lines += [line for d in disconnected for line in describe_event("out", d, stamp)]
            for line in lines:
                print(line)
            if any(d.trusted is False for d in connected):
                print("\a", end="")  # beep for a device that is not trusted
            if log_path and lines:
                with open(log_path, "a", encoding="utf-8") as handle:
                    handle.write(f"{datetime.now().isoformat(timespec='seconds')}\n" + "\n".join(lines) + "\n")
            previous = current
    except KeyboardInterrupt:
        print("\nStopped.")


# --------------------------------------------------------------------------- reports

def redact(device: UsbDevice) -> UsbDevice:
    """A copy with the serial number hidden (also inside the instance id, where Windows repeats it)."""
    copy = UsbDevice(**{**device.to_dict()})
    if device.has_serial:
        copy.instance_id = copy.instance_id.replace(device.serial, HIDDEN)
        copy.serial = HIDDEN
    return copy


def build_report(devices: List[UsbDevice], file_format: str, hide_serials: bool = False) -> str:
    shown = [redact(d) for d in devices] if hide_serials else list(devices)
    now = datetime.now().astimezone().isoformat(timespec="seconds")
    if file_format == "json":
        return json.dumps({"generated_at": now, "platform": platform.platform(), "device_count": len(shown),
                           "devices": [d.to_dict() for d in shown]}, indent=2, ensure_ascii=False)
    if file_format == "csv":
        buffer = io.StringIO()
        writer = csv.writer(buffer, lineterminator="\n")
        writer.writerow(["name", "vendor_id", "product_id", "vendor_name", "serial", "speed", "usb_version", "does",
                         "drives", "status", "instance_id"])
        for d in shown:
            drives = "; ".join(f"{s['node']} {format_size(s['size_bytes'])} {','.join(s['mounts'])}" for s in d.storage)
            writer.writerow([d.name, d.vendor_id, d.product_id, d.vendor_name, d.serial, d.speed, d.usb_version, d.kind,
                             drives, d.status, d.instance_id])
        return buffer.getvalue()
    if file_format == "txt":
        lines = [APP_NAME, f"Generated: {now}", f"Platform: {platform.platform()}", f"Devices: {len(shown)}", ""]
        for index, d in enumerate(shown, start=1):
            lines += [format_device(index, d, show_serial=not hide_serials), ""]
        return re.sub(r"\033\[[0-9;]*m", "", "\n".join(lines))
    raise ValueError("Unsupported report format (use json, txt or csv)")


# --------------------------------------------------------------------------- menu

def ask(prompt: str) -> str:
    return input(prompt).strip()


def ask_yes(prompt: str, default: bool = False) -> bool:
    answer = ask(f"{prompt} ({'Y/n' if default else 'y/N'}): ").lower()
    return default if not answer else answer in ("y", "yes")


def ask_int(prompt: str, default: int, low: int, high: int) -> Optional[int]:
    answer = ask(f"{prompt} [{default}]: ")
    if not answer:
        return default
    if answer.isdigit() and low <= int(answer) <= high:
        return int(answer)
    print(f"[!] Enter a number from {low} to {high}.")
    return None


def do_export() -> None:
    devices, problem, _ = collect(show_hubs=True)
    if problem:
        print(f"[!] {problem}")
    choice = ask("Format: 1 = JSON, 2 = TXT, 3 = CSV: ")
    file_format = {"1": "json", "2": "txt", "3": "csv"}.get(choice)
    if not file_format:
        print("[!] Choose 1, 2 or 3.")
        return
    hide = ask_yes("Hide serial numbers (recommended if you will share the file)?", default=True)
    path = Path(datetime.now().strftime(f"usb_report_%Y%m%d_%H%M%S.{file_format}"))
    with open(path, "w", encoding="utf-8", newline="") as handle:  # (Path.write_text(newline=) needs Python 3.10)
        handle.write(build_report(devices, file_format, hide))
    print(f"[+] Saved {len(devices)} device(s) to {path.resolve()}")


def do_trust(show_hubs: bool) -> None:
    trusted = load_trusted()
    print(f"\nTrusted list: {'none saved yet' if trusted is None else str(len(trusted)) + ' device(s)'}")
    choice = ask(" > 1.save the devices plugged in NOW as trusted \n > 2.show the trusted list \n > 3.delete the trusted list \n > 0.back \n>>>")
    if choice == "1":
        devices, problem, _ = collect(show_hubs=False)
        if problem or not devices:
            print(f"[!] {problem or 'No devices are plugged in.'}")
            return
        print(summary_table(devices))
        if ask_yes("Only devices that YOU own and recognise should be here. Save them as trusted?"):
            print(f"[+] Saved {save_trusted(devices)} device(s) to {TRUST_FILE}")
    elif choice == "2":
        for entry in (trusted or {}).values():
            print(f"  {entry['vendor_id']}:{entry['product_id']}  {entry['name'][:40]:<40} {entry.get('serial') or '(no serial)'}")
        if not trusted:
            print("  (empty)")
    elif choice == "3" and trusted is not None and ask_yes("Delete the trusted list?"):
        try:
            TRUST_FILE.unlink()
            print("[+] Deleted.")
        except OSError as error:
            print(f"[!] Could not delete: {error}")


def usb_devices() -> None:
    """Menu entry point: call this from your main program."""
    show_hubs = False
    while True:
        choice = ask("\nUSB Devices: \n > 1.show devices \n > 2.security check \n > 3.watch plug / unplug"
                     " \n > 4.trusted devices \n > 5.export report \n > 6.root hubs: "
                     f"{'shown' if show_hubs else 'hidden'} (toggle) \n > 0.back \n>>>")
        if choice == "0":
            return
        if choice in ("1", "2"):
            devices, problem, hidden = collect(show_hubs)
            if choice == "1":
                print_devices(devices, problem, hidden)
            else:
                if problem:
                    print(f"[!] {problem}")
                security_check(devices, load_trusted() is not None)
        elif choice == "3":
            seconds = ask_int("Check every how many seconds (Windows needs 3 or more)", 3 if platform.system() == "Windows" else 2, 1, 60)
            if seconds is not None:
                log = Path("usb_events.log") if ask_yes("Also write the events to usb_events.log?") else None
                watch(seconds, log)
        elif choice == "4":
            do_trust(show_hubs)
        elif choice == "5":
            do_export()
        elif choice == "6":
            show_hubs = not show_hubs
            print(f"Root hubs are now {'shown' if show_hubs else 'hidden'}.")
        else:
            print("Invalid command. Try 0-6.")


run_usb_inspector = usb_devices  # the name used by the earlier usb_device_inspector.py

if __name__ == "__main__":
    try:
        usb_devices()
    except (EOFError, KeyboardInterrupt):
        print("\nBye")
