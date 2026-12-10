"""
Startup Programs Viewer: list what starts automatically on this computer (a favourite hiding place of malware)
and flag entries with suspicious traits. It only READS; nothing is changed or removed.
"""
import glob
import os
import plistlib
import re

from modules.network.common import IS_MAC, IS_WINDOWS, ask_yes, run_cmd

# (regex, reason). Matched against the command line, case-insensitively.
SUSPICIOUS = [
    (r"\\appdata\\local\\temp\\|\\windows\\temp\\|(^|[\s\"'])/tmp/|/dev/shm/|/var/tmp/", "runs from a temporary folder"),
    (r"\\downloads\\|/downloads/", "runs from the Downloads folder"),
    (r"\\users\\public\\|\\programdata\\[^\\]+\.(exe|bat|vbs|js)", "runs from a shared writable folder"),
    (r"powershell.*(-enc|-e |-encodedcommand|-w\s+hidden|-windowstyle\s+hidden|iex|downloadstring)", "hidden or encoded PowerShell"),
    (r"\bmshta\b|\bwscript\b|\bcscript\b", "runs a script host"),
    (r"cmd(\.exe)?\s+/c", "runs a command line"),
    (r"\bregsvr32\b.*(/i:|http)|\brundll32\b.*(javascript|http)", "abused system tool"),
    (r"(curl|wget)\s[^|]*\|\s*(ba|z)?sh", "downloads and runs code"),
    (r"base64\s+(-d|--decode)|frombase64string", "decodes hidden data"),
    (r"https?://\d{1,3}(\.\d{1,3}){3}", "talks to a bare IP address"),
    (r"(^|/)\.[^/\s]+(/|$)", "hidden file or folder"),
    (r"\bnc\b.*\s-e\b|bash\s+-i|/dev/tcp/", "possible reverse shell"),
]

WINDOWS_RUN_KEYS = [
    r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
    r"HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce",
    r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run",
    r"HKLM\Software\Microsoft\Windows\CurrentVersion\RunOnce",
    r"HKLM\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
]


def assess(command):
    """List of reasons why a command line looks suspicious (empty list = nothing unusual)."""
    return [reason for pattern, reason in SUSPICIOUS if re.search(pattern, command, re.IGNORECASE)]


def entry(source, name, command):
    return {"source": source, "name": name, "command": command.strip(), "flags": assess(command)}


# ---------- Parsers (pure functions, easy to test) ----------

def parse_reg_query(text, source):
    """Parse `reg query` output: '    Name    REG_SZ    value'."""
    found = []
    for line in text.splitlines():
        match = re.match(r"^\s{2,}(.+?)\s{2,}REG_(?:EXPAND_)?SZ\s{2,}(.*)$", line)
        if match:
            found.append(entry(source, match.group(1).strip(), match.group(2)))
    return found


def parse_desktop_file(text, source):
    """Linux autostart .desktop file -> entry (or None when hidden/without Exec)."""
    values = {}
    for line in text.splitlines():
        if "=" in line and not line.startswith("#"):
            key, _, value = line.partition("=")
            values.setdefault(key.strip(), value.strip())
    if values.get("Hidden", "").lower() == "true" or "Exec" not in values:
        return None
    return entry(source, values.get("Name", os.path.basename(source)), values["Exec"])


def parse_service_file(text, source):
    """systemd .service file -> entry for its ExecStart line."""
    match = re.search(r"^ExecStart=(.+)$", text, re.MULTILINE)
    return entry(source, os.path.basename(source), match.group(1)) if match else None


def parse_crontab(text, source):
    """Entries that run at boot (@reboot)."""
    found = []
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("@reboot"):
            found.append(entry(source, "cron @reboot", line[len("@reboot"):]))
    return found


def parse_plist(data, source):
    """macOS launchd plist (bytes) -> entry, or None."""
    try:
        info = plistlib.loads(data)
    except Exception:
        return None
    args = info.get("ProgramArguments") or ([info["Program"]] if info.get("Program") else [])
    if not args:
        return None
    return entry(source, info.get("Label", os.path.basename(source)), " ".join(map(str, args)))


# ---------- Collectors (read the real system) ----------

def read_text(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as handle:
            return handle.read(200_000)
    except OSError:
        return ""


def collect_windows():
    found = []
    for key in WINDOWS_RUN_KEYS:
        output = run_cmd(["reg", "query", key])
        if output:
            found += parse_reg_query(output, key)
    folders = [os.path.expandvars(r"%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup"),
               os.path.expandvars(r"%PROGRAMDATA%\Microsoft\Windows\Start Menu\Programs\Startup")]
    for folder in folders:
        if os.path.isdir(folder):
            for name in sorted(os.listdir(folder)):
                if name.lower() != "desktop.ini":
                    found.append(entry("Startup folder", name, os.path.join(folder, name)))
    return found


def collect_linux():
    found, home = [], os.path.expanduser("~")
    for folder in (os.path.join(home, ".config/autostart"), "/etc/xdg/autostart"):
        for path in sorted(glob.glob(os.path.join(folder, "*.desktop"))):
            item = parse_desktop_file(read_text(path), path)
            if item:
                found.append(item)
    for folder in (os.path.join(home, ".config/systemd/user"), "/etc/systemd/system"):
        for path in sorted(glob.glob(os.path.join(folder, "*.service"))):
            item = parse_service_file(read_text(path), path)
            if item:
                found.append(item)
    cron = run_cmd(["crontab", "-l"])
    if cron:
        found += parse_crontab(cron, "user crontab")
    for path in ["/etc/crontab"] + sorted(glob.glob("/etc/cron.d/*")):
        found += parse_crontab(read_text(path), path)
    for path in (os.path.join(home, ".profile"), os.path.join(home, ".bashrc")):
        pass  # shell start-up files are too noisy to judge automatically; see README note
    return found


def collect_mac():
    found, home = [], os.path.expanduser("~")
    for folder in (os.path.join(home, "Library/LaunchAgents"), "/Library/LaunchAgents", "/Library/LaunchDaemons"):
        for path in sorted(glob.glob(os.path.join(folder, "*.plist"))):
            try:
                with open(path, "rb") as handle:
                    item = parse_plist(handle.read(), path)
            except OSError:
                continue
            if item:
                found.append(item)
    return found


def collect():
    if IS_WINDOWS:
        return collect_windows()
    if IS_MAC:
        return collect_mac()
    return collect_linux()


def startup_viewer():
    """Interactive startup viewer (to be called from the Security menu)."""
    print("\nReading auto-start locations ...\n")
    items = collect()
    if not items:
        print("[i] No auto-start entries found (or they could not be read).")
        return
    flagged = [i for i in items if i["flags"]]
    for item in sorted(items, key=lambda i: (not i["flags"], i["source"], i["name"])):
        mark = "[!]" if item["flags"] else "[ ]"
        print(f"{mark} {item['name']}")
        print(f"      {item['command'][:140]}")
        print(f"      from: {item['source']}")
        for reason in item["flags"]:
            print(f"      -> {reason}")
    print(f"\n{len(items)} entries, {len(flagged)} flagged.")
    print("[i] A flag is a reason to look closer, not proof of malware. Unflagged does not mean safe either.")
    print("[i] This tool never changes anything. Disable entries with your system's own tools.")
    if flagged and ask_yes("Print only the flagged entries as plain text (to copy)?"):
        for item in flagged:
            print(f"{item['name']} | {item['command']} | {item['source']}")
