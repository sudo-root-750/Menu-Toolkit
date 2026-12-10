"""
Hosts File Checker: the hosts file overrides DNS. Malware edits it to send you to fake bank pages
or to block antivirus updates. This tool shows what is in it and flags suspicious entries.
"""
import ipaddress
import os

from modules.network.common import IS_WINDOWS, ask, ask_yes

HOSTS_PATH = (os.path.expandvars(r"%SystemRoot%\System32\drivers\etc\hosts") if IS_WINDOWS else "/etc/hosts")

# Domains that attackers redirect (phishing) or block (to stop protection)
SENSITIVE = ("google.", "gmail.", "microsoft.", "live.com", "outlook.", "office.", "apple.", "icloud.", "paypal.",
             "amazon.", "facebook.", "instagram.", "twitter.", "x.com", "github.", "binance.", "coinbase.",
             "whatsapp.", "telegram.", "yahoo.", "linkedin.")
SECURITY_VENDORS = ("kaspersky", "avast", "avg.", "avira", "bitdefender", "eset.", "mcafee", "norton", "symantec",
                    "malwarebytes", "sophos", "trendmicro", "f-secure", "windowsupdate", "update.microsoft",
                    "defender", "virustotal", "comodo", "panda", "clamav", "crowdstrike")
LOOPBACK_LIKE = ("127.", "0.0.0.0", "::1", "::", "0:0:0:0:0:0:0:1")
DEFAULT_NAMES = {"localhost", "localhost.localdomain", "broadcasthost", "ip6-localhost", "ip6-loopback",
                 "ip6-localnet", "ip6-mcastprefix", "ip6-allnodes", "ip6-allrouters", "ip6-allhosts"}
HIDDEN_PADDING = 60  # this many spaces/tabs before an entry can push it off-screen


def is_loopback(address):
    return address.startswith(LOOPBACK_LIKE)


def parse_hosts(text):
    """Returns a list of {line, address, names, padding} for the real (non-comment) entries."""
    entries = []
    for number, raw in enumerate(text.splitlines(), 1):
        body = raw.split("#", 1)[0]
        parts = body.split()
        if len(parts) < 2:
            continue
        try:
            ipaddress.ip_address(parts[0].split("%")[0])
        except ValueError:
            continue
        stripped = raw.lstrip(" \t")
        entries.append({"line": number, "address": parts[0], "names": [n.lower() for n in parts[1:]],
                        "padding": len(raw) - len(stripped)})
    return entries


def analyze(text):
    """Returns (entries, findings). Each finding: (level 'fail'|'warn'|'info', message)."""
    entries = parse_hosts(text)
    findings = []
    for e in entries:
        where = f"line {e['line']}: {e['address']}  {' '.join(e['names'][:4])}"
        for name in e["names"]:
            sensitive = any(s in name for s in SENSITIVE)
            vendor = any(v in name for v in SECURITY_VENDORS)
            if vendor and is_loopback(e["address"]):
                findings.append(("fail", f"Blocks a security/update site ({name}) - {where}"))
            elif vendor:
                findings.append(("fail", f"Redirects a security/update site ({name}) - {where}"))
            elif sensitive and not is_loopback(e["address"]):
                findings.append(("fail", f"Redirects a well-known site ({name}) to another address - {where}"))
            elif sensitive:
                findings.append(("warn", f"Blocks a well-known site ({name}) - {where}"))
        if e["padding"] >= HIDDEN_PADDING:
            findings.append(("fail", f"Entry hidden far to the right of the line (line {e['line']}) - {where}"))
        if is_loopback(e["address"]) is False and e["names"] and set(e["names"]) <= DEFAULT_NAMES:
            findings.append(("warn", f"Default name pointing to an unusual address - {where}"))
    # many blank lines followed by entries is another way to hide them from a quick look
    blank_run = 0
    for number, raw in enumerate(text.splitlines(), 1):
        if not raw.strip():
            blank_run += 1
            continue
        if blank_run >= 30 and raw.split("#", 1)[0].strip():
            findings.append(("fail", f"Entries placed after {blank_run} blank lines (line {number}) - easy to miss"))
        blank_run = 0
    custom = [e for e in entries if not (set(e["names"]) <= DEFAULT_NAMES)]
    redirects = [e for e in custom if not is_loopback(e["address"])]
    if len(custom) > 500:
        findings.append(("info", f"{len(custom)} custom entries: probably an ad-block list, but review the source."))
    if redirects and not any(level == "fail" for level, _ in findings):
        findings.append(("info", f"{len(redirects)} custom entries point to real addresses; check you recognise them."))
    return entries, findings


def read_hosts(path=HOSTS_PATH):
    try:
        with open(path, encoding="utf-8", errors="replace") as handle:
            return handle.read(5_000_000)
    except OSError:
        return None


def hosts_check():
    """Interactive hosts checker (to be called from the Security menu)."""
    path = ask(f"Hosts file path (Enter = {HOSTS_PATH}): ") or HOSTS_PATH
    text = read_hosts(path)
    if text is None:
        print("[!] Could not read the hosts file.")
        return
    entries, findings = analyze(text)
    custom = [e for e in entries if not (set(e["names"]) <= DEFAULT_NAMES)]
    print(f"\n{path}\n{len(entries)} entries ({len(custom)} beyond the standard localhost names)\n")
    marks = {"fail": "[-]", "warn": "[!]", "info": "[i]"}
    for level in ("fail", "warn", "info"):
        for lvl, message in findings:
            if lvl == level:
                print(f"{marks[lvl]} {message}")
    if not findings:
        print("[+] Nothing suspicious found.")
    print("\n[i] No red flags does not prove the computer is clean; it only means this one file looks normal.")
    if custom and ask_yes("\nShow the custom entries?"):
        for e in custom[:100]:
            print(f"  {e['address']:<16} {' '.join(e['names'])}")
        if len(custom) > 100:
            print(f"  ... and {len(custom) - 100} more")
