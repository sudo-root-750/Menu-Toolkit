"""
Email OSINT / Verifier
========================
Analyzes a single email address using the same techniques professional
verification services (Hunter.io, NeverBounce, EmailRep) use at the
protocol level: address syntax, domain mail setup (MX/SPF/DMARC), free vs
disposable vs corporate domain classification, Gravatar presence, an
optional SMTP-level mailbox existence check, and an optional breach lookup
if you supply your own HaveIBeenPwned API key.

Scope
-----
This reads only what the mail system and public services already expose
(DNS records, SMTP accept/reject codes, a public Gravatar profile the
person chose to publish). It does NOT scrape account existence across
social platforms via password-reset probing (the "Holehe" technique):
that approach is unreliable without live testing against each site and
edges toward building a cross-platform profile of a person, so it is left
out on purpose. Use this on your own addresses, leads you already have
consent to contact, or authorized assessments -- not to harass someone.

Standalone module: only the Python standard library is used.
Wire it into your menu with:
    from security.email_osint import email_osint
"""
from __future__ import annotations

import csv
import hashlib
import json
import os
import re
import smtplib
import socket
import struct
import sys
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

_urlrequest = None
_urlerror = None


def _lazy_urllib():
    global _urlrequest, _urlerror
    if _urlrequest is None:
        import urllib.error as urlerror
        import urllib.request as urlrequest
        _urlrequest, _urlerror = urlrequest, urlerror
    return _urlrequest, _urlerror


USER_AGENT = "Mozilla/5.0 (TerminalToolkit; EmailOSINT)"
TIMEOUT = 6

EMAIL_RE = re.compile(r"^(?P<local>[^@\s]{1,64})@(?P<domain>[^@\s]{1,253})$")
DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.[A-Za-z0-9-]{1,63}(?<!-))+$")

FREE_PROVIDERS = {
    "gmail.com", "yahoo.com", "outlook.com", "hotmail.com", "icloud.com",
    "aol.com", "protonmail.com", "proton.me", "yandex.com", "mail.ru",
    "gmx.com", "zoho.com", "live.com", "msn.com", "me.com", "rocketmail.com",
}

# A small, well-known sample of disposable/temp-mail domains. Not
# exhaustive -- there are thousands and new ones appear constantly.
DISPOSABLE_DOMAINS = {
    "mailinator.com", "tempmail.com", "temp-mail.org", "guerrillamail.com",
    "10minutemail.com", "trashmail.com", "yopmail.com", "throwawaymail.com",
    "fakeinbox.com", "sharklasers.com", "getnada.com", "maildrop.cc",
    "discard.email", "dispostable.com", "mohmal.com", "mailnesia.com",
    "mintemail.com", "spamgourmet.com",
}


# ---------- Minimal stdlib DNS client (MX / TXT only; no 3rd-party deps) ----------

_QTYPES = {"MX": 15, "TXT": 16}


def _build_query(name: str, qtype: int) -> bytes:
    header = struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
    question = b"".join(
        bytes([len(part)]) + part.encode("ascii") for part in name.rstrip(".").split(".")
    ) + b"\x00"
    question += struct.pack(">HH", qtype, 1)
    return header + question


def _read_name(data: bytes, offset: int) -> tuple[str, int]:
    labels, start_offset, jumped = [], offset, False
    while True:
        length = data[offset]
        if length == 0:
            offset += 1
            break
        if length & 0xC0 == 0xC0:
            pointer = struct.unpack(">H", data[offset:offset + 2])[0] & 0x3FFF
            if not jumped:
                start_offset = offset + 2
            offset, jumped = pointer, True
            continue
        offset += 1
        labels.append(data[offset:offset + length].decode("ascii", errors="replace"))
        offset += length
    return ".".join(labels), (start_offset if jumped else offset)


def dns_query(name: str, rtype: str, server: str = "1.1.1.1", timeout: float = TIMEOUT) -> list:
    qtype = _QTYPES.get(rtype.upper())
    if qtype is None:
        return []
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            sock.sendto(_build_query(name, qtype), (server, 53))
            data, _ = sock.recvfrom(4096)
    except OSError:
        return []
    try:
        qdcount = struct.unpack(">H", data[4:6])[0]
        ancount = struct.unpack(">H", data[6:8])[0]
        offset = 12
        for _ in range(qdcount):
            _, offset = _read_name(data, offset)
            offset += 4
        results = []
        for _ in range(ancount):
            _, offset = _read_name(data, offset)
            rtype_num, _rclass, _ttl, rdlength = struct.unpack(">HHIH", data[offset:offset + 10])
            offset += 10
            rdata = data[offset:offset + rdlength]
            if rtype_num == 15:  # MX
                pref = struct.unpack(">H", rdata[:2])[0]
                exch, _ = _read_name(data, offset + 2)
                results.append((pref, exch))
            elif rtype_num == 16:  # TXT
                pos, chunks = 0, []
                while pos < len(rdata):
                    seg_len = rdata[pos]
                    chunks.append(rdata[pos + 1:pos + 1 + seg_len].decode("utf-8", errors="replace"))
                    pos += 1 + seg_len
                results.append("".join(chunks))
            offset += rdlength
        return results
    except (struct.error, IndexError, UnicodeDecodeError):
        return []


# ---------- Result model ----------

@dataclass
class EmailReport:
    email: str
    valid_syntax: bool = False
    local_part: str = ""
    domain: str = ""
    domain_type: str = "unknown"      # free | disposable | corporate/other
    mx_hosts: list = field(default_factory=list)
    has_mx: bool = False
    spf_found: bool = False
    dmarc_found: bool = False
    gravatar_found: bool | None = None
    gravatar_url: str | None = None
    gravatar_profile: dict | None = None
    smtp_result: str | None = None     # "exists" | "not_found" | "inconclusive" | None (skipped)
    smtp_detail: str = ""
    breach_checked: bool = False
    breach_found: bool | None = None
    breach_names: list = field(default_factory=list)
    warnings: list = field(default_factory=list)


# ---------- Checks ----------

def parse_email(raw: str) -> tuple[str, str] | None:
    match = EMAIL_RE.match(raw.strip())
    if not match:
        return None
    domain = match.group("domain").lower()
    if not DOMAIN_RE.match(domain):
        return None
    return match.group("local"), domain


def classify_domain(domain: str) -> str:
    if domain in DISPOSABLE_DOMAINS:
        return "disposable"
    if domain in FREE_PROVIDERS:
        return "free webmail"
    return "corporate / other"


def check_domain_mail_setup(domain: str) -> tuple[list, bool, bool]:
    """Returns (sorted MX hostnames, spf_found, dmarc_found)."""
    mx_records = dns_query(domain, "MX")
    mx_hosts = [host for _pref, host in sorted(mx_records)]
    txt_records = dns_query(domain, "TXT")
    spf_found = any("v=spf1" in txt.lower() for txt in txt_records)
    dmarc_records = dns_query(f"_dmarc.{domain}", "TXT")
    dmarc_found = any("v=dmarc1" in txt.lower() for txt in dmarc_records)
    return mx_hosts, spf_found, dmarc_found


def check_gravatar(email: str) -> tuple[bool | None, str, dict | None]:
    """Looks up the public Gravatar tied to this email (opt-in by the owner)."""
    urlrequest, urlerror = _lazy_urllib()
    email_hash = hashlib.md5(email.strip().lower().encode("utf-8")).hexdigest()
    avatar_url = f"https://www.gravatar.com/avatar/{email_hash}?d=404"
    request = urlrequest.Request(avatar_url, headers={"User-Agent": USER_AGENT})
    try:
        with urlrequest.urlopen(request, timeout=TIMEOUT) as response:
            found = response.status == 200
    except urlerror.HTTPError as error:
        found = error.code == 200
    except (urlerror.URLError, TimeoutError, OSError):
        return None, avatar_url, None

    profile = None
    if found:
        profile_request = urlrequest.Request(
            f"https://www.gravatar.com/{email_hash}.json", headers={"User-Agent": USER_AGENT}
        )
        try:
            with urlrequest.urlopen(profile_request, timeout=TIMEOUT) as response:
                data = json.loads(response.read(200_000))
                entry = (data.get("entry") or [{}])[0]
                profile = {
                    "display_name": entry.get("displayName"),
                    "profile_url": entry.get("profileUrl"),
                }
        except Exception:
            profile = None
    return found, avatar_url, profile


def check_smtp_mailbox(local_part: str, domain: str, mx_hosts: list,
                        sender: str = "verify@example.org", timeout: float = 8) -> tuple[str, str]:
    """
    Connects to the domain's mail server and asks whether it would accept
    mail for this address, without sending any message body (RCPT TO probe).
    This is the standard technique real email-verification tools use.

    Caveats (also surfaced to the user): many networks block outbound port
    25; some servers greylist or always accept (catch-all) and cannot be
    told apart from a real mailbox this way.
    """
    if not mx_hosts:
        return "inconclusive", "no MX host to connect to"
    target = f"{local_part}@{domain}"
    last_error = ""
    for host in mx_hosts[:3]:
        try:
            with smtplib.SMTP(timeout=timeout) as smtp:
                smtp.connect(host, 25)
                smtp.helo("verifier.local")
                smtp.mail(sender)
                code, message = smtp.rcpt(target)
                detail = f"{host} -> {code} {message.decode(errors='replace') if isinstance(message, bytes) else message}"
                if code in (250, 251):
                    return "exists", detail
                if code in (550, 551, 553):
                    return "not_found", detail
                return "inconclusive", detail
        except (smtplib.SMTPException, OSError, TimeoutError) as error:
            last_error = f"{host}: {error}"
            continue
    return "inconclusive", last_error or "could not reach any MX host (often a blocked port 25)"


def check_hibp_breach(email: str, api_key: str, timeout: float = 10) -> tuple[bool | None, list]:
    """
    Checks HaveIBeenPwned's breach API. Requires YOUR OWN API key (HIBP
    stopped free anonymous lookups); pass it via the HIBP_API_KEY
    environment variable or the menu prompt. Returns (found, breach_names).
    """
    urlrequest, urlerror = _lazy_urllib()
    url = f"https://haveibeenpwned.com/api/v3/breachedaccount/{email}?truncateResponse=true"
    request = urlrequest.Request(url, headers={"User-Agent": USER_AGENT, "hibp-api-key": api_key})
    try:
        with urlrequest.urlopen(request, timeout=timeout) as response:
            data = json.loads(response.read(500_000))
            return True, [entry.get("Name", "?") for entry in data]
    except urlerror.HTTPError as error:
        if error.code == 404:
            return False, []
        return None, []
    except (urlerror.URLError, TimeoutError, OSError):
        return None, []


# ---------- Orchestration ----------

def analyze_email(raw: str, do_smtp: bool = False, hibp_api_key: str | None = None) -> EmailReport:
    report = EmailReport(email=raw.strip())
    parsed = parse_email(raw)
    if not parsed:
        report.warnings.append("Does not look like a valid email address.")
        return report

    report.valid_syntax = True
    report.local_part, report.domain = parsed
    report.domain_type = classify_domain(report.domain)
    if report.domain_type == "disposable":
        report.warnings.append("This domain is a known disposable/temp-mail provider.")

    report.mx_hosts, report.spf_found, report.dmarc_found = check_domain_mail_setup(report.domain)
    report.has_mx = bool(report.mx_hosts)
    if not report.has_mx:
        report.warnings.append("Domain has no MX record -- it likely cannot receive mail at all.")

    report.gravatar_found, report.gravatar_url, report.gravatar_profile = check_gravatar(report.email)

    if do_smtp:
        if report.has_mx:
            report.smtp_result, report.smtp_detail = check_smtp_mailbox(
                report.local_part, report.domain, report.mx_hosts
            )
        else:
            report.smtp_result, report.smtp_detail = "inconclusive", "no MX records"

    if hibp_api_key:
        report.breach_checked = True
        report.breach_found, report.breach_names = check_hibp_breach(report.email, hibp_api_key)
        if report.breach_found is None:
            report.warnings.append("Breach check failed (bad API key, rate limit, or network issue).")

    return report


# ---------- Presentation ----------

def print_report(report: EmailReport) -> None:
    print(f"\n=== Email OSINT: {report.email} ===")
    print("-" * 55)
    if not report.valid_syntax:
        print("  Invalid email syntax -- nothing further to check.")
        for warning in report.warnings:
            print(f"  [!] {warning}")
        return

    print(f"  Domain              : {report.domain}  ({report.domain_type})")
    print(f"  Has MX records       : {'yes' if report.has_mx else 'no'}")
    if report.mx_hosts:
        print(f"  Mail servers         : {', '.join(report.mx_hosts[:5])}")
    print(f"  SPF record found     : {'yes' if report.spf_found else 'no'}")
    print(f"  DMARC record found   : {'yes' if report.dmarc_found else 'no'}")

    if report.gravatar_found is None:
        print("  Gravatar             : could not check (network error)")
    elif report.gravatar_found:
        print(f"  Gravatar             : FOUND -> {report.gravatar_url}")
        if report.gravatar_profile and report.gravatar_profile.get("display_name"):
            print(f"    public display name: {report.gravatar_profile['display_name']}")
    else:
        print("  Gravatar             : not found")

    if report.smtp_result:
        label = {"exists": "mailbox likely EXISTS", "not_found": "mailbox likely DOES NOT EXIST",
                  "inconclusive": "inconclusive"}.get(report.smtp_result, report.smtp_result)
        print(f"  SMTP mailbox check   : {label}  ({report.smtp_detail})")

    if report.breach_checked:
        if report.breach_found is True:
            print(f"  Known data breaches  : YES -> {', '.join(report.breach_names)}")
        elif report.breach_found is False:
            print("  Known data breaches  : none found (HIBP)")
        else:
            print("  Known data breaches  : could not check")

    for warning in report.warnings:
        print(f"  [!] {warning}")


def build_report_dict(report: EmailReport) -> dict:
    return {
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "email": report.email,
        "valid_syntax": report.valid_syntax,
        "domain": report.domain,
        "domain_type": report.domain_type,
        "has_mx": report.has_mx,
        "mx_hosts": report.mx_hosts,
        "spf_found": report.spf_found,
        "dmarc_found": report.dmarc_found,
        "gravatar_found": report.gravatar_found,
        "gravatar_url": report.gravatar_url,
        "gravatar_profile": report.gravatar_profile,
        "smtp_result": report.smtp_result,
        "smtp_detail": report.smtp_detail,
        "breach_checked": report.breach_checked,
        "breach_found": report.breach_found,
        "breach_names": report.breach_names,
        "warnings": report.warnings,
    }


def export_report(report: EmailReport, path: Path, fmt: str) -> None:
    data = build_report_dict(report)
    if fmt == "json":
        path.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
    elif fmt == "csv":
        with open(path, "w", newline="", encoding="utf-8") as handle:
            writer = csv.writer(handle)
            writer.writerow(list(data.keys()))
            writer.writerow([json.dumps(v, ensure_ascii=False) if isinstance(v, (list, dict)) else v
                              for v in data.values()])
    else:
        lines = [f"Email OSINT report for {report.email}", f"Generated: {data['generated_at']}", ""]
        for key, value in data.items():
            lines.append(f"{key}: {value}")
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")


# ---------- Menu ----------

def _ask(prompt: str, default: str = "") -> str:
    value = input(prompt).strip()
    return value or default


def email_osint() -> None:
    """Entry point: analyze one email address's mail setup, Gravatar, and optional checks."""
    print("\n=== Email OSINT / Verifier ===")
    print("Checks mail setup, domain reputation, and public Gravatar presence.")
    print("Does not look up the owner's name, address, or social accounts.\n")

    raw = _ask("Email address: ")
    if not raw:
        print("[!] No email entered.")
        return

    do_smtp = _ask(
        "Also probe the mail server for mailbox existence (RCPT TO check)?\n"
        "  Note: slower, sometimes blocked by your network, and unreliable on\n"
        "  catch-all domains. (y/N): "
    ).lower() == "y"

    hibp_key = os.environ.get("HIBP_API_KEY") or _ask(
        "HaveIBeenPwned API key for a breach check [Enter = skip]: "
    )

    print("[*] Looking up DNS, Gravatar" + (", SMTP" if do_smtp else "") +
          (", breach data" if hibp_key else "") + " ...")
    try:
        report = analyze_email(raw, do_smtp=do_smtp, hibp_api_key=hibp_key or None)
    except KeyboardInterrupt:
        print("\n[!] Cancelled.")
        return

    print_report(report)

    choice = _ask("\nExport report? (json/csv/txt/Enter = skip): ").lower()
    if choice in ("json", "csv", "txt"):
        safe_name = re.sub(r"[^0-9A-Za-z@._-]", "_", report.email)
        default_name = f"email_osint_{safe_name}.{choice}"
        filename = _ask(f"File name [Enter = {default_name}]: ", default_name)
        try:
            export_report(report, Path(filename).expanduser(), choice)
            print(f"[+] Saved to {filename}")
        except OSError as error:
            print(f"[!] Could not write file: {error}")


run_email_osint = email_osint


if __name__ == "__main__":
    email_osint()
