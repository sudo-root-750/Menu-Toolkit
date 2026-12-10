"""
Email Header Analyzer: paste the full headers of a suspicious e-mail and see where it really came from,
whether SPF/DKIM/DMARC passed, and whether the sender identities disagree (a classic phishing sign).
Everything is analysed locally from the text you give; nothing is sent anywhere.
"""
import re
from email.parser import HeaderParser
from email.utils import getaddresses, parsedate_to_datetime

from modules.network.common import ask, clean_path

IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
IPV6_BRACKET = re.compile(r"\[(?:IPv6:)?([0-9a-fA-F:]{3,})\]")


def parse_headers(text):
    """Parse raw header text (anything after the first blank line is ignored)."""
    head = re.split(r"\r?\n\r?\n", text.strip(), maxsplit=1)[0]
    return HeaderParser().parsestr(head)


def domain_of(address):
    return address.rsplit("@", 1)[1].lower().strip(">") if "@" in address else ""


def base_domain(domain):
    """Rough organisational domain (last two labels, three for common country suffixes)."""
    parts = [p for p in domain.split(".") if p]
    if len(parts) >= 3 and parts[-2] in ("co", "com", "org", "net", "gov", "ac") and len(parts[-1]) == 2:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def is_private_ip(ip):
    import ipaddress
    try:
        return not ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


def parse_received(headers):
    """Received headers, oldest hop first: [{from, by, ips, time}]."""
    hops = []
    for raw in reversed(headers.get_all("Received") or []):
        value = " ".join(raw.split())
        time_part = value.rsplit(";", 1)[1].strip() if ";" in value else ""
        when = None
        try:
            when = parsedate_to_datetime(time_part)
        except (TypeError, ValueError, IndexError):
            pass
        from_match = re.search(r"\bfrom\s+(\S+)", value, re.IGNORECASE)
        by_match = re.search(r"\bby\s+(\S+)", value, re.IGNORECASE)
        ips = [ip for ip in IPV4.findall(value.split(";")[0]) if all(int(p) <= 255 for p in ip.split("."))]
        ips += IPV6_BRACKET.findall(value.split(";")[0])
        hops.append({"from": from_match.group(1) if from_match else "?",
                     "by": by_match.group(1) if by_match else "?", "ips": ips, "time": when})
    return hops


def parse_authentication(headers):
    """SPF/DKIM/DMARC results taken from Authentication-Results (and Received-SPF)."""
    results = {}
    for raw in headers.get_all("Authentication-Results") or []:
        value = " ".join(raw.split())
        for method in ("spf", "dkim", "dmarc", "arc"):
            match = re.search(rf"\b{method}=(\w+)", value, re.IGNORECASE)
            if match and method not in results:
                results[method] = match.group(1).lower()
    spf_header = headers.get("Received-SPF")
    if spf_header and "spf" not in results:
        match = re.match(r"\s*(\w+)", spf_header)
        if match:
            results["spf"] = match.group(1).lower()
    return results


def analyze(text):
    """Returns a dict: summary (dict), hops, auth, findings [(level, message)]."""
    headers = parse_headers(text)
    findings = []
    names_addrs = getaddresses(headers.get_all("From") or [])
    from_name, from_addr = names_addrs[0] if names_addrs else ("", "")
    reply = getaddresses(headers.get_all("Reply-To") or [])
    return_path = getaddresses(headers.get_all("Return-Path") or [])
    from_dom = domain_of(from_addr)

    summary = {"From": headers.get("From", ""), "To": headers.get("To", ""), "Subject": headers.get("Subject", ""),
               "Date": headers.get("Date", ""), "Message-ID": headers.get("Message-ID", ""),
               "Reply-To": headers.get("Reply-To", ""), "Return-Path": headers.get("Return-Path", "")}

    if not from_addr:
        findings.append(("fail", "No readable From address (is this really the full header?)."))

    # --- identities that should agree ---
    if reply and from_dom:
        reply_dom = domain_of(reply[0][1])
        if reply_dom and base_domain(reply_dom) != base_domain(from_dom):
            findings.append(("fail", f"Replies go to a different domain ({reply_dom}) than the sender ({from_dom})."))
    if return_path and from_dom:
        rp_dom = domain_of(return_path[0][1])
        if rp_dom and base_domain(rp_dom) != base_domain(from_dom):
            findings.append(("warn", f"Return-Path domain ({rp_dom}) differs from the From domain ({from_dom}). "
                                     "Normal for mailing services, suspicious otherwise."))
    embedded = re.search(r"[\w.+-]+@[\w-]+\.[\w.-]+", from_name or "")
    if embedded and domain_of(embedded.group(0)) != from_dom:
        findings.append(("fail", f"The display name shows an address ({embedded.group(0)}) that is not the real "
                                 f"sender ({from_addr})."))
    message_id_dom = domain_of(headers.get("Message-ID", "").strip("<> "))
    if message_id_dom and from_dom and base_domain(message_id_dom) != base_domain(from_dom):
        findings.append(("info", f"Message-ID was created by {message_id_dom}, not {from_dom} "
                                 "(common for mail services, odd for big companies)."))

    # --- authentication ---
    auth = parse_authentication(headers)
    if not auth:
        findings.append(("warn", "No SPF/DKIM/DMARC results found. Headers may be incomplete or never checked."))
    for method in ("spf", "dkim", "dmarc"):
        result = auth.get(method)
        if result is None:
            continue
        if result == "pass":
            continue
        level = "fail" if result in ("fail", "softfail", "permerror") else "warn"
        findings.append((level, f"{method.upper()} result: {result}."))
    if auth and all(auth.get(m) == "pass" for m in ("spf", "dkim", "dmarc") if m in auth) and len(auth) >= 2:
        findings.append(("info", "Authentication passed. That proves the DOMAIN is genuine, not that the content is safe."))

    # --- delivery path ---
    hops = parse_received(headers)
    if not hops:
        findings.append(("warn", "No Received headers: the route of the message cannot be traced."))
    else:
        first_public = next((ip for h in hops for ip in h["ips"] if not is_private_ip(ip)), None)
        if first_public:
            summary["Origin IP (first public)"] = first_public
        times = [h["time"] for h in hops if h["time"]]
        for earlier, later in zip(times, times[1:]):
            try:
                if (later - earlier).total_seconds() < -300:
                    findings.append(("warn", "Timestamps go backwards between hops: forged or clock-skewed headers."))
                    break
            except TypeError:
                break
        try:
            if len(times) >= 2 and (times[-1] - times[0]).total_seconds() > 6 * 3600:
                findings.append(("info", "The message spent over 6 hours in transit."))
        except TypeError:
            pass
    if headers.get("X-Mailer", "").lower().startswith(("phpmailer", "swiftmailer")):
        findings.append(("info", f"Sent by a script library ({headers['X-Mailer']}); bulk senders and phishers use these."))

    return {"summary": summary, "hops": hops, "auth": auth, "findings": findings}


def format_delay(previous, current):
    if not (previous and current):
        return ""
    try:
        seconds = int((current - previous).total_seconds())
    except TypeError:
        return ""
    return f"+{seconds}s" if seconds >= 0 else f"{seconds}s"


def print_report(report):
    print()
    for key, value in report["summary"].items():
        if value:
            print(f"{key:<26}: {' '.join(value.split())[:120]}")
    if report["auth"]:
        print("\nAuthentication: " + "   ".join(f"{k.upper()}={v}" for k, v in report["auth"].items()))
    if report["hops"]:
        print("\nRoute (oldest first):")
        previous = None
        for number, hop in enumerate(report["hops"], 1):
            ips = ", ".join(hop["ips"]) or "-"
            print(f"  {number}. from {hop['from'][:40]} [{ips}] -> {hop['by'][:40]} {format_delay(previous, hop['time'])}")
            previous = hop["time"] or previous
    marks = {"fail": "[-]", "warn": "[!]", "info": "[i]"}
    print("\nFindings:")
    if not report["findings"]:
        print("  [+] Nothing unusual.")
    for level in ("fail", "warn", "info"):
        for lvl, message in report["findings"]:
            if lvl == level:
                print(f"  {marks[lvl]} {message}")
    print("\n[i] Headers can be forged except the hops added by YOUR mail provider (the top ones). "
          "Never click links in a message you doubt.")


def read_input():
    source = ask("Path to a .eml/.txt file (Enter = paste the headers here): ")
    if source:
        try:
            with open(clean_path(source), encoding="utf-8", errors="replace") as handle:
                return handle.read(2_000_000)
        except OSError as error:
            print(f"[!] Could not read the file: {error.strerror or error}")
            return None
    print("Paste the headers, then press Enter on an empty line:")
    lines = []
    while True:
        try:
            line = input()
        except EOFError:
            break
        if not line.strip() and lines:
            break
        if line.strip():
            lines.append(line)
    return "\n".join(lines)


def email_header():
    """Interactive e-mail header analyzer (to be called from the Security menu)."""
    text = read_input()
    if not text or ":" not in text:
        print("[!] Nothing to analyse.")
        return
    print_report(analyze(text))
