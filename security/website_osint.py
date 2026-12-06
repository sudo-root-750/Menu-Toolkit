"""
Website OSINT (passive reconnaissance)
=======================================
Pulls together the public-facing signals a website already exposes into one
report: DNS records, certificate-transparency subdomains, HTTP security
header grading, security.txt, Wayback Machine history, favicon fingerprint,
and homepage metadata.

Scope
-----
Everything here is information the site owner has already published or that
is visible to any visitor/browser (DNS, TLS certs, HTTP headers, page meta
tags, public archive snapshots). It does not touch anything behind a login,
does not brute-force or exploit anything, and is read-only throughout. Use
it on domains you own or are authorized to assess.

Standalone module: only the Python standard library is used (a minimal
built-in DNS client handles MX/NS/TXT/CAA lookups; A/AAAA use the system
resolver via socket.getaddrinfo).

Wire it into your menu with:
    from network.website_osint import website_osint
"""
from __future__ import annotations

import csv
import json
import re
import socket
import ssl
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


USER_AGENT = "Mozilla/5.0 (TerminalToolkit; WebsiteOSINT)"
TIMEOUT = 6
DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.[A-Za-z0-9-]{1,63}(?<!-))+$")


def clean_domain(raw: str) -> str:
    """Strip a scheme, path, port and trailing dot so users can paste a full URL."""
    text = raw.strip()
    text = re.sub(r"^[a-zA-Z]+://", "", text)
    text = text.split("/", 1)[0]
    text = text.split(":", 1)[0]
    return text.strip(".").lower()


# ---------- Minimal stdlib DNS client (for record types socket can't give us) ----------

_QTYPES = {"A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "MX": 15, "TXT": 16, "AAAA": 28, "CAA": 257}


def _build_query(name: str, qtype: int) -> bytes:
    header = struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
    question = b"".join(
        bytes([len(part)]) + part.encode("ascii") for part in name.rstrip(".").split(".")
    ) + b"\x00"
    question += struct.pack(">HH", qtype, 1)  # QCLASS=IN
    return header + question


def _read_name(data: bytes, offset: int) -> tuple[str, int]:
    labels = []
    start_offset = offset
    jumped = False
    while True:
        length = data[offset]
        if length == 0:
            offset += 1
            break
        if length & 0xC0 == 0xC0:  # compression pointer
            pointer = struct.unpack(">H", data[offset:offset + 2])[0] & 0x3FFF
            if not jumped:
                start_offset = offset + 2
            offset, jumped = pointer, True
            continue
        offset += 1
        labels.append(data[offset:offset + length].decode("ascii", errors="replace"))
        offset += length
    return ".".join(labels), (start_offset if jumped else offset)


def dns_query(name: str, rtype: str, server: str = "1.1.1.1", timeout: float = TIMEOUT) -> list[str]:
    """Resolve one record type via a direct UDP query to `server`. Returns [] on any failure."""
    qtype = _QTYPES.get(rtype.upper())
    if qtype is None:
        return []
    query = _build_query(name, qtype)
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            sock.sendto(query, (server, 53))
            data, _ = sock.recvfrom(4096)
    except OSError:
        return []

    try:
        qdcount = struct.unpack(">H", data[4:6])[0]
        ancount = struct.unpack(">H", data[6:8])[0]
        offset = 12
        for _ in range(qdcount):
            _, offset = _read_name(data, offset)
            offset += 4  # QTYPE + QCLASS
        results = []
        for _ in range(ancount):
            _, offset = _read_name(data, offset)
            rtype_num, _rclass, _ttl, rdlength = struct.unpack(">HHIH", data[offset:offset + 10])
            offset += 10
            rdata = data[offset:offset + rdlength]
            if rtype_num == 1:  # A
                results.append(socket.inet_ntoa(rdata))
            elif rtype_num == 28:  # AAAA
                results.append(socket.inet_ntop(socket.AF_INET6, rdata))
            elif rtype_num == 15:  # MX
                pref = struct.unpack(">H", rdata[:2])[0]
                exch, _ = _read_name(data, offset + 2)
                results.append(f"{pref} {exch}")
            elif rtype_num in (2, 5):  # NS, CNAME
                target, _ = _read_name(data, offset)
                results.append(target)
            elif rtype_num == 16:  # TXT
                pos, chunks = 0, []
                while pos < len(rdata):
                    seg_len = rdata[pos]
                    chunks.append(rdata[pos + 1:pos + 1 + seg_len].decode("utf-8", errors="replace"))
                    pos += 1 + seg_len
                results.append("".join(chunks))
            elif rtype_num == 257:  # CAA
                flags = rdata[0]
                tag_len = rdata[1]
                tag = rdata[2:2 + tag_len].decode("ascii", errors="replace")
                value = rdata[2 + tag_len:].decode("ascii", errors="replace")
                results.append(f"{flags} {tag} {value}")
            offset += rdlength
        return results
    except (struct.error, IndexError, UnicodeDecodeError):
        return []


# ---------- HTTP helpers ----------

def _http_get(url: str, timeout: float = TIMEOUT, max_bytes: int = 500_000):
    """GET a URL; returns (status, headers_dict, body_bytes) or (None, {}, b"") on failure."""
    urlrequest, urlerror = _lazy_urllib()
    request = urlrequest.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with urlrequest.urlopen(request, timeout=timeout) as response:
            return response.status, dict(response.headers), response.read(max_bytes)
    except urlerror.HTTPError as error:
        try:
            body = error.read(max_bytes)
        except Exception:
            body = b""
        return error.code, dict(error.headers or {}), body
    except (urlerror.URLError, TimeoutError, OSError):
        return None, {}, b""


# ---------- Result sections ----------

@dataclass
class WebsiteReport:
    domain: str
    dns: dict = field(default_factory=dict)
    subdomains_ct: list = field(default_factory=list)
    http_status: int | None = None
    security_headers: dict = field(default_factory=dict)
    security_score: str = ""
    security_txt: str | None = None
    wayback_first: str | None = None
    wayback_last: str | None = None
    favicon_sha256: str | None = None
    meta: dict = field(default_factory=dict)
    tls_subject: str | None = None
    warnings: list = field(default_factory=list)


def gather_dns(domain: str) -> dict:
    result = {}
    try:
        addrs = sorted({info[4][0] for info in socket.getaddrinfo(domain, None, socket.AF_INET)})
        result["A"] = addrs
    except socket.gaierror:
        result["A"] = []
    try:
        addrs6 = sorted({info[4][0] for info in socket.getaddrinfo(domain, None, socket.AF_INET6)})
        result["AAAA"] = addrs6
    except socket.gaierror:
        result["AAAA"] = []
    result["MX"] = dns_query(domain, "MX")
    result["NS"] = dns_query(domain, "NS")
    result["TXT"] = dns_query(domain, "TXT")
    result["CAA"] = dns_query(domain, "CAA")
    return result


def gather_ct_subdomains(domain: str, limit: int = 40) -> list[str]:
    """Passive subdomain discovery via certificate-transparency logs (crt.sh)."""
    status, _headers, body = _http_get(f"https://crt.sh/?q=%25.{domain}&output=json", timeout=10)
    if status != 200 or not body:
        return []
    try:
        entries = json.loads(body.decode("utf-8", errors="replace"))
    except json.JSONDecodeError:
        return []
    names = set()
    for entry in entries:
        for name in str(entry.get("name_value", "")).split("\n"):
            name = name.strip().lower().lstrip("*.")
            if name.endswith(domain) and name != domain:
                names.add(name)
    return sorted(names)[:limit]


SECURITY_HEADERS = {
    "strict-transport-security": "HSTS (forces HTTPS)",
    "content-security-policy": "CSP (limits script/injection sources)",
    "x-content-type-options": "stops MIME-sniffing",
    "x-frame-options": "clickjacking protection",
    "referrer-policy": "controls referrer leakage",
    "permissions-policy": "restricts browser features",
}


def grade_security_headers(headers: dict) -> tuple[dict, str]:
    lower = {k.lower(): v for k, v in headers.items()}
    found = {name: lower.get(name) for name in SECURITY_HEADERS if name in lower}
    missing = [name for name in SECURITY_HEADERS if name not in lower]
    present_count = len(found)
    total = len(SECURITY_HEADERS)
    if present_count == total:
        grade = "A (all common security headers present)"
    elif present_count >= total * 0.6:
        grade = f"B ({present_count}/{total} present)"
    elif present_count >= total * 0.3:
        grade = f"C ({present_count}/{total} present)"
    else:
        grade = f"F ({present_count}/{total} present)"
    result = {name: lower.get(name, "(missing)") for name in SECURITY_HEADERS}
    return result, grade + (f" -- missing: {', '.join(missing)}" if missing else "")


def check_security_txt(domain: str) -> str | None:
    for path in ("/.well-known/security.txt", "/security.txt"):
        status, _headers, body = _http_get(f"https://{domain}{path}", timeout=5)
        if status == 200 and body:
            return body.decode("utf-8", errors="replace")[:1000]
    return None


def check_wayback(domain: str) -> tuple[str | None, str | None]:
    url = f"https://web.archive.org/cdx/search/cdx?url={domain}&output=json&fl=timestamp&collapse=timestamp:4"
    status, _headers, body = _http_get(url + "&limit=1", timeout=8)
    first = None
    if status == 200 and body:
        try:
            rows = json.loads(body)
            if len(rows) > 1:
                first = rows[1][0]
        except (json.JSONDecodeError, IndexError):
            pass
    status, _headers, body = _http_get(url + "&limit=-1", timeout=8)
    last = None
    if status == 200 and body:
        try:
            rows = json.loads(body)
            if len(rows) > 1:
                last = rows[-1][0]
        except (json.JSONDecodeError, IndexError):
            pass
    return first, last


def fetch_favicon_hash(domain: str) -> str | None:
    import hashlib
    status, _headers, body = _http_get(f"https://{domain}/favicon.ico", timeout=6, max_bytes=2_000_000)
    if status == 200 and body:
        return hashlib.sha256(body).hexdigest()
    return None


def extract_meta(html: bytes) -> dict:
    text = html.decode("utf-8", errors="replace")
    meta = {}
    title_match = re.search(r"<title[^>]*>(.*?)</title>", text, re.I | re.S)
    if title_match:
        meta["title"] = re.sub(r"\s+", " ", title_match.group(1)).strip()[:200]
    for name, key in (("description", "description"), ("generator", "generator"),
                      ("og:site_name", "og_site_name"), ("twitter:site", "twitter_site")):
        pattern = rf'<meta[^>]+(?:name|property)=["\']{re.escape(name)}["\'][^>]+content=["\']([^"\']*)["\']'
        match = re.search(pattern, text, re.I)
        if match:
            meta[key] = match.group(1)[:300]
    return meta


def fetch_tls_subject(domain: str) -> str | None:
    context = ssl.create_default_context()
    try:
        with socket.create_connection((domain, 443), timeout=TIMEOUT) as sock:
            with context.wrap_socket(sock, server_hostname=domain) as tls:
                cert = tls.getpeercert()
    except (OSError, ssl.SSLError):
        return None
    subject = dict(x[0] for x in cert.get("subject", []))
    issuer = dict(x[0] for x in cert.get("issuer", []))
    cn = subject.get("commonName", "?")
    issuer_name = issuer.get("organizationName") or issuer.get("commonName", "?")
    expires = cert.get("notAfter", "?")
    return f"CN={cn} | issuer={issuer_name} | expires={expires}"


def gather_website_report(domain: str, do_ct: bool = True, do_wayback: bool = True) -> WebsiteReport:
    report = WebsiteReport(domain=domain)
    report.dns = gather_dns(domain)
    if not any(report.dns.get(k) for k in ("A", "AAAA")):
        report.warnings.append("Domain did not resolve; later checks may fail or be skipped.")

    if do_ct:
        report.subdomains_ct = gather_ct_subdomains(domain)

    status, headers, body = _http_get(f"https://{domain}/")
    if status is None:
        status, headers, body = _http_get(f"http://{domain}/")
        if status is not None:
            report.warnings.append("Site only answered on plain HTTP, not HTTPS.")
    report.http_status = status
    if status is not None:
        report.security_headers, report.security_score = grade_security_headers(headers)
        report.meta = extract_meta(body)
    else:
        report.warnings.append("Could not fetch the homepage over HTTP(S).")

    report.security_txt = check_security_txt(domain)
    report.tls_subject = fetch_tls_subject(domain)
    report.favicon_sha256 = fetch_favicon_hash(domain)

    if do_wayback:
        report.wayback_first, report.wayback_last = check_wayback(domain)

    return report


# ---------- Presentation ----------

def print_report(report: WebsiteReport) -> None:
    print(f"\n=== Website OSINT: {report.domain} ===")
    print("-" * 60)
    print("DNS:")
    for rtype in ("A", "AAAA", "MX", "NS", "TXT", "CAA"):
        values = report.dns.get(rtype) or []
        if values:
            print(f"  {rtype:<5}: " + "; ".join(values[:8]) + (" ..." if len(values) > 8 else ""))

    if report.subdomains_ct:
        print(f"\nSubdomains seen in certificate-transparency logs ({len(report.subdomains_ct)}):")
        for name in report.subdomains_ct[:20]:
            print(f"  - {name}")
        if len(report.subdomains_ct) > 20:
            print(f"  ... and {len(report.subdomains_ct) - 20} more (see export)")

    print(f"\nHTTP status: {report.http_status}")
    if report.security_score:
        print(f"Security header grade: {report.security_score}")
        for name, value in report.security_headers.items():
            print(f"  {name:<28}: {value}")

    if report.tls_subject:
        print(f"\nTLS certificate: {report.tls_subject}")

    if report.security_txt:
        print("\nsecurity.txt found:")
        print("  " + report.security_txt.splitlines()[0] if report.security_txt else "")
    else:
        print("\nsecurity.txt: not found")

    if report.favicon_sha256:
        print(f"\nFavicon SHA-256: {report.favicon_sha256}")
        print("  (compare this against a known-good hash to spot a phishing clone,")
        print("   or watch for it changing unexpectedly over time)")

    if report.wayback_first or report.wayback_last:
        print(f"\nWayback Machine: first seen {report.wayback_first or '?'}, last seen {report.wayback_last or '?'}")

    if report.meta:
        print("\nHomepage metadata:")
        for key, value in report.meta.items():
            print(f"  {key:<14}: {value}")

    for warning in report.warnings:
        print(f"\n[!] {warning}")


def build_report_dict(report: WebsiteReport) -> dict:
    return {
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "domain": report.domain,
        "dns": report.dns,
        "subdomains_ct": report.subdomains_ct,
        "http_status": report.http_status,
        "security_headers": report.security_headers,
        "security_score": report.security_score,
        "security_txt_found": report.security_txt is not None,
        "tls_subject": report.tls_subject,
        "wayback_first": report.wayback_first,
        "wayback_last": report.wayback_last,
        "favicon_sha256": report.favicon_sha256,
        "meta": report.meta,
        "warnings": report.warnings,
    }


def export_report(report: WebsiteReport, path: Path, fmt: str) -> None:
    data = build_report_dict(report)
    if fmt == "json":
        path.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
    elif fmt == "csv":
        with open(path, "w", newline="", encoding="utf-8") as handle:
            writer = csv.writer(handle)
            writer.writerow(["field", "value"])
            for key, value in data.items():
                writer.writerow([key, json.dumps(value, ensure_ascii=False) if isinstance(value, (list, dict)) else value])
    else:
        lines = [f"Website OSINT report for {report.domain}", f"Generated: {data['generated_at']}", ""]
        for key, value in data.items():
            lines.append(f"{key}: {value}")
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")


# ---------- Menu ----------

def _ask(prompt: str, default: str = "") -> str:
    value = input(prompt).strip()
    return value or default


def website_osint() -> None:
    """Entry point: run a full passive recon pass against one domain."""
    print("\n=== Website OSINT (passive recon) ===")
    print("Reads only what the site, its DNS and public archives already publish.")
    print("Use only on domains you own or are authorized to assess.\n")

    raw = _ask("Domain (e.g. example.com): ")
    if not raw:
        print("[!] No domain entered.")
        return
    domain = clean_domain(raw)
    if not DOMAIN_RE.match(domain):
        print(f"[!] '{domain}' does not look like a valid domain name.")
        return

    do_ct = _ask("Look up certificate-transparency subdomains? (Y/n): ").lower() != "n"
    do_wayback = _ask("Check Wayback Machine history? (Y/n): ").lower() != "n"

    print(f"[*] Gathering data for {domain} ... (a few requests, this can take a moment)")
    try:
        report = gather_website_report(domain, do_ct=do_ct, do_wayback=do_wayback)
    except KeyboardInterrupt:
        print("\n[!] Cancelled.")
        return

    print_report(report)

    choice = _ask("\nExport full report? (json/csv/txt/Enter = skip): ").lower()
    if choice in ("json", "csv", "txt"):
        default_name = f"website_osint_{domain}.{choice}"
        filename = _ask(f"File name [Enter = {default_name}]: ", default_name)
        try:
            export_report(report, Path(filename).expanduser(), choice)
            print(f"[+] Saved to {filename}")
        except OSError as error:
            print(f"[!] Could not write file: {error}")


run_website_osint = website_osint


if __name__ == "__main__":
    website_osint()
