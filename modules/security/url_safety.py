"""
URL Safety Checker: judge a link BEFORE you open it.

Three layers (each one is optional and clearly separated):
  1. Offline analysis of the address itself (phishing tricks, look-alike domains, ...). Nothing is sent anywhere.
  2. DNS reputation: the domain name is looked up on public resolvers that block known malware/phishing
     domains (Cloudflare 1.1.1.2 and Quad9) and compared with neutral resolvers. No API key needed.
  3. Online databases (only with your free API key and your confirmation):
     URLhaus (abuse.ch) and Google Safe Browsing. These receive the URL.

The page itself is never opened or downloaded. A clean result is NOT a guarantee of safety.
"""
import getpass
import ipaddress
import json
import math
import os
import re
import socket
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlparse

from modules.network.common import USER_AGENT, ask, ask_yes, clean_path
from modules.network.dns_client import DNSError, query

try:  # optional: follow redirects without opening the final page
    from network.redirect_tracer import trace as trace_redirects
except ImportError:
    trace_redirects = None

MARKS = {"fail": "[-]", "warn": "[!]", "info": "[i]", "ok": "[+]"}
POINTS = {"fail": 40, "warn": 15, "info": 0, "ok": 0}

# ---------- Data used by the offline checks ----------

DANGEROUS_SCHEMES = ("javascript:", "data:", "vbscript:", "file:", "blob:", "about:")

MULTI_SUFFIXES = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au", "co.nz", "co.jp", "co.in",
    "co.za", "com.br", "com.tr", "com.cn", "co.kr", "com.mx", "com.sa", "com.eg", "co.id", "com.pk",
    "com.ua", "co.ir", "ac.ir", "org.ir", "gov.ir", "net.ir", "sch.ir", "id.ir",
}

# Free hosting / site builders: the owner of the sub-name is a random person
FREE_HOSTING = {
    "github.io", "blogspot.com", "pages.dev", "workers.dev", "web.app", "firebaseapp.com", "vercel.app",
    "netlify.app", "herokuapp.com", "weebly.com", "wixsite.com", "000webhostapp.com", "glitch.me",
    "repl.co", "onrender.com", "azurewebsites.net", "amazonaws.com", "r2.dev", "ngrok.io", "ngrok-free.app",
    "googleusercontent.com", "githubusercontent.com", "cloudfront.net", "storage.googleapis.com",
}

SUSPICIOUS_TLDS = {
    "zip", "mov", "top", "xyz", "click", "link", "support", "country", "gq", "tk", "ml", "cf", "ga",
    "work", "rest", "fit", "cam", "icu", "monster", "buzz", "sbs", "cyou", "cfd", "quest", "bid", "loan",
}

SHORTENERS = {
    "bit.ly", "t.co", "tinyurl.com", "goo.gl", "ow.ly", "is.gd", "buff.ly", "cutt.ly", "rebrand.ly",
    "shorturl.at", "rb.gy", "tiny.cc", "lnkd.in", "t.ly", "s.id", "v.gd", "soo.gd", "bl.ink", "shorte.st",
}

SUSPICIOUS_WORDS = (
    "login", "signin", "verify", "verification", "secure", "account", "update", "confirm", "banking",
    "password", "wallet", "suspend", "unlock", "billing", "invoice", "recover", "support", "security",
    "authenticate", "validate", "limited", "expire",
)

RISKY_EXTENSIONS = (
    ".exe", ".msi", ".scr", ".bat", ".cmd", ".vbs", ".js", ".jar", ".apk", ".iso", ".lnk", ".ps1",
    ".hta", ".docm", ".xlsm", ".pptm", ".dll", ".com", ".pif", ".reg", ".img", ".dmg", ".pkg",
)

# Brand -> its official registered domains
BRANDS = {
    "google": ["google.com", "google.ir", "gmail.com", "youtube.com", "goo.gl", "gstatic.com",
               "googleapis.com", "googlevideo.com"],
    "paypal": ["paypal.com", "paypal.me"],
    "apple": ["apple.com", "icloud.com"],
    "microsoft": ["microsoft.com", "live.com", "outlook.com", "office.com", "windows.com",
                  "microsoftonline.com", "azure.com", "office365.com", "bing.com", "msn.com"],
    "amazon": ["amazon.com", "amazon.de", "amazon.co.uk", "amazon.in", "amazon.ca",
               "amazon.fr", "amazon.it", "amazon.es", "amazon.co.jp", "amazon.com.au"],
    "facebook": ["facebook.com", "fb.com", "fb.me", "messenger.com"],
    "instagram": ["instagram.com"],
    "whatsapp": ["whatsapp.com", "whatsapp.net"],
    "telegram": ["telegram.org", "t.me", "telegram.me"],
    "netflix": ["netflix.com"],
    "binance": ["binance.com"],
    "github": ["github.com"],
    "dropbox": ["dropbox.com"],
    "linkedin": ["linkedin.com"],
    "twitter": ["twitter.com", "x.com", "t.co"],
    "steam": ["steampowered.com", "steamcommunity.com"],
    "ebay": ["ebay.com"],
    "adobe": ["adobe.com"],
    "dhl": ["dhl.com", "dhl.de"],
    "fedex": ["fedex.com"],
    "zarinpal": ["zarinpal.com"],
    "digikala": ["digikala.com"],
    "snapp": ["snapp.ir", "snapp.taxi"],
    "shaparak": ["shaparak.ir"],
    "irancell": ["irancell.ir"],
}

# Characters that look like Latin letters (digits/leet and Cyrillic/Greek look-alikes)
CONFUSABLES = str.maketrans({
    "0": "o", "3": "e", "4": "a", "5": "s", "7": "t", "$": "s",
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "у": "y", "і": "i", "ј": "j",
    "ӏ": "l", "ѕ": "s", "һ": "h", "ԁ": "d", "ɡ": "g", "ο": "o", "α": "a", "ν": "v", "ι": "i",
    "ρ": "p", "τ": "t", "υ": "u", "κ": "k", "ɑ": "a", "ӏ": "l",
})

SCRIPT_NAMES = ("LATIN", "CYRILLIC", "GREEK", "ARABIC", "HEBREW", "CJK", "HANGUL", "HIRAGANA",
                "KATAKANA", "ARMENIAN", "THAI", "DEVANAGARI")

# DNS resolvers: neutral ones, and ones that block known bad domains
BASELINE_RESOLVERS = [("Cloudflare", "1.1.1.1"), ("Google", "8.8.8.8")]
FILTERING_RESOLVERS = [("Cloudflare Security (1.1.1.2)", "1.1.1.2"), ("Quad9", "9.9.9.9")]

API_KEYS = {"urlhaus": os.environ.get("URLHAUS_AUTH_KEY", ""),
            "safebrowsing": os.environ.get("GOOGLE_SAFE_BROWSING_KEY", "")}


# ---------- Small helpers ----------

def edit_distance(a, b):
    previous = list(range(len(b) + 1))
    for i, char_a in enumerate(a, 1):
        current = [i]
        for j, char_b in enumerate(b, 1):
            current.append(min(previous[j] + 1, current[j - 1] + 1, previous[j - 1] + (char_a != char_b)))
        previous = current
    return previous[-1]


def skeletons(label):
    """All 'what a human might read this as' versions of a label (leet, look-alike letters)."""
    base = label.lower().translate(CONFUSABLES).replace("rn", "m").replace("vv", "w")
    return {base.replace("1", "l"), base.replace("1", "i")}


def registered_domain(host):
    """The part a person actually buys: 'login.paypal.evil.com' -> 'evil.com'. (Small built-in suffix list.)"""
    labels = host.split(".")
    if len(labels) <= 2:
        return host
    if ".".join(labels[-2:]) in MULTI_SUFFIXES:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def name_part(reg):
    """'paypal.com' -> 'paypal', 'bbc.co.uk' -> 'bbc'."""
    return reg.split(".")[0]


def scripts_in(text):
    found = set()
    for char in text:
        if char.isalpha():
            name = unicodedata.name(char, "")
            for script in SCRIPT_NAMES:
                if name.startswith(script):
                    found.add(script)
                    break
    return found


def entropy(text):
    if not text:
        return 0.0
    counts = {c: text.count(c) for c in set(text)}
    return -sum(n / len(text) * math.log2(n / len(text)) for n in counts.values())


def looks_random(label):
    """Machine-generated names (like 'xk3j9fq2mzv8wl1p') are common in malware and phishing."""
    letters = [c for c in label if c.isalpha()]
    if len(label) < 12 or not letters:
        return False
    vowels = sum(c in "aeiou" for c in letters) / len(letters)
    digits = sum(c.isdigit() for c in label)
    return entropy(label) >= 3.3 and (vowels < 0.25 or (digits >= 3 and len(letters) >= 5))


def decode_ip_host(host):
    """Return (ip_text or None, obfuscated?). Understands 3232235777, 0xC0A80101, 0300.0250.1.1 ..."""
    try:
        return str(ipaddress.ip_address(host)), False
    except ValueError:
        pass
    if re.fullmatch(r"(0x[0-9a-f]+|\d+)(\.(0x[0-9a-f]+|\d+)){0,3}", host):
        try:
            return socket.inet_ntoa(socket.inet_aton(host)), True
        except OSError:
            return None, True
    return None, False


# ---------- Step 1: understand the input ----------

def normalize(raw):
    """Returns (url, assumed_https, problem). `problem` is a text when the input cannot be checked."""
    text = raw.strip()
    if not text:
        return None, False, "Nothing entered."
    if any(ord(c) < 32 or ord(c) == 127 for c in text):
        return None, False, "The text contains hidden control characters."
    if re.search(r"\s", text):
        return None, False, "A URL cannot contain spaces. Copy the whole link without extra text."
    lowered = text.lower()
    if lowered.startswith(DANGEROUS_SCHEMES):
        return None, False, ("This is not a web address but a script/data/file link "
                             f"('{lowered.split(':')[0]}:'). Do not open it.")
    if "://" in text:
        scheme = lowered.split("://", 1)[0]
        if scheme not in ("http", "https"):
            return None, False, f"Only http/https links are supported (got '{scheme}')."
        return text, False, ""
    if re.match(r"^(mailto|tel|sms|ftp):", lowered):
        return None, False, "Only web links (http/https) are supported."
    return "https://" + text, True, ""


# ---------- Step 2: offline analysis ----------

def brand_finding(host, reg, path):
    """The strongest 'pretends to be a known brand' finding, or None."""
    label = name_part(reg)
    subdomains = host[: -len(reg)].rstrip(".") if host != reg else ""
    first_path = path.strip("/").split("/")[0].lower() if path.strip("/") else ""

    for brand, officials in BRANDS.items():
        if reg in officials:
            return ("ok", f"This is an official {brand} domain ({reg}).")

    skeleton_set = None
    for brand in BRANDS:
        skeleton_set = skeletons(label)
        if label != brand and brand in skeleton_set:
            return ("fail", f"'{label}' imitates '{brand}' using look-alike characters. "
                            f"The real domain is {reg}, not {brand}'s.")
        if label == brand:
            tld = reg.split(".")[-1]
            if len(tld) == 2:
                return ("warn", f"Uses the name '{brand}' on '.{tld}'. It may be a regional site, "
                                f"but it is not on {brand}'s known official domains; verify it.")
            return ("fail", f"Uses the name '{brand}' but the real domain is {reg}, "
                            f"which is not {brand}'s official domain.")

    for brand in BRANDS:
        if len(brand) >= 5 and brand in subdomains.replace("-", "."):
            return ("fail", f"The brand name '{brand}' only appears in the sub-domain; the site really "
                            f"belongs to {reg}. This is a classic phishing trick.")
        if len(brand) >= 5 and brand in first_path and reg not in BRANDS[brand]:
            return ("warn", f"The path mentions '{brand}', but the site is {reg}.")
    for brand in BRANDS:
        if len(brand) >= 5 and brand in label:
            return ("warn", f"The domain name contains '{brand}' plus extra text ({label}). "
                            f"Real {brand} sites do not use such names.")
    for brand in BRANDS:
        if len(brand) >= 5 and len(label) >= 5 and edit_distance(label, brand) == 1:
            return ("warn", f"'{label}' is almost identical to '{brand}' (one letter different).")
    return None


def hosting_brand_finding(host, reg):
    """On free hosting only the account name (sub-domain) can imitate a brand."""
    sub = host[: -len(reg)].rstrip(".").replace("-", ".")
    for brand in BRANDS:
        if sub == brand or (len(brand) >= 5 and brand in sub):
            return ("fail", f"The account name on {reg} mentions '{brand}', but this is a free hosting "
                            f"service and the page is NOT run by {brand}.")
    return None


def analyze_url(url, assumed_https=False):
    """
    Offline analysis. Returns a dict:
    url, host, ascii_host, reg (registered domain), is_ip, findings [(level, text)].
    """
    findings = []
    report = {"url": url, "host": "", "ascii_host": "", "reg": "", "is_ip": False, "findings": findings}

    if "\\" in url:
        findings.append(("warn", "Contains a backslash (\\). Browsers read it as '/', which can hide the real host."))
        url = url.replace("\\", "/")
    try:
        parsed = urlparse(url)
        port = parsed.port
    except ValueError:
        findings.append(("fail", "The address is malformed (invalid port or brackets)."))
        return report
    host = (parsed.hostname or "").rstrip(".")
    if not host:
        findings.append(("fail", "No host name found in the address."))
        return report
    report["host"] = host

    # --- scheme / port / length ---
    if parsed.scheme == "http":
        findings.append(("warn", "Not encrypted (http). Never type passwords or card numbers here."))
    if assumed_https:
        findings.append(("info", "No http/https was typed, so https:// was assumed."))
    if port and port not in (80, 443):
        findings.append(("warn", f"Uses an unusual port ({port})."))
    if len(url) > 2048:
        findings.append(("warn", f"Extremely long address ({len(url)} characters)."))
    elif len(url) > 120:
        findings.append(("info", f"Long address ({len(url)} characters); long links are often used to hide the host."))

    # --- user@host trick ---
    if parsed.username is not None:
        findings.append(("fail", f"Contains 'username@'. Everything before the @ is ignored; "
                                 f"the link really goes to {host}."))

    # --- IP address instead of a name ---
    ip_text, obfuscated = decode_ip_host(host)
    if obfuscated:
        shown = f" (it is {ip_text})" if ip_text else ""
        findings.append(("fail", f"The host '{host}' is a disguised IP address{shown}. Legitimate sites do not do this."))
        report["is_ip"] = True
    elif ip_text:
        report["is_ip"] = True
        findings.append(("warn", "The link uses a raw IP address instead of a domain name."))
    if ip_text:
        ip = ipaddress.ip_address(ip_text)
        if ip.is_private or ip.is_loopback or ip.is_link_local:
            findings.append(("warn", "This address is on a private/local network, not on the internet."))
        report["ascii_host"] = ip_text
        report["reg"] = ip_text
        _path_checks(parsed, findings)
        return report

    # --- international names ---
    try:
        ascii_host = host.encode("idna").decode("ascii").lower()
    except UnicodeError:
        findings.append(("fail", "The host name is not a valid international domain name."))
        report["ascii_host"] = host
        return report
    try:
        unicode_host = ascii_host.encode("ascii").decode("idna")
    except UnicodeError:
        unicode_host = ascii_host
    report["ascii_host"] = ascii_host
    report["host"] = unicode_host

    if "xn--" in ascii_host:
        findings.append(("warn", f"International (punycode) domain; it is displayed as '{unicode_host}'."))
    for label in unicode_host.split("."):
        scripts = scripts_in(label)
        if "LATIN" in scripts and scripts & {"CYRILLIC", "GREEK"}:
            findings.append(("fail", f"'{label}' mixes Latin letters with Cyrillic/Greek ones that look identical "
                                     "(a homograph attack)."))
            break
        if "LATIN" in scripts and scripts & {"ARABIC", "HEBREW", "CJK", "HANGUL", "ARMENIAN", "THAI", "DEVANAGARI"}:
            findings.append(("warn", f"'{label}' mixes different alphabets."))
            break

    # --- structure of the domain ---
    reg = registered_domain(ascii_host)
    reg_unicode = registered_domain(unicode_host)  # what a person actually sees in the address bar
    report["reg"] = reg
    report["reg_display"] = reg_unicode
    sub = ascii_host[: -len(reg)].rstrip(".") if ascii_host != reg else ""
    sub_count = len(sub.split(".")) if sub else 0
    tld = ascii_host.split(".")[-1]

    if reg in SHORTENERS:
        findings.append(("warn", "A link shortener: the real destination is hidden. "
                                 "Use the Redirect Tracer (Network menu) to see where it goes."))
    if reg in FREE_HOSTING:
        findings.append(("info", f"Hosted on a free platform ({reg}); anyone can publish a page here, "
                                 "so check the account name carefully."))
    if tld in SUSPICIOUS_TLDS:
        findings.append(("warn", f"The '.{tld}' ending is cheap or free and frequently abused."))
    if sub_count > 3:
        findings.append(("warn", f"{sub_count} sub-domain levels; long chains are used to push the real domain out of sight."))
    if unicode_host.count("-") >= 3:  # count on the readable form: punycode 'xn--' has its own hyphens
        findings.append(("warn", "Many hyphens in the domain name."))
    if looks_random(name_part(reg_unicode)):
        findings.append(("warn", f"'{name_part(reg_unicode)}' looks randomly generated (typical for malware/phishing)."))

    if reg in FREE_HOSTING:
        brand = hosting_brand_finding(ascii_host, reg)
    else:
        # compare the readable form, so look-alike letters (Cyrillic 'а', digit '0') are caught
        brand = brand_finding(unicode_host, reg_unicode, parsed.path)
    if brand:
        findings.append(brand)

    _path_checks(parsed, findings, ascii_host, brand_ok=bool(brand and brand[0] == "ok"))
    return report


def _path_checks(parsed, findings, host="", brand_ok=False):
    """Checks on the part of the URL after the host."""
    rest = unquote_safe(parsed.path + "?" + parsed.query).lower()
    words = sorted({w for w in SUSPICIOUS_WORDS if w in (host + rest)})
    if len(words) >= 2 and not brand_ok:
        findings.append(("warn", f"Contains several 'account security' words ({', '.join(words[:4])}), "
                                 "typical of phishing pages."))
    if re.search(r"https?://", parsed.query, re.I) or re.search(r"https?:/", parsed.path[1:], re.I):
        findings.append(("warn", "Contains another web address inside it (redirect parameter); "
                                 "this can bounce you to a different site."))
    if len(re.findall(r"%[0-9a-fA-F]{2}", parsed.path + parsed.query)) >= 6:
        findings.append(("warn", "Many %XX encoded characters; this is sometimes used to hide text."))
    last = parsed.path.rsplit("/", 1)[-1].lower()
    if last.endswith(RISKY_EXTENSIONS):
        findings.append(("warn", f"Points directly to a '{os.path.splitext(last)[1]}' file; "
                                 "programs and macro documents are a common way to spread malware."))


def unquote_safe(text):
    try:
        return urllib.parse.unquote(text)
    except Exception:
        return text


# ---------- Step 3: DNS reputation (no API key) ----------

def _resolves(ask_func, host, server):
    """Returns 'ok', 'nxdomain', 'sinkhole' (0.0.0.0) or 'error'."""
    try:
        rcode, records = ask_func(host, "A", server)
    except DNSError:
        return "error"
    if rcode == "NXDOMAIN":
        return "nxdomain"
    addresses = [r["data"] for r in records if r["type"] == "A"]
    if rcode == "NOERROR" and addresses:
        return "sinkhole" if all(a == "0.0.0.0" for a in addresses) else "ok"
    return "nodata" if rcode == "NOERROR" else "error"


def dns_reputation(host, ask_func=query):
    """
    Compare neutral resolvers with security-filtering ones.
    Returns {"status": ..., "blocked_by": [...], "details": [...]}.
    status: 'blocked', 'clean', 'nxdomain' (domain does not exist), 'unknown'.
    """
    baseline = [(n, _resolves(ask_func, host, ip)) for n, ip in BASELINE_RESOLVERS]
    details = list(baseline)
    states = {s for _, s in baseline}
    if states == {"nxdomain"}:
        return {"status": "nxdomain", "blocked_by": [], "details": details}
    if "ok" not in states:
        return {"status": "unknown", "blocked_by": [], "details": details}

    blocked = []
    for name, ip in FILTERING_RESOLVERS:
        state = _resolves(ask_func, host, ip)
        details.append((name, state))
        if state in ("nxdomain", "sinkhole"):
            blocked.append(name)
    return {"status": "blocked" if blocked else "clean", "blocked_by": blocked, "details": details}


# ---------- Step 4: online databases (need keys and consent) ----------

def parse_urlhaus(text):
    """Returns ('listed'|'clean'|'error', detail)."""
    try:
        data = json.loads(text)
    except ValueError:
        return "error", "unreadable answer"
    status = data.get("query_status")
    if status == "no_results":
        return "clean", ""
    if status == "ok":
        detail = ", ".join(x for x in (data.get("threat"), data.get("url_status"),
                                       ",".join(data.get("tags") or [])) if x)
        return "listed", detail or "known malicious URL"
    return "error", str(status or "unexpected answer")


def parse_safe_browsing(text):
    try:
        data = json.loads(text)
    except ValueError:
        return "error", "unreadable answer"
    if "error" in data:
        return "error", str(data["error"].get("message", "API error"))[:80]
    matches = data.get("matches") or []
    if not matches:
        return "clean", ""
    return "listed", ", ".join(sorted({m.get("threatType", "?") for m in matches}))


def post(url, data, headers, timeout=10):
    request = urllib.request.Request(url, data=data, headers={"User-Agent": USER_AGENT, **headers}, method="POST")
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return response.read(200_000).decode("utf-8", "replace")


def online_checks(url, keys=None, sender=post):
    """Query the databases we have keys for. Returns [(source, status, detail)]."""
    keys = keys or API_KEYS
    results = []
    if keys.get("urlhaus"):
        try:
            text = sender("https://urlhaus-api.abuse.ch/v1/url/",
                          urllib.parse.urlencode({"url": url}).encode(),
                          {"Auth-Key": keys["urlhaus"], "Content-Type": "application/x-www-form-urlencoded"})
            results.append(("URLhaus", *parse_urlhaus(text)))
        except urllib.error.HTTPError as error:
            results.append(("URLhaus", "error", f"HTTP {error.code} (check your Auth-Key)"))
        except (OSError, ValueError) as error:
            results.append(("URLhaus", "error", str(getattr(error, "reason", error))[:60]))
    if keys.get("safebrowsing"):
        body = json.dumps({
            "client": {"clientId": "terminal-toolkit", "clientVersion": "1.0"},
            "threatInfo": {
                "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
                "platformTypes": ["ANY_PLATFORM"], "threatEntryTypes": ["URL"],
                "threatEntries": [{"url": url}],
            }}).encode()
        try:
            text = sender("https://safebrowsing.googleapis.com/v4/threatMatches:find?key="
                          + urllib.parse.quote(keys["safebrowsing"]), body, {"Content-Type": "application/json"})
            results.append(("Google Safe Browsing", *parse_safe_browsing(text)))
        except urllib.error.HTTPError as error:
            results.append(("Google Safe Browsing", "error", f"HTTP {error.code} (check your API key)"))
        except (OSError, ValueError) as error:
            results.append(("Google Safe Browsing", "error", str(getattr(error, "reason", error))[:60]))
    return results


# ---------- Verdict and report ----------

def verdict(findings, dns_result=None, online=None):
    """Returns (label, score)."""
    score = sum(POINTS[level] for level, _ in findings)
    listed = any(status == "listed" for _, status, _ in (online or []))
    blocked = bool(dns_result and dns_result["status"] == "blocked")
    if listed or blocked or any(level == "fail" for level, _ in findings) or score >= 60:
        return "DANGEROUS", score
    if score >= 15:
        return "SUSPICIOUS", score
    return "NO RED FLAGS FOUND", score


def dns_findings(result):
    status = result["status"]
    if status == "blocked":
        return [("fail", "Blocked by security DNS (" + ", ".join(result["blocked_by"]) +
                         "): the domain is on a malware/phishing list.")]
    if status == "nxdomain":
        return [("info", "The domain does not exist (DNS says NXDOMAIN): the link is dead or mistyped.")]
    if status == "clean":
        return [("ok", "Not blocked by the security DNS servers (Cloudflare 1.1.1.2, Quad9).")]
    return [("info", "DNS reputation could not be checked (DNS blocked or offline).")]


def check_url(raw, use_dns=True, follow_redirects=False, keys=None, sender=post, ask_func=query):
    """
    Full check. Returns a report dict, or {"problem": text} for unusable input.
    Network access happens only for use_dns, follow_redirects and when keys are given.
    """
    url, assumed, problem = normalize(raw)
    if problem:
        return {"problem": problem}

    report = analyze_url(url, assumed)
    report["input"] = raw.strip()
    report["dns"] = None
    report["online"] = []
    report["redirect"] = None

    if use_dns and report["ascii_host"] and not report["is_ip"]:
        report["dns"] = dns_reputation(report["ascii_host"], ask_func)
        report["findings"] += dns_findings(report["dns"])

    if follow_redirects and trace_redirects is not None:
        hops, trouble = trace_redirects(url)
        report["redirect"] = {"hops": hops, "problem": trouble}
        if hops:
            final_url = hops[-1]["url"]
            if len(hops) > 1 and final_url != url:
                final = analyze_url(final_url)
                report["redirect"]["final"] = final
                for level, text in final["findings"]:
                    if level in ("fail", "warn"):
                        report["findings"].append((level, f"After redirects ({final['host']}): {text}"))
                if urlparse(url).hostname != urlparse(final_url).hostname:
                    report["findings"].append(("info", f"The link redirects to a different site: {final['host']}."))

    if keys is None:
        keys = API_KEYS
    if any(keys.values()):
        report["online"] = online_checks(url, keys, sender)
    return report


def print_report(report):
    if "problem" in report:
        print(f"[!] {report['problem']}")
        return
    label, score = verdict(report["findings"], report["dns"], report["online"])
    print(f"\nURL          : {report['url'][:110]}")
    print(f"Host         : {report['host']}")
    real = report.get("reg_display") or report["reg"]
    if real and real != report["host"]:
        print(f"Real domain  : {real}    <- this is who really owns the site")
    print()
    order = {"fail": 0, "warn": 1, "info": 2, "ok": 3}
    for level, text in sorted(report["findings"], key=lambda f: order[f[0]]):
        print(f"{MARKS[level]} {text}")
    if not any(level in ("fail", "warn") for level, _ in report["findings"]):
        print("[+] No suspicious pattern found in the address itself.")

    if report["online"]:
        print("\nOnline databases:")
        for source, status, detail in report["online"]:
            mark = {"listed": "[-]", "clean": "[+]", "error": "[i]"}[status]
            print(f"  {mark} {source:<22}{status}{' - ' + detail if detail else ''}")
    redirect = report.get("redirect")
    if redirect and redirect["hops"] and len(redirect["hops"]) > 1:
        print("\nRedirect path:")
        for number, hop in enumerate(redirect["hops"], 1):
            print(f"  {number}. [{hop['status']}] {hop['url'][:90]}")
    if redirect and redirect["problem"]:
        print(f"  [i] {redirect['problem']}")

    icon = {"DANGEROUS": "[-]", "SUSPICIOUS": "[!]"}.get(label, "[+]")
    print(f"\n{icon} Verdict: {label}  (risk score {score})")
    if label == "DANGEROUS":
        print("    Do not open this link and do not enter any information on it.")
    elif label == "SUSPICIOUS":
        print("    Be careful. Do not log in or pay through this link; type the official address yourself instead.")
    else:
        print("    This is NOT a guarantee. New phishing sites are often unknown to every list.")
        print("    Be careful if the link came from an unexpected message.")


# ---------- Menu actions ----------

def set_keys():
    """Enter API keys for this session only (nothing is saved to disk)."""
    print("\nFree API keys (kept only while the program runs; or set the environment variables")
    print("URLHAUS_AUTH_KEY and GOOGLE_SAFE_BROWSING_KEY):")
    print("  URLhaus Auth-Key         : https://auth.abuse.ch  (free account)")
    print("  Google Safe Browsing key : Google Cloud Console > Safe Browsing API")
    print("[!] With keys set, the full URL is sent to those services for every check.\n")
    for name, label in (("urlhaus", "URLhaus Auth-Key"), ("safebrowsing", "Google Safe Browsing key")):
        current = "set" if API_KEYS[name] else "not set"
        value = getpass.getpass(f"{label} ({current}) [Enter = keep, '-' = remove]: ").strip()
        if value == "-":
            API_KEYS[name] = ""
        elif value:
            API_KEYS[name] = value
    print("Keys updated: " + ", ".join(f"{n}={'set' if v else 'off'}" for n, v in API_KEYS.items()))


def check_one():
    raw = ask("Paste the link: ")
    keys_on = [n for n, v in API_KEYS.items() if v]
    print("\n[i] The page is NOT opened. The domain name is looked up on public DNS servers "
          "(Cloudflare, Google, Quad9).")
    keys = API_KEYS
    if keys_on:
        if not ask_yes(f"Send the full URL to the online databases you configured ({', '.join(keys_on)})?", True):
            keys = {}
    follow = False
    if trace_redirects is not None:
        follow = ask_yes("Follow redirects? (contacts the site with HEAD requests; it will see your IP; "
                         "the page is not downloaded)")
    print("\nChecking ...")
    print_report(check_url(raw, True, follow, keys))


def check_file():
    path = clean_path(ask("Text file with one link per line: "))
    if not os.path.isfile(path):
        print("[!] File not found.")
        return
    with open(path, encoding="utf-8", errors="ignore") as handle:
        urls = [line.strip() for line in handle if line.strip() and not line.startswith("#")][:200]
    if not urls:
        print("[!] The file has no links.")
        return

    print(f"\nChecking {len(urls)} links (address analysis + DNS reputation; no pages opened) ...\n")
    with ThreadPoolExecutor(max_workers=10) as pool:
        reports = list(pool.map(lambda u: check_url(u, True, False, {}), urls))

    print(f"{'VERDICT':<20}{'SCORE':<7}LINK / MAIN REASON")
    print("-" * 90)
    counts = {}
    for raw, report in zip(urls, reports):
        if "problem" in report:
            print(f"{'(invalid)':<20}{'-':<7}{raw[:60]}  - {report['problem'][:40]}")
            continue
        label, score = verdict(report["findings"], report["dns"], [])
        counts[label] = counts.get(label, 0) + 1
        problems = [f for f in report["findings"] if f[0] in ("fail", "warn")]
        problems.sort(key=lambda f: 0 if f[0] == "fail" else 1)
        top = problems[0][1] if problems else ""
        print(f"{label:<20}{score:<7}{raw[:60]}")
        if top:
            print(f"{'':<27}{top[:80]}")
    print("\nSummary: " + ", ".join(f"{k}: {v}" for k, v in counts.items()))


def url_safety():
    """URL safety menu (to be called from the Security menu)."""
    while True:
        choice = input("\nURL Safety Checker: \n > 1.check a link \n > 2.check many links from a file"
                       " \n > 3.API keys (optional online databases) \n > 0.back \n>>>").strip()
        try:
            if choice == "1":
                check_one()
            elif choice == "2":
                check_file()
            elif choice == "3":
                set_keys()
            elif choice == "0":
                return
            else:
                print("Invalid command. Try '1', '2', '3' or '0'.")
        except KeyboardInterrupt:
            print("\n[!] Cancelled.")
