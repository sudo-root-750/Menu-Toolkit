"""
Username OSINT Scanner
=======================
Checks whether a given username exists across a list of well-known platforms
(GitHub, Reddit, Instagram, Telegram, ...), the way tools like Sherlock/WhatsMyName do.

Standalone module: only the Python standard library is used. Drop this file in
`security/` (or anywhere on your import path) and wire it into your menu with:

    from security.username_osint import username_osint

Ethics / scope
--------------
This tool answers one narrow question: "does an account with this username
exist on site X?". It does not scrape profile content, does not resolve a
username to a real name/address, and builds no dossier on a person. Use it on
your own usernames, or as part of authorized recon, not to track someone.
"""
from __future__ import annotations

import csv
import json
import re
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

# urllib is only needed once the user actually runs a scan, so import it lazily
# the same way the rest of the toolkit keeps start-up fast.
_urlrequest = None
_urlerror = None


def _lazy_urllib():
    global _urlrequest, _urlerror
    if _urlrequest is None:
        import urllib.error as urlerror
        import urllib.request as urlrequest
        _urlrequest, _urlerror = urlrequest, urlerror
    return _urlrequest, _urlerror


USER_AGENT = "Mozilla/5.0 (TerminalToolkit; UsernameOSINT)"
TIMEOUT = 6
MAX_WORKERS = 25

# A username is only ever placed in the URL path, so validate it strictly
# before it touches any request: letters, digits, dot, underscore, hyphen.
USERNAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,39}$")


# ---------- Site catalogue ----------
#
# mode "status":  GET the url; found if the HTTP status is in `found_status`
#                 (default: 200) and none of `missing_markers` is in the body.
# mode "text":    GET the url (usually always 200); found only if none of
#                 `missing_markers` appears in the body.
#
# Keeping this as plain data makes it trivial to add/remove sites later.

@dataclass
class Site:
    name: str
    url: str                      # "{u}" is replaced with the username
    mode: str = "status"
    found_status: tuple = (200,)
    missing_markers: tuple = ()   # strings whose presence means "not found"
    headers: dict = field(default_factory=dict)


SITES: list[Site] = [
    Site("GitHub", "https://github.com/{u}", found_status=(200,)),
    Site("GitLab", "https://gitlab.com/{u}", found_status=(200,)),
    Site("Reddit", "https://www.reddit.com/user/{u}/about.json",
         mode="text", missing_markers=('"error": 404', '"error":404')),
    Site("Instagram", "https://www.instagram.com/{u}/",
         mode="text", missing_markers=("Sorry, this page isn't available",)),
    Site("Twitter / X", "https://x.com/{u}",
         mode="text", missing_markers=("doesn’t exist", "This account doesn’t exist")),
    Site("TikTok", "https://www.tiktok.com/@{u}",
         mode="text", missing_markers=("Couldn't find this account",)),
    Site("YouTube", "https://www.youtube.com/@{u}", found_status=(200,)),
    Site("Telegram", "https://t.me/{u}",
         mode="text", missing_markers=("If you have Telegram, you can contact",
                                        "tgme_page_title")),
    Site("Pinterest", "https://www.pinterest.com/{u}/", found_status=(200,)),
    Site("Twitch", "https://www.twitch.tv/{u}",
         mode="text", missing_markers=("Sorry. Unless you've got a time machine",)),
    Site("Steam", "https://steamcommunity.com/id/{u}",
         mode="text", missing_markers=("The specified profile could not be found",)),
    Site("Medium", "https://medium.com/@{u}", found_status=(200,)),
    Site("DeviantArt", "https://www.deviantart.com/{u}",
         mode="text", missing_markers=("not found on DeviantArt", "deviantART: 404")),
    Site("SoundCloud", "https://soundcloud.com/{u}", found_status=(200,)),
    Site("Vimeo", "https://vimeo.com/{u}", found_status=(200,)),
    Site("Flickr", "https://www.flickr.com/people/{u}", found_status=(200,)),
    Site("Dev.to", "https://dev.to/{u}", found_status=(200,)),
    Site("HackerNews", "https://news.ycombinator.com/user?id={u}",
         mode="text", missing_markers=("No such user.",)),
    Site("Keybase", "https://keybase.io/{u}",
         mode="text", missing_markers=("User not found", "keybase.io/404")),
    Site("Docker Hub", "https://hub.docker.com/u/{u}", found_status=(200,)),
    Site("npm", "https://www.npmjs.com/~{u}", found_status=(200,)),
    Site("PyPI", "https://pypi.org/user/{u}/", found_status=(200,)),
    Site("Replit", "https://replit.com/@{u}", found_status=(200,)),
    Site("Product Hunt", "https://www.producthunt.com/@{u}", found_status=(200,)),
    Site("Letterboxd", "https://letterboxd.com/{u}/", found_status=(200,)),
    Site("Spotify", "https://open.spotify.com/user/{u}", found_status=(200,)),
    Site("Facebook", "https://www.facebook.com/{u}", found_status=(200,)),
    Site("VK", "https://vk.com/{u}",
         mode="text", missing_markers=("This page has been deleted",)),
    Site("Telegram Channel (t.me/s)", "https://t.me/s/{u}",
         mode="text", missing_markers=("If you have Telegram, you can contact",)),
    Site("Codeforces", "https://codeforces.com/profile/{u}",
         mode="text", missing_markers=("said that user", "currently not found")),
    Site("LeetCode", "https://leetcode.com/{u}/", found_status=(200,)),
    Site("Kaggle", "https://www.kaggle.com/{u}", found_status=(200,)),
    Site("About.me", "https://about.me/{u}", found_status=(200,)),
    Site("Linktree", "https://linktr.ee/{u}",
         mode="text", missing_markers=("This link doesn't exist",)),
    Site("BitBucket", "https://bitbucket.org/{u}/", found_status=(200,)),
    Site("SourceForge", "https://sourceforge.net/u/{u}/profile/", found_status=(200,)),
    Site("Quora", "https://www.quora.com/profile/{u}", found_status=(200,)),
    Site("Tumblr", "https://{u}.tumblr.com/",
         mode="text", missing_markers=("there's nothing here",)),
    Site("Blogger", "https://{u}.blogspot.com/", found_status=(200,)),
    Site("Wikipedia (user)", "https://en.wikipedia.org/wiki/User:{u}",
         mode="text", missing_markers=("Wikipedia does not have a user page",)),
]


# ---------- Result model ----------

@dataclass
class SiteResult:
    site: str
    url: str
    status: str   # "found" | "not_found" | "error" | "skipped"
    detail: str = ""


def _check_one(site: Site, username: str) -> SiteResult:
    urlrequest, urlerror = _lazy_urllib()
    url = site.url.format(u=username)
    headers = {"User-Agent": USER_AGENT, **site.headers}
    request = urlrequest.Request(url, headers=headers)
    try:
        with urlrequest.urlopen(request, timeout=TIMEOUT) as response:
            code = response.status
            body = b""
            if site.mode == "text" or site.missing_markers:
                # Read a bounded amount; these pages can be large.
                body = response.read(400_000)
    except urlerror.HTTPError as error:
        code = error.code
        body = b""
        if site.mode == "text" and code != 404:
            try:
                body = error.read(400_000)
            except Exception:
                body = b""
        if code == 404:
            return SiteResult(site.name, url, "not_found", "HTTP 404")
    except (urlerror.URLError, TimeoutError, OSError) as error:
        return SiteResult(site.name, url, "error", str(error))
    except Exception as error:  # never let one bad site kill the scan
        return SiteResult(site.name, url, "error", f"{type(error).__name__}: {error}")

    text = body.decode("utf-8", errors="ignore") if body else ""
    if site.missing_markers and any(marker in text for marker in site.missing_markers):
        return SiteResult(site.name, url, "not_found", "marker matched")
    if code in site.found_status:
        return SiteResult(site.name, url, "found", f"HTTP {code}")
    return SiteResult(site.name, url, "not_found", f"HTTP {code}")


def scan_username(username: str, sites: list[Site] = SITES,
                   max_workers: int = MAX_WORKERS) -> list[SiteResult]:
    """Run every site check concurrently and return results in catalogue order."""
    results: dict[str, SiteResult] = {}
    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        future_map = {pool.submit(_check_one, site, username): site.name for site in sites}
        for future in as_completed(future_map):
            name = future_map[future]
            try:
                results[name] = future.result()
            except Exception as error:
                results[name] = SiteResult(name, "", "error", str(error))
    return [results[site.name] for site in sites]


# ---------- Presentation ----------

def _color(text: str, code: str) -> str:
    if not sys.stdout.isatty():
        return text
    return f"\033[{code}m{text}\033[0m"


def print_results(username: str, results: list[SiteResult]) -> None:
    found = [r for r in results if r.status == "found"]
    not_found = [r for r in results if r.status == "not_found"]
    errors = [r for r in results if r.status == "error"]

    print(f"\nResults for username: {username}")
    print("-" * 60)
    for r in results:
        if r.status == "found":
            mark = _color("[+] FOUND    ", "32")
        elif r.status == "not_found":
            mark = _color("[-] not found", "90")
        else:
            mark = _color("[?] error    ", "33")
        line = f"{mark} {r.site:<26}"
        if r.status == "found":
            line += f" {r.url}"
        print(line)

    print("-" * 60)
    print(f"Found: {len(found)}   Not found: {len(not_found)}   Errors: {len(errors)}")
    if errors:
        print("[!] Some sites could not be reached (network block, rate limit, or site changed its page).")


# ---------- Export ----------

def build_report(username: str, results: list[SiteResult]) -> dict:
    return {
        "username": username,
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "found": [r.site for r in results if r.status == "found"],
        "results": [
            {"site": r.site, "url": r.url, "status": r.status, "detail": r.detail}
            for r in results
        ],
    }


def export_results(username: str, results: list[SiteResult], path: Path, fmt: str) -> None:
    report = build_report(username, results)
    if fmt == "json":
        path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    elif fmt == "csv":
        with open(path, "w", newline="", encoding="utf-8") as handle:
            writer = csv.writer(handle)
            writer.writerow(["site", "status", "url", "detail"])
            for r in results:
                writer.writerow([r.site, r.status, r.url, r.detail])
    else:  # txt
        lines = [f"Username OSINT report for: {username}", f"Generated: {report['generated_at']}", ""]
        for r in results:
            lines.append(f"{r.status.upper():<10} {r.site:<26} {r.url} ({r.detail})")
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")


# ---------- Menu ----------

def _ask(prompt: str, default: str = "") -> str:
    value = input(prompt).strip()
    return value or default


def username_osint() -> None:
    """Entry point: ask for a username, scan known platforms, offer to export."""
    print("\n=== Username OSINT Scanner ===")
    print("Checks whether a username is registered on well-known platforms.")
    print("Use only on your own usernames or authorized targets.\n")

    username = _ask("Username to check: ")
    if not username:
        print("[!] No username entered.")
        return
    if not USERNAME_RE.match(username):
        print("[!] Invalid username: only letters, digits, '.', '_' and '-' are allowed (max 39 chars).")
        return

    print(f"[*] Checking {len(SITES)} platforms for '{username}' ...")
    try:
        results = scan_username(username)
    except KeyboardInterrupt:
        print("\n[!] Cancelled.")
        return

    print_results(username, results)

    choice = _ask("\nExport report? (json/csv/txt/Enter = skip): ").lower()
    if choice in ("json", "csv", "txt"):
        default_name = f"osint_{username}.{choice}"
        filename = _ask(f"File name [Enter = {default_name}]: ", default_name)
        path = Path(filename).expanduser()
        try:
            export_results(username, results, path, choice)
            print(f"[+] Saved to {path}")
        except OSError as error:
            print(f"[!] Could not write file: {error}")


# Alias kept for symmetry with other tools in this toolkit.
run_username_osint = username_osint


if __name__ == "__main__":
    username_osint()
