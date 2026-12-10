"""
TOTP Generator: two-factor codes like Google Authenticator (RFC 6238), computed on this computer.
Accounts are stored encrypted with a master password (needs the `cryptography` package).
"""
import base64
import binascii
import getpass
import hashlib
import hmac
import json
import os
import secrets
import struct
import time
from urllib.parse import parse_qs, unquote, urlparse

from modules.network.common import ask, ask_int, ask_yes
from modules.security import secure_store

STORE_PATH = os.path.join(secure_store.APP_DIR, "totp_accounts.enc")
ALGORITHMS = {"SHA1": "sha1", "SHA256": "sha256", "SHA512": "sha512"}
_session_password = {"value": None}


# ---------- The algorithm ----------

def decode_secret(text):
    """Base32 secret (spaces, dashes and lower case allowed) -> bytes. Raises ValueError if invalid."""
    cleaned = text.strip().replace(" ", "").replace("-", "").upper().rstrip("=")
    if not cleaned:
        raise ValueError("The secret is empty.")
    try:
        key = base64.b32decode(cleaned + "=" * (-len(cleaned) % 8))
    except (binascii.Error, ValueError):
        raise ValueError("The secret must use only the letters A-Z and the digits 2-7.")
    if len(key) < 10:
        raise ValueError("The secret is too short (at least 16 characters are expected).")
    return key


def hotp(key, counter, digits=6, algorithm="sha1"):
    """RFC 4226."""
    digest = hmac.new(key, struct.pack(">Q", counter), algorithm).digest()
    offset = digest[-1] & 0x0F
    number = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(number % 10 ** digits).zfill(digits)


def totp(secret, at_time=None, period=30, digits=6, algorithm="sha1"):
    """RFC 6238. `secret` is the Base32 text."""
    moment = time.time() if at_time is None else at_time
    return hotp(decode_secret(secret), int(moment // period), digits, algorithm)


def seconds_left(period=30, at_time=None):
    moment = time.time() if at_time is None else at_time
    return period - int(moment % period)


def new_secret(length_bytes=20):
    """Random Base32 secret for setting up a new account (160 bits by default)."""
    return base64.b32encode(secrets.token_bytes(length_bytes)).decode().rstrip("=")


def parse_otpauth(uri):
    """Read an 'otpauth://totp/Issuer:name?secret=...' link (the text behind a setup QR code)."""
    parsed = urlparse(uri.strip())
    if parsed.scheme != "otpauth" or parsed.netloc.lower() != "totp":
        raise ValueError("Only otpauth://totp/ links are supported.")
    query = {k: v[0] for k, v in parse_qs(parsed.query).items()}
    if "secret" not in query:
        raise ValueError("The link has no secret.")
    label = unquote(parsed.path.lstrip("/"))
    issuer, _, name = label.partition(":")
    if not name:
        issuer, name = "", label
    issuer = query.get("issuer", issuer)
    algorithm = query.get("algorithm", "SHA1").upper()
    if algorithm not in ALGORITHMS:
        raise ValueError(f"Unsupported algorithm: {algorithm}")
    digits, period = int(query.get("digits", 6)), int(query.get("period", 30))
    if digits not in (6, 7, 8) or not 10 <= period <= 120:
        raise ValueError("Unsupported digits/period.")
    decode_secret(query["secret"])  # validates
    return {"name": f"{issuer} ({name.strip()})" if issuer else name.strip() or "account",
            "secret": query["secret"].replace(" ", "").upper(), "digits": digits,
            "period": period, "algorithm": algorithm}


# ---------- Encrypted account store ----------

def load_accounts(password, path=STORE_PATH):
    if not os.path.exists(path):
        return []
    with open(path, "rb") as handle:
        return json.loads(secure_store.unseal(handle.read(), password).decode("utf-8"))


def save_accounts(accounts, password, path=STORE_PATH):
    secure_store.write_private(path, secure_store.seal(json.dumps(accounts).encode("utf-8"), password))


def code_for(account, at_time=None):
    return totp(account["secret"], at_time, account.get("period", 30), account.get("digits", 6),
                ALGORITHMS[account.get("algorithm", "SHA1")])


def unlock(path=STORE_PATH):
    """Ask for the master password (once per session). Returns (accounts, password) or (None, None)."""
    if not secure_store.available():
        print("[!] The 'cryptography' package is not installed (pip install cryptography).")
        print("    Saved accounts need it. You can still use 'quick code' without saving.")
        return None, None
    password = _session_password["value"]
    first_time = not os.path.exists(path)
    if password is None:
        if first_time:
            print("\nNo saved accounts yet. Choose a master password; it protects the secrets on disk.")
            password = getpass.getpass("New master password: ")
            if len(password) < 8:
                print("[!] Use at least 8 characters.")
                return None, None
            if getpass.getpass("Repeat master password: ") != password:
                print("[!] The passwords do not match.")
                return None, None
        else:
            password = getpass.getpass("Master password: ")
    try:
        accounts = load_accounts(password, path)
    except (secure_store.InvalidToken, ValueError):
        print("[!] Wrong master password, or the file is damaged.")
        _session_password["value"] = None
        return None, None
    _session_password["value"] = password
    return accounts, password


# ---------- Menu actions ----------

def show_codes():
    accounts, _ = unlock()
    if accounts is None:
        return
    if not accounts:
        print("No accounts saved yet. Use 'add account'.")
        return
    print("\nLive codes (Ctrl+C to stop). Make sure this computer's clock is correct.\n")
    try:
        while True:
            left = seconds_left()
            print(f"\r{time.strftime('%H:%M:%S')}  (new codes in {left:2d}s)")
            for account in accounts:
                code = code_for(account)
                print(f"  {account['name'][:32]:<34}{code[:len(code) // 2]} {code[len(code) // 2:]}   "
                      f"{'#' * (left * 20 // account.get('period', 30)):<20}")
            time.sleep(1)
            print("\033[%dA" % (len(accounts) + 1), end="")
    except KeyboardInterrupt:
        print("\n" * (len(accounts) + 1) + "[!] Stopped.")


def add_account():
    accounts, password = unlock()
    if accounts is None:
        return
    raw = ask("Paste the secret key or an otpauth:// link: ")
    try:
        if raw.lower().startswith("otpauth://"):
            account = parse_otpauth(raw)
        else:
            decode_secret(raw)
            name = ask("Name for this account (e.g. GitHub): ")[:40] or "account"
            account = {"name": name, "secret": raw.replace(" ", "").replace("-", "").upper(),
                       "digits": 6, "period": 30, "algorithm": "SHA1"}
    except ValueError as error:
        print(f"[!] {error}")
        return
    accounts.append(account)
    save_accounts(accounts, password)
    print(f"[+] Saved '{account['name']}'. Current code: {code_for(account)}")
    print("[i] Compare this code with the one your service shows during setup.")


def remove_account():
    accounts, password = unlock()
    if not accounts:
        return
    for number, account in enumerate(accounts, 1):
        print(f"  {number}. {account['name']}")
    choice = ask_int("Number to remove (0 = cancel)", 0, 0, len(accounts))
    if not choice:
        return
    if ask_yes(f"Remove '{accounts[choice - 1]['name']}'? You may lose access to that account!"):
        accounts.pop(choice - 1)
        save_accounts(accounts, password)
        print("[+] Removed.")


def quick_code():
    raw = getpass.getpass("Secret key (hidden, not saved): ")
    try:
        code = totp(raw)
    except ValueError as error:
        print(f"[!] {error}")
        return
    print(f"\nCode: {code[:3]} {code[3:]}   (valid for {seconds_left()} more seconds)")


def make_secret():
    secret = new_secret()
    print(f"\nNew secret (Base32): {' '.join(secret[i:i + 4] for i in range(0, len(secret), 4))}")
    print("Enter it in the service's two-factor setup ('can't scan the QR code?'), then add it here too.")
    print("[!] Keep a copy of the secret or the recovery codes in a safe place.")


def totp_tool():
    """TOTP menu (to be called from the Security menu)."""
    while True:
        choice = input("\nTOTP Generator: \n > 1.show my codes \n > 2.add account \n > 3.remove account"
                       " \n > 4.quick code (do not save) \n > 5.generate a new secret \n > 0.back \n>>>").strip()
        try:
            actions = {"1": show_codes, "2": add_account, "3": remove_account, "4": quick_code, "5": make_secret}
            if choice == "0":
                return
            if choice in actions:
                actions[choice]()
            else:
                print("Invalid command. Try '1' to '5' or '0'.")
        except KeyboardInterrupt:
            print("\n[!] Cancelled.")
