"""Key and Token Generator: random secrets from the operating system's secure random source."""
import base64
import math
import os
import secrets
import string
import uuid

from modules.network.common import ask, ask_int, ask_yes, clean_path
from modules.security import secure_store

# No 0/O/1/I/L: recovery codes are often copied by hand
CODE_ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"
SECRET_KEY_ALPHABET = string.ascii_letters + string.digits + "!@#$%^&*(-_=+)"


def gen_hex(n_bytes):
    return secrets.token_hex(n_bytes), n_bytes * 8


def gen_urlsafe(n_bytes):
    return secrets.token_urlsafe(n_bytes), n_bytes * 8


def gen_base64(n_bytes):
    return base64.b64encode(secrets.token_bytes(n_bytes)).decode(), n_bytes * 8


def gen_uuid4():
    return str(uuid.uuid4()), 122  # 6 of the 128 bits are fixed by the format


def gen_api_key(prefix, n_bytes=32):
    """'sk_live_' + url-safe random part, easy to recognise and to revoke."""
    body = secrets.token_urlsafe(n_bytes)
    return (prefix + body), n_bytes * 8


def gen_pin(digits):
    return "".join(secrets.choice(string.digits) for _ in range(digits)), digits * math.log2(10)


def gen_base32_secret(n_bytes=20):
    return base64.b32encode(secrets.token_bytes(n_bytes)).decode().rstrip("="), n_bytes * 8


def gen_secret_key(length=50):
    """Application secret in the style of web frameworks (Django, Flask, ...)."""
    return "".join(secrets.choice(SECRET_KEY_ALPHABET) for _ in range(length)), length * math.log2(len(SECRET_KEY_ALPHABET))


def gen_recovery_codes(count=10, groups=2, group_size=5):
    codes = ["-".join("".join(secrets.choice(CODE_ALPHABET) for _ in range(group_size)) for _ in range(groups))
             for _ in range(count)]
    while len(set(codes)) != len(codes):  # practically impossible, but codes must be unique
        codes = gen_recovery_codes(count, groups, group_size)
    return codes, groups * group_size * math.log2(len(CODE_ALPHABET))


def strength_label(bits):
    if bits < 64:
        return "weak"
    if bits < 100:
        return "ok for short-lived use"
    if bits < 128:
        return "strong"
    return "very strong"


def save_secrets(lines):
    path = clean_path(ask("File name [Enter = do not save]: "))
    if not path:
        return
    if os.path.exists(path) and not ask_yes(f"'{path}' exists. Overwrite?"):
        return
    secure_store.write_private(path, ("\n".join(lines) + "\n").encode("utf-8"))
    print(f"[+] Saved to {path} (readable only by you). Move it to a safe place; delete it when it is no longer needed.")


def token_generator():
    """Interactive token generator (to be called from the Security menu)."""
    # Each entry asks for its options ONCE and returns a function that makes one value.
    def bytes_option():
        size = ask_int("Size in bytes (8-128)", 32, 8, 128)
        return None if size is None else size

    types = {
        "1": ("hex token", lambda: (lambda n: None if n is None else (lambda: gen_hex(n)))(bytes_option())),
        "2": ("URL-safe token", lambda: (lambda n: None if n is None else (lambda: gen_urlsafe(n)))(bytes_option())),
        "3": ("Base64 key", lambda: (lambda n: None if n is None else (lambda: gen_base64(n)))(bytes_option())),
        "4": ("UUID v4", lambda: gen_uuid4),
        "5": ("API key with prefix", lambda: (lambda p: (lambda: gen_api_key(p)))(ask("Prefix [Enter = sk_live_]: ", "sk_live_")[:20])),
        "6": ("numeric PIN", lambda: (lambda n: None if n is None else (lambda: gen_pin(n)))(ask_int("Digits (4-12)", 6, 4, 12))),
        "7": ("Base32 secret (for TOTP)", lambda: gen_base32_secret),
        "8": ("application SECRET_KEY", lambda: gen_secret_key),
        "9": ("recovery codes", None),
    }
    print("\nToken Generator:")
    for key, (label, _) in types.items():
        print(f" > {key}.{label}")
    choice = ask(" > 0.back\n>>>")
    if choice == "0":
        return
    if choice not in types:
        print("Invalid command.")
        return

    if choice == "9":
        count = ask_int("How many codes (1-20)", 10, 1, 20)
        if count is None:
            return
        lines, bits = gen_recovery_codes(count)
        print("\n" + "\n".join(f"  {c}" for c in lines))
    else:
        make_one = types[choice][1]()
        if make_one is None:
            return
        count = ask_int("How many (1-10)", 1, 1, 10)
        if count is None:
            return
        lines, bits = [], 0
        for _ in range(count):
            value, bits = make_one()
            lines.append(value)
        print("\n" + "\n".join(f"  {line}" for line in lines))

    print(f"\nRandomness: about {bits:.0f} bits per value ({strength_label(bits)}).")
    if choice == "9":
        print("[i] Each code works once. Store them offline; anyone who has them can bypass your two-factor login.")
    if choice in ("5", "7", "8"):
        print("[!] Treat this like a password: never put it in source code that is shared or uploaded.")
    save_secrets(lines)
