"""
Small helpers shared by the tools that keep secrets on disk:
a password is turned into a key with scrypt, and data is sealed with Fernet (AES + integrity check).
File layout: 16 random bytes (salt) + Fernet token. Needs the `cryptography` package.
"""
import base64
import hashlib
import os

try:
    from cryptography.fernet import Fernet, InvalidToken
except ImportError:  # the tools show a friendly message when this is None
    Fernet = None

    class InvalidToken(Exception):
        pass

SALT_SIZE = 16
APP_DIR = os.path.join(os.path.expanduser("~"), ".terminal_toolkit")


def available():
    return Fernet is not None


def derive_key(password, salt):
    key = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=2 ** 15, r=8, p=1, dklen=32,
                         maxmem=64 * 1024 * 1024)
    return base64.urlsafe_b64encode(key)


def seal(data, password):
    salt = os.urandom(SALT_SIZE)
    return salt + Fernet(derive_key(password, salt)).encrypt(data)


def unseal(blob, password):
    """Raises InvalidToken for a wrong password or a damaged file."""
    if len(blob) <= SALT_SIZE:
        raise InvalidToken("file too short")
    salt, token = blob[:SALT_SIZE], blob[SALT_SIZE:]
    return Fernet(derive_key(password, salt)).decrypt(token)


def ensure_private_dir(path=APP_DIR):
    os.makedirs(path, exist_ok=True)
    try:
        os.chmod(path, 0o700)
    except OSError:
        pass
    return path


def write_private(path, data):
    """Write a file that only the current user can read (best effort on Windows)."""
    folder = os.path.dirname(path)
    if folder:
        os.makedirs(folder, exist_ok=True)
    temporary = path + ".tmp"
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, "wb") as handle:
        handle.write(data)
    os.replace(temporary, path)  # never leaves a half-written file behind
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
