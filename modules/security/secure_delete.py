"""
Secure File Delete: overwrite a file's contents before deleting it, so ordinary recovery tools find nothing.

Important limits (shown to the user too): on SSDs/flash drives, journaling or copy-on-write file systems,
cloud-synced folders and backups, old copies may survive. Full-disk encryption is the real protection.
"""
import os
import secrets
import stat

from modules.network.common import IS_WINDOWS, ask, ask_int, ask_yes, clean_path, format_bytes

CHUNK = 1024 * 1024
PROTECTED_PREFIXES_WINDOWS = ("c:\\windows", "c:\\program files", "c:\\programdata")
PROTECTED_PREFIXES_UNIX = ("/etc", "/usr", "/bin", "/sbin", "/lib", "/lib64", "/boot", "/var", "/sys",
                           "/proc", "/dev", "/opt", "/root", "/home", "/users", "/system", "/library",
                           "/applications", "/private")


def is_protected(path):
    """True for places that must never be wiped: drive roots, top-level system folders, the home folder."""
    real = os.path.realpath(path)
    normalized = os.path.normcase(real)
    home = os.path.normcase(os.path.realpath(os.path.expanduser("~")))
    parts = [p for p in normalized.replace("\\", "/").split("/") if p]
    if len(parts) <= (2 if IS_WINDOWS else 1):  # '/', '/etc', 'c:\', 'c:\users'
        return True
    if normalized == home:
        return True
    if normalized == os.path.normcase(os.path.realpath(os.getcwd())):
        return True
    prefixes = PROTECTED_PREFIXES_WINDOWS if IS_WINDOWS else PROTECTED_PREFIXES_UNIX
    return normalized in prefixes or (home.startswith(normalized + os.sep) and normalized != home)


def overwrite_file(path, passes=3):
    """Overwrite the file in place: random data, zeros, random data ... (the last pass is random)."""
    size = os.path.getsize(path)
    os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)  # also works for read-only files
    if size == 0:
        return 0
    with open(path, "r+b", buffering=0) as handle:
        for number in range(passes):
            handle.seek(0)
            zero_pass = number % 2 == 1 and number != passes - 1
            remaining = size
            while remaining > 0:
                length = min(CHUNK, remaining)
                handle.write(b"\x00" * length if zero_pass else secrets.token_bytes(length))
                remaining -= length
            handle.flush()
            os.fsync(handle.fileno())
    return size * passes


def shred_file(path, passes=3, remove=os.remove):
    """
    Wipe and delete one file. A symbolic link is only unlinked (its target is never touched).
    Returns the number of bytes written while overwriting.
    """
    if os.path.islink(path):
        remove(path)
        return 0
    written = overwrite_file(path, passes)
    with open(path, "r+b") as handle:  # hide the original size
        handle.truncate(0)
    folder = os.path.dirname(os.path.abspath(path))
    hidden = os.path.join(folder, secrets.token_hex(8))  # hide the original name
    os.rename(path, hidden)
    remove(hidden)
    return written


def collect(path):
    """(files, folders) that a deletion of `path` would remove."""
    if os.path.isfile(path) or os.path.islink(path):
        return [path], []
    files, folders = [], []
    for root, dirs, names in os.walk(path, topdown=False, followlinks=False):
        files += [os.path.join(root, n) for n in names]
        folders += [os.path.join(root, d) for d in dirs if os.path.islink(os.path.join(root, d))]
        folders.append(root)
    return files, folders


def shred_path(path, passes=3, remove=os.remove, progress=None):
    """Wipe a file, or a whole folder tree. Returns (files_done, errors)."""
    files, folders = collect(path)
    done, errors = 0, []
    for item in files:
        try:
            shred_file(item, passes, remove)
            done += 1
            if progress:
                progress(done, len(files))
        except OSError as error:
            errors.append((item, error.strerror or str(error)))
    if not errors and os.path.isdir(path) and not os.path.islink(path):
        for folder in folders:  # deepest first
            try:
                if os.path.islink(folder):
                    os.remove(folder)
                else:
                    os.rmdir(folder)
            except OSError as error:
                errors.append((folder, error.strerror or str(error)))
    return done, errors


def secure_delete():
    """Interactive secure delete (to be called from the Security menu)."""
    print("\n[!] This PERMANENTLY destroys data. There is no recycle bin and no undo.")
    print("[i] On SSDs, USB sticks, cloud-synced folders and backups, copies may remain. "
          "Disk encryption is the reliable protection.\n")
    path = clean_path(ask("File or folder to destroy: "))
    if not path or not os.path.lexists(path):
        print("[!] Not found.")
        return
    if is_protected(path):
        print("[-] Refused: this location is protected (system folder, drive root, home or current folder).")
        return

    files, _ = collect(path)
    total = sum(os.path.getsize(f) for f in files if os.path.isfile(f) and not os.path.islink(f))
    print(f"\nTarget : {os.path.abspath(path)}")
    print(f"Contains: {len(files):,} file(s), {format_bytes(total)}")
    passes = ask_int("Overwrite passes (1-7)", 3, 1, 7)
    if passes is None:
        return
    if ask("Type DELETE (capital letters) to confirm: ") != "DELETE":
        print("Cancelled. Nothing was changed.")
        return

    def progress(done, count):
        print(f"\r  {done}/{count} files", end="", flush=True)

    done, errors = shred_path(path, passes, progress=progress)
    print(f"\n[+] Destroyed {done:,} file(s).")
    for item, reason in errors[:10]:
        print(f"[!] {item}: {reason}")
    if errors:
        print(f"[!] {len(errors)} item(s) could not be removed (in use or no permission).")
