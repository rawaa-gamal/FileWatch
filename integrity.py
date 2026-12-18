"""Core integrity logic for FileWatch.

Week 2: baseline and change detection.
Week 3: ignore rules, robust error handling, HMAC-signed baseline.

Pure functions with no global paths, so they are easy to test with pytest.
"""

import fnmatch
import hashlib
import hmac
import json
import logging
import os
import secrets
from datetime import datetime
from pathlib import Path

logger = logging.getLogger("filewatch")

DEFAULT_CONFIG = {
    "interval": 5,
    "ignore": [
        "*.tmp", "*.swp", "*.swx", "*~", ".DS_Store",
        ".git", "__pycache__", "*.pyc", ".~lock.*", "~$*",
    ],
}


# =====================================
# CONFIG & IGNORE RULES (Week 3)
# =====================================

def load_config(config_file):
    """Load config.json. Missing or broken file -> safe defaults."""

    config = {"interval": DEFAULT_CONFIG["interval"],
              "ignore": list(DEFAULT_CONFIG["ignore"])}

    try:
        with open(config_file, "r", encoding="utf-8") as file:
            data = json.load(file)

        if isinstance(data.get("ignore"), list):
            config["ignore"] = [str(p) for p in data["ignore"]]

        if isinstance(data.get("interval"), (int, float)) and data["interval"] > 0:
            config["interval"] = data["interval"]

    except FileNotFoundError:
        pass

    except (OSError, json.JSONDecodeError, AttributeError) as error:
        logger.warning("Cannot read config %s (%s). Using defaults.", config_file, error)

    return config


def is_ignored(relative_path, patterns):
    """True if the path, or any folder in it, matches an ignore pattern.

    Examples with patterns ["*.tmp", ".git"]:
        notes.tmp        -> ignored
        .git/config      -> ignored (a folder in the path matches)
        sub/report.txt   -> not ignored
    """

    if not patterns:
        return False

    relative_path = Path(relative_path).as_posix()
    parts = relative_path.split("/")

    for pattern in patterns:

        if fnmatch.fnmatch(relative_path, pattern):
            return True

        if any(fnmatch.fnmatch(part, pattern) for part in parts):
            return True

    return False


def hash_file(path):
    """Calculate SHA-256 using file chunks. Returns None if unreadable."""

    sha256 = hashlib.sha256()

    try:
        with open(path, "rb") as file:
            while chunk := file.read(4096):
                sha256.update(chunk)

        return sha256.hexdigest()

    except OSError:
        return None


def build_snapshot(folder, ignore=None):
    """Walk the folder INCLUDING subfolders.

    Returns {relative_path: {"hash", "size", "mtime"}}, or None if the folder
    does not exist. Ignored paths are skipped. Files that cannot be read
    (permission denied) are logged and skipped. Files that disappear while
    scanning are skipped. The scan never crashes because of one bad file.
    """

    folder = Path(folder)

    if not folder.is_dir():
        return None

    ignore = ignore or []
    snapshot = {}

    def on_walk_error(error):
        logger.error("Cannot open folder %s: %s", error.filename, error.strerror)

    for current_dir, dirs, files in os.walk(folder, onerror=on_walk_error):

        current_dir = Path(current_dir)

        # Do not even enter ignored folders like .git
        dirs[:] = sorted(
            d for d in dirs
            if not is_ignored((current_dir / d).relative_to(folder).as_posix(), ignore)
        )

        for name in sorted(files):

            path = current_dir / name
            relative = path.relative_to(folder).as_posix()

            if is_ignored(relative, ignore):
                continue

            try:
                stat = path.stat()
                file_hash = _hash_or_raise(path)

            except FileNotFoundError:
                logger.info("File disappeared during scan: %s", relative)
                continue

            except PermissionError:
                logger.error("Permission denied, skipping: %s", relative)
                continue

            except OSError as error:
                logger.error("Cannot read %s: %s", relative, error)
                continue

            snapshot[relative] = {
                "hash": file_hash,
                "size": stat.st_size,
                "mtime": stat.st_mtime,
            }

    return snapshot


def _hash_or_raise(path):
    """Like hash_file, but raises OSError so the caller can log the reason."""

    sha256 = hashlib.sha256()

    with open(path, "rb") as file:
        while chunk := file.read(4096):
            sha256.update(chunk)

    return sha256.hexdigest()


def save_baseline(snapshot, baseline_file):
    """Save the snapshot to a JSON baseline file."""

    with open(baseline_file, "w", encoding="utf-8") as file:
        json.dump(snapshot, file, indent=4, sort_keys=True)


def load_baseline(baseline_file):
    """Load a baseline. Also accepts the old Week 1 format {name: hash}."""

    with open(baseline_file, "r", encoding="utf-8") as file:
        data = json.load(file)

    if not isinstance(data, dict):
        raise ValueError("Invalid baseline format.")

    normalized = {}

    for name, value in data.items():

        if isinstance(value, str):
            normalized[name] = {"hash": value, "size": None, "mtime": None}
        else:
            normalized[name] = value

    return normalized


def compare(old, new):
    """Compare two snapshots using set operations on the keys."""

    old_paths = set(old)
    new_paths = set(new)

    added = sorted(new_paths - old_paths)
    deleted = sorted(old_paths - new_paths)
    modified = sorted(
        path for path in old_paths & new_paths
        if old[path]["hash"] != new[path]["hash"]
    )

    return {"added": added, "modified": modified, "deleted": deleted}


def _size(info):
    return "?" if info.get("size") is None else f"{info['size']} bytes"


def _time(info):
    if info.get("mtime") is None:
        return "?"
    return datetime.fromtimestamp(info["mtime"]).strftime("%Y-%m-%d %H:%M:%S")


def format_report(changes, old, new):
    """Build a readable report with separate sections."""

    if not any(changes.values()):
        return "[SAFE] No changes detected. Folder matches the baseline."

    lines = []

    lines.append(f"\n[+] ADDED ({len(changes['added'])})")
    for path in changes["added"]:
        lines.append(
            f"    {path}  | size: {_size(new[path])} | modified: {_time(new[path])}"
        )

    lines.append(f"\n[~] MODIFIED ({len(changes['modified'])})")
    for path in changes["modified"]:
        lines.append(
            f"    {path}  | size: {_size(old[path])} -> {_size(new[path])}"
            f" | modified: {_time(new[path])}"
        )

    lines.append(f"\n[-] DELETED ({len(changes['deleted'])})")
    for path in changes["deleted"]:
        lines.append(
            f"    {path}  | last size: {_size(old[path])} | last modified: {_time(old[path])}"
        )

    return "\n".join(lines)


# =====================================
# HMAC-SIGNED BASELINE (Week 3 stretch goal)
# =====================================

def load_or_create_key(key_file):
    """Secret key for HMAC. Uses FILEWATCH_KEY env var, else a local key file."""

    env_key = os.environ.get("FILEWATCH_KEY")

    if env_key:
        return env_key.encode("utf-8")

    key_file = Path(key_file)

    if key_file.exists():
        return key_file.read_text(encoding="utf-8").strip().encode("utf-8")

    key = secrets.token_hex(32)
    key_file.write_text(key, encoding="utf-8")

    try:
        os.chmod(key_file, 0o600)  # only the owner can read the key
    except OSError:
        pass

    return key.encode("utf-8")


def signature_path(baseline_file):
    return Path(str(baseline_file) + ".sig")


def sign_baseline(baseline_file, key):
    """Write an HMAC-SHA256 signature of the baseline file next to it."""

    data = Path(baseline_file).read_bytes()
    signature = hmac.new(key, data, hashlib.sha256).hexdigest()
    signature_path(baseline_file).write_text(signature, encoding="utf-8")
    return signature


def verify_baseline(baseline_file, key):
    """Return "valid", "missing" (no signature yet) or "tampered"."""

    sig_file = signature_path(baseline_file)

    if not sig_file.exists():
        return "missing"

    data = Path(baseline_file).read_bytes()
    expected = hmac.new(key, data, hashlib.sha256).hexdigest()
    stored = sig_file.read_text(encoding="utf-8").strip()

    # compare_digest avoids timing attacks
    return "valid" if hmac.compare_digest(expected, stored) else "tampered"
