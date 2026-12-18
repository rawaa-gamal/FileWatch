"""Core integrity logic for FileWatch (Week 2: Baseline and Change Detection).

Pure functions with no global paths, so they are easy to test with pytest.
"""

import hashlib
import json
from datetime import datetime
from pathlib import Path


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


def build_snapshot(folder):
    """Walk the folder INCLUDING subfolders.

    Returns {relative_path: {"hash", "size", "mtime"}}.
    Relative paths (with "/") keep the baseline valid if the folder moves.
    """

    folder = Path(folder)

    if not folder.is_dir():
        return None

    snapshot = {}

    for path in sorted(folder.rglob("*")):

        if not path.is_file():
            continue

        file_hash = hash_file(path)

        if file_hash is None:
            continue

        stat = path.stat()

        snapshot[path.relative_to(folder).as_posix()] = {
            "hash": file_hash,
            "size": stat.st_size,
            "mtime": stat.st_mtime,
        }

    return snapshot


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
