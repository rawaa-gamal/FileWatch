
import argparse
import sys
import time
from pathlib import Path
from datetime import datetime

from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

import integrity


# =====================================
# PROJECT PATHS
# =====================================

BASE_DIR = Path(__file__).resolve().parent

TEST_FOLDER = BASE_DIR / "test_folder"
BASELINE_FILE = BASE_DIR / "baseline.json"
LOG_FILE = BASE_DIR / "security.log"


# =====================================
# SECURITY ALERTS
# =====================================

def security_alert(event, filename, old_hash=None, new_hash=None):
    """Display a detailed security alert."""

    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    print("\n" + "!" * 60)
    print("\a", end="")

    print(f"[SECURITY ALERT] {event}")
    print(f"[TIME] {timestamp}")
    print(f"[FILE] {filename}")

    if old_hash:
        print(f"[OLD SHA-256] {old_hash}")

    if new_hash:
        print(f"[NEW SHA-256] {new_hash}")

    print("!" * 60 + "\n")


# =====================================
# SECURITY LOGGING
# =====================================

def log_event(event, filename, old_hash=None, new_hash=None):
    """Save security events and SHA-256 evidence."""

    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    old_value = old_hash or "N/A"
    new_value = new_hash or "N/A"

    try:
        with open(LOG_FILE, "a", encoding="utf-8") as log_file:

            log_file.write(
                f"{timestamp} | {event} | {filename} | "
                f"OLD_SHA256={old_value} | "
                f"NEW_SHA256={new_value}\n"
            )

    except OSError as error:
        print(f"[ERROR] Cannot write log: {error}")


# =====================================
# SHA-256 HASHING
# =====================================

hash_file = integrity.hash_file


# =====================================
# FILE SCANNING (includes subfolders)
# =====================================

def relative_name(path):
    """Return the file path relative to the monitored folder (e.g. sub/a.txt)."""

    return Path(path).resolve().relative_to(TEST_FOLDER.resolve()).as_posix()


def is_inside_monitored(path):
    """True if path is inside the monitored folder or any of its subfolders."""

    try:
        relative_name(path)
        return True
    except ValueError:
        return False


def scan_folder():
    """Return {relative_path: sha256} for every file, including subfolders."""

    snapshot = integrity.build_snapshot(TEST_FOLDER)

    if snapshot is None:
        print("[ERROR] Test folder does not exist.")
        return None

    return {path: info["hash"] for path, info in snapshot.items()}


# =====================================
# BASELINE MANAGEMENT
# =====================================

def create_baseline():
    """BASELINE command: save hashes, size and modified time to baseline.json."""

    snapshot = integrity.build_snapshot(TEST_FOLDER)

    if snapshot is None:
        print("[ERROR] Test folder does not exist.")
        return None

    try:
        integrity.save_baseline(snapshot, BASELINE_FILE)
        print(f"[SUCCESS] Baseline saved: {len(snapshot)} files -> {BASELINE_FILE.name}")

    except OSError as error:
        print(f"[ERROR] Cannot save baseline: {error}")
        return None

    return snapshot


def load_baseline():

    try:
        return integrity.load_baseline(BASELINE_FILE)

    except (OSError, ValueError) as error:

        print(f"[ERROR] Cannot load baseline: {error}")
        print("[TIP] Run: python main.py baseline")
        return None


# =====================================
# CHECK COMMAND (Week 2)
# =====================================

def run_check(baseline, alerts=False):
    """Compare the folder with the baseline and print a report.

    Returns True if changes were found.
    """

    current = integrity.build_snapshot(TEST_FOLDER)

    if current is None:
        print("[ERROR] Test folder does not exist.")
        return False

    changes = integrity.compare(baseline, current)

    print("\n==========================================")
    print("       FILEWATCH - CHANGE REPORT")
    print("==========================================")
    print(integrity.format_report(changes, baseline, current))

    events = (
        [("NEW", p, None, current[p]["hash"]) for p in changes["added"]]
        + [("MODIFIED", p, baseline[p]["hash"], current[p]["hash"]) for p in changes["modified"]]
        + [("DELETED", p, baseline[p]["hash"], None) for p in changes["deleted"]]
    )

    for event, path, old_hash, new_hash in events:

        if alerts:
            security_alert(event, path, old_hash=old_hash, new_hash=new_hash)

        log_event(event, path, old_hash=old_hash, new_hash=new_hash)

    return bool(events)


# =====================================
# REAL-TIME FILE MONITOR
# =====================================

class FileWatchHandler(FileSystemEventHandler):

    def __init__(self, baseline):

        self.baseline = baseline
        self.current_hashes = scan_folder() or {}
        self.last_reported = {}

    def check_file(self, path):
        """Detect new or modified files."""

        path = Path(path)

        if not is_inside_monitored(path):
            return

        name = relative_name(path)

        # Allow file operations to finish.
        time.sleep(0.5)

        new_hash = hash_file(path)

        if new_hash is None:
            return

        old_hash = self.current_hashes.get(name)

        if old_hash is None:
            event = "NEW"

        elif new_hash != old_hash:
            event = "MODIFIED"

        else:
            return

        # Avoid duplicate alerts.
        if self.last_reported.get(name) == new_hash:
            return

        security_alert(
            event,
            name,
            old_hash=old_hash,
            new_hash=new_hash
        )

        log_event(
            event,
            name,
            old_hash=old_hash,
            new_hash=new_hash
        )

        self.current_hashes[name] = new_hash
        self.last_reported[name] = new_hash

    def record_deletion(self, filename):
        """Record deletion using the last known SHA-256."""

        baseline_info = self.baseline.get(filename) or {}

        old_hash = self.current_hashes.pop(
            filename,
            baseline_info.get("hash")
        )

        if old_hash is None:

            print(
                f"[WARNING] Deleted file hash unavailable: {filename}"
            )

            return

        security_alert(
            "DELETED",
            filename,
            old_hash=old_hash
        )

        log_event(
            "DELETED",
            filename,
            old_hash=old_hash
        )

        self.last_reported.pop(filename, None)

    def on_created(self, event):

        if event.is_directory:
            return

        self.check_file(event.src_path)

    def on_modified(self, event):

        if event.is_directory:
            return

        self.check_file(event.src_path)

    def on_moved(self, event):
        """Detect files moved into or out of the monitored folder."""

        if event.is_directory:
            return

        source = Path(event.src_path)
        destination = Path(event.dest_path)

        source_inside = is_inside_monitored(source)
        destination_inside = is_inside_monitored(destination)

        # File moved outside the monitored folder.
        # On macOS, moving a file to Trash can trigger this event.
        if source_inside and not destination_inside:

            self.record_deletion(relative_name(source))
            return

        # File moved into the monitored folder.
        if destination_inside and not source_inside:

            self.check_file(destination)
            return

        # File renamed inside the monitored folder.
        if source_inside and destination_inside:

            if source != destination:
                self.record_deletion(relative_name(source))

            self.check_file(destination)

    def on_deleted(self, event):

        if event.is_directory:
            return

        if not is_inside_monitored(event.src_path):
            return

        self.record_deletion(relative_name(event.src_path))


# =====================================
# START MONITORING
# =====================================

def start_monitoring(baseline):

    event_handler = FileWatchHandler(baseline)

    observer = Observer()

    observer.schedule(
        event_handler,
        str(TEST_FOLDER),
        recursive=True
    )

    observer.start()

    print("\n==========================================")
    print("       FILEWATCH - REAL-TIME MONITOR")
    print("==========================================")

    print("[INFO] Monitoring:", TEST_FOLDER, "(including subfolders)")
    print("[INFO] SHA-256 evidence logging enabled.")
    print("[INFO] File deletion and move detection enabled.")
    print("[INFO] Watching for file changes...")
    print("[INFO] Press CTRL+C to stop.\n")

    try:

        while True:
            time.sleep(1)

    except KeyboardInterrupt:

        observer.stop()

        print("\n[INFO] Monitoring stopped.")

    observer.join()


# =====================================
# MAIN FUNCTION
# =====================================

def main(argv=None):

    parser = argparse.ArgumentParser(
        description="FileWatch - File Integrity Monitor"
    )

    parser.add_argument(
        "command",
        nargs="?",
        default="monitor",
        choices=["baseline", "check", "monitor"],
        help="baseline = save hashes | check = compare once | "
             "monitor = check then watch in real time (default)"
    )

    args = parser.parse_args(argv)

    print("\n==========================================")
    print("       FILEWATCH - INTEGRITY MONITOR")
    print("==========================================")

    if args.command == "baseline":
        return 0 if create_baseline() is not None else 2

    if not BASELINE_FILE.exists():
        print("[INFO] No baseline found. Creating one first...")
        if create_baseline() is None:
            return 2

    baseline = load_baseline()

    if baseline is None:
        return 2

    if args.command == "check":
        changed = run_check(baseline)
        return 1 if changed else 0

    # monitor: initial check with alerts, then real-time watching
    run_check(baseline, alerts=True)
    start_monitoring(baseline)
    return 0


if __name__ == "__main__":
    sys.exit(main())
