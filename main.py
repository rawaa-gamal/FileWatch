
import argparse
import logging
import platform
import shutil
import subprocess
import sys
import time
from pathlib import Path
from datetime import datetime

from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

import integrity
import reports


# =====================================
# PROJECT PATHS
# =====================================

BASE_DIR = Path(__file__).resolve().parent

TEST_FOLDER = BASE_DIR / "test_folder"
BASELINE_FILE = BASE_DIR / "baseline.json"
LOG_FILE = BASE_DIR / "security.log"          # used by the dashboard
APP_LOG_FILE = BASE_DIR / "filewatch.log"     # Week 3: structured log
CONFIG_FILE = BASE_DIR / "config.json"        # Week 3: ignore list + interval
KEY_FILE = BASE_DIR / ".filewatch.key"        # Week 3: HMAC secret (never commit)
DB_FILE = BASE_DIR / "events.db"             # Week 4: SQLite event store
REPORTS_DIR = BASE_DIR / "reports"           # Week 4: generated reports

CONFIG = integrity.load_config(CONFIG_FILE)
NOTIFY = True

logger = logging.getLogger("filewatch")


# =====================================
# STRUCTURED LOGGING (Week 3)
# =====================================

def setup_logging():
    """Log every event with a timestamp to filewatch.log."""

    logger.setLevel(logging.INFO)

    already = any(
        isinstance(h, logging.FileHandler)
        and Path(h.baseFilename) == APP_LOG_FILE.resolve()
        for h in logger.handlers
    )

    if not already:
        handler = logging.FileHandler(APP_LOG_FILE, encoding="utf-8")
        handler.setFormatter(logging.Formatter(
            "%(asctime)s | %(levelname)-8s | %(message)s",
            datefmt="%Y-%m-%d %H:%M:%S",
        ))
        logger.addHandler(handler)

    # Errors (permission denied, etc.) are also shown in the terminal.
    if not any(type(h) is logging.StreamHandler for h in logger.handlers):
        console = logging.StreamHandler()
        console.setLevel(logging.ERROR)
        console.setFormatter(logging.Formatter(f"{YELLOW}[%(levelname)s]{RESET} %(message)s"))
        logger.addHandler(console)


# =====================================
# SECURITY ALERTS (coloured + desktop notification)
# =====================================

RED = "\033[91m"
YELLOW = "\033[93m"
GREEN = "\033[92m"
MAGENTA = "\033[95m"
BOLD = "\033[1m"
RESET = "\033[0m"

EVENT_COLORS = {
    "NEW": YELLOW,
    "MODIFIED": RED,
    "DELETED": RED,
    "BASELINE TAMPERED": MAGENTA,
}


def desktop_notify(title, message):
    """Best-effort desktop notification. Never crashes the monitor."""

    if not NOTIFY:
        return

    try:
        system = platform.system()

        if system == "Darwin":
            script = f'display notification "{message}" with title "{title}" sound name "Glass"'
            subprocess.run(["osascript", "-e", script], timeout=3,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        elif system == "Linux" and shutil.which("notify-send"):
            subprocess.run(["notify-send", title, message], timeout=3,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    except (OSError, subprocess.SubprocessError):
        pass


def security_alert(event, filename, old_hash=None, new_hash=None):
    """Display a detailed, coloured security alert."""

    color = EVENT_COLORS.get(event, RED)
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    print("\n" + color + "!" * 60)
    print("\a", end="")

    print(f"{BOLD}[SECURITY ALERT] {event}{RESET}{color}")
    print(f"[TIME] {timestamp}")
    print(f"[FILE] {filename}")

    if old_hash:
        print(f"[OLD SHA-256] {old_hash}")

    if new_hash:
        print(f"[NEW SHA-256] {new_hash}")

    print("!" * 60 + RESET + "\n")

    desktop_notify(f"FileWatch: {event}", filename)


# =====================================
# SECURITY LOGGING
# =====================================

def log_event(event, filename, old_hash=None, new_hash=None):
    """Save security events and SHA-256 evidence.

    Writes to filewatch.log (logging module) and security.log (dashboard).
    """

    old_value = old_hash or "N/A"
    new_value = new_hash or "N/A"

    level = logging.CRITICAL if event == "BASELINE TAMPERED" else logging.WARNING
    logger.log(level, "%s | %s | OLD_SHA256=%s | NEW_SHA256=%s",
               event, filename, old_value, new_value)

    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    try:
        with open(LOG_FILE, "a", encoding="utf-8") as log_file:

            log_file.write(
                f"{timestamp} | {event} | {filename} | "
                f"OLD_SHA256={old_value} | "
                f"NEW_SHA256={new_value}\n"
            )

    except OSError as error:
        logger.error("Cannot write security.log: %s", error)

    try:
        reports.add_event(DB_FILE, event, filename, old_hash, new_hash)

    except Exception as error:  # the database must never stop the monitor
        logger.error("Cannot write events.db: %s", error)


# =====================================
# SHA-256 HASHING
# =====================================

hash_file = integrity.hash_file


# =====================================
# FILE SCANNING (includes subfolders, skips ignored paths)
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


def is_ignored(path):
    """True if a path inside the monitored folder matches the ignore list."""

    try:
        return integrity.is_ignored(relative_name(path), CONFIG["ignore"])
    except ValueError:
        return True


def take_snapshot():
    return integrity.build_snapshot(TEST_FOLDER, CONFIG["ignore"])


def scan_folder():
    """Return {relative_path: sha256} for every file, including subfolders."""

    snapshot = take_snapshot()

    if snapshot is None:
        print("[ERROR] Test folder does not exist.")
        return None

    return {path: info["hash"] for path, info in snapshot.items()}


# =====================================
# BASELINE MANAGEMENT (HMAC-signed)
# =====================================

def create_baseline():
    """BASELINE command: save hashes, size and modified time, then sign it."""

    snapshot = take_snapshot()

    if snapshot is None:
        print("[ERROR] Test folder does not exist.")
        return None

    try:
        integrity.save_baseline(snapshot, BASELINE_FILE)
        key = integrity.load_or_create_key(KEY_FILE)
        integrity.sign_baseline(BASELINE_FILE, key)

    except OSError as error:
        logger.error("Cannot save baseline: %s", error)
        print(f"[ERROR] Cannot save baseline: {error}")
        return None

    logger.info("Baseline saved and signed: %d files", len(snapshot))
    print(f"{GREEN}[SUCCESS] Baseline saved and HMAC-signed: "
          f"{len(snapshot)} files -> {BASELINE_FILE.name}{RESET}")

    return snapshot


def verify_baseline_signature():
    """Detect if baseline.json itself was tampered with. Returns True if safe."""

    try:
        key = integrity.load_or_create_key(KEY_FILE)
        status = integrity.verify_baseline(BASELINE_FILE, key)

    except OSError as error:
        logger.error("Cannot verify baseline: %s", error)
        return False

    if status == "valid":
        print(f"{GREEN}[OK] Baseline signature is valid.{RESET}")
        return True

    if status == "missing":
        logger.warning("Baseline has no signature. Run: python main.py baseline")
        return True

    security_alert("BASELINE TAMPERED", BASELINE_FILE.name)
    log_event("BASELINE TAMPERED", BASELINE_FILE.name)
    print(f"{MAGENTA}[STOP] baseline.json was changed outside FileWatch. "
          f"Re-create it only if you trust the current files.{RESET}")
    return False


def load_baseline():

    try:
        return integrity.load_baseline(BASELINE_FILE)

    except (OSError, ValueError) as error:

        print(f"[ERROR] Cannot load baseline: {error}")
        print("[TIP] Run: python main.py baseline")
        return None


# =====================================
# CHANGE REPORTING
# =====================================

def report_changes(old, new, alerts=True):
    """Alert and log every difference between two snapshots."""

    changes = integrity.compare(old, new)

    events = (
        [("NEW", p, None, new[p]["hash"]) for p in changes["added"]]
        + [("MODIFIED", p, old[p]["hash"], new[p]["hash"]) for p in changes["modified"]]
        + [("DELETED", p, old[p]["hash"], None) for p in changes["deleted"]]
    )

    for event, path, old_hash, new_hash in events:

        if alerts:
            security_alert(event, path, old_hash=old_hash, new_hash=new_hash)

        log_event(event, path, old_hash=old_hash, new_hash=new_hash)

    return changes


def run_check(baseline, alerts=False):
    """CHECK command: compare once and print a report. True if changes."""

    current = take_snapshot()

    if current is None:
        print("[ERROR] Test folder does not exist.")
        return False

    print("\n==========================================")
    print("       FILEWATCH - CHANGE REPORT")
    print("==========================================")

    changes = report_changes(baseline, current, alerts=alerts)
    print(integrity.format_report(changes, baseline, current))

    return any(changes.values())


# =====================================
# WATCH COMMAND - checks every N seconds (Week 3)
# =====================================

def watch(baseline, interval, max_cycles=None):
    """Check the folder every `interval` seconds until Ctrl+C.

    Each change is alerted once: we compare against the previous scan,
    not against the baseline every time.
    """

    print("\n==========================================")
    print("       FILEWATCH - CONTINUOUS WATCH")
    print("==========================================")
    print(f"[INFO] Folder: {TEST_FOLDER} (including subfolders)")
    print(f"[INFO] Checking every {interval} seconds")
    print(f"[INFO] Ignoring: {', '.join(CONFIG['ignore'])}")
    print(f"[INFO] Log file: {APP_LOG_FILE.name}")
    print("[INFO] Press CTRL+C to stop.\n")

    logger.info("Watch started (interval=%ss)", interval)

    previous = take_snapshot()

    if previous is None:
        print("[ERROR] Test folder does not exist.")
        return

    # First, report anything that changed since the baseline.
    first = report_changes(baseline, previous)

    if not any(first.values()):
        print(f"{GREEN}[SAFE] Folder matches the baseline. Watching...{RESET}")

    cycles = 0

    while max_cycles is None or cycles < max_cycles:

        time.sleep(interval)
        cycles += 1

        try:
            current = take_snapshot()

        except Exception as error:  # never let one bad scan stop the monitor
            logger.error("Scan failed, will retry: %s", error)
            continue

        if current is None:
            logger.error("Monitored folder is missing: %s", TEST_FOLDER)
            continue

        changes = report_changes(previous, current)

        if not any(changes.values()):
            stamp = datetime.now().strftime("%H:%M:%S")
            print(f"\r{GREEN}[{stamp}] No changes{RESET}", end="", flush=True)

        previous = current


# =====================================
# REAL-TIME FILE MONITOR (watchdog, from Week 1)
# =====================================

class FileWatchHandler(FileSystemEventHandler):

    def __init__(self, baseline):

        self.baseline = baseline
        self.current_hashes = scan_folder() or {}
        self.last_reported = {}

    def check_file(self, path):
        """Detect new or modified files."""

        path = Path(path)

        if not is_inside_monitored(path) or is_ignored(path):
            return

        name = relative_name(path)

        # Editors often write a temp file first; wait for the save to finish.
        time.sleep(0.5)

        try:
            new_hash = integrity._hash_or_raise(path)

        except FileNotFoundError:
            return  # file disappeared (temp file) - not an error

        except PermissionError:
            logger.error("Permission denied, skipping: %s", name)
            return

        except OSError as error:
            logger.error("Cannot read %s: %s", name, error)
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
            return  # e.g. an editor temp file we never tracked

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

    def _safe(self, func, *args):
        """One bad event must never stop the monitor."""

        try:
            func(*args)
        except Exception as error:
            logger.error("Error handling file event: %s", error)

    def on_created(self, event):

        if event.is_directory:
            return

        self._safe(self.check_file, event.src_path)

    def on_modified(self, event):

        if event.is_directory:
            return

        self._safe(self.check_file, event.src_path)

    def on_moved(self, event):
        self._safe(self._handle_move, event)

    def _handle_move(self, event):
        """Detect files moved into or out of the monitored folder."""

        if event.is_directory:
            return

        source = Path(event.src_path)
        destination = Path(event.dest_path)

        source_inside = is_inside_monitored(source) and not is_ignored(source)
        destination_inside = is_inside_monitored(destination) and not is_ignored(destination)

        # File moved outside the monitored folder.
        # On macOS, moving a file to Trash can trigger this event.
        if source_inside and not destination_inside:

            self.record_deletion(relative_name(source))
            return

        # File moved into the monitored folder
        # (also how many editors save: temp file -> real name).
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

        path = event.src_path

        if not is_inside_monitored(path) or is_ignored(path):
            return

        self._safe(self.record_deletion, relative_name(path))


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
    print("[INFO] Ignoring:", ", ".join(CONFIG["ignore"]))
    print("[INFO] Press CTRL+C to stop.\n")

    try:
        while True:
            time.sleep(1)

    finally:
        observer.stop()
        observer.join()


# =====================================
# REPORT COMMAND (Week 4)
# =====================================

def baseline_status_text():
    try:
        key = integrity.load_or_create_key(KEY_FILE)
        return integrity.verify_baseline(BASELINE_FILE, key)
    except OSError:
        return "unknown"


def make_report(fmt="html"):
    """Build an integrity report from filewatch.log. Returns the file paths."""

    events, messages = reports.parse_log(APP_LOG_FILE)
    reports.import_log(DB_FILE, APP_LOG_FILE)

    formats = ["html", "md"] if fmt == "both" else [fmt]
    status = baseline_status_text()

    paths = [
        reports.generate_report(events, messages, REPORTS_DIR, f, status)
        for f in formats
    ]

    counts = reports.count_by_type(events)
    logger.info("Integrity report generated: %s", ", ".join(p.name for p in paths))

    print(f"{GREEN}[SUCCESS] Report generated from {APP_LOG_FILE.name} "
          f"({len(events)} events){RESET}")
    print("          " + " | ".join(f"{k}: {v}" for k, v in counts.items()))
    for p in paths:
        print(f"[FILE] {p}")

    return paths


# =====================================
# MAIN FUNCTION
# =====================================

def main(argv=None):

    global NOTIFY

    parser = argparse.ArgumentParser(
        description="FileWatch - File Integrity Monitor"
    )

    parser.add_argument(
        "command",
        nargs="?",
        default="watch",
        choices=["baseline", "check", "watch", "monitor", "report"],
        help="baseline = save + sign hashes | check = compare once | "
             "watch = check every N seconds (default) | "
             "monitor = real-time file events with watchdog | "
             "report = build an integrity report from filewatch.log"
    )

    parser.add_argument(
        "--format", choices=["html", "md", "both"], default="html",
        help="report format (default: html)"
    )

    parser.add_argument(
        "--interval", type=float, default=None,
        help="seconds between checks for 'watch' (default from config.json)"
    )

    parser.add_argument(
        "--no-notify", action="store_true",
        help="disable desktop notifications"
    )

    args = parser.parse_args(argv)
    NOTIFY = not args.no_notify

    setup_logging()

    print("\n==========================================")
    print("       FILEWATCH - INTEGRITY MONITOR")
    print("==========================================")

    try:

        if args.command == "baseline":
            return 0 if create_baseline() is not None else 2

        if args.command == "report":
            make_report(args.format)
            return 0

        if not BASELINE_FILE.exists():
            print("[INFO] No baseline found. Creating one first...")
            if create_baseline() is None:
                return 2

        if not verify_baseline_signature():
            return 3

        baseline = load_baseline()

        if baseline is None:
            return 2

        if args.command == "check":
            return 1 if run_check(baseline) else 0

        if args.command == "monitor":
            run_check(baseline, alerts=True)
            start_monitoring(baseline)
            return 0

        watch(baseline, args.interval or CONFIG["interval"])
        return 0

    except KeyboardInterrupt:
        # Ctrl+C: stop cleanly, no traceback.
        logger.info("Monitor stopped by user (Ctrl+C)")
        print(f"\n{GREEN}[INFO] FileWatch stopped. Goodbye!{RESET}")
        return 0


if __name__ == "__main__":
    sys.exit(main())
