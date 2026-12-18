# FileWatch – File Integrity Monitoring System

**A Python-Based Cybersecurity Project**

## 1. Project Overview

FileWatch is a Python-based File Integrity Monitoring (FIM) system designed to detect unauthorized changes to files using the SHA-256 cryptographic hashing algorithm.

The system monitors a designated folder, compares file hashes against an original baseline, detects suspicious file activities, and records security events with timestamps and hash evidence.

It also provides real-time security alerts and a web-based dashboard for monitoring file integrity.

## 2. Key Features

- **SHA-256 Hashing:** Generates cryptographic hashes to verify file integrity.
- **Baseline Creation:** Stores original file hashes for future comparisons.
- **Real-Time Monitoring:** Detects file creation, modification, deletion, and movement.
- **Security Alerts:** Displays alerts when suspicious file activities are detected.
- **Advanced Security Logging:** Records timestamps, event types, filenames, and old/new SHA-256 hashes.
- **Professional Dashboard:** Displays file status, security events, severity levels, and deleted file history.
- **Event Classification:** Categorizes events as SAFE, NEW, MODIFIED, or DELETED.
- **Subfolder Support (Week 2):** Scans and watches the folder recursively using relative paths.
- **Baseline & Check Commands (Week 2):** Save a baseline on demand, then compare the folder against it.
- **Change Report (Week 2):** Separate ADDED / MODIFIED / DELETED sections with file size and modified time.
- **Continuous Watch (Week 3):** `watch` command checks the folder every N seconds and alerts each change once.
- **Structured Logging (Week 3):** Every event is written with a timestamp and level to `filewatch.log` using Python's `logging` module.
- **Ignore Rules (Week 3):** `config.json` holds patterns like `*.tmp` and `.git` (matched with `fnmatch`) that never trigger alerts.
- **Robust Error Handling (Week 3):** Permission errors and files that disappear mid-scan are logged and skipped; the monitor keeps running.
- **Coloured Alerts + Desktop Notifications (Week 3):** Red/yellow terminal alerts and a macOS/Linux notification for every change.
- **Clean Exit (Week 3):** Ctrl+C stops the monitor with a goodbye message, no traceback.
- **HMAC-Signed Baseline (Week 3 stretch):** `baseline.json` is signed with HMAC-SHA256 so tampering with the baseline itself is detected.
- **Automated Tests:** 27 pytest tests using temporary folders.

## 3. Technologies Used

- Python
- SHA-256 (Hashlib)
- Watchdog
- Streamlit
- JSON
- Pytest
- Visual Studio Code

## 4. Project Structure

```text
FileWatch/
│
├── main.py            # CLI: baseline / check / watch / monitor
├── integrity.py       # Core logic: snapshot, compare, report, ignore, HMAC
├── config.json        # Ignore patterns + watch interval
├── filewatch.log      # Structured log (created at runtime, not committed)
├── dashboard.py       # Streamlit dashboard
├── baseline.json
├── security.log
├── requirements.txt
│
├── tests/
│   ├── test_integrity.py   # Week 2
│   └── test_week3.py       # Week 3
│
├── test_folder/
│   ├── file4.txt
│   ├── sub_folder/...
│   └── ...
│
└── README.md
```

## 5. Installation

Clone the repository:

```bash
git clone YOUR_GITHUB_REPOSITORY_URL
cd FileWatch
```

Create and activate a virtual environment:

```bash
python3 -m venv .venv
source .venv/bin/activate
```

Install the required libraries:

```bash
pip install -r requirements.txt
```

## 6. How to Run

### Save a baseline

```bash
python main.py baseline
```

Walks `test_folder` (including subfolders) and saves each file's SHA-256 hash, size and modified time to `baseline.json`.

### Check for changes

```bash
python main.py check
```

Builds a new snapshot and compares it with the baseline. Exit code is `0` if nothing changed and `1` if changes were found.

Example output:

```text
[+] ADDED (1)
    reports/evil.txt  | size: 8 bytes | modified: 2026-12-13 07:53:36

[~] MODIFIED (1)
    file4.txt  | size: 49 bytes -> 59 bytes | modified: 2026-12-13 07:53:36

[-] DELETED (1)
    file6.txt  | last size: 27 bytes | last modified: 2026-12-13 07:52:27
```

### Watch continuously (Week 3)

```bash
python main.py watch                 # checks every 5 seconds (from config.json)
python main.py watch --interval 2    # custom interval
python main.py watch --no-notify     # terminal alerts only
python main.py                       # same as: python main.py watch
```

Every change is shown as a coloured alert, sent as a desktop notification and logged to `filewatch.log`:

```text
2026-12-18 08:26:41 | INFO     | Watch started (interval=1.0s)
2026-12-18 08:26:43 | WARNING  | MODIFIED | file4.txt | OLD_SHA256=8c7d... | NEW_SHA256=f277...
2026-12-18 08:26:45 | INFO     | Monitor stopped by user (Ctrl+C)
```

Press **Ctrl+C** to stop cleanly.

### Real-time monitor (watchdog)

```bash
python main.py monitor
```

Uses the `watchdog` library to react to file events instantly (same ignore rules and error handling).

### Ignore rules

Edit `config.json`:

```json
{
    "interval": 5,
    "ignore": ["*.tmp", "*.swp", "*~", ".DS_Store", ".git", "__pycache__"]
}
```

A path is ignored if the whole path or any folder in it matches a pattern, so `.git` also ignores `.git/config`.
Many editors save by writing a temp file first; ignoring `*.tmp`, `*.swp` and `*~` removes that noise.

### Error handling

| Problem | What FileWatch does |
|---|---|
| Permission denied on a file or folder | Logs an ERROR and skips it, keeps monitoring |
| File deleted while it is being scanned | Skips it silently |
| A whole scan fails | Logs the error and retries on the next interval |
| Broken `config.json` | Logs a warning and uses safe defaults |

### HMAC-signed baseline (stretch goal)

`python main.py baseline` writes `baseline.json.sig`, an HMAC-SHA256 of the baseline using a secret key
(from the `FILEWATCH_KEY` environment variable, or `.filewatch.key` which is created automatically and git-ignored).
Before every `check` / `watch`, the signature is verified. If an attacker edits `baseline.json` to hide their changes,
FileWatch shows **BASELINE TAMPERED** and refuses to continue.

### How change detection works

Set operations on the dictionary keys:

- **Added** = current paths − baseline paths
- **Deleted** = baseline paths − current paths
- **Modified** = common paths whose SHA-256 hash changed

Paths are stored relative to the monitored folder, so the baseline still works if the folder is moved.

### Launch the Security Dashboard

Open a second terminal, activate the virtual environment, and run:

```bash
python -m streamlit run dashboard.py
```

## 7. Automated Tests

```bash
pytest -v
```

27 tests using pytest's `tmp_path` fixture.

- **Week 2:** unchanged folder, added, modified, deleted, subfolders, baseline save/load, folder moved, size/time in report.
- **Week 3:** ignore patterns, ignored files never alert, config fallback, permission errors, files disappearing mid-scan, watch survives a failed scan, edit during watch is logged and alerted, each change alerted once, Ctrl+C exits cleanly, HMAC detects a tampered baseline.

## 8. Manual Security Testing

The system can be tested by performing the following actions inside `test_folder`:

| Test | Expected Detection |
|---|---|
| Create a new file | NEW |
| Modify an existing file | MODIFIED |
| Delete a file | DELETED |
| Keep a file unchanged | SAFE |

Each detected security event is recorded in `security.log` with relevant SHA-256 evidence.

## 9. Ethical Considerations

FileWatch is designed for educational and defensive cybersecurity purposes.

It should only be used to monitor files and directories that the user owns or has explicit authorization to monitor.

## 10. Project Objective

The main objective of FileWatch is to demonstrate how cryptographic hashing, file system monitoring, security event logging, and dashboard visualization can work together to improve file integrity monitoring and detect unauthorized file changes.

---

**Project:** FileWatch – File Integrity Monitoring System  
**Category:** Cybersecurity  
**Language:** Python