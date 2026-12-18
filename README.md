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
- **Automated Tests (Week 2):** 10 pytest tests using temporary folders.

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
├── main.py            # CLI: baseline / check / monitor
├── integrity.py       # Core logic: snapshot, compare, report
├── dashboard.py       # Streamlit dashboard
├── baseline.json
├── security.log
├── requirements.txt
│
├── tests/
│   └── test_integrity.py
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

### Start the real-time monitor

```bash
python main.py            # same as: python main.py monitor
```

Runs a check first, then watches the folder and its subfolders in real time.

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

10 tests using pytest's `tmp_path` fixture: unchanged folder, added, modified, deleted, subfolders, change inside a subfolder, baseline save/load, folder moved, old Week 1 baseline format, and size/time in the report.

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