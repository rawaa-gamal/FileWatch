# 🛡️ FileWatch – File Integrity Monitoring System

**A Python-based cybersecurity tool that detects unauthorized changes to files.**

FileWatch saves a cryptographic fingerprint (SHA-256) of every file in a folder, then watches that folder and alerts you
the moment a file is **added, modified or deleted**. Every change is logged as evidence, stored in a database, shown on a
dashboard and summarised in an integrity report.

![FileWatch dashboard](docs/screenshots/dashboard.png)

---

## 1. Why File Integrity Monitoring matters

Attackers almost always change files: they drop a web shell in an upload folder, edit a config file to open a backdoor,
replace a system binary, or delete logs to hide their tracks. **File Integrity Monitoring (FIM)** catches those changes by
comparing files against a known-good baseline.

**Where FIM fits in real defence:**

| Layer | Example tools | What FIM adds |
|---|---|---|
| Prevention | Firewalls, access control, patching | Nothing is perfect: FIM tells you when prevention failed |
| **Detection** | **FIM (Tripwire, OSSEC, Wazuh, AIDE)**, antivirus, IDS | Detects changes that look legitimate to other tools, such as a valid script in the wrong place |
| Response | SIEM, incident response | SHA-256 evidence and timestamps show *what* changed and *when* |

FIM is also required by security standards. **PCI DSS** (requirement 11.5) requires change detection on critical files,
and it is part of frameworks such as **NIST CSF** (Detect) and **CIS Controls**.

FileWatch is a small, educational version of these tools.

---

## 2. Features

| Week | Feature |
|---|---|
| 1 | **SHA-256 hashing** of files read in chunks · **real-time monitor** with `watchdog` · security alerts · Streamlit dashboard |
| 2 | **Baseline & check commands** · **subfolders** included · relative paths (baseline works if the folder moves) · report with added / modified / deleted sections · file size and modified time |
| 3 | **Continuous `watch` command** · structured logging to `filewatch.log` · **ignore rules** in `config.json` (`*.tmp`, `.git`, …) · permission errors and vanishing files handled without stopping · coloured alerts + desktop notifications · clean Ctrl+C · **HMAC-signed baseline** |
| 4 | **Change-history dashboard** (latest changes, counts by type, timeline chart) · **HTML / Markdown integrity reports** from the log · **SQLite event store** with filtering by date, change type and file name |

**Tested:** 38 automated `pytest` tests.

---

## 3. Technologies

Python · hashlib (SHA-256) · hmac · watchdog · logging · SQLite · pandas · Streamlit · pytest

---

## 4. Project Structure

```text
FileWatch/
├── main.py              # CLI: baseline / check / watch / monitor / report
├── integrity.py         # Snapshot, compare, ignore rules, HMAC signing
├── reports.py           # Log parsing, SQLite event store, HTML/Markdown reports
├── dashboard.py         # Streamlit dashboard
├── config.json          # Ignore patterns + watch interval
├── requirements.txt
├── .streamlit/config.toml   # Dashboard dark theme
│
├── tests/
│   ├── test_integrity.py    # Week 2
│   ├── test_week3.py        # Week 3
│   └── test_week4.py        # Week 4
│
├── docs/
│   ├── screenshots/
│   └── sample_integrity_report.html / .md
│
├── test_folder/         # The folder being monitored
│
│   Created at runtime (not committed):
├── baseline.json.sig    # HMAC signature of the baseline
├── .filewatch.key       # Secret HMAC key
├── filewatch.log        # Structured event log
├── events.db            # SQLite event history
└── reports/             # Generated integrity reports
```

---

## 5. Setup

```bash
git clone https://github.com/rawaa-gamal/FileWatch.git
cd FileWatch

python3 -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate

pip install -r requirements.txt
```

---

## 6. Usage

### Step 1: Save a baseline

```bash
python main.py baseline
```

Saves the SHA-256 hash, size and modified time of every file in `test_folder` (including subfolders) to
`baseline.json`, and signs it with HMAC.

### Step 2: Check once

```bash
python main.py check
```

```text
[+] ADDED (1)
    uploads/shell.php  | size: 8 bytes | modified: 2026-12-18 08:51:51

[~] MODIFIED (1)
    file4.txt  | size: 49 bytes -> 58 bytes | modified: 2026-12-18 08:51:49

[-] DELETED (1)
    file6.txt  | last size: 27 bytes | last modified: 2026-12-18 08:30:12
```

### Step 3: Watch continuously

```bash
python main.py watch                # checks every 5 seconds (config.json)
python main.py watch --interval 2   # custom interval
python main.py monitor              # real-time file events with watchdog
```

Each change triggers a coloured alert and a desktop notification, and is written to `filewatch.log`:

```text
2026-12-18 08:51:49 | WARNING  | MODIFIED | file4.txt | OLD_SHA256=8c7d... | NEW_SHA256=f277...
2026-12-18 08:51:51 | WARNING  | NEW | uploads/shell.php | OLD_SHA256=N/A | NEW_SHA256=d4e4...
```

Press **Ctrl+C** to stop cleanly.

### Step 4: Generate an integrity report

```bash
python main.py report                 # HTML
python main.py report --format md     # Markdown
python main.py report --format both
```

Reports are saved in `reports/`. They include a status verdict, counts by type, changes per day, the most changed files,
the latest changes with SHA-256 evidence, and any monitoring errors.
See the samples in [`docs/`](docs/).

![Integrity report](docs/screenshots/report.png)

### Step 5: Open the dashboard

```bash
python -m streamlit run dashboard.py
```

The dashboard shows:

- Baseline signature status (valid / missing / **tampered**)
- Current integrity status of every file
- Change history: counts by type, a timeline chart and the most changed files
- Latest changes with SHA-256 evidence
- Filters by **date range, change type and file name** (backed by SQLite)
- Buttons to generate and download HTML / Markdown reports

### Ignore rules

Edit `config.json`:

```json
{
    "interval": 5,
    "ignore": ["*.tmp", "*.swp", "*~", ".DS_Store", ".git", "__pycache__"]
}
```

---

## 7. Testing

```bash
pytest -v
```

38 tests using `tmp_path` temporary folders:

- **Week 2:** added / modified / deleted detection, subfolders, unchanged folder, baseline save/load, folder moved
- **Week 3:** ignore patterns, permission errors, vanishing files, watch keeps running, log entries, Ctrl+C, HMAC tampering
- **Week 4:** log parsing (including broken lines), counts by type, SQLite import without duplicates, filtering by date/type/file, HTML/Markdown reports, HTML escaping, end-to-end `report` command

**Manual test:** run `python main.py watch`, then in another terminal:

| Action | Expected result |
|---|---|
| `echo 'x' >> test_folder/file4.txt` | MODIFIED alert + log entry |
| `echo 'x' > test_folder/new.txt` | NEW alert |
| `rm test_folder/file5.txt` | DELETED alert |
| `echo 'x' > test_folder/draft.tmp` | Nothing (ignored) |
| Edit `baseline.json` by hand | BASELINE TAMPERED, monitor refuses to run |

---

## 8. Limitations and How to Reduce Them

No security tool is perfect. Knowing the limits is part of using one correctly.

| # | Limitation | Why it matters | How to reduce it |
|---|---|---|---|
| 1 | **An attacker with access can also edit the baseline** | If they change `baseline.json` to match their modified files, nothing looks wrong | FileWatch signs the baseline with **HMAC-SHA256** and refuses to run if it was changed. Keep the key (`FILEWATCH_KEY` / `.filewatch.key`) and a baseline copy on a **separate, read-only or offline system** |
| 2 | **An attacker with full (root) access can stop or modify FileWatch itself** | They can kill the process, edit the code, steal the HMAC key or delete `filewatch.log` | Run the monitor as a separate protected user or service, send logs to a **remote SIEM / log server** in real time, and alert if the monitor stops sending heartbeats |
| 3 | **Polling has a time gap** | With `watch --interval 5`, a file changed and restored within 5 seconds can be missed | Use `monitor` (real-time `watchdog` events), a shorter interval, or OS-level auditing (Linux `auditd`, Windows Sysmon) |
| 4 | **It detects, it does not prevent or explain** | FileWatch shows *that* a file changed, not *who* changed it or whether it was allowed | Combine with access control, change-management tickets and OS audit logs (user, process) to separate legitimate updates from attacks |
| 5 | **Alert fatigue / false positives** | Normal updates, editors' temp files and log files create noise, so real alerts get ignored | Use ignore rules for noisy paths, monitor only critical files (configs, binaries, web roots), and re-baseline after approved changes |
| 6 | **Only file contents are checked** | Permission changes (`chmod`), ownership or extended attributes are not tracked | Extend the snapshot to include mode, owner and attributes, as tools like AIDE and Tripwire do |
| 7 | **Scale** | Hashing very large folders every few seconds is slow | Use real-time events, hash only changed files (check size/mtime first), and exclude large non-critical folders |

---

## 9. Ethical Considerations

FileWatch is designed for **educational and defensive cybersecurity purposes**.

- Only monitor files and systems that **you own or have explicit written permission** to monitor.
- Monitoring someone else's files without permission may break privacy laws and company policies.
- Logs and reports can contain sensitive file names and paths. Store them securely and share them only with authorised people.
- Never commit secrets: the HMAC key, logs and the event database are excluded with `.gitignore`.

---

## 10. Project Objective

FileWatch shows how cryptographic hashing, continuous monitoring, structured logging, tamper-evident baselines and
reporting work together to detect unauthorized file changes, the same building blocks used by professional FIM tools.

---

**Project:** FileWatch – File Integrity Monitoring System
**Category:** Cybersecurity · **Language:** Python
**Built during:** SkillMe Remote Cybersecurity Internship (Weeks 1–4)
