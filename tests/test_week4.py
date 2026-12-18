"""Week 4 tests: log parsing, SQLite event store, integrity reports.

Run with:  pytest -v
"""

import sys
from datetime import date, datetime
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import main  # noqa: E402
import reports  # noqa: E402

SAMPLE_LOG = """\
2026-12-17 09:00:00 | INFO     | Watch started (interval=5s)
2026-12-17 09:01:10 | WARNING  | NEW | reports/evil.txt | OLD_SHA256=N/A | NEW_SHA256=aaa111
2026-12-17 09:02:20 | WARNING  | MODIFIED | file4.txt | OLD_SHA256=bbb222 | NEW_SHA256=ccc333
2026-12-18 10:00:00 | WARNING  | DELETED | file6.txt | OLD_SHA256=ddd444 | NEW_SHA256=N/A
2026-12-18 10:05:00 | ERROR    | Permission denied, skipping: secret.txt
this line is broken and must be ignored
2026-12-18 10:06:00 | WARNING  | MODIFIED | file4.txt | OLD_SHA256=ccc333 | NEW_SHA256=eee555
2026-12-18 10:07:00 | CRITICAL | BASELINE TAMPERED | baseline.json | OLD_SHA256=N/A | NEW_SHA256=N/A
"""


@pytest.fixture
def log_file(tmp_path):
    path = tmp_path / "filewatch.log"
    path.write_text(SAMPLE_LOG)
    return path


# ---------- parsing ----------

def test_parse_log_into_change_events(log_file):
    events, messages = reports.parse_log(log_file)

    assert [e["event"] for e in events] == [
        "NEW", "MODIFIED", "DELETED", "MODIFIED", "BASELINE TAMPERED"
    ]
    first = events[0]
    assert first["file"] == "reports/evil.txt"
    assert first["time"] == datetime(2026, 12, 17, 9, 1, 10)
    assert first["new_hash"] == "aaa111"
    assert first["severity"] == "MEDIUM"


def test_parse_log_keeps_errors_and_skips_broken_lines(log_file):
    events, messages = reports.parse_log(log_file)

    assert len(events) == 5
    assert any("Permission denied" in m["message"] for m in messages)
    assert all("broken" not in m["message"] for m in messages)


def test_missing_log_gives_empty_history(tmp_path):
    assert reports.parse_log(tmp_path / "nope.log") == ([], [])


def test_counts_by_type(log_file):
    events, _ = reports.parse_log(log_file)
    assert reports.count_by_type(events) == {
        "NEW": 1, "MODIFIED": 2, "DELETED": 1, "BASELINE TAMPERED": 1
    }


# ---------- SQLite (stretch goal) ----------

def test_import_log_into_sqlite_without_duplicates(tmp_path, log_file):
    db = tmp_path / "events.db"

    reports.import_log(db, log_file)
    reports.import_log(db, log_file)  # running twice must not duplicate

    assert len(reports.query_events(db)) == 5


def test_filter_by_date_and_type(tmp_path, log_file):
    db = tmp_path / "events.db"
    reports.import_log(db, log_file)

    day_two = reports.query_events(db, start=date(2026, 12, 18), end=date(2026, 12, 18))
    assert len(day_two) == 3

    modified = reports.query_events(db, types=["MODIFIED"])
    assert [e["file"] for e in modified] == ["file4.txt", "file4.txt"]

    both = reports.query_events(db, start=date(2026, 12, 18), types=["MODIFIED", "DELETED"])
    assert sorted(e["event"] for e in both) == ["DELETED", "MODIFIED"]


def test_filter_by_file_name_newest_first(tmp_path, log_file):
    db = tmp_path / "events.db"
    reports.import_log(db, log_file)

    rows = reports.query_events(db, file_contains="file4")
    assert rows[0]["time"] > rows[1]["time"]


# ---------- reports ----------

def test_markdown_report_from_log(tmp_path, log_file):
    events, messages = reports.parse_log(log_file)
    path = reports.generate_report(events, messages, tmp_path / "out", "md", "valid")

    text = path.read_text()
    assert path.suffix == ".md"
    assert "# FileWatch Integrity Report" in text
    assert "| MODIFIED | 2 | HIGH |" in text
    assert "CRITICAL" in text  # tampered baseline => critical status
    assert "Permission denied" in text


def test_html_report_is_escaped_and_complete(tmp_path):
    events = [{
        "time": datetime(2026, 12, 18, 10, 0), "event": "NEW",
        "file": "<script>alert(1)</script>.txt", "severity": "MEDIUM",
        "old_hash": "N/A", "new_hash": "abc",
    }]
    path = reports.generate_report(events, [], tmp_path, "html")

    text = path.read_text()
    assert text.startswith("<!DOCTYPE html>")
    assert "<script>alert(1)</script>" not in text
    assert "&lt;script&gt;" in text


def test_empty_log_report_says_clean(tmp_path):
    text = reports.report_markdown([], [])
    assert "CLEAN" in text


# ---------- end to end through main.py ----------

def test_report_command_after_real_changes(tmp_path, monkeypatch, capsys):
    folder = tmp_path / "test_folder"
    folder.mkdir()
    (folder / "a.txt").write_text("hello")

    for name, value in {
        "TEST_FOLDER": folder,
        "BASELINE_FILE": tmp_path / "baseline.json",
        "LOG_FILE": tmp_path / "security.log",
        "APP_LOG_FILE": tmp_path / "filewatch.log",
        "KEY_FILE": tmp_path / ".filewatch.key",
        "DB_FILE": tmp_path / "events.db",
        "REPORTS_DIR": tmp_path / "reports",
        "CONFIG": {"interval": 0, "ignore": ["*.tmp"]},
        "NOTIFY": False,
    }.items():
        monkeypatch.setattr(main, name, value)
    monkeypatch.setattr(main, "desktop_notify", lambda *a: None)

    for handler in list(main.logger.handlers):
        main.logger.removeHandler(handler)
    main.setup_logging()

    baseline = main.create_baseline()
    (folder / "a.txt").write_text("changed")
    (folder / "b.txt").write_text("new")
    main.run_check(baseline)

    assert main.main(["report", "--format", "both", "--no-notify"]) == 0

    out_files = sorted(p.suffix for p in (tmp_path / "reports").iterdir())
    assert out_files == [".html", ".md"]
    assert len(reports.query_events(tmp_path / "events.db", types=["MODIFIED"])) == 1

    for handler in list(main.logger.handlers):
        main.logger.removeHandler(handler)
        handler.close()
