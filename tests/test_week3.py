"""Week 3 tests: continuous monitoring, logging, ignore rules, errors, HMAC.

Run with:  pytest -v
"""

import json
import logging
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import integrity  # noqa: E402
import main  # noqa: E402


# ---------- helpers ----------

@pytest.fixture
def project(tmp_path, monkeypatch):
    """Point main.py at a fresh temporary project folder."""

    folder = tmp_path / "test_folder"
    (folder / "sub").mkdir(parents=True)
    (folder / "a.txt").write_text("hello")
    (folder / "sub" / "b.txt").write_text("world")

    monkeypatch.setattr(main, "TEST_FOLDER", folder)
    monkeypatch.setattr(main, "BASELINE_FILE", tmp_path / "baseline.json")
    monkeypatch.setattr(main, "LOG_FILE", tmp_path / "security.log")
    monkeypatch.setattr(main, "APP_LOG_FILE", tmp_path / "filewatch.log")
    monkeypatch.setattr(main, "KEY_FILE", tmp_path / ".filewatch.key")
    monkeypatch.setattr(main, "DB_FILE", tmp_path / "events.db")
    monkeypatch.setattr(main, "REPORTS_DIR", tmp_path / "reports")
    monkeypatch.setattr(main, "CONFIG", {"interval": 0, "ignore": ["*.tmp", ".git"]})
    monkeypatch.setattr(main, "NOTIFY", False)
    monkeypatch.setattr(main, "desktop_notify", lambda *a: None)
    monkeypatch.delenv("FILEWATCH_KEY", raising=False)

    # fresh handlers for each test
    for handler in list(main.logger.handlers):
        main.logger.removeHandler(handler)
        handler.close()
    main.setup_logging()

    yield tmp_path

    for handler in list(main.logger.handlers):
        main.logger.removeHandler(handler)
        handler.close()


# ---------- ignore rules ----------

@pytest.mark.parametrize("path, ignored", [
    ("notes.tmp", True),
    ("sub/cache.tmp", True),
    (".git/config", True),
    ("sub/.git/HEAD", True),
    ("report.txt", False),
    ("sub/data.txt", False),
])
def test_ignore_patterns(path, ignored):
    assert integrity.is_ignored(path, ["*.tmp", ".git"]) is ignored


def test_snapshot_skips_ignored_files_and_folders(tmp_path):
    (tmp_path / ".git").mkdir()
    (tmp_path / ".git" / "config").write_text("x")
    (tmp_path / "draft.tmp").write_text("x")
    (tmp_path / "real.txt").write_text("x")

    snapshot = integrity.build_snapshot(tmp_path, ["*.tmp", ".git"])

    assert list(snapshot) == ["real.txt"]


def test_ignored_file_never_triggers_alert(project, capsys):
    baseline = main.create_baseline()
    (main.TEST_FOLDER / "editor-save.tmp").write_text("temp")

    main.watch(baseline, interval=0, max_cycles=1)

    out = capsys.readouterr().out
    assert "SECURITY ALERT" not in out
    assert "editor-save.tmp" not in (project / "filewatch.log").read_text()


def test_config_file_loads_and_falls_back(tmp_path):
    config_file = tmp_path / "config.json"
    config_file.write_text(json.dumps({"interval": 2, "ignore": ["*.log"]}))
    assert integrity.load_config(config_file) == {"interval": 2, "ignore": ["*.log"]}

    config_file.write_text("{ broken json")
    assert integrity.load_config(config_file)["interval"] == 5


# ---------- error handling ----------

def test_permission_error_is_logged_and_scan_continues(tmp_path, monkeypatch, caplog):
    (tmp_path / "locked.txt").write_text("secret")
    (tmp_path / "ok.txt").write_text("fine")

    real_hash = integrity._hash_or_raise

    def fake_hash(path):
        if Path(path).name == "locked.txt":
            raise PermissionError("denied")
        return real_hash(path)

    monkeypatch.setattr(integrity, "_hash_or_raise", fake_hash)

    with caplog.at_level(logging.ERROR, logger="filewatch"):
        snapshot = integrity.build_snapshot(tmp_path)

    assert "ok.txt" in snapshot
    assert "locked.txt" not in snapshot
    assert "Permission denied" in caplog.text


def test_file_disappearing_during_scan_is_skipped(tmp_path, monkeypatch):
    (tmp_path / "vanishing.txt").write_text("bye")
    (tmp_path / "stays.txt").write_text("hi")

    real_hash = integrity._hash_or_raise

    def fake_hash(path):
        if Path(path).name == "vanishing.txt":
            raise FileNotFoundError
        return real_hash(path)

    monkeypatch.setattr(integrity, "_hash_or_raise", fake_hash)

    assert list(integrity.build_snapshot(tmp_path)) == ["stays.txt"]


def test_watch_keeps_running_after_a_failed_scan(project, monkeypatch):
    baseline = main.create_baseline()
    calls = {"n": 0}
    real = main.take_snapshot

    def flaky():
        calls["n"] += 1
        if calls["n"] == 2:
            raise OSError("disk hiccup")
        return real()

    monkeypatch.setattr(main, "take_snapshot", flaky)

    main.watch(baseline, interval=0, max_cycles=3)  # must not raise

    assert calls["n"] == 4
    assert "Scan failed" in (project / "filewatch.log").read_text()


# ---------- watch: log entry + alert ----------

def test_editing_file_during_watch_logs_and_alerts(project, monkeypatch, capsys):
    baseline = main.create_baseline()

    def edit_then_sleep(_seconds):
        (main.TEST_FOLDER / "a.txt").write_text("hello - TAMPERED")

    monkeypatch.setattr(main.time, "sleep", edit_then_sleep)

    main.watch(baseline, interval=1, max_cycles=1)

    out = capsys.readouterr().out
    assert "[SECURITY ALERT] MODIFIED" in out

    log = (project / "filewatch.log").read_text()
    assert "MODIFIED | a.txt" in log
    assert log[:4].isdigit()  # every line starts with a timestamp


def test_each_change_is_alerted_only_once(project, monkeypatch, capsys):
    baseline = main.create_baseline()
    (main.TEST_FOLDER / "new.txt").write_text("x")
    monkeypatch.setattr(main.time, "sleep", lambda s: None)

    main.watch(baseline, interval=0, max_cycles=3)

    assert capsys.readouterr().out.count("[SECURITY ALERT] NEW") == 1


# ---------- Ctrl+C ----------

def test_ctrl_c_exits_cleanly(project, monkeypatch, capsys):
    main.create_baseline()

    def press_ctrl_c(_seconds):
        raise KeyboardInterrupt

    monkeypatch.setattr(main.time, "sleep", press_ctrl_c)

    assert main.main(["watch", "--no-notify"]) == 0
    out = capsys.readouterr().out
    assert "FileWatch stopped" in out
    assert "Traceback" not in out


# ---------- HMAC-signed baseline (stretch goal) ----------

def test_hmac_detects_tampered_baseline(tmp_path):
    folder = tmp_path / "data"
    folder.mkdir()
    (folder / "a.txt").write_text("hello")

    baseline_file = tmp_path / "baseline.json"
    key = b"test-secret-key"

    integrity.save_baseline(integrity.build_snapshot(folder), baseline_file)
    assert integrity.verify_baseline(baseline_file, key) == "missing"

    integrity.sign_baseline(baseline_file, key)
    assert integrity.verify_baseline(baseline_file, key) == "valid"

    # Attacker edits the baseline to hide their change
    data = json.loads(baseline_file.read_text())
    data["a.txt"]["hash"] = "0" * 64
    baseline_file.write_text(json.dumps(data))

    assert integrity.verify_baseline(baseline_file, key) == "tampered"
    assert integrity.verify_baseline(baseline_file, b"wrong-key") == "tampered"


def test_main_refuses_to_run_with_tampered_baseline(project, capsys):
    main.create_baseline()
    text = main.BASELINE_FILE.read_text().replace("a.txt", "x.txt")
    main.BASELINE_FILE.write_text(text)

    assert main.main(["check", "--no-notify"]) == 3
    assert "BASELINE TAMPERED" in capsys.readouterr().out
