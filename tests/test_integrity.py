"""Week 2 tests: baseline and change detection.

Run with:  pytest -v
"""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import integrity  # noqa: E402


def make_folder(tmp_path):
    """Create a fresh test folder with a subfolder."""
    root = tmp_path / "monitored"
    (root / "sub").mkdir(parents=True)
    (root / "a.txt").write_text("hello")
    (root / "sub" / "b.txt").write_text("world")
    return root


def test_unchanged_folder_reports_no_changes(tmp_path):
    root = make_folder(tmp_path)
    old = integrity.build_snapshot(root)
    new = integrity.build_snapshot(root)

    changes = integrity.compare(old, new)

    assert changes == {"added": [], "modified": [], "deleted": []}
    assert "No changes" in integrity.format_report(changes, old, new)


def test_added_file_detected(tmp_path):
    root = make_folder(tmp_path)
    old = integrity.build_snapshot(root)

    (root / "new.txt").write_text("new file")
    changes = integrity.compare(old, integrity.build_snapshot(root))

    assert changes["added"] == ["new.txt"]
    assert changes["modified"] == []
    assert changes["deleted"] == []


def test_modified_file_detected(tmp_path):
    root = make_folder(tmp_path)
    old = integrity.build_snapshot(root)

    (root / "a.txt").write_text("hello - tampered")
    changes = integrity.compare(old, integrity.build_snapshot(root))

    assert changes["modified"] == ["a.txt"]
    assert changes["added"] == []
    assert changes["deleted"] == []


def test_deleted_file_detected(tmp_path):
    root = make_folder(tmp_path)
    old = integrity.build_snapshot(root)

    (root / "a.txt").unlink()
    changes = integrity.compare(old, integrity.build_snapshot(root))

    assert changes["deleted"] == ["a.txt"]
    assert changes["added"] == []


def test_subfolders_included(tmp_path):
    root = make_folder(tmp_path)
    (root / "sub" / "deep").mkdir()
    (root / "sub" / "deep" / "c.txt").write_text("deep")

    snapshot = integrity.build_snapshot(root)

    assert "sub/b.txt" in snapshot
    assert "sub/deep/c.txt" in snapshot


def test_change_inside_subfolder_detected(tmp_path):
    root = make_folder(tmp_path)
    old = integrity.build_snapshot(root)

    (root / "sub" / "b.txt").write_text("changed in subfolder")
    changes = integrity.compare(old, integrity.build_snapshot(root))

    assert changes["modified"] == ["sub/b.txt"]


def test_baseline_save_and_load(tmp_path):
    root = make_folder(tmp_path)
    snapshot = integrity.build_snapshot(root)
    baseline_file = tmp_path / "baseline.json"

    integrity.save_baseline(snapshot, baseline_file)

    assert integrity.load_baseline(baseline_file) == snapshot


def test_baseline_still_valid_after_folder_moves(tmp_path):
    root = make_folder(tmp_path)
    old = integrity.build_snapshot(root)

    moved = root.rename(tmp_path / "moved_somewhere")
    changes = integrity.compare(old, integrity.build_snapshot(moved))

    assert not any(changes.values())


def test_old_week1_baseline_format_still_loads(tmp_path):
    baseline_file = tmp_path / "baseline.json"
    baseline_file.write_text(json.dumps({"a.txt": "abc123"}))

    loaded = integrity.load_baseline(baseline_file)

    assert loaded["a.txt"]["hash"] == "abc123"


def test_report_shows_size_and_modified_time(tmp_path):
    root = make_folder(tmp_path)
    old = integrity.build_snapshot(root)

    (root / "a.txt").write_text("hello world!!")
    new = integrity.build_snapshot(root)
    report = integrity.format_report(integrity.compare(old, new), old, new)

    assert "5 bytes -> 13 bytes" in report
    assert "modified:" in report
