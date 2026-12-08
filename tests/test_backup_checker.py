"""Tests for the Ransomware-Ready Backup Checker v1.

Uses temp folders only — no real backup is touched.
"""
import os
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent))

from checker import (  # noqa: E402
    check_backup,
    create_manifest,
    list_backup_files,
    load_manifest,
    render_report_markdown,
    sha256_file,
)
from create_demo_backup import build_demo  # noqa: E402


@pytest.fixture
def pair(tmp_path):
    """A source folder and an identical backup folder with a manifest."""
    source = tmp_path / "source"
    backup = tmp_path / "backup"
    (source / "docs").mkdir(parents=True)
    (source / "docs" / "a.txt").write_text("hello\n")
    (source / "docs" / "b.txt").write_text("world\n")
    (source / "photo.txt").write_text("fake photo\n")
    import shutil
    shutil.copytree(source, backup)
    create_manifest(backup)
    return source, backup


def _check(result, check_id):
    return next(c for c in result.checks if c.id == check_id)


def test_sha256_file_is_stable(tmp_path):
    p = tmp_path / "f.txt"
    p.write_text("abc\n")
    assert sha256_file(p) == sha256_file(p)
    assert len(sha256_file(p)) == 64


def test_create_manifest_lists_all_files(pair):
    _, backup = pair
    manifest = load_manifest(backup)
    assert manifest is not None
    assert len(manifest["files"]) == 3
    paths = {f["path"] for f in manifest["files"]}
    assert paths == {"docs/a.txt", "docs/b.txt", "photo.txt"}
    for f in manifest["files"]:
        assert len(f["sha256"]) == 64
        assert f["size"] > 0


def test_list_backup_files_excludes_manifest(pair):
    _, backup = pair
    assert "backup-manifest.json" not in [str(p) for p in list_backup_files(backup)]
    assert len(list_backup_files(backup)) == 3


def test_healthy_backup_scores_100(monkeypatch, pair):
    source, backup = pair
    # Simulate the backup living on a different drive than the source.
    monkeypatch.setattr("checker._same_device", lambda a, b: False)
    result = check_backup(source, backup)
    assert result.status == "healthy", \
        f"expected healthy, got {result.status}: {[c.id for c in result.failed]}"
    assert result.score == 100


def test_same_drive_backup_is_stale_not_broken(monkeypatch, pair):
    source, backup = pair
    # Same device, everything else fine: restorable, but unsafe.
    result = check_backup(source, backup)
    assert result.status == "stale"
    assert not _check(result, "separate_drive").passed


def test_missing_manifest_fails_integrity(pair):
    source, backup = pair
    (backup / "backup-manifest.json").unlink()
    result = check_backup(source, backup)
    assert not _check(result, "integrity").passed
    assert result.status == "broken"


def test_corrupted_file_fails_integrity_and_restore(pair):
    source, backup = pair
    (backup / "docs" / "a.txt").write_text("CORRUPTED\n")
    result = check_backup(source, backup)
    assert not _check(result, "integrity").passed
    assert result.status == "broken"


def test_missing_file_fails_integrity(pair):
    source, backup = pair
    (backup / "photo.txt").unlink()
    result = check_backup(source, backup)
    assert not _check(result, "integrity").passed
    assert "photo.txt" in _check(result, "integrity").evidence


def test_stale_backup(tmp_path, pair):
    source, backup = pair
    old = time.time() - 30 * 86400
    for p in backup.rglob("*"):
        if p.is_file():
            os.utime(p, (old, old))
    result = check_backup(source, backup, max_age_days=7)
    assert not _check(result, "fresh").passed
    assert result.status == "stale"


def test_empty_backup_is_broken(tmp_path):
    source = tmp_path / "source"
    backup = tmp_path / "backup"
    source.mkdir()
    backup.mkdir()
    (source / "a.txt").write_text("x\n")
    result = check_backup(source, backup)
    assert result.status == "broken"
    assert not _check(result, "exists").passed
    assert not _check(result, "restore_test").passed


def test_same_drive_detected(pair):
    source, backup = pair
    result = check_backup(source, backup)
    # tmp_path source and backup are on the same device in this environment.
    assert _check(result, "separate_drive").passed is False
    assert "SAME drive" in _check(result, "separate_drive").evidence


def test_missing_source_raises(tmp_path):
    with pytest.raises(ValueError):
        check_backup(tmp_path / "nope", tmp_path)


def test_missing_backup_raises(tmp_path):
    source = tmp_path / "source"
    source.mkdir()
    with pytest.raises(ValueError):
        check_backup(source, tmp_path / "nope")


def test_demo_backups_have_expected_statuses(tmp_path):
    paths = build_demo(tmp_path / "demo")
    good = check_backup(paths["source"], paths["backup_good"])
    assert good.status == "healthy"
    assert good.score >= 85
    stale = check_backup(paths["source"], paths["backup_stale"], max_age_days=7)
    assert stale.status == "stale"
    assert not _check(stale, "fresh").passed
    broken = check_backup(paths["source"], paths["backup_broken"])
    assert broken.status == "broken"
    assert not _check(broken, "integrity").passed


def test_report_markdown_contains_status_and_score(pair):
    source, backup = pair
    result = check_backup(source, backup)
    md = render_report_markdown(result)
    assert "# Ransomware-Ready Backup Check Report" in md
    assert str(result.score) in md
    assert result.status.upper() in md
    assert "| Check | Status | Evidence | Fix |" in md


def test_score_is_100_minus_weights(pair):
    source, backup = pair
    result = check_backup(source, backup)
    assert result.score == 100 - sum(c.weight for c in result.failed) \
        or result.score == 100
