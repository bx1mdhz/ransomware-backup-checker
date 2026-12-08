#!/usr/bin/env python3
"""Build demo data for the Ransomware-Ready Backup Checker.

Creates a small fake "source" folder and three backups:
  - backup_good:   fresh copy + valid manifest  -> HEALTHY
  - backup_stale:  copy with old file dates     -> STALE
  - backup_broken: copy with a corrupted file   -> BROKEN (hash mismatch)

Run: python create_demo_backup.py [output_folder]
"""
import os
import shutil
import sys
import tempfile
import time
from pathlib import Path

from checker import create_manifest

DEMO_FILES = {
    "documents/report.txt": "Quarterly report — demo data, not real.\n",
    "documents/notes.txt": "Meeting notes — demo data, not real.\n",
    "photos/photo1.txt": "Fake photo file (demo placeholder).\n",
    "photos/photo2.txt": "Fake photo file (demo placeholder).\n",
    "database/clients.csv": "name,email\nDemo User,demo@example.com\n",
}


def _write_files(root):
    for rel, content in DEMO_FILES.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")


def _set_old_mtime(root, days=30):
    old = time.time() - days * 86400
    for p in root.rglob("*"):
        if p.is_file():
            os.utime(p, (old, old))


def _different_device_dir(out):
    """Find a writable directory on a different device than `out`.

    Used by the demo so the "good" backup is genuinely on a different
    drive (e.g. /dev/shm is a separate tmpfs on Linux). Returns None
    on a single-disk machine — then the demo backup is same-drive and
    the checker will honestly report it as STALE.
    """
    try:
        out_dev = os.stat(out).st_dev
    except OSError:
        return None
    for cand in (Path("/dev/shm") / "backup-checker-demo",
                 Path(tempfile.gettempdir()) / "backup-checker-demo"):
        try:
            cand.mkdir(parents=True, exist_ok=True)
            if os.stat(cand).st_dev != out_dev:
                return cand
        except OSError:
            continue
    return None


def build_demo(out):
    out = Path(out)
    if out.exists():
        shutil.rmtree(out)
    source = out / "source"
    stale = out / "backup_stale"
    broken = out / "backup_broken"

    _write_files(source)
    for dest in (stale, broken):
        shutil.copytree(source, dest)

    # Good backup: on a different device when possible, fresh + valid manifest.
    good_parent = _different_device_dir(out)
    if good_parent is not None:
        good = good_parent / "backup_good"
        if good.exists():
            shutil.rmtree(good)
    else:
        good = out / "backup_good"
    shutil.copytree(source, good)
    create_manifest(good)

    # Stale backup: files are 30 days old + valid manifest.
    _set_old_mtime(stale, days=30)
    create_manifest(stale)

    # Broken backup: one file corrupted after the manifest was made.
    create_manifest(broken)
    (broken / "documents" / "report.txt").write_text(
        "CORRUPTED — this file was changed after the backup.\n", encoding="utf-8")

    return {"source": source, "backup_good": good,
            "backup_stale": stale, "backup_broken": broken}


if __name__ == "__main__":
    paths = build_demo(Path(sys.argv[1]) if len(sys.argv) > 1 else Path("demo_backups"))
    for label, p in paths.items():
        print(f"{label}: {p}")
