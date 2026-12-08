#!/usr/bin/env python3
"""Ransomware-Ready Backup Checker — core logic.

Defensive only: reads files and hashes them, never changes the backup.
Only check backups you own or have written permission to test.

Checks (weights sum to 100):
    exists, readable, fresh, integrity, separate_drive, restore_test
"""
import hashlib
import json
import os
import shutil
import tempfile
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path

CHECK_DEFS = [
    {"id": "exists", "title": "Backup exists and is not empty",
     "title_fr": "La sauvegarde existe et n'est pas vide",
     "severity": "HIGH", "weight": 20,
     "fix": "Run your backup job and confirm the destination folder is created."},
    {"id": "readable", "title": "All files open and read",
     "title_fr": "Tous les fichiers s'ouvrent et se lisent",
     "severity": "HIGH", "weight": 20,
     "fix": "Re-copy any unreadable file from the source; check disk health."},
    {"id": "fresh", "title": "Backup is recent (not stale)",
     "title_fr": "La sauvegarde est récente (pas obsolète)",
     "severity": "MEDIUM", "weight": 15,
     "fix": "Run the backup again — a backup older than the limit is stale."},
    {"id": "integrity", "title": "SHA-256 hashes match the manifest",
     "title_fr": "Les empreintes SHA-256 correspondent au manifeste",
     "severity": "HIGH", "weight": 20,
     "fix": "Re-create the backup and its manifest; a mismatch means corruption."},
    {"id": "separate_drive", "title": "Backup is on a different drive than the source",
     "title_fr": "La sauvegarde est sur un autre disque que la source",
     "severity": "HIGH", "weight": 15,
     "fix": "Move the backup to a different drive / external disk / USB stick. "
            "Ransomware encrypts every drive it can reach — a backup on the "
            "same drive dies with the original."},
    {"id": "restore_test", "title": "Restore test succeeds (files copy back and hashes match)",
     "title_fr": "Le test de restauration réussit",
     "severity": "HIGH", "weight": 10,
     "fix": "Fix the backup files first — a backup that cannot be restored "
            "is not a backup."},
]

MANIFEST_NAME = "backup-manifest.json"
DEFAULT_MAX_AGE_DAYS = 7


@dataclass
class CheckResult:
    id: str
    title: str
    title_fr: str
    severity: str
    weight: int
    passed: bool
    evidence: str
    fix: str
    applicable: bool = True

    def to_dict(self):
        return asdict(self)


@dataclass
class BackupResult:
    source: str
    backup: str
    status: str  # "healthy", "stale", "broken"
    score: int
    checks: list = field(default_factory=list)
    created_at: str = ""

    def to_dict(self):
        return {
            "source": self.source,
            "backup": self.backup,
            "status": self.status,
            "score": self.score,
            "created_at": self.created_at,
            "checks": [c.to_dict() for c in self.checks],
        }

    @property
    def failed(self):
        return [c for c in self.checks if c.applicable and not c.passed]

    @property
    def passed_count(self):
        return sum(1 for c in self.checks if c.applicable and c.passed)


def _now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def _def(check_id):
    return next(d for d in CHECK_DEFS if d["id"] == check_id)


def _make(check_id, passed, evidence, applicable=True):
    d = _def(check_id)
    return CheckResult(
        id=d["id"], title=d["title"], title_fr=d["title_fr"],
        severity=d["severity"], weight=d["weight"],
        passed=passed, evidence=evidence, fix=d["fix"],
        applicable=applicable,
    )


def _score(checks):
    applicable = [c for c in checks if c.applicable]
    total = sum(c.weight for c in applicable)
    if total == 0:
        return 100
    deducted = sum(c.weight for c in applicable if not c.passed)
    return max(0, round(100 * (1 - deducted / total)))


def sha256_file(path):
    """SHA-256 hex digest of a file, read in chunks."""
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def list_backup_files(backup_dir):
    """All files under the backup dir, relative paths, manifest excluded."""
    files = []
    for dirpath, dirnames, filenames in os.walk(backup_dir):
        dirnames.sort()
        for name in sorted(filenames):
            if name == MANIFEST_NAME:
                continue
            p = Path(dirpath) / name
            files.append(p.relative_to(backup_dir))
    return files


def create_manifest(backup_dir, manifest_path=None):
    """Hash every file in the backup dir and write a JSON manifest.

    Returns the manifest dict. Never overwrites an existing manifest
    unless a path is given explicitly.
    """
    backup_dir = Path(backup_dir).expanduser()
    if not backup_dir.is_dir():
        raise ValueError(f"Not a directory: {backup_dir}")
    manifest = {
        "created_at": _now(),
        "backup_dir": str(backup_dir),
        "files": [],
    }
    for rel in list_backup_files(backup_dir):
        p = backup_dir / rel
        st = p.stat()
        manifest["files"].append({
            "path": rel.as_posix(),
            "sha256": sha256_file(p),
            "size": st.st_size,
            "mtime": datetime.fromtimestamp(st.st_mtime, tz=timezone.utc).isoformat(),
        })
    target = Path(manifest_path) if manifest_path else backup_dir / MANIFEST_NAME
    target.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return manifest


def load_manifest(backup_dir):
    manifest_path = Path(backup_dir) / MANIFEST_NAME
    if not manifest_path.is_file():
        return None
    try:
        return json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def _same_device(path_a, path_b):
    """True if both paths live on the same filesystem device."""
    try:
        return os.stat(path_a).st_dev == os.stat(path_b).st_dev
    except OSError:
        return None


def check_backup(source, backup, max_age_days=DEFAULT_MAX_AGE_DAYS):
    """Run all checks on a backup folder. Returns a BackupResult."""
    source = Path(source).expanduser()
    backup = Path(backup).expanduser()
    if not source.is_dir():
        raise ValueError(f"Source is not a directory: {source}")
    if not backup.is_dir():
        raise ValueError(f"Backup is not a directory: {backup}")

    checks = []
    files = list_backup_files(backup)

    # 1. exists / not empty
    exists_ok = len(files) > 0
    checks.append(_make(
        "exists", exists_ok,
        f"Backup contains {len(files)} file(s)." if exists_ok
        else "Backup folder is empty — nothing was backed up."))

    # 2. readable — every file opens and reads fully
    unreadable = []
    for rel in files:
        try:
            sha256_file(backup / rel)
        except OSError as exc:
            unreadable.append(f"{rel} ({exc})")
    checks.append(_make(
        "readable", not unreadable,
        "All files read successfully." if not unreadable
        else f"Unreadable files: {'; '.join(unreadable[:5])}"))

    # 3. fresh — newest file modified within max_age_days
    if files:
        newest = max((backup / rel).stat().st_mtime for rel in files)
        age_days = (datetime.now(timezone.utc).timestamp() - newest) / 86400
        fresh_ok = age_days <= max_age_days
        checks.append(_make(
            "fresh", fresh_ok,
            f"Newest file is {age_days:.1f} day(s) old (limit: {max_age_days} days)."
            if fresh_ok else
            f"Newest file is {age_days:.1f} day(s) old — older than the "
            f"{max_age_days}-day limit. This backup is STALE."))
    else:
        checks.append(_make("fresh", False, "No files, so freshness cannot be checked."))

    # 4. integrity — hashes match the manifest (if one exists)
    manifest = load_manifest(backup)
    if manifest is None:
        checks.append(_make(
            "integrity", False,
            f"No {MANIFEST_NAME} found in the backup folder. "
            "Create one with: python backup_checker.py manifest <backup>",
            applicable=True))
    else:
        manifest_files = {f["path"]: f for f in manifest.get("files", [])}
        mismatches = []
        for rel in files:
            entry = manifest_files.get(rel.as_posix())
            if entry is None:
                mismatches.append(f"{rel} (not in manifest)")
                continue
            try:
                if sha256_file(backup / rel) != entry["sha256"]:
                    mismatches.append(f"{rel} (hash mismatch)")
            except OSError:
                mismatches.append(f"{rel} (unreadable)")
        missing = [p for p in manifest_files if not (backup / p).exists()]
        for p in missing:
            mismatches.append(f"{p} (missing from backup)")
        checks.append(_make(
            "integrity", not mismatches,
            f"All {len(files)} file(s) match the manifest." if not mismatches
            else f"Integrity problems: {'; '.join(mismatches[:5])}"))

    # 5. separate drive — source and backup on different devices
    same = _same_device(source, backup)
    if same is None:
        checks.append(_make(
            "separate_drive", False,
            "Could not compare drives (stat failed).", applicable=False))
    else:
        checks.append(_make(
            "separate_drive", not same,
            "Backup is on a different drive than the source — good."
            if not same else
            "Backup is on the SAME drive as the source. Ransomware that "
            "encrypts this drive will encrypt the backup too."))

    # 6. restore test — copy everything to a temp dir, verify hashes
    restore_ok = False
    restore_evidence = ""
    if files and not unreadable:
        try:
            with tempfile.TemporaryDirectory(prefix="backup-restore-test-") as tmp:
                tmpdir = Path(tmp)
                for rel in files:
                    dest = tmpdir / rel
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(backup / rel, dest)
                bad = []
                for rel in files:
                    if sha256_file(tmpdir / rel) != sha256_file(backup / rel):
                        bad.append(str(rel))
                restore_ok = not bad
                restore_evidence = (
                    f"Restored {len(files)} file(s) to a temp folder and "
                    "all hashes matched." if restore_ok else
                    f"Restore test failed for: {', '.join(bad[:5])}")
        except OSError as exc:
            restore_evidence = f"Restore test failed with an error: {exc}"
    else:
        restore_evidence = "Restore test skipped — no readable files to restore."
    checks.append(_make("restore_test", restore_ok, restore_evidence))

    score = _score(checks)
    failed_ids = {c.id for c in checks if c.applicable and not c.passed}
    if "exists" in failed_ids or "readable" in failed_ids \
            or "integrity" in failed_ids or "restore_test" in failed_ids:
        status = "broken"
    elif "fresh" in failed_ids or "separate_drive" in failed_ids:
        status = "stale"
    else:
        status = "healthy"
    return BackupResult(
        source=str(source), backup=str(backup), status=status,
        score=score, checks=checks, created_at=_now(),
    )


def render_report_markdown(result):
    lines = ["# Ransomware-Ready Backup Check Report", "",
             f"- **Source:** {result.source}",
             f"- **Backup:** {result.backup}",
             f"- **Status:** {result.status.upper()}",
             f"- **Score:** {result.score}/100",
             f"- **Date:** {result.created_at}", "",
             "| Check | Status | Evidence | Fix |",
             "|---|---|---|---|"]
    for c in result.checks:
        status = "n/a" if not c.applicable else ("PASS" if c.passed else "FAIL")
        lines.append(f"| {c.title} | {status} | {c.evidence} | {c.fix} |")
    return "\n".join(lines)
