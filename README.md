# Ransomware-Ready Backup Checker v1

**A backup is only real if it is recent, on a different drive, and restores correctly.**

A defensive Python tool that checks whether a backup would actually save you
after a ransomware attack. It verifies files exist and open, checks age and
size, verifies integrity with SHA-256 hashes stored in a manifest, checks the
backup is not on the same drive as the source, and simulates a restore test
(copy files to a temp folder and verify the hashes).

> ⚠️ **Legal warning — read this first.**
> Only check backups **you own** or have **written permission** to test.
> This tool only reads and hashes files — it never changes your backup.
> It contains no exploit code and no attack features.

## What it checks (6 checks, 0–100 score)

| Check | Weight | What it means |
|---|---|---|
| Backup exists and is not empty | 20 | The backup folder has files in it |
| All files open and read | 20 | Every file can be opened and read fully |
| Backup is recent (not stale) | 15 | Newest file is within the max age (default 7 days) |
| SHA-256 hashes match the manifest | 20 | No file was corrupted or changed since the backup |
| Backup on a different drive than the source | 15 | Ransomware encrypts every drive it can reach — same-drive backups die with the original |
| Restore test succeeds | 10 | Files copy to a temp folder and hashes still match |

## Status

- **HEALTHY** — all checks pass. This backup would save you.
- **STALE** — the backup works, but it is old or on the same drive. Run the backup again / move it.
- **BROKEN** — files are missing, unreadable, corrupted, or the restore test failed. Do not rely on it.

## Run it

```bash
cd ransomware-backup-checker
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python app.py
# Open http://127.0.0.1:3131
```

1. Enter the source folder (original files) and the backup folder.
2. Click **Check backup**.
3. If there is no manifest yet, click **Create manifest** first — the
   integrity check needs a `backup-manifest.json` in the backup folder.

## CLI

```bash
# Create a manifest (hash every file in the backup)
python backup_checker.py manifest /path/to/backup

# Check a backup (exit code 1 if BROKEN)
python backup_checker.py check /path/to/source /path/to/backup
python backup_checker.py check /path/to/source /path/to/backup --max-age-days 3 --output report.md

# Past checks
python backup_checker.py history

# Build demo data (healthy + stale + broken backups)
python backup_checker.py demo
python backup_checker.py check demo_backups/source demo_backups/backup_good
python backup_checker.py check demo_backups/source demo_backups/backup_stale
python backup_checker.py check demo_backups/source demo_backups/backup_broken
```

## Files

| File | What it does |
|---|---|
| `app.py` | Flask web UI (check, manifest, history, reports) |
| `backup_checker.py` | Command-line interface |
| `checker.py` | 6 checks, SHA-256 manifest, restore test, 0–100 score |
| `db.py` | SQLite check history (`backup_checker.db`) |
| `templates/`, `static/` | Web UI |
| `tests/test_backup_checker.py` | Unit tests (pytest) |
| `create_demo_backup.py` | Builds a demo source + healthy / stale / broken backups |

## Test it (no real backup needed)

```bash
pip install pytest
pytest -q
```

## License

MIT — Mohamed Kadim, 2026. Defensive use only.

---

![Signature — KADIM Mohamed](static/signature.svg)

**BY: KADIM Mohamed**
