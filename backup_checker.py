#!/usr/bin/env python3
"""Ransomware-Ready Backup Checker v1 — command-line interface.

Defensive / legal only. Only check backups you own or have written
permission to test. This tool only reads and hashes files.
"""
import argparse
import sys
from pathlib import Path

from checker import check_backup, create_manifest, render_report_markdown
import db as dbmod

EXIT_OK = 0
EXIT_BROKEN = 1
EXIT_ERROR = 2


def _print_result(result):
    print(f"Source : {result.source}")
    print(f"Backup : {result.backup}")
    print(f"Status : {result.status.upper()}")
    print(f"Score  : {result.score}/100")
    print()
    for c in result.checks:
        status = "n/a" if not c.applicable else ("PASS" if c.passed else "FAIL")
        print(f"[{status}] {c.title}")
        print(f"        {c.evidence}")
        if not c.passed and c.applicable:
            print(f"        Fix: {c.fix}")
    print()


def cmd_check(args):
    try:
        result = check_backup(args.source, args.backup,
                              max_age_days=args.max_age_days)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    _print_result(result)
    check_id = dbmod.save_check(result)
    print(f"Saved as check #{check_id}.")
    if args.output:
        Path(args.output).write_text(render_report_markdown(result),
                                     encoding="utf-8")
        print(f"Report written to {args.output}")
    if result.status == "broken":
        print("This backup is BROKEN — do not rely on it.")
        return EXIT_BROKEN
    if result.status == "stale":
        print("This backup works but is STALE — run the backup again.")
    return EXIT_OK


def cmd_manifest(args):
    try:
        manifest = create_manifest(args.backup)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    print(f"Manifest written to {args.backup}/backup-manifest.json")
    print(f"{len(manifest['files'])} file(s) hashed.")
    return EXIT_OK


def cmd_history(args):
    rows = dbmod.list_checks(limit=args.limit)
    if not rows:
        print("No checks recorded yet.")
        return EXIT_OK
    for r in rows:
        print(f"#{r['id']}  {r['created_at']}  {r['status'].upper():7} "
              f"{r['score']:3}/100  {r['backup']}")
    return EXIT_OK


def cmd_demo(args):
    from create_demo_backup import build_demo
    paths = build_demo(Path(args.out))
    print("Demo backup set created:")
    for label, p in paths.items():
        print(f"  {label}: {p}")
    print()
    print("Try:")
    print(f"  python backup_checker.py check {paths['source']} {paths['backup_good']}")
    print(f"  python backup_checker.py check {paths['source']} {paths['backup_stale']}")
    print(f"  python backup_checker.py check {paths['source']} {paths['backup_broken']}")
    return EXIT_OK


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Ransomware-Ready Backup Checker — defensive only. "
                    "Only check backups you own or have permission to test.")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("check", help="Check a backup folder against its source")
    p.add_argument("source", help="Original (source) folder")
    p.add_argument("backup", help="Backup folder to check")
    p.add_argument("--max-age-days", type=int, default=7,
                   help="Max age in days before a backup counts as stale (default: 7)")
    p.add_argument("--output", help="Write a Markdown report to this file")
    p.set_defaults(func=cmd_check)

    p = sub.add_parser("manifest", help="Create a SHA-256 manifest for a backup folder")
    p.add_argument("backup", help="Backup folder")
    p.set_defaults(func=cmd_manifest)

    p = sub.add_parser("history", help="List past checks")
    p.add_argument("--limit", type=int, default=20)
    p.set_defaults(func=cmd_history)

    p = sub.add_parser("demo", help="Build a demo source + 3 demo backups")
    p.add_argument("--out", default="demo_backups",
                   help="Folder to create the demo in (default: demo_backups)")
    p.set_defaults(func=cmd_demo)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
