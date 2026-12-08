#!/usr/bin/env python3
"""Ransomware-Ready Backup Checker v1 — Flask web UI.

Defensive / legal only. Only check backups you own or have written
permission to test. This tool only reads files and hashes them — it never
changes your backup.
"""
from pathlib import Path

from flask import Flask, redirect, render_template, request, url_for

import db as dbmod
from checker import check_backup, create_manifest

app = Flask(__name__)
app.secret_key = "backup-checker-local-only-change-me"


@app.route("/", methods=["GET"])
def index():
    history = dbmod.list_checks()
    return render_template("index.html", history=history, result=None,
                           source="", backup="", message=None)


@app.route("/check", methods=["POST"])
def do_check():
    source = request.form.get("source", "").strip()
    backup = request.form.get("backup", "").strip()
    try:
        max_age = int(request.form.get("max_age_days", "7"))
    except ValueError:
        max_age = 7
    message = None
    result = None
    if not source or not backup:
        message = "Please enter both a source folder and a backup folder."
    else:
        try:
            res = check_backup(source, backup, max_age_days=max_age)
            check_id = dbmod.save_check(res)
            result = {"id": check_id, **res.to_dict()}
            if res.status == "broken":
                message = "This backup is BROKEN — do not rely on it. Fix it and check again."
            elif res.status == "stale":
                message = "This backup works but is STALE — run the backup again."
            else:
                message = "This backup is HEALTHY."
        except ValueError as exc:
            message = str(exc)
        except Exception as exc:  # noqa: BLE001 - show the error in the UI
            message = f"Check failed: {exc}"
    history = dbmod.list_checks()
    return render_template("index.html", history=history, result=result,
                           source=source, backup=backup, message=message)


@app.route("/manifest", methods=["POST"])
def do_manifest():
    backup = request.form.get("backup", "").strip()
    if not backup:
        return redirect(url_for("index"))
    try:
        manifest = create_manifest(backup)
        message = (f"Manifest created: {len(manifest['files'])} file(s) hashed "
                   f"in {backup}.")
    except (ValueError, OSError) as exc:
        message = f"Manifest failed: {exc}"
    history = dbmod.list_checks()
    return render_template("index.html", history=history, result=None,
                           source="", backup=backup, message=message)


@app.route("/report/<int:check_id>", methods=["GET"])
def report(check_id):
    row = dbmod.get_check(check_id)
    if not row:
        return "Report not found.", 404
    fmt = request.args.get("format", "html")
    if fmt == "md":
        lines = ["# Ransomware-Ready Backup Check Report", "",
                 f"- **Source:** {row['source']}",
                 f"- **Backup:** {row['backup']}",
                 f"- **Status:** {row['status'].upper()}",
                 f"- **Score:** {row['score']}/100",
                 f"- **Date:** {row['created_at']}", "",
                 "| Check | Status | Evidence | Fix |",
                 "|---|---|---|---|"]
        for c in row["checks"]:
            status = "n/a" if not c["applicable"] else ("PASS" if c["passed"] else "FAIL")
            lines.append(f"| {c['title']} | {status} | {c['evidence']} | {c['fix']} |")
        return "\n".join(lines), 200, {
            "Content-Type": "text/markdown; charset=utf-8",
            "Content-Disposition": f"attachment; filename=backup-report-{check_id}.md",
        }
    return render_template("report.html", check=row)


if __name__ == "__main__":
    print("Ransomware-Ready Backup Checker v1 — http://127.0.0.1:3131")
    print("Defensive use only: only check backups you own or have permission for.")
    app.run(host="127.0.0.1", port=3131, debug=False)
