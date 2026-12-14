"""Flask dashboard for the cross-platform analyzer.

Run:  python app.py            (dashboard on http://127.0.0.1:5000)
      python app.py scan FILE  (CLI mode, prints JSON)
"""
import json
import os
import sqlite3
import sys
import tempfile
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path

from flask import Flask, jsonify, render_template, request, abort
from werkzeug.utils import secure_filename

import analyzer
import scanner

BASE = Path(__file__).parent
DB = BASE / "scans.db"
UPLOAD_DIR = Path(tempfile.gettempdir()) / "avscan_uploads"
UPLOAD_DIR.mkdir(exist_ok=True)

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = analyzer.CONFIG["MAX_FILE_SIZE"]

_lock = threading.Lock()
JOBS = {}  # id -> {status, step, name}


def db():
    con = sqlite3.connect(DB)
    con.row_factory = sqlite3.Row
    return con


def init_db():
    with db() as con:
        con.execute("""CREATE TABLE IF NOT EXISTS scans(
            id TEXT PRIMARY KEY, name TEXT, sha256 TEXT, verdict TEXT,
            score REAL, created TEXT, result TEXT)""")


def worker(job_id, path, name):
    try:
        def progress(step):
            JOBS[job_id]["step"] = step
        result = analyzer.analyze(path, progress)
        result["file"]["name"] = name  # show the original name, not the temp name
        with _lock, db() as con:
            con.execute("INSERT INTO scans VALUES(?,?,?,?,?,?,?)", (
                job_id, name, result["hashes"].get("sha256", ""), result["verdict"],
                result["score"], datetime.now(timezone.utc).isoformat(), json.dumps(result)))
        JOBS[job_id]["status"] = "done"
    except Exception as e:  # keep the dashboard alive on any failure
        JOBS[job_id].update(status="error", error=str(e))
    finally:
        try:
            os.remove(path)  # never keep uploaded samples around
        except OSError:
            pass


@app.get("/")
def index():
    return render_template("scan.html", system=analyzer.SYSTEM)


@app.get("/file")
def single_file():
    return render_template("index.html", system=analyzer.SYSTEM)


def _whoami():
    try:
        import getpass
        return getpass.getuser()
    except Exception:
        return "unknown"


def diagnose_path(root):
    """Explain *why* a path can't be scanned instead of a bare 'not a folder'."""
    if os.path.isfile(root):
        return f"{root} is a file, not a folder. Use the single-file page (/file) for files."
    # walk up to the closest folder this process can actually see
    parent = root
    while parent and not os.path.isdir(parent):
        nxt = os.path.dirname(parent)
        if nxt == parent:
            break
        parent = nxt
    msg = f"Folder not found: {root}. The app runs as '{_whoami()}'; "
    msg += f"the closest folder it can see is {parent}"
    try:
        entries = os.listdir(parent)
        dirs = sorted(n for n in entries if os.path.isdir(os.path.join(parent, n)))
        visible = [n for n in dirs if not n.startswith(".")]
        msg += f". Folders you can scan there: {', '.join(visible[:30]) or '(none visible)'}"
        hidden = len(dirs) - len(visible)
        msg += f" (+{hidden} hidden)." if hidden else "."
    except OSError:
        msg += " (and it cannot list it: permission denied)."
    return msg


# ---------------- drive / folder scanning ----------------
@app.get("/api/drive/roots")
def drive_roots():
    return jsonify(scanner.list_roots())


@app.post("/api/drive/start")
def drive_start():
    d = request.get_json(silent=True) or {}
    root = os.path.abspath(os.path.expanduser(d.get("path", "")))
    if not os.path.isdir(root):
        return jsonify(error=diagnose_path(root)), 400
    if not os.access(root, os.R_OK | os.X_OK):
        return jsonify(error=f"Permission denied for {root}. The app runs as "
                             f"'{_whoami()}'; run it as a user that can read this folder."), 400
    if any(j.status in ("running", "paused") for j in scanner.JOBS.values()):
        return jsonify(error="A scan is already running"), 409
    mode = "full" if d.get("mode") == "full" else "fast"
    job = scanner.start(root, mode, int(d.get("workers") or 0) or None)
    return jsonify(id=job.id), 202


def _job(job_id):
    job = scanner.JOBS.get(job_id)
    if not job:
        abort(404)
    return job


@app.get("/api/drive/<job_id>")
def drive_status(job_id):
    return jsonify(_job(job_id).summary())


@app.post("/api/drive/<job_id>/<action>")
def drive_control(job_id, action):
    job = _job(job_id)
    {"pause": job.pause, "resume": job.resume, "stop": job.cancel}.get(action, lambda: abort(400))()
    return jsonify(status=job.status)


@app.get("/api/drive/<job_id>/report")
def drive_report(job_id):
    job = _job(job_id)
    resp = jsonify(job.summary(top=5000))
    resp.headers["Content-Disposition"] = f"attachment; filename=scan-{job_id}.json"
    return resp


@app.post("/api/scan")
def start_scan():
    f = request.files.get("file")
    if not f or not f.filename:
        return jsonify(error="No file uploaded"), 400
    job_id = uuid.uuid4().hex[:12]
    name = secure_filename(f.filename) or "sample.bin"
    path = UPLOAD_DIR / f"{job_id}.sample"   # neutral extension: never executable
    f.save(path)
    JOBS[job_id] = {"status": "running", "step": "Queued", "name": name}
    threading.Thread(target=worker, args=(job_id, str(path), name), daemon=True).start()
    return jsonify(id=job_id), 202


@app.get("/api/scan/<job_id>")
def scan_status(job_id):
    job = JOBS.get(job_id)
    if job and job["status"] != "done":
        return jsonify(job)
    with db() as con:
        row = con.execute("SELECT result FROM scans WHERE id=?", (job_id,)).fetchone()
    if not row:
        abort(404)
    return jsonify(status="done", result=json.loads(row["result"]))


@app.get("/api/history")
def history():
    with db() as con:
        rows = con.execute("SELECT id,name,sha256,verdict,score,created FROM scans "
                           "ORDER BY created DESC LIMIT 100").fetchall()
    return jsonify([dict(r) for r in rows])


@app.get("/api/stats")
def stats():
    with db() as con:
        rows = con.execute("SELECT verdict, COUNT(*) c FROM scans GROUP BY verdict").fetchall()
    return jsonify({r["verdict"]: r["c"] for r in rows})


@app.delete("/api/scan/<job_id>")
def delete_scan(job_id):
    with _lock, db() as con:
        con.execute("DELETE FROM scans WHERE id=?", (job_id,))
    return "", 204


init_db()

if __name__ == "__main__":
    if len(sys.argv) >= 3 and sys.argv[1] == "scan":
        print(json.dumps(analyzer.analyze(sys.argv[2]), indent=2))
        sys.exit(0)
    # Local-only by default: this service accepts malware samples, don't expose it.
    app.run(host=os.environ.get("HOST", "127.0.0.1"),
            port=int(os.environ.get("PORT", 5000)), debug=False)