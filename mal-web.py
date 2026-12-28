#!/usr/bin/env python3
"""
Malware Analyzer - Web GUI (single file, Flask) with Single File + Directory Path Scanning
==========================================================================================
Put this file next to `enhanced_malware_analyzer.py` and run:

    pip install flask
    python web_gui.py                       # http://127.0.0.1:8080

Features: single-file upload, server-side directory path scanning (e.g. /home/KYGnus
or /tmp), ZIP archive scanning, live per-tool logs, progress bar, full visual report
(verdict gauge, entropy map, score breakdown, detections, MITRE, IOCs, AI results,
auto-generated YARA), per-file drill-down for directory scans, scan history,
JSON/log download.

Environment variables (all optional):
    WEB_HOST=127.0.0.1   WEB_PORT=8080      WEB_MAX_MB=200      WEB_WORKERS=1
    WEB_USER / WEB_PASS  -> enables HTTP Basic auth (REQUIRED when not binding to localhost)
    WEB_RETENTION_HOURS=24    WEB_DATA_DIR=./scan_web_data
    VT_API_KEY, ABUSECH_API_KEY, OTX_API_KEY, YARA_RULES_FILE, YARA_RULES_DIR ...

Directory scanning:
    WEB_ALLOW_DIR_PATHS=1     enable server-side directory paths (default ON in this build)
    WEB_DIR_ROOTS=/home,/tmp  optional comma-separated allow-list of root dirs; empty = any
    WEB_DIR_MAX_FILES=500     cap on files analyzed per directory job
    WEB_DIR_MAX_TOTAL_MB=2000 cap on total extracted size
    WEB_DIR_MAX_DEPTH=3       max recursion depth
    WEB_DIR_MAX_FILE_MB=200   per-file size cap inside a directory

Safety: uploaded files are NEVER executed. They are stored under a random job id with a
sanitised name, and deleted as soon as the scan finishes. Server-side directory scans
never modify or delete the source directory.
"""
from __future__ import annotations

import argparse
import hmac
import importlib.util
import json
import logging
import os
import re
import shutil
import sys
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

try:
    from flask import Flask, Response, abort, jsonify, request
    from werkzeug.utils import secure_filename
except ImportError:
    sys.exit("Flask is required:  pip install flask")

try:
    import mal as ema
except ImportError:
    sys.exit("enhanced_malware_analyzer.py must be in the same folder as web_gui.py")




# --------------------------------------------------------------------------- #
# Settings
# --------------------------------------------------------------------------- #
HOST = os.getenv("WEB_HOST", "127.0.0.1")
PORT = int(os.getenv("WEB_PORT", "8080"))
MAX_MB = int(os.getenv("WEB_MAX_MB", "200"))
WORKERS = max(1, int(os.getenv("WEB_WORKERS", "1")))
RETENTION_H = float(os.getenv("WEB_RETENTION_HOURS", "24"))
WEB_USER, WEB_PASS = os.getenv("WEB_USER", ""), os.getenv("WEB_PASS", "")
DATA_DIR = Path(os.getenv("WEB_DATA_DIR", "/tmp/KYGnusAV_scan_web_data")).resolve()
UPLOAD_DIR, RESULT_DIR, LOG_DIR = DATA_DIR / "/tmp/KYGnusAV_uploads", DATA_DIR / "results", DATA_DIR / "logs"
for _d in (UPLOAD_DIR, RESULT_DIR, LOG_DIR):
    _d.mkdir(parents=True, exist_ok=True)

# Directory scanning settings. Server-side paths are enabled by default in this build;
# optionally restrict to specific roots with WEB_DIR_ROOTS (comma-separated absolute paths).
ALLOW_DIR_PATHS = os.getenv("WEB_ALLOW_DIR_PATHS", "1") == "1"
DIR_ROOTS = [Path(p.strip()).resolve() for p in os.getenv("WEB_DIR_ROOTS", "").split(",") if p.strip()]
DIR_MAX_FILES = int(os.getenv("WEB_DIR_MAX_FILES", "500"))
DIR_MAX_TOTAL_MB = int(os.getenv("WEB_DIR_MAX_TOTAL_MB", "2000"))
DIR_MAX_DEPTH = int(os.getenv("WEB_DIR_MAX_DEPTH", "3"))
DIR_MAX_FILE_MB = int(os.getenv("WEB_DIR_MAX_FILE_MB", str(MAX_MB)))

TOTAL_STEPS = 26
MAX_LOG_LINES = 6000
HF_NAME_RE = re.compile(r"^[\w.\-]+(/[\w.\-]+)?$")

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = MAX_MB * 1024 * 1024

JOBS: dict[str, dict] = {}
JOBS_LOCK = threading.Lock()
THREAD_JOBS: dict[int, dict] = {}
EXECUTOR = ThreadPoolExecutor(max_workers=WORKERS)

ema.console.record = False
ema.setup_logging(silent=True, verbose=False)


class WebAnalyzer(ema.EnhancedMalwareAnalyzer):
    """Same engine, but no terminal report - results are rendered by the browser."""

    def render_report(self):
        pass


class JobLogHandler(logging.Handler):
    def emit(self, record):
        job = THREAD_JOBS.get(record.thread)
        if not job or len(job["logs"]) >= MAX_LOG_LINES:
            return
        if record.levelno < logging.INFO and not job["verbose"]:
            return
        job["logs"].append({
            "t": time.strftime("%H:%M:%S", time.localtime(record.created)),
            "l": record.levelname[0],
            "k": record.name.split(".", 1)[-1],
            "m": record.getMessage()[:2000],
        })


_h = JobLogHandler()
_h.setLevel(logging.DEBUG)
logging.getLogger("scan").addHandler(_h)


# --------------------------------------------------------------------------- #
# Security
# --------------------------------------------------------------------------- #
@app.before_request
def _auth():
    if not (WEB_USER and WEB_PASS):
        return None
    a = request.authorization
    if a and hmac.compare_digest(a.username or "", WEB_USER) and hmac.compare_digest(a.password or "", WEB_PASS):
        return None
    return Response("Authentication required", 401, {"WWW-Authenticate": 'Basic realm="Malware Analyzer"'})


@app.after_request
def _headers(resp):
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Content-Security-Policy"] = ("default-src 'self'; style-src 'self' 'unsafe-inline'; "
                                               "script-src 'self' 'unsafe-inline'; img-src 'self' data:")
    resp.headers["Cache-Control"] = "no-store"
    return resp


@app.errorhandler(413)
def _too_big(_e):
    return jsonify(error=f"File too large (limit {MAX_MB} MB, set WEB_MAX_MB)"), 413


# --------------------------------------------------------------------------- #
# Single-file job
# --------------------------------------------------------------------------- #
def run_job(job):
    ident = threading.get_ident()
    THREAD_JOBS[ident] = job
    job["status"], job["started"] = "running", time.time()
    log_path = LOG_DIR / f"{job['id']}.log"
    fh = ema.attach_file_log(str(log_path))
    fh.addFilter(lambda r, i=ident: r.thread == i)
    try:
        an = WebAnalyzer(job["path"], args=job["args"], verbose=False, silent=True)
        job["an"] = an
        res = an.run_analysis()
        res["sections"] = an.sections
        fi = res.setdefault("file_info", {})
        fi["name"], fi["path"] = job["filename"], job["filename"]
        job["result"] = res
        job["status"] = "error" if res.get("error") else "done"
        job["error"] = res.get("error")
        (RESULT_DIR / f"{job['id']}.json").write_text(json.dumps(res, indent=2, default=str), encoding="utf-8")
    except Exception as e:  # noqa: BLE001
        job["status"], job["error"] = "error", f"{type(e).__name__}: {e}"
    finally:
        job["finished"] = time.time()
        job["an"] = None
        logging.getLogger("scan").removeHandler(fh)
        fh.close()
        THREAD_JOBS.pop(ident, None)
        shutil.rmtree(UPLOAD_DIR / job["id"], ignore_errors=True)


# --------------------------------------------------------------------------- #
# Directory scanning helpers
# --------------------------------------------------------------------------- #
def _path_allowed(p: Path) -> bool:
    """Return True if p is inside one of DIR_ROOTS (or DIR_ROOTS is empty)."""
    if not DIR_ROOTS:
        return True
    try:
        rp = p.resolve()
    except OSError:
        return False
    for root in DIR_ROOTS:
        try:
            rp.relative_to(root)
            return True
        except ValueError:
            continue
    return False


def _collect_dir(path: Path) -> list[Path]:
    """Walk a directory up to DIR_MAX_DEPTH, returning regular files."""
    files: list[Path] = []
    base = path.resolve()
    for root, dirs, names in os.walk(base):
        try:
            rel_depth = len(Path(root).relative_to(base).parts)
        except ValueError:
            continue
        if rel_depth >= DIR_MAX_DEPTH:
            dirs[:] = []  # don't descend further
        # Skip hidden / symlinked dirs
        dirs[:] = [d for d in dirs if not d.startswith(".") and not (Path(root) / d).is_symlink()]
        for n in sorted(names):
            p = Path(root) / n
            if p.is_symlink() or not p.is_file():
                continue
            try:
                if p.stat().st_size > DIR_MAX_FILE_MB * 1024 * 1024:
                    continue
            except OSError:
                continue
            files.append(p)
            if len(files) >= DIR_MAX_FILES:
                return files
    return files


def _aggregate_verdict(results: list[dict]) -> tuple[str, float, dict]:
    if not results:
        return "UNKNOWN", 0.0, {}
    counts = {"MALICIOUS": 0, "SUSPICIOUS": 0, "CLEAN": 0, "UNKNOWN": 0}
    max_score = 0.0
    for r in results:
        v = r.get("verdict", "UNKNOWN")
        counts[v] = counts.get(v, 0) + 1
        max_score = max(max_score, float(r.get("normalized_score") or 0))
    if counts["MALICIOUS"]:
        verdict = "MALICIOUS"
    elif counts["SUSPICIOUS"]:
        verdict = "SUSPICIOUS"
    elif counts["CLEAN"]:
        verdict = "CLEAN"
    else:
        verdict = "UNKNOWN"
    return verdict, max_score, counts


def run_dir_job(job: dict):
    """Analyze every file in a server-side directory and aggregate results."""
    ident = threading.get_ident()
    THREAD_JOBS[ident] = job
    job["status"] = "running"
    job["started"] = time.time()
    log_path = LOG_DIR / f"{job['id']}.log"
    fh = ema.attach_file_log(str(log_path))
    fh.addFilter(lambda r, i=ident: r.thread == i)
    try:
        src = Path(job["path"])
        files = _collect_dir(src)
        job["total_files"] = len(files)
        job["file_results"] = []
        job["current_file"] = ""
        job["current_index"] = 0

        log = logging.getLogger("scan")
        log.info("Directory scan: %s (%d file(s) discovered)", src, len(files))

        for idx, fp in enumerate(files):
            if job.get("cancelled"):
                break
            rel = str(fp.relative_to(src.resolve())) if fp.is_relative_to(src.resolve()) else fp.name
            job["current_file"] = rel
            job["current_index"] = idx + 1
            log.info("── [%d/%d] %s", idx + 1, len(files), rel)
            try:
                an = WebAnalyzer(str(fp), args=job["args"], verbose=False, silent=True)
                res = an.run_analysis()
                res["sections"] = an.sections
                fi = res.setdefault("file_info", {})
                fi["name"] = rel
                fi["path"] = rel
                entry = {
                    "relpath": rel,
                    "size": fp.stat().st_size,
                    "verdict": res.get("verdict"),
                    "score": res.get("normalized_score"),
                    "raw_score": res.get("raw_score"),
                    "confidence": res.get("confidence_score"),
                    "error": res.get("error"),
                    "detection_count": len(res.get("detections") or []),
                    "file_info": res.get("file_info"),
                    "hashes": res.get("hashes"),
                }
                per = RESULT_DIR / f"{job['id']}_{idx:04d}.json"
                per.write_text(json.dumps(res, indent=2, default=str), encoding="utf-8")
                entry["result_file"] = per.name
                job["file_results"].append(entry)
            except Exception as e:  # noqa: BLE001
                job["file_results"].append({
                    "relpath": rel, "size": fp.stat().st_size if fp.exists() else 0,
                    "verdict": "UNKNOWN", "score": 0,
                    "error": f"{type(e).__name__}: {e}",
                })

        verdict, max_score, counts = _aggregate_verdict(job["file_results"])
        job["result"] = {
            "kind": "directory",
            "verdict": verdict,
            "normalized_score": max_score,
            "raw_score": max_score,
            "confidence_score": 100 if files else 0,
            "file_count": len(files),
            "verdict_counts": counts,
            "files": job["file_results"],
            "file_info": {"name": job["filename"], "path": job["filename"], "size": 0},
        }
        job["status"] = "done"
        (RESULT_DIR / f"{job['id']}.json").write_text(
            json.dumps(job["result"], indent=2, default=str), encoding="utf-8")
    except Exception as e:  # noqa: BLE001
        job["status"], job["error"] = "error", f"{type(e).__name__}: {e}"
    finally:
        job["finished"] = time.time()
        job["current_file"] = ""
        logging.getLogger("scan").removeHandler(fh)
        fh.close()
        THREAD_JOBS.pop(ident, None)


def job_summary(j):
    r = j.get("result") or {}
    return {"id": j["id"], "filename": j["filename"], "size": j["size"],
            "status": j["status"], "created": j["created"],
            "verdict": r.get("verdict"),
            "score": r.get("normalized_score"),
            "kind": j.get("kind", "file")}


def job_view(j, since, full):
    an = j.get("an")
    finished = j["status"] in ("done", "error")
    d = job_summary(j)
    d.update(error=j.get("error"), log_total=len(j["logs"]), logs=j["logs"][since:])
    if j.get("kind") == "directory":
        total = j.get("total_files") or 1
        done = j.get("current_index") or (total if finished else 0)
        d["progress"] = {"done": done, "total": total,
                         "current": j.get("current_file") or ""}
    else:
        d["progress"] = {
            "done": TOTAL_STEPS if finished else (len(an.tool_status) if an else 0),
            "total": TOTAL_STEPS,
            "current": an._current_tool if an else ""}
    if full and finished and j.get("result"):
        d["result"] = j["result"]
        d["meta"] = {"max_score": ema.CONFIG["MAX_SCORE"],
                     "suspicious": ema.CONFIG["SUSPICIOUS_THRESHOLD"],
                     "malicious": ema.CONFIG["MALICIOUS_THRESHOLD"]}
    return d


def jdump(obj, status=200):
    return Response(json.dumps(obj, default=str), status=status, mimetype="application/json")


def tool_availability():
    has = lambda m: importlib.util.find_spec(m) is not None  # noqa: E731
    w, C = shutil.which, ema.CONFIG
    ai = has("transformers") and has("torch")
    return {
        "magika": has("magika"), "ssdeep": has("ssdeep"), "tlsh": has("tlsh"), "strings": True,
        "clamav": bool(w("clamscan")), "maldet": bool(w("maldet") or os.path.exists("/usr/local/sbin/maldet")),
        "semantics_av": bool(w("semantics-av")),
        "yara": has("yara") and (os.path.isfile(C["YARA_RULES_FILE"]) or os.path.isdir(C["YARA_RULES_DIR"] or "-")),
        "pe": has("pefile"), "lief": has("lief"), "die": bool(w("diec") or w("die")), "binwalk": bool(w("binwalk")),
        "oletools": bool(w("olevba")) or has("oletools"), "pdf": True, "capa": bool(w("capa")),
        "floss": bool(w("floss") or os.path.exists("./floss")), "pepper": os.path.exists(C["PEPPER_SCRIPT"]),
        "virustotal": bool(C["VT_API_KEY"]) and has("requests"), "malwarebazaar": bool(C["ABUSECH_API_KEY"]),
        "otx": bool(C["OTX_API_KEY"]), "behavior": True,
        "ai_zeroshot": ai, "ai_url": ai, "ai_custom": ai,
    }


# --------------------------------------------------------------------------- #
# Routes
# --------------------------------------------------------------------------- #
@app.get("/")
def index():
    return Response(INDEX_HTML, mimetype="text/html")


@app.get("/api/tools")
def api_tools():
    avail = tool_availability()
    return jsonify(tools=[{"key": k, "available": avail.get(k, False)} for k in ema.TOOL_KEYS],
                   max_mb=MAX_MB, auth=bool(WEB_USER and WEB_PASS),
                   allow_dir_paths=ALLOW_DIR_PATHS,
                   dir_roots=[str(r) for r in DIR_ROOTS])


@app.post("/api/scan")
def api_scan():
    f = request.files.get("file")
    if not f or not f.filename:
        return jsonify(error="No file uploaded"), 400
    jid = uuid.uuid4().hex[:12]
    d = UPLOAD_DIR / jid
    d.mkdir(parents=True)
    name = secure_filename(f.filename) or "sample.bin"
    path = d / name
    f.save(path)
    size = path.stat().st_size
    if size == 0:
        shutil.rmtree(d, ignore_errors=True)
        return jsonify(error="File is empty"), 400

    skip = [k.strip() for k in request.form.get("skip", "").split(",") if k.strip() in ema.TOOL_KEYS]
    hf_model = request.form.get("hf_model", "").strip()
    if hf_model and not HF_NAME_RE.match(hf_model):
        shutil.rmtree(d, ignore_errors=True)
        return jsonify(error="Invalid HuggingFace model id"), 400
    device = request.form.get("ai_device", "auto")
    args = argparse.Namespace(
        skip=skip, only=[], no_ai=request.form.get("no_ai") == "1",
        ai_device=device if device in ("auto", "cpu", "cuda") else "auto",
        hf_model=hf_model or None,
        hf_malicious_labels="malicious,malware,label_1,1,phishing,defacement",
        yara_out=None, verbose=False)
    job = {"id": jid, "filename": name, "orig_filename": f.filename, "size": size, "path": str(path),
           "kind": "file", "status": "queued", "created": time.time(), "logs": [], "result": None,
           "error": None, "args": args, "verbose": request.form.get("verbose") == "1", "an": None}
    with JOBS_LOCK:
        JOBS[jid] = job
    EXECUTOR.submit(run_job, job)
    return jdump({"id": jid, "kind": "file"}, 202)


@app.post("/api/scan-dir")
def api_scan_dir():
    """Start a directory scan from a server-side path (form field 'dir_path')."""
    if not ALLOW_DIR_PATHS:
        return jsonify(error="Server-side directory paths are disabled "
                             "(set WEB_ALLOW_DIR_PATHS=1 to enable)"), 403

    dir_path = (request.form.get("dir_path") or "").strip()
    if not dir_path:
        return jsonify(error="Missing dir_path"), 400
    # Reject obviously bad inputs early
    if "\x00" in dir_path:
        return jsonify(error="Invalid path"), 400
    src = Path(dir_path).expanduser()
    if not src.is_absolute():
        return jsonify(error="Path must be absolute (e.g. /home/KYGnus or /tmp)"), 400
    try:
        src = src.resolve()
    except OSError as e:
        return jsonify(error=f"Cannot resolve path: {e}"), 400
    if not src.exists():
        return jsonify(error=f"Path does not exist: {src}"), 400
    if not src.is_dir():
        return jsonify(error=f"Not a directory: {src}"), 400
    if not os.access(src, os.R_OK | os.X_OK):
        return jsonify(error=f"Permission denied: {src}"), 403
    if not _path_allowed(src):
        return jsonify(error=f"Path not allowed (outside WEB_DIR_ROOTS): {src}"), 403

    jid = uuid.uuid4().hex[:12]

    skip = [k.strip() for k in request.form.get("skip", "").split(",")
            if k.strip() in ema.TOOL_KEYS]
    hf_model = request.form.get("hf_model", "").strip()
    if hf_model and not HF_NAME_RE.match(hf_model):
        return jsonify(error="Invalid HuggingFace model id"), 400
    device = request.form.get("ai_device", "auto")
    args = argparse.Namespace(
        skip=skip, only=[], no_ai=request.form.get("no_ai") == "1",
        ai_device=device if device in ("auto", "cpu", "cuda") else "auto",
        hf_model=hf_model or None,
        hf_malicious_labels="malicious,malware,label_1,1,phishing,defacement",
        yara_out=None, verbose=False)

    job = {"id": jid, "filename": src.name or str(src), "size": 0, "path": str(src),
           "kind": "directory", "status": "queued", "created": time.time(),
           "logs": [], "result": None, "error": None, "args": args,
           "verbose": request.form.get("verbose") == "1",
           "total_files": 0, "current_file": "", "current_index": 0,
           "file_results": []}
    with JOBS_LOCK:
        JOBS[jid] = job
    EXECUTOR.submit(run_dir_job, job)
    return jdump({"id": jid, "kind": "directory"}, 202)


@app.get("/api/jobs")
def api_jobs():
    with JOBS_LOCK:
        items = sorted((job_summary(j) for j in JOBS.values()), key=lambda x: -x["created"])
    return jdump(items[:100])


def _get_job(jid):
    j = JOBS.get(jid)
    if not j:
        abort(404)
    return j


@app.get("/api/jobs/<jid>")
def api_job(jid):
    j = _get_job(jid)
    try:
        since = max(0, int(request.args.get("since", "0")))
    except ValueError:
        since = 0
    return jdump(job_view(j, since, request.args.get("full") == "1"))


@app.get("/api/jobs/<jid>/file/<int:idx>")
def api_job_file(jid, idx):
    j = _get_job(jid)
    if j.get("kind") != "directory":
        abort(404)
    files = j.get("file_results") or []
    if idx < 0 or idx >= len(files):
        abort(404)
    name = files[idx].get("result_file")
    if not name:
        abort(404)
    p = RESULT_DIR / name
    if not p.is_file():
        abort(404)
    return Response(p.read_text(encoding="utf-8"), mimetype="application/json")


@app.get("/api/jobs/<jid>/report.json")
def api_report(jid):
    j = _get_job(jid)
    if not j.get("result"):
        abort(404)
    fn = secure_filename(f"report_{j['filename']}.json")
    return Response(json.dumps(j["result"], indent=2, default=str), mimetype="application/json",
                    headers={"Content-Disposition": f'attachment; filename="{fn}"'})


@app.get("/api/jobs/<jid>/log.txt")
def api_log(jid):
    j = _get_job(jid)
    text = "\n".join(f"{x['t']} {x['l']} {x['k']:<13} | {x['m']}" for x in j["logs"])
    fn = secure_filename(f"log_{j['filename']}.txt")
    return Response(text, mimetype="text/plain", headers={"Content-Disposition": f'attachment; filename="{fn}"'})


@app.delete("/api/jobs/<jid>")
def api_delete(jid):
    with JOBS_LOCK:
        j = JOBS.get(jid)
        if not j:
            abort(404)
        if j["status"] in ("queued", "running"):
            return jsonify(error="Job still running"), 409
        JOBS.pop(jid)
    for p in (RESULT_DIR / f"{jid}.json", LOG_DIR / f"{jid}.log"):
        p.unlink(missing_ok=True)
    for extra in RESULT_DIR.glob(f"{jid}_*.json"):
        extra.unlink(missing_ok=True)
    return jsonify(ok=True)


def _pruner():
    while True:
        time.sleep(600)
        cutoff = time.time() - RETENTION_H * 3600
        with JOBS_LOCK:
            old = [k for k, j in JOBS.items() if j.get("finished") and j["finished"] < cutoff]
            for k in old:
                JOBS.pop(k, None)
        for k in old:
            (RESULT_DIR / f"{k}.json").unlink(missing_ok=True)
            (LOG_DIR / f"{k}.log").unlink(missing_ok=True)
            for extra in RESULT_DIR.glob(f"{k}_*.json"):
                extra.unlink(missing_ok=True)


# --------------------------------------------------------------------------- #
# Front-end
# --------------------------------------------------------------------------- #
INDEX_HTML = r"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Malware Analyzer</title>
<style>
:root{--bg:#f4f6f9;--card:#fff;--text:#1b1f24;--muted:#66707b;--line:#e2e6eb;--accent:#2563eb;--red:#dc2626;--yellow:#d97706;--green:#16a34a;--blue:#2563eb;--soft:#f0f3f7;--mono:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
@media (prefers-color-scheme:dark){:root{--bg:#0d1117;--card:#161b22;--text:#e6edf3;--muted:#8b949e;--line:#2a313b;--accent:#58a6ff;--red:#f85149;--yellow:#d29922;--green:#3fb950;--blue:#58a6ff;--soft:#1d242d}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:14px/1.45 system-ui,-apple-system,Segoe UI,Roboto,sans-serif}
header{display:flex;align-items:center;gap:12px;padding:12px 20px;border-bottom:1px solid var(--line);background:var(--card);position:sticky;top:0;z-index:5}
header h1{font-size:17px;margin:0}header .sp{flex:1}
.layout{display:grid;grid-template-columns:340px 1fr;gap:16px;padding:16px 20px;max-width:1500px;margin:0 auto}
@media(max-width:900px){.layout{grid-template-columns:1fr}}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:14px;margin-bottom:14px}
.card h3{margin:0 0 10px;font-size:13px;text-transform:uppercase;letter-spacing:.04em;color:var(--muted)}
.muted{color:var(--muted)}.small{font-size:12px}.mono{font-family:var(--mono);word-break:break-all}
button,.btn{background:var(--soft);color:var(--text);border:1px solid var(--line);border-radius:7px;padding:6px 11px;font:inherit;cursor:pointer}
button:hover{border-color:var(--accent)}button.primary{background:var(--accent);color:#fff;border-color:var(--accent)}button:disabled{opacity:.5;cursor:default}
button.danger:hover{border-color:var(--red);color:var(--red)}
.drop{border:2px dashed var(--line);border-radius:10px;padding:26px 10px;text-align:center;cursor:pointer;transition:.15s}
.drop.over,.drop:hover{border-color:var(--accent);background:var(--soft)}.drop b{display:block;font-size:15px}
.opts label{display:flex;align-items:center;gap:7px;margin:6px 0}.opts input[type=text],.opts select{width:100%;padding:6px;border:1px solid var(--line);border-radius:6px;background:var(--bg);color:var(--text)}
details>summary{cursor:pointer;color:var(--muted);margin:8px 0}
.toolgrid{display:grid;grid-template-columns:1fr 1fr;gap:2px 8px;font-size:12px}.toolgrid label{margin:2px 0}.na{opacity:.5}
.hist{list-style:none;margin:0;padding:0}.hist li{display:flex;gap:8px;align-items:center;padding:7px 4px;border-bottom:1px solid var(--line);cursor:pointer}
.hist li:hover,.hist li.sel{background:var(--soft)}.hist .fn{flex:1;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.pill{display:inline-block;padding:1px 8px;border-radius:99px;font-size:11px;font-weight:600;border:1px solid currentColor}
.c-MALICIOUS,.c-red{color:var(--red)}.c-SUSPICIOUS,.c-yellow{color:var(--yellow)}.c-CLEAN,.c-green{color:var(--green)}.c-UNKNOWN,.c-blue,.c-queued,.c-running{color:var(--blue)}.c-error{color:var(--red)}
.row{display:flex;align-items:center;gap:12px;flex-wrap:wrap}.row .sp{flex:1}
.title{font-size:18px;font-weight:700;word-break:break-all}
.verdict{font-size:30px;font-weight:800;letter-spacing:.02em}
.gauge{position:relative;height:16px;background:var(--soft);border-radius:99px;margin:10px 0 4px;overflow:hidden}
.gauge .fill{height:100%;border-radius:99px;transition:width .4s}.f-MALICIOUS{background:var(--red)}.f-SUSPICIOUS{background:var(--yellow)}.f-CLEAN{background:var(--green)}.f-UNKNOWN{background:var(--blue)}
.tick{position:absolute;top:0;bottom:0;width:2px;background:var(--text);opacity:.45}
.pbar{height:8px;background:var(--soft);border-radius:99px;overflow:hidden;margin:10px 0 4px}.pbar>div{height:100%;background:var(--accent);transition:width .4s}
.spin{width:18px;height:18px;border:3px solid var(--line);border-top-color:var(--accent);border-radius:50%;animation:sp 1s linear infinite}@keyframes sp{to{transform:rotate(360deg)}}
.tabs{display:flex;gap:4px;border-bottom:1px solid var(--line);margin-bottom:14px;flex-wrap:wrap}
.tabs button{border:none;border-bottom:2px solid transparent;border-radius:0;background:none;padding:8px 14px;color:var(--muted)}.tabs button.on{color:var(--text);border-color:var(--accent);font-weight:600}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(380px,1fr));gap:14px}.grid .card{margin:0}
table{width:100%;border-collapse:collapse}th,td{text-align:left;padding:5px 8px;border-bottom:1px solid var(--line);vertical-align:top}th{font-size:12px;color:var(--muted);font-weight:600}
td.k{color:var(--muted);white-space:nowrap;width:1%}
.bar{height:10px;background:var(--soft);border-radius:99px;overflow:hidden;min-width:80px}.bar>i{display:block;height:100%;border-radius:99px}
.bg-red{background:var(--red)}.bg-yellow{background:var(--yellow)}.bg-green{background:var(--green)}.bg-blue{background:var(--blue)}.bg-purple{background:#a855f7}
.emap{display:flex;align-items:flex-end;height:60px;gap:1px;background:var(--soft);padding:2px;border-radius:6px}.emap i{flex:1;border-radius:2px 2px 0 0;min-height:2px}
.term{background:#0b0f14;color:#d6dde6;font:12px/1.5 var(--mono);border-radius:8px;padding:10px;height:58vh;overflow:auto}
.ll{display:flex;gap:10px;white-space:pre-wrap;word-break:break-all}.lt{color:#6b7785;flex:none}.lk{color:#7aa2f7;flex:none;width:96px;overflow:hidden}.lm{flex:1}
.l-W .lm{color:#e0af68}.l-E .lm{color:#f7768e}.l-D .lm{color:#7d8793}
details.grp{border:1px solid var(--line);border-radius:8px;margin-bottom:8px;background:var(--card)}details.grp>summary{padding:9px 12px;margin:0;color:var(--text);font-weight:600}
details.grp ul{margin:0;padding:4px 12px 10px 30px}details.grp li{margin:4px 0;word-break:break-word}
.tag{font-size:11px;color:var(--muted);border:1px solid var(--line);border-radius:5px;padding:0 5px;margin-left:6px}
pre{background:var(--soft);padding:10px;border-radius:8px;overflow:auto;max-height:50vh;font:12px/1.5 var(--mono);margin:0}
.empty{text-align:center;color:var(--muted);padding:60px 10px}
@media print{header,.layout>aside,.tabs,.actions{display:none}.layout{display:block}.card{break-inside:avoid}.term{height:auto}}
</style></head><body>
<header><h1>KYGnusAV</h1><span class="muted small">A Different Perspective on Antivirus and Freedom</span><span class="sp"></span><span id="authbadge" class="pill c-green" style="display:none">🔒 auth on</span></header>
<div class="layout">
<aside>
 <div class="card"><h3>New scan</h3>
  <div class="opts" style="margin-bottom:8px">
   <label><input type="radio" name="mode" value="file" checked> Single file</label>
   <label><input type="radio" name="mode" value="path"> Directory (server path)</label>
  </div>
  <div id="filezone">
   <div id="drop" class="drop"><b>Drop a file here</b><span class="muted">or click to choose (max <span id="maxmb">?</span> MB)</span><input id="file" type="file" hidden></div>
  </div>
  <div id="pathzone" style="display:none">
   <label class="muted small" for="dirpath">Directory path on the server (absolute)</label>
   <input id="dirpath" type="text" placeholder="/home/KYGnus or /tmp" autocomplete="off" spellcheck="false">
   <div class="muted small" style="margin-top:6px">The server scans files inside this directory (hidden folders skipped). Source files are not modified.</div>
  </div>
  <div class="opts">
   <label><input type="checkbox" id="o_noai"> Disable AI / HuggingFace models</label>
   <label><input type="checkbox" id="o_verbose"> Verbose logs (raw tool output)</label>
   <details><summary>Advanced</summary>
    <label>AI device <select id="o_dev"><option>auto</option><option>cpu</option><option>cuda</option></select></label>
    <label>Custom HuggingFace model id<input type="text" id="o_hf" placeholder="user/model-name"></label>
    <div class="muted small" style="margin-top:8px">Tools to run (greyed = not installed/configured on the server):</div>
    <div class="toolgrid" id="toolgrid"></div>
   </details>
  </div>
  <button class="primary" id="go" style="width:100%;margin-top:8px" disabled>Scan</button>
  <div class="pbar" id="upbar" style="display:none"><div style="width:0"></div></div>
  <div class="small muted" id="upmsg"></div>
 </div>
 <div class="card"><h3>History</h3><ul class="hist" id="hist"></ul><div class="muted small" id="histempty">No scans yet.</div></div>
</aside>
<section id="view"><div class="empty card"><div style="font-size:42px">🛡️</div><p>Upload a file or enter a directory path (e.g. <code>/home/KYGnus</code> or <code>/tmp</code>).<br>Results and live tool logs will appear here.</p></div></section>
</div>
<script>
const $=s=>document.querySelector(s);
const esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const state={id:null,job:null,result:null,meta:null,logs:[],tab:'overview',timer:null,filter:'',auto:true,file:null,mode:'file'};
const fmtSize=n=>{const u=['B','KB','MB','GB'];let i=0;while(n>=1024&&i<3){n/=1024;i++}return (i?n.toFixed(2):n)+' '+u[i]};
const pretty=s=>String(s||'').replace(/_/g,' ');
const pill=(t,c)=>`<span class="pill c-${esc(c)}">${esc(t)}</span>`;
const ago=t=>{const s=Math.max(0,Date.now()/1000-t);return s<60?'just now':s<3600?Math.floor(s/60)+'m ago':s<86400?Math.floor(s/3600)+'h ago':Math.floor(s/86400)+'d ago'};

/* ---------- sidebar ---------- */
async function loadTools(){
  const j=await (await fetch('/api/tools')).json();
  $('#maxmb').textContent=j.max_mb; $('#authbadge').style.display=j.auth?'':'none';
  window._allowPaths=j.allow_dir_paths; window._dirRoots=j.dir_roots||[];
  $('#toolgrid').innerHTML=j.tools.map(t=>`<label class="${t.available?'':'na'}" title="${t.available?'available':'not installed / not configured'}"><input type="checkbox" data-tool="${esc(t.key)}" checked> ${esc(t.key)}</label>`).join('');
  const modePath=document.querySelector('input[name=mode][value=path]');
  const zone=document.getElementById('pathzone');
  if(!j.allow_dir_paths){ modePath.disabled=true; modePath.parentElement.style.opacity='.5'; modePath.parentElement.title='Disabled on server (WEB_ALLOW_DIR_PATHS=0)'; }
  else if(window._dirRoots.length){ $('#dirpath').placeholder=window._dirRoots[0]+' (allowed: '+window._dirRoots.join(', ')+')'; }
}
function setFile(f){state.file=f||null;updateGo()}
function updateGo(){
  if(state.mode==='path'){ $('#go').disabled=!($('#dirpath').value.trim()); }
  else { $('#go').disabled=!state.file; }
}
const drop=$('#drop'),fileIn=$('#file');
drop.onclick=()=>fileIn.click(); fileIn.onchange=()=>setFile(fileIn.files[0]);
['dragenter','dragover'].forEach(e=>drop.addEventListener(e,ev=>{ev.preventDefault();drop.classList.add('over')}));
['dragleave','drop'].forEach(e=>drop.addEventListener(e,ev=>{ev.preventDefault();drop.classList.remove('over')}));
drop.addEventListener('drop',ev=>{if(ev.dataTransfer.files[0])setFile(ev.dataTransfer.files[0])});
document.querySelectorAll('input[name=mode]').forEach(r=>r.onchange=()=>{
  state.mode=r.value;
  $('#filezone').style.display=state.mode==='file'?'':'none';
  $('#pathzone').style.display=state.mode==='path'?'':'none';
  $('#upmsg').textContent='';
  updateGo();
});
$('#dirpath').addEventListener('input',updateGo);
$('#dirpath').addEventListener('keydown',e=>{if(e.key==='Enter'&&!$('#go').disabled)$('#go').click()});

$('#go').onclick=()=>{
  let url, fd=new FormData();
  if(state.mode==='path'){
    const p=$('#dirpath').value.trim();
    if(!p)return;
    fd.append('dir_path',p);
    url='/api/scan-dir';
  } else {
    if(!state.file)return;
    fd.append('file',state.file);
    url='/api/scan';
  }
  fd.append('no_ai',$('#o_noai').checked?'1':'0'); fd.append('verbose',$('#o_verbose').checked?'1':'0');
  fd.append('ai_device',$('#o_dev').value); fd.append('hf_model',$('#o_hf').value.trim());
  fd.append('skip',[...document.querySelectorAll('#toolgrid input')].filter(i=>!i.checked).map(i=>i.dataset.tool).join(','));
  const xhr=new XMLHttpRequest();
  xhr.open('POST',url);
  $('#go').disabled=true; $('#upbar').style.display='';
  xhr.upload.onprogress=e=>{if(e.lengthComputable&&e.total){$('#upbar>div').style.width=(100*e.loaded/e.total)+'%';$('#upmsg').textContent='Uploading… '+Math.round(100*e.loaded/e.total)+'%'}};
  xhr.onload=()=>{
    $('#upbar').style.display='none'; $('#upbar>div').style.width='0';
    let j={}; try{j=JSON.parse(xhr.responseText)}catch(e){}
    if(xhr.status===202){setFile(null);fileIn.value='';openJob(j.id)}
    else{$('#upmsg').textContent='❌ '+(j.error||('HTTP '+xhr.status));updateGo()}
  };
  xhr.onerror=()=>{$('#upmsg').textContent='❌ Network error';updateGo();$('#upbar').style.display='none'};
  xhr.send(fd);
};
async function refreshHistory(){
  try{
    const items=await (await fetch('/api/jobs')).json();
    $('#histempty').style.display=items.length?'none':'';
    $('#hist').innerHTML=items.map(j=>`<li data-id="${esc(j.id)}" class="${j.id===state.id?'sel':''}"><span class="fn" title="${esc(j.filename)}">${j.kind==='directory'?'📁 ':'📄 '}${esc(j.filename)}</span>${j.verdict?pill(j.verdict,j.verdict):pill(j.status,j.status)}<span class="muted small">${ago(j.created)}</span></li>`).join('');
  }catch(e){}
}
$('#hist').onclick=e=>{const li=e.target.closest('li');if(li)openJob(li.dataset.id)};

/* ---------- job view ---------- */
function openJob(id){
  clearTimeout(state.timer);
  Object.assign(state,{id,job:null,result:null,meta:null,logs:[],tab:'logs',filter:''});
  location.hash='job='+id; renderAll(); poll(id); refreshHistory();
}
async function poll(id){
  if(state.id!==id)return;
  try{
    const r=await fetch(`/api/jobs/${id}?since=${state.logs.length}&full=1`);
    if(!r.ok)throw new Error('HTTP '+r.status);
    const j=await r.json();
    state.logs.push(...j.logs); state.job=j;
    const fin=j.status==='done'||j.status==='error';
    if(fin){state.result=j.result||null;state.meta=j.meta||null;state.tab=state.result?'overview':'logs';renderAll();refreshHistory();return}
    renderHead(); appendLogs(j.logs);
  }catch(e){ if(String(e).includes('404')){$('#view').innerHTML='<div class="card empty">Job not found (expired or server restarted).</div>';return} }
  state.timer=setTimeout(()=>poll(id),700);
}
function renderAll(){
  if(!state.id){return}
  $('#view').innerHTML=`<div id="head"></div><div class="tabs" id="tabs"></div><div id="pane"></div>`;
  renderHead(); renderTabs(); renderPane();
}
function renderHead(){
  const j=state.job; const el=$('#head'); if(!el)return;
  if(!j){el.innerHTML='<div class="card"><div class="row"><div class="spin"></div><span>Connecting…</span></div></div>';return}
  if(j.status==='queued'||j.status==='running'){
    const p=j.progress,pct=Math.round(100*p.done/(p.total||1));
    el.innerHTML=`<div class="card"><div class="row"><div><div class="title">${esc(j.filename)}</div><div class="muted">${esc(j.status)}${p.current?' · running: <b>'+esc(pretty(p.current))+'</b>':''}</div></div><span class="sp"></span><div class="spin"></div></div><div class="pbar"><div style="width:${pct}%"></div></div><div class="muted small">${p.done}/${p.total} ${j.kind==='directory'?'files':'steps'} · ${j.log_total} log lines</div></div>`;return}
  const r=state.result;
  if(!r){el.innerHTML=`<div class="card"><div class="title">${esc(j.filename)}</div><p class="c-error">❌ ${esc(j.error||'Analysis failed')}</p></div>`;return}
  const m=state.meta||{max_score:10,suspicious:4,malicious:7},v=r.verdict,s=r.normalized_score;
  const icon={MALICIOUS:'⚠️',SUSPICIOUS:'🤔',CLEAN:'✅',UNKNOWN:'❓'}[v]||'';
  el.innerHTML=`<div class="card"><div class="row"><div><div class="verdict c-${esc(v)}">${icon} ${esc(v)}</div><div class="title" style="font-size:15px">${esc(j.filename)}</div><div class="muted small">${r.kind==='directory'?`${r.file_count} files`:fmtSize(j.size)} · ${esc(r.file_info?.detected_type||'')}</div></div><span class="sp"></span>
  <div class="actions row"><a class="btn" href="/api/jobs/${esc(j.id)}/report.json">⬇ JSON</a><a class="btn" href="/api/jobs/${esc(j.id)}/log.txt">⬇ Log</a><button id="print">🖨 Print</button><button class="danger" id="del">🗑 Delete</button></div></div>
  <div class="gauge"><div class="fill f-${esc(v)}" style="width:${Math.min(100,100*s/m.max_score)}%"></div><span class="tick" style="left:${100*m.suspicious/m.max_score}%"></span><span class="tick" style="left:${100*m.malicious/m.max_score}%"></span></div>
  <div class="row small"><span><b>Threat score ${s}/${m.max_score}</b> <span class="muted">(raw ${esc(r.raw_score)})</span></span><span class="sp"></span><span>Confidence <b>${esc(r.confidence_score)}%</b></span></div>
  ${(r.verdict_reasons||[]).map(x=>`<div class="muted small">• ${esc(x)}</div>`).join('')}</div>`;
  $('#print').onclick=()=>window.print();
  $('#del').onclick=async()=>{if(confirm('Delete this scan and its report?')){await fetch('/api/jobs/'+j.id,{method:'DELETE'});location.hash='';state.id=null;$('#view').innerHTML='<div class="empty card">Deleted.</div>';refreshHistory()}};
}
function renderTabs(){
  const dir=state.result&&state.result.kind==='directory';
  const tabs=dir?[['overview','Summary'],['logs','Logs'],['raw','Raw JSON']]
    :[['overview','Overview'],['detections','Detections'],['tools','Tools'],['logs','Logs'],['raw','Raw JSON']].filter(t=>state.result||t[0]==='logs');
  $('#tabs').innerHTML=tabs.map(t=>`<button data-tab="${t[0]}" class="${state.tab===t[0]?'on':''}">${t[1]}</button>`).join('');
}
document.addEventListener('click',e=>{
  const b=e.target.closest('#tabs button'); if(b){state.tab=b.dataset.tab;renderTabs();renderPane()}
  const c=e.target.closest('[data-copy]'); if(c){navigator.clipboard?.writeText($(c.dataset.copy).innerText);c.textContent='Copied ✓';setTimeout(()=>c.textContent='Copy',1200)}
  const d=e.target.closest('[data-drill]');
  if(d){
    const i=+d.dataset.drill;
    fetch(`/api/jobs/${state.id}/file/${i}`).then(r=>r.json()).then(res=>{
      const w=window.open('','_blank');
      w.document.write(`<pre style="font:12px/1.4 monospace">${esc(JSON.stringify(res,null,2))}</pre>`);
      w.document.title=state.job?.result?.files?.[i]?.relpath||'file';
    });
  }
});
function renderPane(){
  const p=$('#pane'); if(!p)return;
  const r=state.result;
  p.innerHTML=state.tab==='logs'?paneLogs():!r?'':r.kind==='directory'?paneDirectory(r):state.tab==='overview'?paneOverview(r):state.tab==='detections'?paneDetections(r):state.tab==='tools'?paneTools(r):`<div class="card"><button data-copy="#rawjson" style="float:right">Copy</button><pre id="rawjson">${esc(JSON.stringify(r,null,2))}</pre></div>`;
  if(state.tab==='logs')bindLogs();
}

/* ---------- logs ---------- */
const logLine=l=>`<div class="ll l-${esc(l.l)}"><span class="lt">${esc(l.t)}</span><span class="lk">${esc(l.k)}</span><span class="lm">${esc(l.m)}</span></div>`;
function paneLogs(){
  const tools=[...new Set(state.logs.map(l=>l.k))];
  return `<div class="card"><div class="row" style="margin-bottom:8px"><select id="lf"><option value="">All tools</option>${tools.map(t=>`<option ${t===state.filter?'selected':''}>${esc(t)}</option>`).join('')}</select><label><input type="checkbox" id="la" ${state.auto?'checked':''}> auto-scroll</label><span class="sp"></span><button data-copy="#term">Copy</button></div><div class="term" id="term">${state.logs.filter(l=>!state.filter||l.k===state.filter).map(logLine).join('')}</div></div>`;
}
function bindLogs(){
  const t=$('#term'); if(t&&state.auto)t.scrollTop=t.scrollHeight;
  $('#lf').onchange=e=>{state.filter=e.target.value;renderPane()}; $('#la').onchange=e=>{state.auto=e.target.checked};
}
function appendLogs(lines){
  const t=$('#term'); if(!t||state.tab!=='logs'||!lines.length)return;
  t.insertAdjacentHTML('beforeend',lines.filter(l=>!state.filter||l.k===state.filter).map(logLine).join(''));
  if(state.auto)t.scrollTop=t.scrollHeight;
}

/* ---------- report panes ---------- */
const kv=rows=>`<table>${rows.filter(r=>r[1]!==undefined&&r[1]!==null&&r[1]!=='').map(r=>`<tr><td class="k">${esc(r[0])}</td><td class="${r[2]?'mono':''}">${esc(r[1])}</td></tr>`).join('')}</table>`;
const hbar=(v,max,cls)=>`<div class="bar"><i class="${cls}" style="width:${Math.max(0,Math.min(100,100*v/(max||1)))}%"></i></div>`;
const sevCls=s=>s>=2.5?'bg-red':s>=1.5?'bg-yellow':'bg-blue';
function paneDirectory(r){
  const vc=r.verdict_counts||{};
  const files=r.files||[];
  const rows=files.map((f,i)=>{
    const v=f.verdict||'UNKNOWN';
    return `<tr>
      <td class="mono small">${esc(f.relpath)}</td>
      <td>${fmtSize(f.size||0)}</td>
      <td>${pill(v,v)}</td>
      <td>${f.score!=null?Number(f.score).toFixed(1):''}</td>
      <td>${f.detection_count??''}</td>
      <td>${f.error?`<span class="c-error small">${esc(f.error)}</span>`:`<button data-drill="${i}">Details</button>`}</td>
    </tr>`}).join('');
  return `<div class="card">
    <h3>Directory summary</h3>
    <div class="row">
      <div>${pill('MALICIOUS','red')} <b>${vc.MALICIOUS||0}</b></div>
      <div>${pill('SUSPICIOUS','yellow')} <b>${vc.SUSPICIOUS||0}</b></div>
      <div>${pill('CLEAN','green')} <b>${vc.CLEAN||0}</b></div>
      <div>${pill('UNKNOWN','blue')} <b>${vc.UNKNOWN||0}</b></div>
      <span class="sp"></span>
      <div class="muted">${files.length} file(s) · max score <b>${Number(r.normalized_score||0).toFixed(1)}</b></div>
    </div>
  </div>
  <div class="card"><h3>Per-file results</h3>
    <table><tr><th>Path</th><th>Size</th><th>Verdict</th><th>Score</th><th>Detections</th><th></th></tr>
    ${rows}</table>
  </div>`;
}
function paneOverview(r){
  const fi=r.file_info||{},h=r.hashes||{},pe=(r.context||{}).pe_analysis||{},ctx=r.context||{},ca=r.comparative_analysis||{},tm=r.threat_model||{};
  const cards=[];
  cards.push(`<div class="card"><h3>File</h3>${kv([['Name',fi.name],['Size',fmtSize(fi.size||0)],['Type',fi.type],['Detected',fi.detected_type],['Magika (AI)',fi.magika?`${fi.magika.label}${typeof fi.magika.score==='number'?' ('+fi.magika.score.toFixed(2)+')':''}`:''],['Compiled',pe.compile_time],['Signed',pe.signed===undefined?'':pe.signed?'yes (unverified)':'no'],...Object.entries(pe.version_info||{})])}</div>`);
  cards.push(`<div class="card"><h3>Hashes</h3>${kv(['md5','sha1','sha256','imphash','ssdeep','tlsh'].filter(k=>h[k]).map(k=>[k.toUpperCase(),h[k],1]))}</div>`);
  const em=fi.entropy_map||[];
  cards.push(`<div class="card"><h3>Entropy map <span class="muted">(avg ${esc(fi.entropy_avg??'?')} · red = packed/encrypted)</span></h3><div class="emap">${em.map((v,i)=>`<i title="block ${i}: ${v}" style="height:${Math.max(3,v/8*100)}%;background:var(--${v<6?'green':v<7.2?'yellow':'red'})"></i>`).join('')}</div></div>`);
  cards.push(`<div class="card"><h3>Context</h3>${kv([['Origin',ctx.file_origin],['Environment',ctx.execution_environment],['Threat level',ctx.threat_landscape],['Targets',ctx.target_profile],['False-positive risk',ca.false_positive_risk],['Impact',tm.impact_assessment],['Spread',(tm.propagation_methods||[]).join(', ')]])}</div>`);
  const sb=r.score_breakdown||[];
  if(sb.length)cards.push(`<div class="card"><h3>Score breakdown</h3><table><tr><th>Type</th><th>Counted / cap</th><th></th></tr>${sb.map(b=>`<tr><td>${esc(b.type)}</td><td>${b.counted} / ${b.cap}</td><td style="width:45%">${hbar(b.counted,b.cap,sevCls(b.counted))}</td></tr>`).join('')}</table></div>`);
  const cf=r.confidence_factors||{};
  if(Object.keys(cf).length)cards.push(`<div class="card"><h3>Confidence factors</h3><table>${Object.entries(cf).map(([k,v])=>`<tr><td>${esc(k)}</td><td>${v}%</td><td style="width:45%">${hbar(v,100,'bg-green')}</td></tr>`).join('')}</table></div>`);
  const secs=(r.sections||[]).filter(s=>s.name).slice(0,40);
  if(secs.length)cards.push(`<div class="card"><h3>Sections</h3><table><tr><th>Name</th><th>Size</th><th>Flags</th><th>Entropy</th><th></th></tr>${secs.map(s=>`<tr><td class="mono">${esc(s.name)}</td><td>${esc(s.size)}</td><td>${esc(s.flags)}</td><td>${esc(s.entropy)}</td><td style="width:35%">${hbar(s.entropy,8,s.entropy<6?'bg-green':s.entropy<7?'bg-yellow':'bg-red')}</td></tr>`).join('')}</table></div>`);
  const api=Object.entries(r.api_intent_breakdown||{}).filter(([k,v])=>v.length).sort((a,b)=>b[1].length-a[1].length);
  if(api.length){const mx=api[0][1].length;cards.push(`<div class="card"><h3>API intent</h3><table>${api.map(([k,v])=>`<tr><td>${esc(pretty(k))}</td><td>${v.length}</td><td style="width:40%">${hbar(v.length,mx,'bg-purple')}</td></tr><tr><td colspan="3" class="muted small mono">${esc(v.slice(0,4).map(x=>x.split('!').pop()).join(', '))}</td></tr>`).join('')}</table></div>`)}
  if((r.ai||[]).length)cards.push(`<div class="card"><h3>🤖 AI models</h3><table><tr><th>Model</th><th>Task</th><th>Result</th><th>Score</th></tr>${r.ai.map(a=>`<tr><td class="mono">${esc(a.model)}</td><td>${esc(a.task)}</td><td>${esc(a.label)}</td><td>${esc(a.score)}</td></tr>`).join('')}</table><div class="muted small" style="margin-top:6px">AI results are experimental and low-weighted.</div></div>`);
  const tac=Object.entries(tm.tactics||{});
  if(tac.length)cards.push(`<div class="card"><h3>MITRE ATT&amp;CK</h3><table>${tac.map(([k,v])=>`<tr><td><b>${esc(k)}</b></td><td class="muted">${esc(v.slice(0,6).join(', '))}</td></tr>`).join('')}</table>${(tm.techniques||[]).length?`<table style="margin-top:8px"><tr><th>ID</th><th>Technique</th><th>Evidence</th></tr>${tm.techniques.slice(0,15).map(t=>`<tr><td class="mono">${esc(t.id)}</td><td>${esc(t.name)}</td><td class="muted">${esc(t.evidence)}</td></tr>`).join('')}</table>`:''}</div>`);
  const ioc=Object.entries(r.iocs||{}).filter(([k,v])=>v&&v.length);
  if(ioc.length)cards.push(`<div class="card"><h3>Indicators (from strings)</h3>${ioc.map(([k,v])=>`<div><b>${esc(k)}</b> <span class="muted">(${v.length})</span><div class="mono small muted">${v.slice(0,8).map(esc).join('<br>')}</div></div>`).join('<hr style="border:0;border-top:1px solid var(--line)">')}</div>`);
  const rec=r.detection_recommendations||[];
  if(rec.length)cards.push(`<div class="card"><h3>💡 Detection recommendations</h3><table>${rec.map(x=>`<tr><td>${pill(x.priority,x.priority==='High'?'red':'yellow')}</td><td>${esc(x.type)}</td><td>${esc(x.rule)}</td></tr>`).join('')}</table></div>`);
  if(r.generated_yara)cards.push(`<div class="card"><h3>🧬 Auto-generated YARA <span class="muted">(review before use)</span></h3><button data-copy="#yara" style="float:right">Copy</button><pre id="yara">${esc(r.generated_yara)}</pre></div>`);
  if((r.limitations||[]).length)cards.push(`<div class="card"><h3>⚠️ Limitations</h3><ul style="margin:0;padding-left:18px">${r.limitations.slice(0,15).map(x=>`<li>${esc(x)}</li>`).join('')}</ul></div>`);
  return `<div class="grid">${cards.join('')}</div>`;
}
function paneDetections(r){
  const d=r.detections||[]; if(!d.length)return '<div class="card c-green">✅ No detections from any tool that ran.</div>';
  const g={}; d.forEach(x=>(g[x.type]=g[x.type]||[]).push(x));
  return Object.entries(g).sort((a,b)=>b[1].reduce((s,x)=>s+x.score,0)-a[1].reduce((s,x)=>s+x.score,0)).map(([t,items],i)=>{
    const tot=items.reduce((s,x)=>s+x.score,0),avg=tot/items.length,col=avg>=2.5?'red':avg>=1.5?'yellow':'blue';
    return `<details class="grp" ${i<3?'open':''}><summary>${pill(t.toUpperCase(),col)} <span class="muted">+${tot.toFixed(1)} pts · ${items.length} item(s)</span></summary><ul>${items.map(x=>`<li><b>[${x.score>0?'+':''}${x.score.toFixed(1)}]</b> ${esc(x.summary)}<span class="tag">${esc(x.source)}</span></li>`).join('')}</ul></details>`}).join('');
}
function paneTools(r){
  const st={ok:['✅','green'],skipped:['⏭','yellow'],timeout:['⏱','red'],error:['❌','red']};
  return `<div class="card"><table><tr><th>Tool</th><th>Status</th><th>Time</th><th>Findings</th><th>Notes</th></tr>${(r.tools||[]).map(t=>`<tr><td>${esc(t.title)}</td><td class="c-${st[t.status][1]}">${st[t.status][0]} ${esc(t.status)}</td><td>${t.duration.toFixed(2)}s</td><td>${t.findings?`<b class="c-red">${t.findings}</b>`:'<span class="muted">0</span>'}</td><td class="muted">${esc(t.note)}</td></tr>`).join('')}</table></div>`;
}

/* ---------- boot ---------- */
(async function(){
  await loadTools(); refreshHistory(); setInterval(refreshHistory,10000);
  const m=location.hash.match(/job=(\w+)/); if(m)openJob(m[1]);
})();
</script></body></html>
"""


def main():
    ap = argparse.ArgumentParser(description="Malware Analyzer Web GUI")
    ap.add_argument("--host", default=HOST)
    ap.add_argument("--port", type=int, default=PORT)
    a = ap.parse_args()
    loopback = a.host in ("127.0.0.1", "localhost", "::1")
    if not loopback and not (WEB_USER and WEB_PASS):
        sys.exit("Refusing to listen on a non-local address without authentication.\n"
                 "Set WEB_USER and WEB_PASS (HTTP Basic auth), ideally behind HTTPS (reverse proxy).")
    threading.Thread(target=_pruner, daemon=True).start()
    print(f"\n  🔬 Malware Analyzer Web GUI → http://{a.host}:{a.port}   "
          f"(workers={WORKERS}, max upload={MAX_MB} MB, auth={'on' if WEB_USER else 'off'}, "
          f"dir_paths={'on' if ALLOW_DIR_PATHS else 'off'})\n")
    import watcher
    watcher.register(sys.modules[__name__])
    import uploader
    uploader.register(sys.modules[__name__])
    app.run(host=a.host, port=a.port, threaded=True)
    


if __name__ == "__main__":
    main()