"""Whole-drive / folder scanner (Linux, macOS, Windows).

Walks a path, scans every file in a process pool, and reports:
  * per-file risk percentage (score/10 * 100)
  * overall malicious %  = malicious files / scanned files
  * overall flagged %    = (malicious + suspicious) / scanned files
Nothing is deleted or modified. Files are only read.
"""
import concurrent.futures as cf
import json
import os
import threading
import time
import uuid
from pathlib import Path

import analyzer

REPORT_DIR = Path(__file__).parent / "reports"
REPORT_DIR.mkdir(exist_ok=True)

# Directories that are virtual, huge, or pointless to scan
SKIP_POSIX = ("/proc", "/sys", "/dev", "/run", "/snap", "/System/Volumes", "/Volumes",
              "/var/lib/docker", "/private/var/vm")
SKIP_WIN = ("\\windows\\winsxs", "\\$recycle.bin", "\\system volume information",
            "\\windows\\servicing", "\\windows\\installer")
# Fast mode skips media that is never executed
MEDIA_EXT = {".jpg", ".jpeg", ".png", ".gif", ".bmp", ".webp", ".mp3", ".mp4", ".mkv", ".avi",
             ".mov", ".wav", ".flac", ".ttf", ".otf", ".woff", ".woff2", ".svg", ".ico"}


def list_roots():
    if analyzer.SYSTEM == "Windows":
        import string
        return [f"{d}:\\" for d in string.ascii_uppercase if os.path.exists(f"{d}:\\")]
    return ["/", str(Path.home())]


def _skipped(path):
    p = os.path.normcase(path)
    if analyzer.SYSTEM == "Windows":
        return any(p.endswith(s) or (s + "\\") in p for s in SKIP_WIN)
    return any(p == s or p.startswith(s + "/") for s in SKIP_POSIX)


def scan_one(path, mode):
    """Runs in a worker process. Returns a small picklable summary."""
    try:
        r = analyzer.Analyzer(path, mode=mode).run()
        reasons = []
        for d in sorted(r["detections"], key=lambda x: -x.get("score", 0))[:5]:
            what = (d.get("rule") or d.get("signature") or d.get("capability")
                    or d.get("function") or d.get("section") or d.get("detections") or "")
            reasons.append(f"{d['type']}: {what}".strip(": "))
        return {"path": path, "verdict": r["verdict"], "score": r["score"],
                "pct": round(r["score"] * 10, 1), "sha256": r["hashes"].get("sha256", ""),
                "size": r["file"]["size"], "type": r["file"].get("type", ""), "reasons": reasons}
    except Exception as e:
        return {"path": path, "verdict": "ERROR", "error": str(e)}


class DriveScan:
    def __init__(self, root, mode="fast", workers=None, max_file_mb=100):
        self.id = uuid.uuid4().hex[:12]
        self.root, self.mode = root, mode
        self.workers = workers or max(1, (os.cpu_count() or 2) - 1)
        self.max_bytes = max_file_mb * 1024 * 1024
        self.status = "running"          # running | paused | done | stopped | error
        self.run_evt = threading.Event(); self.run_evt.set()
        self.stop = False
        self.c = dict(scanned=0, malicious=0, suspicious=0, clean=0, errors=0, skipped=0, bytes=0)
        self.flagged = []                # malicious + suspicious only
        self.current = ""
        self.started = time.time(); self.finished = None
        self.error = None

    # ---- controls ----
    def pause(self):
        self.run_evt.clear(); self.status = "paused"
    def resume(self):
        self.run_evt.set(); self.status = "running"
    def cancel(self):
        self.stop = True; self.run_evt.set()

    # ---- results ----
    def _harvest(self, res):
        v = res["verdict"]
        if v == "ERROR":
            self.c["errors"] += 1
            return
        self.c["scanned"] += 1
        self.c["bytes"] += res.get("size", 0)
        self.c[v.lower()] = self.c.get(v.lower(), 0) + 1
        if v in ("MALICIOUS", "SUSPICIOUS") and len(self.flagged) < 5000:
            self.flagged.append(res)

    def summary(self, top=300):
        n = self.c["scanned"] or 1
        el = (self.finished or time.time()) - self.started
        flagged = sorted(self.flagged, key=lambda x: -x["score"])
        return {
            "id": self.id, "root": self.root, "mode": self.mode, "status": self.status,
            "error": self.error, "current": self.current, "elapsed": round(el, 1),
            "files_per_sec": round(self.c["scanned"] / el, 1) if el else 0,
            "counts": self.c,
            "malicious_pct": round(self.c["malicious"] / n * 100, 3),
            "flagged_pct": round((self.c["malicious"] + self.c["suspicious"]) / n * 100, 3),
            "flagged": flagged[:top], "flagged_total": len(flagged),
        }

    # ---- main loop ----
    def _walk(self):
        for dirpath, dirnames, filenames in os.walk(self.root, followlinks=False):
            dirnames[:] = [d for d in dirnames if not _skipped(os.path.join(dirpath, d))]
            for fn in filenames:
                yield os.path.join(dirpath, fn)

    def run(self):
        try:
            inflight = set()
            with cf.ProcessPoolExecutor(self.workers) as ex:
                def drain(block):
                    nonlocal inflight
                    done, inflight = cf.wait(inflight, timeout=None if block else 0,
                                             return_when=cf.FIRST_COMPLETED)
                    for f in done:
                        try:
                            self._harvest(f.result())
                        except Exception:
                            self.c["errors"] += 1

                for path in self._walk():
                    self.run_evt.wait()
                    if self.stop:
                        break
                    try:
                        st = os.lstat(path)
                    except OSError:
                        self.c["skipped"] += 1; continue
                    import stat
                    if (not stat.S_ISREG(st.st_mode) or st.st_size == 0 or st.st_size > self.max_bytes
                            or (self.mode == "fast" and os.path.splitext(path)[1].lower() in MEDIA_EXT)):
                        self.c["skipped"] += 1; continue
                    self.current = path
                    inflight.add(ex.submit(scan_one, path, self.mode))
                    drain(block=len(inflight) >= self.workers * 4)
                while inflight:
                    drain(block=True)
            self.status = "stopped" if self.stop else "done"
        except Exception as e:
            self.status, self.error = "error", str(e)
        finally:
            self.finished = time.time()
            self.current = ""
            report = self.summary(top=5000)
            (REPORT_DIR / f"{self.id}.json").write_text(json.dumps(report, indent=2))


JOBS = {}


def start(root, mode="fast", workers=None, max_file_mb=100):
    job = DriveScan(root, mode, workers, max_file_mb)
    JOBS[job.id] = job
    threading.Thread(target=job.run, daemon=True).start()
    return job
