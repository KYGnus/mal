#!/usr/bin/env python3
"""
"Watch" checkbox for directory scans in mal-web.py.
The normal directory scan runs first; afterwards each new or changed file is
scanned on its own and added to the same report.

Enable in main() of mal-web.py:
    import watcher
    watcher.register(sys.modules[__name__])
"""
import json
import logging
import os
import stat
import threading
import time
from pathlib import Path

INTERVAL = float(os.getenv("WATCH_INTERVAL", "2"))
SETTLE = float(os.getenv("WATCH_SETTLE", "3"))   # file must be unchanged this long


def register(web):
    watches = {}  # job id -> {"stop": Event, "version": int, "scanning": set}
    lock = threading.Lock()         # guards `watches`
    result_lock = threading.Lock()  # guards updates of a job's results

    def snapshot(root):
        skip = [Path(p).resolve() for p in
                (web.DATA_DIR, web.UPLOAD_DIR, web.LOG_DIR, "/tmp/KYGnusAV_scan_logs")]
        mine = lambda p: any(p == s or s in p.parents for s in skip)  # avoid scan loops
        out = {}
        for base, dirs, names in os.walk(root):
            b = Path(base)
            if len(b.relative_to(root).parts) >= web.DIR_MAX_DEPTH:
                dirs[:] = []
            dirs[:] = [d for d in dirs if not d.startswith(".") and not mine(b / d)]
            for n in names:
                p = b / n
                try:
                    s = os.lstat(p)
                except OSError:
                    continue
                if stat.S_ISREG(s.st_mode) and not mine(p):
                    out[str(p)] = (s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns)
        return out

    def note(state, msg):
        """Show what the watcher is doing, in the terminal and in the browser."""
        state["last"] = f"{time.strftime('%H:%M:%S')} {msg}"
        print(f"[watch] {state['last']!r}", flush=True)

    def scan_one(job, state, root, path):
        """Scan a single file and merge it into the directory report."""
        ident = threading.get_ident()
        web.THREAD_JOBS[ident] = job
        fh = web.ema.attach_file_log(str(web.LOG_DIR / f"{job['id']}.log"))
        fh.addFilter(lambda r: r.thread == ident)
        rel = os.path.relpath(path, root)
        try:
            if state["stop"].is_set():
                return
            logging.getLogger("scan").info("── [watch] %s", rel)
            entry = {"relpath": rel, "size": 0, "verdict": "UNKNOWN", "score": 0}
            res = None
            try:
                entry["size"] = os.path.getsize(path)
                if entry["size"] > web.DIR_MAX_FILE_MB * 1024 * 1024:
                    raise ValueError("too large, not scanned")
                an = web.WebAnalyzer(path, args=job["args"], verbose=False, silent=True)
                res = an.run_analysis()
                res["sections"] = an.sections
                res.setdefault("file_info", {}).update(name=rel, path=rel)
                entry.update(verdict=res.get("verdict"), score=res.get("normalized_score"),
                             confidence=res.get("confidence_score"), error=res.get("error"),
                             detection_count=len(res.get("detections") or []),
                             file_info=res["file_info"], hashes=res.get("hashes"))
            except Exception as e:  # noqa: BLE001
                entry["error"] = f"{type(e).__name__}: {e}"
            with result_lock:
                files = list(job["file_results"])
                # a changed file replaces its old row; a new file is appended
                idx = next((i for i, f in enumerate(files) if f["relpath"] == rel), len(files))
                if res is not None:
                    entry["result_file"] = f"{job['id']}_{idx:04d}.json"
                    (web.RESULT_DIR / entry["result_file"]).write_text(
                        json.dumps(res, default=str), encoding="utf-8")
                files[idx:idx + 1] = [entry]
                verdict, score, counts = web._aggregate_verdict(files)
                job["file_results"] = files
                job["result"] = {**job["result"], "files": files, "file_count": len(files),
                                 "verdict": verdict, "normalized_score": score, "raw_score": score,
                                 "verdict_counts": counts, "confidence_score": 100}
                (web.RESULT_DIR / f"{job['id']}.json").write_text(
                    json.dumps(job["result"], default=str), encoding="utf-8")
                state["version"] += 1
        finally:
            state["scanning"].discard(rel)
            row = next((f for f in job["file_results"] if f["relpath"] == rel), {})
            note(state, f"{rel}: {row.get('error') or row.get('verdict') or 'scan failed, see terminal'}")
            logging.getLogger("scan").removeHandler(fh)
            fh.close()
            web.THREAD_JOBS.pop(ident, None)

    def watch(job, state):
        stop, root = state["stop"], Path(job["path"])
        try:
            # 1. let the normal scan of the existing files finish
            while job["status"] in ("queued", "running"):
                if stop.wait(1):
                    return
            if job["status"] != "done":
                return
            # 2. anything not in the baseline (or changed since) counts as new
            seen = state.pop("baseline")
            note(state, f"watching {root} ({len(seen)} files already there)")
            pending = {}
            while not stop.is_set() and job["id"] in web.JOBS:  # ends if the job is deleted
                job["finished"] = time.time()  # keeps the pruner from expiring it
                try:
                    now, snap = time.monotonic(), snapshot(root)
                except Exception as e:  # noqa: BLE001 - report and keep watching
                    note(state, f"cannot read folder: {e}")
                    stop.wait(INTERVAL)
                    continue
                state["checked"] = time.strftime("%H:%M:%S")
                for path, sig in snap.items():
                    if seen.get(path) == sig:
                        continue
                    old = pending.get(path)
                    if not old or old[0] != sig:
                        pending[path] = (sig, now)  # still being written
                        note(state, f"detected {os.path.relpath(path, root)}")
                    elif now - old[1] >= SETTLE:
                        del pending[path]
                        seen[path] = sig
                        state["scanning"].add(os.path.relpath(path, root))
                        web.EXECUTOR.submit(scan_one, job, state, root, path)
                seen = {p: s for p, s in seen.items() if p in snap}
                pending = {p: s for p, s in pending.items() if p in snap}
                stop.wait(INTERVAL)
        finally:
            stop.set()

    def api_watch(jid):
        job = web.JOBS.get(jid)
        if not job or job.get("kind") != "directory":
            web.abort(404)
        with lock:
            state = watches.get(jid)
            if web.request.method == "POST":
                if web.request.form.get("action") == "stop":
                    if state:
                        state["stop"].set()
                elif not state or state["stop"].is_set():
                    state = watches[jid] = {"stop": threading.Event(), "version": 0, "scanning": set(),
                                            "last": "", "checked": "",
                                            "baseline": snapshot(Path(job["path"]))}
                    threading.Thread(target=watch, args=(job, state), daemon=True).start()
        if not state:
            return web.jsonify(active=False, version=0, scanning=[])
        return web.jsonify(active=not state["stop"].is_set(), version=state["version"],
                           scanning=sorted(state["scanning"].copy()),
                           last=state["last"], checked=state["checked"])

    web.app.add_url_rule("/api/jobs/<jid>/watch", "api_watch", api_watch, methods=["GET", "POST"])

    # ---- UI: checkbox, status bar, live refresh ----------------------------- #
    box = ('<label class="small"><input type="checkbox" id="o_watch"> '
           '👁 Watch: keep scanning new files</label>\n  ')
    anchor = '<div class="muted small" style="margin-top:6px">The server scans'
    js = r"""<script>
(()=>{
const bar=document.createElement('div');bar.className='card';bar.style.display='none';$('#view').before(bar);
const wrap=document.createElement('div');$('#view').before(wrap);wrap.append(bar,$('#view'));
const url=id=>`/api/jobs/${id}/watch`;
// start watching right after a directory scan is accepted
const send=XMLHttpRequest.prototype.send;
XMLHttpRequest.prototype.send=function(body){
  if($('#o_watch').checked&&state.mode==='path')this.addEventListener('load',()=>{
    if(this.status===202)fetch(url(JSON.parse(this.responseText).id),{method:'POST'});
  });
  send.call(this,body);
};
let shown='',busy=false;
async function tick(){
  const id=state.id,j=state.job;
  if(busy)return;
  if(!id||!j||j.id!==id||j.kind!=='directory'){bar.style.display='none';return}
  busy=true;
  try{
    const w=await (await fetch(url(id))).json();
    bar.style.display=w.version||w.active||w.last?'':'none';
    bar.innerHTML=`👁 <b>${w.active?'Watching':'Watch stopped'}</b> <span class="muted">${w.scanning.length?'scanning '+esc(w.scanning.join(', ')):j.status==='done'?'waiting for new files':'starts after this scan'}</span> ${w.active?'<button id="w_stop">Stop</button>':''}<div class="small muted">last check ${esc(w.checked||'-')} · ${esc(w.last||'nothing new yet')}</div>`;
    const key=id+':'+w.version;
    if(j.status==='done'&&w.version&&key!==shown){
      const n=await (await fetch(`/api/jobs/${id}?since=${state.logs.length}&full=1`)).json();
      if(state.id===id){state.logs.push(...n.logs);state.job=n;state.result=n.result;shown=key;renderAll();refreshHistory()}
    }
  }catch(e){}finally{busy=false}
}
bar.onclick=e=>{if(e.target.id==='w_stop')fetch(url(state.id),{method:'POST',body:new URLSearchParams({action:'stop'})})};
setInterval(tick,2000);
})();
</script>"""
    if anchor not in web.INDEX_HTML:
        raise RuntimeError("watcher: page layout not recognised, checkbox not added")
    web.INDEX_HTML = web.INDEX_HTML.replace(anchor, box + anchor).replace("</body>", js + "</body>")