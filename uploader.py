#!/usr/bin/env python3
"""
Two-step single-file scan for mal-web.py: upload first (animated), then press Scan.

Enable in main() of mal-web.py:
    import uploader
    uploader.register(sys.modules[__name__])
"""
import argparse
import shutil
import threading
import time
import uuid

STAGE_TTL = 3600  # seconds an uploaded but never scanned file is kept


def register(web):
    staged = {}  # id -> (path, original name, size, uploaded at)
    lock = threading.Lock()

    def discard(jid):
        with lock:
            item = staged.pop(jid, None)
        if item:
            shutil.rmtree(web.UPLOAD_DIR / jid, ignore_errors=True)

    def upload():
        for old in [k for k, v in list(staged.items()) if time.time() - v[3] > STAGE_TTL]:
            discard(old)
        f = web.request.files.get("file")
        if not f or not f.filename:
            return web.jsonify(error="No file uploaded"), 400
        jid = uuid.uuid4().hex[:12]
        folder = web.UPLOAD_DIR / jid
        folder.mkdir(parents=True)
        path = folder / (web.secure_filename(f.filename) or "sample.bin")
        f.save(path)
        size = path.stat().st_size
        if size == 0:
            shutil.rmtree(folder, ignore_errors=True)
            return web.jsonify(error="File is empty"), 400
        with lock:
            staged[jid] = (path, f.filename, size, time.time())
        return web.jsonify(id=jid, name=path.name, size=size)

    def start(jid):
        form = web.request.form
        hf = form.get("hf_model", "").strip()
        if hf and not web.HF_NAME_RE.match(hf):
            return web.jsonify(error="Invalid HuggingFace model id"), 400
        with lock:
            item = staged.pop(jid, None)
        if not item or not item[0].is_file():
            return web.jsonify(error="Upload expired, please choose the file again"), 404
        path, original, size, _ = item
        device = form.get("ai_device", "auto")
        args = argparse.Namespace(
            skip=[k for k in form.get("skip", "").split(",") if k in web.ema.TOOL_KEYS],
            only=[], no_ai=form.get("no_ai") == "1",
            ai_device=device if device in ("auto", "cpu", "cuda") else "auto",
            hf_model=hf or None,
            hf_malicious_labels="malicious,malware,label_1,1,phishing,defacement",
            yara_out=None, verbose=False)
        job = {"id": jid, "filename": path.name, "orig_filename": original, "size": size,
               "path": str(path), "kind": "file", "status": "queued", "created": time.time(),
               "logs": [], "result": None, "error": None, "args": args,
               "verbose": form.get("verbose") == "1", "an": None}
        with web.JOBS_LOCK:
            web.JOBS[jid] = job
        web.EXECUTOR.submit(web.run_job, job)
        return web.jsonify(id=jid), 202

    def remove(jid):
        discard(jid)
        return web.jsonify(ok=True)

    web.app.add_url_rule("/api/upload", "up_add", upload, methods=["POST"])
    web.app.add_url_rule("/api/upload/<jid>", "up_del", remove, methods=["DELETE"])
    web.app.add_url_rule("/api/upload/<jid>/scan", "up_scan", start, methods=["POST"])
    web.INDEX_HTML = web.INDEX_HTML.replace("</head>", CSS + "</head>").replace("</body>", JS + "</body>")


CSS = """<style>
.upc{display:flex;gap:10px;align-items:center;margin-top:10px;padding:10px;border:1px solid var(--line);border-radius:10px;animation:upin .35s ease-out}
.upc.ok{border-color:var(--green);animation:upok .6s ease-out}.upc.bad{border-color:var(--red)}
.upc .info{flex:1;min-width:0}.upc .nm{font-weight:600;word-break:break-all}
.upc svg{width:34px;height:34px;flex:none;fill:none;stroke:var(--green);stroke-width:3;stroke-linecap:round}
.upc svg *{stroke-dasharray:100;stroke-dashoffset:100;animation:updraw .5s ease-out forwards}
.upc svg path{animation-delay:.35s}
@keyframes upin{from{opacity:0;transform:translateY(-8px)}}
@keyframes upok{40%{transform:scale(1.04);box-shadow:0 0 0 5px rgba(63,185,80,.2)}}
@keyframes updraw{to{stroke-dashoffset:0}}
@media(prefers-reduced-motion:reduce){.upc,.upc *{animation-duration:.01ms!important;animation-delay:0s!important}}
</style>"""

JS = r"""<script>
(()=>{
const box=document.createElement('div');$('#filezone').append(box);
const original=$('#go').onclick;
let xhr=null,ready=null;
function clear(remove){
  if(xhr){xhr.abort();xhr=null}
  if(ready&&remove)fetch('/api/upload/'+ready,{method:'DELETE'});
  ready=null;state.file=null;box.innerHTML='';updateGo();
}
function card(cls,icon,name,note){
  box.innerHTML=`<div class="upc ${cls}" role="status">${icon}<div class="info"><div class="nm">${esc(name)}</div><div class="small muted" id="upn">${esc(note)}</div>${cls?'':'<div class="pbar"><div id="upp" style="width:0"></div></div>'}</div><button title="Remove" id="upx">✕</button></div>`;
  $('#upx').onclick=()=>clear(true);
}
window.setFile=f=>{
  clear(true);$('#upmsg').textContent='';
  if(!f)return;
  card('','<div class="spin"></div>',f.name,'Uploading…');
  const x=xhr=new XMLHttpRequest(),fd=new FormData();fd.append('file',f);
  x.open('POST','/api/upload');
  x.upload.onprogress=e=>{if(x===xhr&&e.total){const p=Math.round(100*e.loaded/e.total);$('#upp').style.width=p+'%';$('#upn').textContent='Uploading… '+p+'%'}};
  x.onload=()=>{
    if(x!==xhr)return;
    xhr=null;fileIn.value='';
    let j={};try{j=JSON.parse(x.responseText)}catch(e){}
    if(x.status!==200){card('bad','❌',f.name,j.error||'HTTP '+x.status);return}
    ready=j.id;state.file={id:j.id};
    card('ok','<svg viewBox="0 0 36 36" aria-hidden="true"><circle cx="18" cy="18" r="15" pathLength="100"/><path d="M11 18l5 5 9-10" pathLength="100"/></svg>',j.name,`File uploaded (${fmtSize(j.size)}). Press Scan to start.`);
    updateGo();
  };
  x.onerror=()=>{if(x===xhr){xhr=null;card('bad','❌',f.name,'Network error')}};
  x.send(fd);
};
$('#go').onclick=async()=>{
  if(state.mode==='path')return original();
  if(!ready)return;
  $('#go').disabled=true;
  const body=new URLSearchParams({no_ai:$('#o_noai').checked?'1':'0',verbose:$('#o_verbose').checked?'1':'0',
    ai_device:$('#o_dev').value,hf_model:$('#o_hf').value.trim(),
    skip:[...document.querySelectorAll('#toolgrid input')].filter(i=>!i.checked).map(i=>i.dataset.tool).join(',')});
  try{
    const r=await fetch(`/api/upload/${ready}/scan`,{method:'POST',body}),j=await r.json();
    if(r.status===202){clear(false);openJob(j.id);return}
    if(r.status===404)clear(false);
    $('#upmsg').textContent='❌ '+(j.error||'HTTP '+r.status);
  }catch(e){$('#upmsg').textContent='❌ Network error'}
  updateGo();
};
})();
</script>"""