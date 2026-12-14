"""Cross-platform static malware analyzer (Linux / macOS / Windows).

Refactor of the original CLI script:
  * no shell calls (`file`, `strings`) -> pure Python
  * external tools found via shutil.which, all optional
  * returns plain dicts so Flask / CLI / tests can all use it
  * secrets come from environment variables, never from source
"""
import hashlib
import math
import os
import platform
import re
import shutil
import subprocess
from collections import defaultdict
from datetime import datetime, timezone

try:
    import yara
except ImportError:
    yara = None
try:
    import pefile
except ImportError:
    pefile = None
try:
    import ssdeep
except ImportError:
    ssdeep = None
try:
    import requests
except ImportError:
    requests = None

SYSTEM = platform.system()  # 'Linux' | 'Darwin' | 'Windows'

CONFIG = {
    "VT_API_KEY": os.environ.get("VT_API_KEY", ""),
    "YARA_RULES_FILE": os.environ.get("YARA_RULES_FILE", "malware_rules.yar"),
    "CAPA_RULES": os.environ.get("CAPA_RULES", ""),      # optional: path to capa-rules
    "CAPA_SIGS": os.environ.get("CAPA_SIGS", ""),        # optional: path to capa sigs
    "MAX_SCORE": 10,
    "MALICIOUS_THRESHOLD": 7,
    "SUSPICIOUS_THRESHOLD": 4,
    "MAX_FILE_SIZE": 512 * 1024 * 1024,
    "TOOL_TIMEOUT": 300,
}

SUSPICIOUS_IMPORTS = {
    "process_injection": ["VirtualAllocEx", "CreateRemoteThread", "WriteProcessMemory",
                          "OpenProcess", "VirtualProtectEx", "NtCreateThreadEx"],
    "persistence": ["RegSetValue", "RegSetValueEx", "RegCreateKey", "RegCreateKeyEx", "CreateService"],
    "execution": ["WinExec", "ShellExecute", "ShellExecuteA", "ShellExecuteW", "CreateProcess"],
    "evasion": ["IsDebuggerPresent", "CheckRemoteDebuggerPresent", "NtQueryInformationProcess"],
    "network": ["WSAStartup", "URLDownloadToFile", "URLDownloadToFileA", "InternetOpen",
                "InternetOpenA", "InternetOpenUrlA", "WinHttpOpen"],
    "crypto": ["CryptEncrypt", "CryptDecrypt", "CryptHashData"],
    "keylogging": ["GetAsyncKeyState", "GetKeyState", "SetWindowsHookEx", "SetWindowsHookExA"],
}
HIGH_SEV = {"process_injection", "keylogging"}

STRING_PATTERNS = {
    "urls": r"https?://[\w.\-/%?=&]+",
    "ips": r"\b(?:\d{1,3}\.){3}\d{1,3}\b",
    "executables": r"(?:cmd|powershell|wscript|cscript)\.exe",
    "suspicious_apis": r"CreateRemoteThread|VirtualAllocEx|regsvr32|\.onion",
    "script": r"eval\(|ActiveXObject|WScript\.Shell",
    "registry": r"HKEY_|CurrentVersion\\Run",
}


def find_tool(*names):
    for n in names:
        p = shutil.which(n)
        if p:
            return p
    return None


def run_cmd(cmd, timeout=None):
    """Run a command as an argument list (never through a shell)."""
    kw = {}
    if SYSTEM == "Windows":
        kw["creationflags"] = 0x08000000  # CREATE_NO_WINDOW
    return subprocess.run(cmd, capture_output=True, text=True, errors="replace",
                          timeout=timeout or CONFIG["TOOL_TIMEOUT"], **kw)


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in counts if c)


def detect_type(head: bytes) -> str:
    if head[:2] == b"MZ":
        return "PE (Windows executable)"
    if head[:4] == b"\x7fELF":
        return "ELF (Linux executable)"
    if head[:4] in (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe",
                    b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe"):
        return "Mach-O (macOS executable)"
    if head[:4] == b"%PDF":
        return "PDF document"
    if head[:8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1":
        return "OLE2 / legacy Office document"
    if head[:4] == b"PK\x03\x04":
        return "ZIP container (zip / docx / jar / apk ...)"
    if head[:2] == b"#!":
        return "Script (shebang)"
    return "Unknown / data"


_RULES = None
_BAD = None


def get_rules(rules_file):
    """Compile YARA rules once per process (not once per file)."""
    global _RULES
    if _RULES is None:
        _RULES = yara.compile(rules_file)
    return _RULES


def known_bad():
    """Optional local blocklist: one SHA256 per line in KNOWN_BAD_FILE."""
    global _BAD
    if _BAD is None:
        _BAD = set()
        f = os.environ.get("KNOWN_BAD_FILE", "known_bad_sha256.txt")
        if os.path.exists(f):
            with open(f) as fh:
                _BAD = {l.strip().lower() for l in fh if len(l.strip()) == 64}
    return _BAD


class Analyzer:
    def __init__(self, path, progress=None, mode="full"):
        self.mode = mode
        self.path = path
        self.progress = progress or (lambda msg: None)
        self.size = os.path.getsize(path)
        self.r = {
            "file": {"name": os.path.basename(path), "size": self.size},
            "hashes": {}, "detections": [], "tools": {}, "limitations": [],
            "context": {}, "mitre": [], "recommendations": [],
            "raw_score": 0, "score": 0, "confidence": 0, "verdict": "UNKNOWN",
        }

    # ---- helpers -----------------------------------------------------
    def add(self, **d):
        d.setdefault("score", 0)
        self.r["detections"].append(d)

    def tool(self, name, status, note=""):
        self.r["tools"][name] = {"status": status, "note": note}

    # ---- steps -------------------------------------------------------
    def file_info(self):
        with open(self.path, "rb") as f:
            head = f.read(16)
        self.r["file"]["type"] = detect_type(head)
        self.r["file"]["magic"] = head.hex()
        self.r["file"]["platform_scan"] = SYSTEM

    def hashes(self):
        md5, sha1, sha256 = hashlib.md5(), hashlib.sha1(), hashlib.sha256()
        with open(self.path, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                md5.update(chunk); sha1.update(chunk); sha256.update(chunk)
        self.r["hashes"] = {"md5": md5.hexdigest(), "sha1": sha1.hexdigest(),
                            "sha256": sha256.hexdigest()}
        if self.r["hashes"]["sha256"] in known_bad():
            self.add(type="known_bad_hash", signature="local blocklist", score=30)
        if ssdeep and self.mode != "fast":
            try:
                self.r["hashes"]["ssdeep"] = ssdeep.hash_from_file(self.path)
                self.tool("ssdeep", "ok")
            except Exception as e:
                self.tool("ssdeep", "error", str(e))
        elif self.mode != "fast":
            self.tool("ssdeep", "missing", "pip install ssdeep")

    def strings(self):
        with open(self.path, "rb") as f:
            data = f.read((2 if self.mode == "fast" else 64) * 1024 * 1024)
        found = re.findall(rb"[\x20-\x7e]{6,}", data)
        found += [s.decode("utf-16le", "ignore").encode() for s in
                  re.findall(rb"(?:[\x20-\x7e]\x00){6,}", data)]
        strs = [s.decode("ascii", "ignore") for s in found]
        self.r["file"]["strings_count"] = len(strs)
        self.r["file"]["entropy"] = round(entropy(data[:8 * 1024 * 1024]), 2)
        hits = defaultdict(list)
        for s in strs:
            for cat, pat in STRING_PATTERNS.items():
                if re.search(pat, s, re.I) and len(hits[cat]) < 25:
                    hits[cat].append(s[:200])
        if hits:
            total = sum(len(v) for v in hits.values())
            self.add(type="suspicious_strings", count=total, details=dict(hits),
                     score=round(min(2, total / 50), 2))

    def yara_scan(self):
        rules_file = CONFIG["YARA_RULES_FILE"]
        if not yara:
            return self.tool("yara", "missing", "pip install yara-python")
        if not os.path.exists(rules_file):
            return self.tool("yara", "missing", f"rules file not found: {rules_file}")
        try:
            matches = get_rules(rules_file).match(self.path)
            for m in matches:
                self.add(type="yara", rule=m.rule, description=m.meta.get("description", ""),
                         tags=list(m.tags), score=2)
            self.tool("yara", "ok", f"{len(matches)} match(es)")
        except Exception as e:
            self.tool("yara", "error", str(e))

    def pe_analysis(self):
        if self.r["file"]["type"].startswith("PE") is False:
            return
        if not pefile:
            return self.tool("pefile", "missing", "pip install pefile")
        try:
            pe = pefile.PE(self.path)
            sections = []
            for s in pe.sections:
                name = s.Name.decode("utf-8", "ignore").strip("\x00")
                ent = round(s.get_entropy(), 2)
                sections.append({"name": name, "size": s.SizeOfRawData, "entropy": ent})
                if ent > 7.0:
                    self.add(type="packing", section=name, entropy=ent, score=3)
            imports = []
            for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
                dll = entry.dll.decode("utf-8", "ignore")
                for imp in entry.imports:
                    if not imp.name:
                        continue
                    fn = imp.name.decode("utf-8", "ignore")
                    for cat, funcs in SUSPICIOUS_IMPORTS.items():
                        if fn in funcs:
                            self.add(type="suspicious_import", dll=dll, function=fn, category=cat,
                                     score=3 if cat in HIGH_SEV else 2)
                            imports.append(fn)
            self.r["context"]["pe"] = {
                "entry_point": hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint),
                "image_base": hex(pe.OPTIONAL_HEADER.ImageBase),
                "sections": sections,
            }
            pe.close()
            self.tool("pefile", "ok")
        except Exception as e:
            self.tool("pefile", "error", str(e))

    def clamav(self):
        exe = find_tool("clamscan", "clamscan.exe")
        if not exe:
            return self.tool("clamav", "missing", "install ClamAV")
        try:
            out = run_cmd([exe, "--no-summary", self.path], 120).stdout
            if "FOUND" in out:
                sig = out.split(": ")[-1].replace("FOUND", "").strip()
                self.add(type="antivirus", source="clamav", signature=sig, score=3)
            self.tool("clamav", "ok")
        except Exception as e:
            self.tool("clamav", "error", str(e))

    def defender(self):
        """Native AV: Microsoft Defender on Windows."""
        if SYSTEM != "Windows":
            return
        exe = find_tool("MpCmdRun.exe") or os.path.join(
            os.environ.get("ProgramFiles", r"C:\Program Files"), "Windows Defender", "MpCmdRun.exe")
        if not os.path.exists(exe):
            return self.tool("defender", "missing")
        try:
            res = run_cmd([exe, "-Scan", "-ScanType", "3", "-File", self.path, "-DisableRemediation"], 180)
            if res.returncode == 2:  # threat found
                m = re.search(r"Threat\s*:\s*(.+)", res.stdout)
                self.add(type="antivirus", source="defender",
                         signature=m.group(1).strip() if m else "Threat detected", score=3)
            self.tool("defender", "ok")
        except Exception as e:
            self.tool("defender", "error", str(e))

    def maldet(self):
        exe = "/usr/local/sbin/maldet"
        if SYSTEM != "Linux" or not os.path.exists(exe):
            return
        try:
            out = run_cmd([exe, "--scan-all", self.path], 300).stdout
            m = re.search(r"malware hits\s+(\d+)", out, re.I)
            if m and int(m.group(1)) > 0:
                self.add(type="antivirus", source="maldet", signature="LMD hit", score=3)
            self.tool("maldet", "ok")
        except Exception as e:
            self.tool("maldet", "error", str(e))

    def capa(self):
        exe = find_tool("capa", "capa.exe")
        if not exe:
            return self.tool("capa", "missing", "install flare-capa")
        try:
            cmd = [exe, "-vv"]
            if CONFIG["CAPA_RULES"]:
                cmd += ["-r", CONFIG["CAPA_RULES"]]
            if CONFIG["CAPA_SIGS"]:
                cmd += ["--signatures", CONFIG["CAPA_SIGS"]]
            out = run_cmd(cmd + [self.path]).stdout
            caps = [l[1:].strip() for l in out.splitlines() if l.startswith("+")]
            for c in caps[:30]:
                self.add(type="capa", capability=c, score=2)
            self.tool("capa", "ok", f"{len(caps)} capabilities")
        except Exception as e:
            self.tool("capa", "error", str(e))

    def floss(self):
        exe = find_tool("floss", "floss.exe")
        if not exe:
            return self.tool("floss", "missing", "install flare-floss")
        try:
            out = run_cmd([exe, "--only", "stack", "tight", "--", self.path]).stdout
            lines = [l.strip() for l in out.splitlines() if l.strip()]
            hits = sum(1 for l in lines for p in STRING_PATTERNS.values() if re.search(p, l, re.I))
            if hits:
                self.add(type="obfuscated_strings", count=hits, score=round(min(2, hits / 10), 2))
            self.tool("floss", "ok")
        except Exception as e:
            self.tool("floss", "error", str(e))

    def virustotal(self):
        key = CONFIG["VT_API_KEY"]
        if not key:
            return self.tool("virustotal", "missing", "set VT_API_KEY env var")
        if not requests:
            return self.tool("virustotal", "missing", "pip install requests")
        try:
            resp = requests.get(
                f"https://www.virustotal.com/api/v3/files/{self.r['hashes']['sha256']}",
                headers={"x-apikey": key}, timeout=30)
            if resp.status_code == 200:
                stats = resp.json()["data"]["attributes"]["last_analysis_stats"]
                mal, total = stats["malicious"], sum(stats.values())
                self.r["context"]["virustotal"] = {"malicious": mal, "total": total}
                if mal:
                    self.add(type="antivirus", source="virustotal", detections=f"{mal}/{total}",
                             score=round(min(5, mal / 10), 2))
                self.tool("virustotal", "ok", f"{mal}/{total}")
            elif resp.status_code == 404:
                self.tool("virustotal", "ok", "hash unknown to VT")
            else:
                self.tool("virustotal", "error", f"HTTP {resp.status_code}")
        except Exception as e:
            self.tool("virustotal", "error", str(e))

    # ---- scoring -----------------------------------------------------
    def finalize(self):
        dets = self.r["detections"]
        # Cap per-type contribution: legitimate software imports many "suspicious" APIs,
        # so import/string heuristics alone must never reach MALICIOUS.
        caps = {"suspicious_import": 5, "suspicious_strings": 2, "obfuscated_strings": 2,
                "capa": 4, "packing": 3, "yara": 6}
        by = defaultdict(float)
        for d in dets:
            by[d["type"]] += d.get("score", 0)
        raw = sum(min(v, caps.get(t, v)) for t, v in by.items())
        norm = 0 if raw <= 0 else min(CONFIG["MAX_SCORE"],
                                      CONFIG["MAX_SCORE"] * math.log(raw + 1) / math.log(31))
        norm = round(norm, 2)
        ok_tools = sum(1 for t in self.r["tools"].values() if t["status"] == "ok")
        types = {d["type"] for d in dets}
        conf = min(100, 20 + ok_tools * 12 + len(types) * 8)
        self.r.update(raw_score=round(raw, 2), score=norm, confidence=conf)
        self.r["verdict"] = ("MALICIOUS" if norm >= CONFIG["MALICIOUS_THRESHOLD"]
                             else "SUSPICIOUS" if norm >= CONFIG["SUSPICIOUS_THRESHOLD"] else "CLEAN")

        cats = {d.get("category") for d in dets if d["type"] == "suspicious_import"}
        tactic_map = {"process_injection": ["Defense Evasion", "Privilege Escalation"],
                      "persistence": ["Persistence"], "evasion": ["Defense Evasion"],
                      "network": ["Command and Control"], "keylogging": ["Credential Access"],
                      "execution": ["Execution"], "crypto": ["Defense Evasion"]}
        self.r["mitre"] = sorted({t for c in cats for t in tactic_map.get(c, [])})
        rec = self.r["recommendations"]
        if "process_injection" in cats:
            rec.append("Monitor cross-process memory writes and remote thread creation.")
        if "persistence" in cats:
            rec.append("Monitor Run keys, services and scheduled tasks.")
        if "keylogging" in cats:
            rec.append("Monitor keyboard hooks (SetWindowsHookEx / GetAsyncKeyState).")
        if "packing" in types:
            rec.append("High-entropy sections: write a YARA rule and consider unpacking.")
        if "urls" in next((d["details"] for d in dets if d["type"] == "suspicious_strings"), {}):
            rec.append("Review embedded URLs and block at the proxy/DNS if confirmed.")

        lim = self.r["limitations"]
        lim.append("Static analysis only; no sandbox/dynamic execution.")
        lim += [f"{n}: {t['note'] or t['status']}" for n, t in self.r["tools"].items()
                if t["status"] in ("missing", "error")]
        if "packing" in types:
            lim.append("File appears packed; static analysis may miss hidden behavior.")

    # ---- driver ------------------------------------------------------
    def run(self):
        self.r["started"] = datetime.now(timezone.utc).isoformat()
        if self.size > CONFIG["MAX_FILE_SIZE"]:
            self.r.update(verdict="ERROR", error="File too large")
            return self.r
        steps = [("File info", self.file_info), ("Hashing", self.hashes),
                 ("Strings", self.strings), ("YARA", self.yara_scan),
                 ("PE analysis", self.pe_analysis), ("ClamAV", self.clamav),
                 ("Defender", self.defender), ("Maldet", self.maldet),
                 ("capa", self.capa), ("FLOSS", self.floss),
                 ("VirusTotal", self.virustotal)]
        if self.mode == "fast":
            keep = {"File info", "Hashing", "Strings", "YARA", "PE analysis"}
            steps = [st for st in steps if st[0] in keep]
        for label, fn in steps:
            self.progress(label)
            try:
                fn()
            except Exception as e:
                self.tool(label, "error", str(e))
        self.finalize()
        self.r["finished"] = datetime.now(timezone.utc).isoformat()
        return self.r


def analyze(path, progress=None, mode="full"):
    return Analyzer(path, progress, mode).run()
