#!/usr/bin/env python3
"""
Enhanced Malware Analyzer v3
============================
Static deep-scan of files with per-tool logging, a rich terminal report
(tables, bars, entropy map, trees), optional HTML/JSON export, and optional AI
(Google Magika + HuggingFace transformers).

Required   : pip install rich
Recommended: pip install pefile yara-python requests ssdeep python-tlsh lief magika
AI (opt.)  : pip install transformers torch
Optional CLI tools (auto-detected): clamscan, maldet, capa, floss, diec (Detect It Easy),
                                    binwalk, olevba (oletools), exiftool, file, semantics-av

API keys are read from environment variables (never hard-code them):
    VT_API_KEY, ABUSECH_API_KEY (MalwareBazaar), OTX_API_KEY (AlienVault OTX)
"""
from __future__ import annotations

import argparse
import functools
import hashlib
import importlib.util
import json
import logging
import math
import os
import re
import shlex
import shutil
import subprocess
import sys
import time
import traceback
import zipfile
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

try:
    from rich import box
    from rich.console import Console, Group
    from rich.logging import RichHandler
    from rich.markup import escape
    from rich.panel import Panel
    from rich.table import Table
    from rich.text import Text
    from rich.tree import Tree
except ImportError:
    sys.exit("This script needs the 'rich' package:  pip install rich")


def _opt(name):
    try:
        return __import__(name)
    except Exception:
        return None


yara = _opt("yara")
pefile = _opt("pefile")
requests = _opt("requests")
ssdeep = _opt("ssdeep")
tlsh = _opt("tlsh")
lief = _opt("lief")

console = Console(record=True, highlight=False)

# --------------------------------------------------------------------------- #
# Configuration
# --------------------------------------------------------------------------- #
TOOL_KEYS = [
    "magika", "ssdeep", "tlsh", "strings", "clamav", "maldet", "semantics_av",
    "yara", "pe", "lief", "die", "binwalk", "oletools", "pdf", "capa", "floss",
    "pepper", "virustotal", "malwarebazaar", "otx", "behavior",
    "ai_zeroshot", "ai_url", "ai_custom",
]
CORE_KEYS = {"fileinfo", "hashes"}

CONFIG = {
    "VT_API_KEY": os.getenv("VT_API_KEY", ""),
    "ABUSECH_API_KEY": os.getenv("ABUSECH_API_KEY", ""),
    "OTX_API_KEY": os.getenv("OTX_API_KEY", ""),
    "YARA_RULES_FILE": os.getenv("YARA_RULES_FILE", "./malware_rules.yar"),
    "YARA_RULES_DIR": os.getenv("YARA_RULES_DIR", ""),
    "CAPA_RULES": os.getenv("CAPA_RULES", "capa-rules"),
    "CAPA_SIGS": os.getenv("CAPA_SIGS", "capa-rules/sigs/"),
    "PEPPER_SCRIPT": os.getenv("PEPPER_SCRIPT", "pepper.py"),
    "MAX_SCORE": 10,
    "MALICIOUS_THRESHOLD": 7,
    "SUSPICIOUS_THRESHOLD": 4,
    "MAX_FILE_SIZE": 10000 * 1024 * 1024,
    "STRINGS_MAX_BYTES": 128 * 1024 * 1024,
    "TLSH_MAX_BYTES": 256 * 1024 * 1024,
    "ENABLED": {k: True for k in TOOL_KEYS},
    "TIMEOUTS": {"clamav": 120, "maldet": 300, "semantics_av": 120, "capa": 600,
                 "floss": 600, "pepper": 300, "die": 60, "binwalk": 200,
                 "oletools": 200, "http": 30},
    # Max points one detection *type* may contribute, so noisy categories can't dominate.
    "CATEGORY_CAPS": {
        "antivirus": 12, "yara": 6, "capa": 5, "suspicious_import": 6, "packing": 4,
        "pe_anomaly": 4, "suspicious_strings": 3.5, "obfuscated_strings": 2,
        "ai_model": 3, "file_type_mismatch": 3, "threat_intel": 6, "macro": 6,
        "pdf": 4, "embedded": 3, "packer": 2.5, "suspicious_permissions": 1.5,
        "_default": 5,
    },
    "AI": {
        "ZEROSHOT_MODEL": "facebook/bart-large-mnli",
        "URL_MODEL": "elftsdmr/malware-url-detect",
        "ZEROSHOT_LABELS": [
            "malicious software code or commands", "ransomware note",
            "phishing or credential theft", "legitimate benign software text",
        ],
    },
}

VERDICTS = {
    "MALICIOUS": ("red", "⚠️ ", "MALICIOUS - strong indicators of malicious code. Do not execute; isolate the file."),
    "SUSPICIOUS": ("yellow", "🤔", "SUSPICIOUS - concerning traits. Needs manual review / sandbox detonation."),
    "CLEAN": ("green", "✅", "CLEAN - no significant indicators from the tools that ran (not a guarantee of safety)."),
    "UNKNOWN": ("blue", "❓", "UNKNOWN - analysis failed or incomplete. Review manually."),
}

# --------------------------------------------------------------------------- #
# API intelligence (single source of truth for imports -> category/tactic/weight)
# --------------------------------------------------------------------------- #
API_CATEGORIES = {
    "process_injection": {"weight": 1.5, "tactics": ["Defense Evasion", "Privilege Escalation"], "apis": {
        "virtualallocex", "writeprocessmemory", "readprocessmemory", "createremotethread",
        "createremotethreadex", "ntcreatethreadex", "rtlcreateuserthread", "virtualprotectex",
        "queueuserapc", "setthreadcontext", "ntunmapviewofsection", "ntwritevirtualmemory",
        "openprocess", "ptrace"}},
    "persistence": {"weight": 1.0, "tactics": ["Persistence"], "apis": {
        "regsetvalue", "regsetvalueex", "regcreatekey", "regcreatekeyex", "createservice", "startservice"}},
    "evasion": {"weight": 1.0, "tactics": ["Defense Evasion"], "apis": {
        "isdebuggerpresent", "checkremotedebuggerpresent", "ntqueryinformationprocess",
        "outputdebugstring", "ntsetinformationthread"}},
    "network": {"weight": 0.4, "tactics": ["Command and Control"], "apis": {
        "wsastartup", "socket", "connect", "send", "recv", "urldownloadtofile", "internetopen",
        "internetconnect", "internetopenurl", "internetreadfile", "httpopenrequest",
        "httpsendrequest", "winhttpopen", "winhttpconnect", "gethostbyname", "getaddrinfo"}},
    "crypto": {"weight": 0.4, "tactics": ["Impact"], "apis": {
        "cryptencrypt", "cryptdecrypt", "crypthashdata", "cryptacquirecontext", "bcryptencrypt",
        "bcryptdecrypt", "cryptgenkey", "cryptimportkey"}},
    "keylogging": {"weight": 1.5, "tactics": ["Credential Access", "Collection"], "apis": {
        "getasynckeystate", "getkeystate", "getkeyboardstate", "setwindowshook", "setwindowshookex",
        "getclipboarddata", "openclipboard"}},
    "execution": {"weight": 0.8, "tactics": ["Execution"], "apis": {
        "winexec", "shellexecute", "shellexecuteex", "createprocess", "createprocessasuser",
        "system", "execve", "execl", "execv", "popen", "ntcreateprocess", "ntcreateuserprocess"}},
    "privilege_escalation": {"weight": 1.0, "tactics": ["Privilege Escalation"], "apis": {
        "adjusttokenprivileges", "openprocesstoken", "lookupprivilegevalue", "settokeninformation",
        "ntsetinformationprocess", "setuid", "setgid", "setreuid"}},
    "dynamic_resolution": {"weight": 0.2, "tactics": ["Defense Evasion"], "apis": {
        "loadlibrary", "loadlibraryex", "getprocaddress", "ldrloaddll", "ldrgetprocedureaddress",
        "dlopen", "dlsym"}},
    "file_enumeration": {"weight": 0.2, "tactics": ["Discovery"], "apis": {
        "findfirstfile", "findnextfile", "findfirstfileex"}},
}
API_LOOKUP = {a: cat for cat, v in API_CATEGORIES.items() for a in v["apis"]}

TECHNIQUES = {
    "createremotethread": ("T1055", "Process Injection"), "virtualallocex": ("T1055", "Process Injection"),
    "writeprocessmemory": ("T1055", "Process Injection"), "ntcreatethreadex": ("T1055", "Process Injection"),
    "queueuserapc": ("T1055.004", "Asynchronous Procedure Call"),
    "setthreadcontext": ("T1055.003", "Thread Execution Hijacking"),
    "ntunmapviewofsection": ("T1055.012", "Process Hollowing"),
    "regsetvalue": ("T1112", "Modify Registry"), "regsetvalueex": ("T1112", "Modify Registry"),
    "createservice": ("T1543.003", "Windows Service"),
    "isdebuggerpresent": ("T1622", "Debugger Evasion"), "checkremotedebuggerpresent": ("T1622", "Debugger Evasion"),
    "urldownloadtofile": ("T1105", "Ingress Tool Transfer"), "internetreadfile": ("T1105", "Ingress Tool Transfer"),
    "setwindowshookex": ("T1056.001", "Keylogging"), "getasynckeystate": ("T1056.001", "Keylogging"),
    "getclipboarddata": ("T1115", "Clipboard Data"),
    "adjusttokenprivileges": ("T1134", "Access Token Manipulation"),
    "winexec": ("T1106", "Native API"), "shellexecute": ("T1106", "Native API"),
    "createprocess": ("T1106", "Native API"),
}

STRING_PATTERNS = {  # category: (regex, weight)
    "urls": (re.compile(r"https?://[^\s'\"<>]{4,}", re.I), 0.2),
    "ips": (re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"), 0.2),
    "domains": (re.compile(r"\b(?:[a-z0-9-]+\.)+(?:com|net|org|info|biz|ru|cn|xyz|top|tk|io|cc|su|pw|club|site|online|ws|to|me|co)\b", re.I), 0.1),
    "onion": (re.compile(r"\b[a-z2-7]{16,56}\.onion\b", re.I), 2.0),
    "lolbins": (re.compile(r"\b(?:cmd(?:\.exe)?\s*/c|powershell(?:\.exe)?|wscript|cscript|mshta|rundll32|regsvr32|certutil|bitsadmin|schtasks|wmic)\b", re.I), 0.6),
    "obfuscation_script": (re.compile(r"(?:FromBase64String|-enc(?:odedcommand)?\s|Invoke-Expression|\bIEX\b|DownloadString|DownloadFile|eval\(|ActiveXObject|WScript\.Shell|String\.fromCharCode)", re.I), 1.0),
    "injection": (re.compile(r"(?:CreateRemoteThread|VirtualAllocEx|WriteProcessMemory|NtUnmapViewOfSection|SetThreadContext|QueueUserAPC)"), 0.8),
    "ransomware": (re.compile(r"(?:your files (?:have been|are) encrypted|decryption key|\bbitcoin\b|\bmonero\b|vssadmin(?:\.exe)?\s+delete\s+shadows|recoveryenabled\s+no|\.locked\b|\bransom)", re.I), 1.5),
    "credential_theft": (re.compile(r"(?:mimikatz|sekurlsa|logonpasswords|Login Data|wallet\.dat|\blsass\b)", re.I), 1.5),
    "persistence": (re.compile(r"(?:CurrentVersion\\Run|\\Startup\\|schtasks\s+/create|\bsc(?:\.exe)?\s+create\b)", re.I), 0.8),
    "anti_analysis": (re.compile(r"(?:vmware|vbox|virtualbox|qemu|sandboxie|SbieDll|wireshark|procmon|x64dbg|ollydbg)", re.I), 0.6),
    "defense_evasion": (re.compile(r"(?:AmsiScanBuffer|EtwEventWrite|wevtutil(?:\.exe)?\s+cl|Set-MpPreference|DisableRealtimeMonitoring)", re.I), 1.5),
    "packer": (re.compile(r"(?:UPX!|This file is packed with the UPX|Themida|VMProtect|ASPack|MPRESS|PECompact)", re.I), 1.0),
    "crypto_constants": (re.compile(r"\b(?:AES|RSA|ChaCha20|Salsa20|RC4)\b"), 0.0),
    "file_paths": (re.compile(r"\b[A-Za-z]:\\(?:[^\\/:*?\"<>|\r\n]+\\)*[^\\/:*?\"<>|\r\n]*"), 0.0),
}
STRING_ATTACK = {
    "ransomware": ("Impact", "T1486", "Data Encrypted for Impact"),
    "credential_theft": ("Credential Access", "T1003", "OS Credential Dumping"),
    "lolbins": ("Execution", "T1059", "Command and Scripting Interpreter"),
    "obfuscation_script": ("Defense Evasion", "T1027", "Obfuscated Files or Information"),
    "persistence": ("Persistence", "T1547", "Boot or Logon Autostart Execution"),
    "anti_analysis": ("Defense Evasion", "T1497", "Virtualization/Sandbox Evasion"),
    "defense_evasion": ("Defense Evasion", "T1562", "Impair Defenses"),
    "onion": ("Command and Control", "T1090", "Proxy (Tor)"),
    "packer": ("Defense Evasion", "T1027.002", "Software Packing"),
    "injection": ("Defense Evasion", "T1055", "Process Injection"),
}
PACKER_SECTIONS = {"upx0", "upx1", "upx2", ".aspack", ".adata", ".themida", ".vmp0", ".vmp1",
                   ".enigma1", ".enigma2", ".petite", ".nsp0", ".nsp1", ".mpress1", ".mpress2"}
KNOWN_FAMILIES = ["emotet", "trickbot", "ryuk", "cobalt", "beacon", "mimikatz", "qakbot", "qbot",
                  "lockbit", "wannacry", "agenttesla", "formbook", "redline", "asyncrat", "njrat",
                  "remcos", "meterpreter", "metasploit", "mirai", "xmrig", "icedid", "conti", "revil"]
DOC_EXTS = {".jpg", ".jpeg", ".png", ".gif", ".bmp", ".txt", ".pdf", ".doc", ".docx", ".xls", ".xlsx",
            ".ppt", ".pptx", ".csv", ".rtf", ".mp3", ".mp4"}
ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")

# --------------------------------------------------------------------------- #
# Small helpers
# --------------------------------------------------------------------------- #
def esc(x):
    return escape(str(x))


def strip_ansi(s):
    return ANSI_RE.sub("", s or "")


def human_size(n):
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or unit == "TB":
            return f"{n:,.0f} {unit}" if unit == "B" else f"{n:,.2f} {unit}"
        n /= 1024


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in Counter(data).values())


def entropy_map(path, size, blocks=64, sample=65536):
    out = []
    with open(path, "rb") as f:
        if size <= blocks * sample:
            blk = max(1, math.ceil(size / blocks))
            for i in range(blocks):
                f.seek(i * blk)
                d = f.read(min(blk, sample))
                if not d:
                    break
                out.append(shannon_entropy(d))
        else:
            step = size // blocks
            for i in range(blocks):
                f.seek(i * step)
                out.append(shannon_entropy(f.read(sample)))
    return out


def sparkline(vals):
    bars, t = "▁▂▃▄▅▆▇█", Text()
    for v in vals:
        t.append(bars[min(7, int(v))], style="green" if v < 6 else "yellow" if v < 7.2 else "red")
    return t


def bar(value, maximum, width=30, color="green"):
    filled = int(round(width * min(max(value, 0), maximum) / maximum)) if maximum else 0
    t = Text()
    t.append("█" * filled, style=color)
    t.append("░" * (width - filled), style="grey37")
    return t


def normalize_api(name):
    n = name.strip().lstrip("_")
    if len(n) > 4:
        n = re.sub(r"(Ex)?[AW]$", "", n)
    return n.lower()


def classify_api(name):
    return API_LOOKUP.get(normalize_api(name)) or API_LOOKUP.get(name.strip().lstrip("_").lower())


def dig(obj, *path):
    for p in path:
        obj = getattr(obj, p, None)
        if obj is None:
            return None
    return obj


class ToolSkipped(Exception):
    def __init__(self, reason, applicable=True):
        super().__init__(reason)
        self.reason, self.applicable = reason, applicable


def require_tool(*names, extra_paths=()):
    for n in names:
        p = shutil.which(n)
        if p:
            return p
    for p in extra_paths:
        if os.path.exists(p) and os.access(p, os.X_OK):
            return p
    raise ToolSkipped(f"'{names[0]}' not found in PATH")


def need(module, pip_name):
    if module is None:
        raise ToolSkipped(f"python module '{pip_name}' not installed (pip install {pip_name})")
    return module


# --------------------------------------------------------------------------- #
# Logging
# --------------------------------------------------------------------------- #
class ShortName(logging.Filter):
    def filter(self, record):
        record.short = record.name.split(".", 1)[-1].ljust(13)
        return True


def setup_logging(silent, verbose):
    root = logging.getLogger("scan")
    root.handlers.clear()
    root.setLevel(logging.DEBUG)
    root.propagate = False
    if not silent:
        ch = RichHandler(console=console, show_path=False, markup=False, rich_tracebacks=False,
                         log_time_format="%H:%M:%S")
        ch.setLevel(logging.DEBUG if verbose else logging.INFO)
        ch.addFilter(ShortName())
        ch.setFormatter(logging.Formatter("%(short)s │ %(message)s"))
        root.addHandler(ch)
    return root


def attach_file_log(path):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    fh = logging.FileHandler(path, encoding="utf-8")
    fh.setLevel(logging.DEBUG)
    fh.setFormatter(logging.Formatter("%(asctime)s | %(levelname)-7s | %(name)-22s | %(message)s"))
    logging.getLogger("scan").addHandler(fh)
    return fh


# --------------------------------------------------------------------------- #
# Per-tool wrapper: header, logger, timing, error handling, status table
# --------------------------------------------------------------------------- #
def scan_step(key, title, icon="🔧"):
    def deco(fn):
        @functools.wraps(fn)
        def wrapper(self, *args, **kwargs):
            log = logging.getLogger(f"scan.{key}")
            rec = {"key": key, "title": title, "status": "ok", "duration": 0.0,
                   "findings": 0, "note": "", "applicable": True}
            if key not in CORE_KEYS and not self.is_enabled(key):
                rec.update(status="skipped", note="disabled (--skip/--only/--no-ai)", applicable=False)
                log.info("disabled -> skipped")
                self.tool_status.append(rec)
                return
            self._section(title, icon)
            self._current_tool = key
            before, t0 = len(self.results["detections"]), time.time()
            log.info("started")
            try:
                fn(self, log, *args, **kwargs)
            except ToolSkipped as e:
                rec.update(status="skipped", note=e.reason, applicable=e.applicable)
                (log.warning if e.applicable else log.info)("skipped: %s", e.reason)
            except subprocess.TimeoutExpired as e:
                rec.update(status="timeout", note=f"timed out after {e.timeout}s")
                log.warning("TIMEOUT after %ss", e.timeout)
            except ImportError as e:
                rec.update(status="skipped", note=f"python module missing: {e.name}")
                log.warning("python module missing: %s", e.name)
            except Exception as e:  # noqa: BLE001
                rec.update(status="error", note=f"{type(e).__name__}: {e}"[:200])
                log.error("%s: %s", type(e).__name__, e)
                log.debug(traceback.format_exc())
            rec["duration"] = time.time() - t0
            rec["findings"] = len(self.results["detections"]) - before
            log.info("finished status=%s time=%.2fs findings=%d", rec["status"], rec["duration"], rec["findings"])
            if rec["status"] != "ok" and rec["applicable"]:
                self.results["limitations"].append(f"{title}: {rec['note']}")
            self.tool_status.append(rec)
            self._current_tool = "core"
        return wrapper
    return deco


# --------------------------------------------------------------------------- #
# HuggingFace helpers
# --------------------------------------------------------------------------- #
_HF_PIPES = {}


def resolve_device(pref):
    if pref == "cpu":
        return -1
    try:
        import torch
        return 0 if torch.cuda.is_available() else -1
    except ImportError:
        return -1


def get_hf_pipeline(task, model, device, log):
    key = (task, model, device)
    if key in _HF_PIPES:
        log.info("reusing cached pipeline %s", model)
        return _HF_PIPES[key]
    import transformers
    transformers.logging.set_verbosity_error()
    os.environ.setdefault("TOKENIZERS_PARALLELISM", "false")
    log.info("loading '%s' (%s) on %s  [first run downloads from huggingface.co]",
             model, task, "cuda:0" if device >= 0 else "cpu")
    t0 = time.time()
    pipe = transformers.pipeline(task, model=model, device=device)
    log.info("model ready in %.1fs", time.time() - t0)
    _HF_PIPES[key] = pipe
    return pipe


def is_malicious_label(label, positives):
    l = str(label).lower()
    if "unsafe" in l:
        return True
    if any(n in l for n in ("benign", "safe", "clean", "legit", "not_", "non_", "non-")):
        return False
    return l in positives or any(p in l for p in ("malic", "malware", "phish", "defac"))


# --------------------------------------------------------------------------- #
# Analyzer
# --------------------------------------------------------------------------- #
class EnhancedMalwareAnalyzer:
    def __init__(self, file_path, args=None, verbose=False, silent=False):
        self.file_path = str(file_path)
        self.file_size = os.path.getsize(self.file_path)
        self.args, self.verbose, self.silent = args, verbose, silent
        self.file_hash, self.ftype = None, "unknown"
        self.strings, self.string_hits, self.string_counts = [], {}, {}
        self.imports, self.sections, self.entropy_blocks = [], [], []
        self.family_hints, self.capa_attack, self.tool_status = [], [], []
        self._current_tool = "core"
        self.log_path = None
        self.started = time.time()
        self.results = {
            "raw_score": 0, "normalized_score": 0, "score_percentage": 0, "score": 0,
            "verdict": "UNKNOWN", "verdict_reasons": [], "detections": [], "score_breakdown": [],
            "context": {}, "comparative_analysis": {}, "api_intent_breakdown": {}, "threat_model": {},
            "detection_recommendations": [], "confidence_score": 0, "limitations": [],
            "file_info": {}, "hashes": {}, "iocs": {}, "ai": [], "tools": [], "generated_yara": "",
        }

    # ---- plumbing ---------------------------------------------------------- #
    def is_enabled(self, key):
        a = self.args
        if not CONFIG["ENABLED"].get(key, True):
            return False
        if a is None:
            return True
        if key in (a.skip or []):
            return False
        if a.only and key not in a.only:
            return False
        if key.startswith("ai_") and a.no_ai:
            return False
        return True

    def _section(self, title, icon):
        if not self.silent:
            console.rule(Text(f"{icon} {title}", style="bold cyan"), style="cyan")

    def say(self, *a, **k):
        if not self.silent:
            console.print(*a, **k)

    def add_detection(self, dtype, summary, score, **extra):
        d = {"type": dtype, "source": self._current_tool, "summary": summary,
             "score": round(float(score), 2)}
        d.update(extra)
        self.results["detections"].append(d)
        lg = logging.getLogger(f"scan.{self._current_tool}")
        (lg.warning if score > 0 else lg.info)("%s%s", f"[+{score:.1f}] " if score else "[info] ", summary)
        return d

    def run_cmd(self, log, cmd, timeout, cwd=None):
        cmd = [str(c) for c in cmd]
        log.info("exec: %s", shlex.join(cmd))
        t0 = time.time()
        proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                              encoding="utf-8", errors="replace", timeout=timeout, cwd=cwd)
        proc.stdout, proc.stderr = strip_ansi(proc.stdout), strip_ansi(proc.stderr)
        log.info("exit=%s time=%.2fs stdout=%dB stderr=%dB", proc.returncode, time.time() - t0,
                 len(proc.stdout), len(proc.stderr))
        for ln in proc.stdout.splitlines()[:400]:
            log.debug("stdout| %s", ln)
        for ln in proc.stderr.splitlines()[:200]:
            log.debug("stderr| %s", ln)
        return proc

    def require_type(self, *types):
        if self.ftype not in types:
            raise ToolSkipped(f"not applicable to {self.ftype} files", applicable=False)

    # ---- main flow --------------------------------------------------------- #
    def run_analysis(self):
        if not self.silent:
            console.print(Panel(
                Text.assemble(("Target  ", "bold cyan"), os.path.basename(self.file_path), "\n",
                              ("Size    ", "bold cyan"), f"{self.file_size:,} bytes ({human_size(self.file_size)})\n",
                              ("Started ", "bold cyan"), datetime.now().strftime("%Y-%m-%d %H:%M:%S")),
                title="🔬 ENHANCED MALWARE ANALYSIS", border_style="cyan", box=box.DOUBLE))
        try:
            if self.file_size > CONFIG["MAX_FILE_SIZE"]:
                raise ValueError(f"File too large (> {CONFIG['MAX_FILE_SIZE'] // 1024 // 1024} MB)")
            for step in (self.get_file_info, self.calculate_hashes, self.run_magika,
                         self.run_ssdeep, self.run_tlsh, self.extract_strings, self.run_clamav,
                         self.run_maldet, self.run_semantics_av, self.yara_scan, self.analyze_pe,
                         self.analyze_lief, self.run_die, self.run_binwalk, self.run_oletools,
                         self.analyze_pdf, self.run_capa, self.run_floss, self.run_pepper,
                         self.virustotal_check, self.malwarebazaar_check, self.otx_check,
                         self.basic_behavioral_analysis, self.run_ai_zeroshot, self.run_ai_url,
                         self.run_ai_custom):
                step()
            self.run_post_analysis()
            self.results["tools"] = self.tool_status
            self.render_report()
        except Exception as e:  # noqa: BLE001
            logging.getLogger("scan.core").error("fatal: %s", e)
            logging.getLogger("scan.core").debug(traceback.format_exc())
            console.print(f"[bold red]💥 ERROR:[/] {esc(e)}")
            self.results["error"] = str(e)
        return self.results

    # ---- core steps -------------------------------------------------------- #
    def _detect_type(self):
        with open(self.file_path, "rb") as f:
            head = f.read(4096)
        if head[:2] == b"MZ":
            return "pe"
        if head[:4] == b"\x7fELF":
            return "elf"
        if head[:4] in (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe",
                        b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe"):
            return "macho"
        if b"%PDF-" in head[:1024]:
            return "pdf"
        if head[:8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1":
            return "ole"
        if head[:4] == b"PK\x03\x04":
            try:
                names = zipfile.ZipFile(self.file_path).namelist()
                if any(n.startswith(("word/", "xl/", "ppt/")) for n in names):
                    return "ooxml"
            except Exception:
                pass
            return "zip"
        if head[:5] == b"{\\rtf":
            return "rtf"
        if head[:2] == b"#!":
            return "script"
        return "unknown"

    @scan_step("fileinfo", "File Information", "📂")
    def get_file_info(self, log):
        st, info = os.stat(self.file_path), self.results["file_info"]
        self.ftype = self._detect_type()
        with open(self.file_path, "rb") as f:
            magic = f.read(16).hex()
        info.update(name=os.path.basename(self.file_path), path=os.path.abspath(self.file_path),
                    size=self.file_size, modified=datetime.fromtimestamp(st.st_mtime).isoformat(timespec="seconds"),
                    extension=Path(self.file_path).suffix.lower(), detected_type=self.ftype, magic_bytes=magic)
        if shutil.which("file"):
            info["type"] = self.run_cmd(log, ["file", "-b", self.file_path], 20).stdout.strip()
        else:
            info["type"] = self.ftype
        log.info("type: %s | detected: %s | size: %s", info["type"], self.ftype, human_size(self.file_size))
        log.info("magic bytes: %s", magic)
        if shutil.which("exiftool"):
            info["exif"] = self.run_cmd(log, ["exiftool", self.file_path], 30).stdout
        self.entropy_blocks = entropy_map(self.file_path, self.file_size)
        avg = sum(self.entropy_blocks) / len(self.entropy_blocks) if self.entropy_blocks else 0
        info["entropy_avg"], info["entropy_map"] = round(avg, 3), [round(e, 2) for e in self.entropy_blocks]
        log.info("sampled entropy avg=%.2f max=%.2f", avg, max(self.entropy_blocks, default=0))

    @scan_step("hashes", "File Hashes", "🔑")
    def calculate_hashes(self, log):
        hs = {n: hashlib.new(n) for n in ("md5", "sha1", "sha256", "sha512")}
        with open(self.file_path, "rb") as f:
            while chunk := f.read(4 * 1024 * 1024):
                for h in hs.values():
                    h.update(chunk)
        for n, h in hs.items():
            self.results["hashes"][n] = h.hexdigest()
            log.info("%-6s %s", n.upper(), h.hexdigest())
        self.file_hash = self.results["hashes"]["sha256"]

    @scan_step("magika", "Magika - AI File-Type Detection", "🧠")
    def run_magika(self, log):
        from magika import Magika
        t0 = time.time()
        m = Magika()
        log.info("deep-learning model loaded in %.2fs", time.time() - t0)
        res = m.identify_path(Path(self.file_path))
        label = dig(res, "output", "label") or dig(res, "prediction", "output", "label") or dig(res, "output", "ct_label")
        score = dig(res, "score")
        if score is None:
            score = dig(res, "prediction", "score")
        label = str(getattr(label, "value", label))
        self.results["file_info"]["magika"] = {"label": label, "score": score}
        log.info("magika label=%s confidence=%s", label, f"{score:.3f}" if isinstance(score, float) else score)
        ext = self.results["file_info"].get("extension", "")
        if label in {"pebin", "elf", "macho"} and ext in DOC_EXTS:
            self.add_detection("file_type_mismatch", f"Executable ({label}) masquerading as '{ext}' file", 3.0, label=label)
        elif label in {"pebin", "elf", "macho"} and ext not in {".exe", ".dll", ".sys", ".so", ".scr", ".ocx", ".bin", ".o", ".dylib", ".elf", ".efi", ""}:
            self.add_detection("file_type_mismatch", f"Executable ({label}) with unusual extension '{ext}'", 1.5, label=label)

    @scan_step("ssdeep", "SSDEEP Fuzzy Hash", "🔍")
    def run_ssdeep(self, log):
        h = need(ssdeep, "ssdeep").hash_from_file(self.file_path)
        self.results["hashes"]["ssdeep"] = h
        log.info("ssdeep: %s", h)

    @scan_step("tlsh", "TLSH Fuzzy Hash", "🔍")
    def run_tlsh(self, log):
        mod = need(tlsh, "python-tlsh")
        if self.file_size > CONFIG["TLSH_MAX_BYTES"]:
            raise ToolSkipped("file too large for TLSH")
        with open(self.file_path, "rb") as f:
            h = mod.hash(f.read())
        if not h or h == "TNULL":
            raise ToolSkipped("file too small / too uniform for TLSH", applicable=False)
        self.results["hashes"]["tlsh"] = h
        log.info("tlsh: %s", h)

    # ---- strings ----------------------------------------------------------- #
    def _analyze_strings(self, strings):
        counts, hits, weighted = Counter(), defaultdict(list), 0.0
        seen = defaultdict(set)
        for s in strings[:150000]:
            for cat, (rx, _w) in STRING_PATTERNS.items():
                m = rx.search(s)
                if not m:
                    continue
                if cat == "ips" and re.match(r"^(0\.|127\.|\d+\.0\.0\.\d+$|\d+\.0\.0\.0$)", m.group(0)):
                    continue
                counts[cat] += 1
                if len(hits[cat]) < 50 and s[:200] not in seen[cat]:
                    seen[cat].add(s[:200])
                    hits[cat].append(s[:200])
        for cat, n in counts.items():
            weighted += STRING_PATTERNS[cat][1] * min(n, 5)
        return dict(counts), dict(hits), weighted

    @scan_step("strings", "String Extraction & Analysis", "📝")
    def extract_strings(self, log):
        with open(self.file_path, "rb") as f:
            data = f.read(CONFIG["STRINGS_MAX_BYTES"])
        ascii_s = (m.group(0).decode("ascii", "ignore") for m in re.finditer(rb"[\x20-\x7e]{6,}", data))
        wide_s = (m.group(0).decode("utf-16le", "ignore") for m in re.finditer(rb"(?:[\x20-\x7e]\x00){6,}", data))
        seen, strings = set(), []
        for s in list(ascii_s) + list(wide_s):
            if s not in seen:
                seen.add(s)
                strings.append(s)
                if len(strings) >= 200000:
                    break
        self.strings = strings
        self.results["strings_count"] = len(strings)
        log.info("extracted %d unique strings (ASCII + UTF-16LE) from %s", len(strings), human_size(len(data)))
        for i, s in enumerate(strings[:20], 1):
            log.debug("string %02d: %s", i, s[:120])
        counts, hits, weighted = self._analyze_strings(strings)
        self.string_counts, self.string_hits = counts, hits
        for cat, n in sorted(counts.items(), key=lambda kv: -kv[1]):
            log.info("category %-18s %5d match(es)", cat, n)
        self.results["iocs"] = {k: hits.get(k, [])[:25] for k in ("urls", "ips", "domains", "onion")}
        total = sum(n for c, n in counts.items() if STRING_PATTERNS[c][1] > 0)
        if weighted > 0:
            self.add_detection("suspicious_strings", f"{total} suspicious strings across {len(counts)} categories",
                               min(3.5, weighted / 1.5), count=total, counts=counts, details={k: v[:10] for k, v in hits.items()})

    # ---- AV engines -------------------------------------------------------- #
    @scan_step("clamav", "ClamAV Scan", "🦠")
    def run_clamav(self, log):
        exe = require_tool("clamscan")
        log.info("engine: %s", self.run_cmd(log, [exe, "--version"], 30).stdout.strip())
        p = self.run_cmd(log, [exe, "--no-summary", self.file_path], CONFIG["TIMEOUTS"]["clamav"])
        if p.returncode == 2:
            raise RuntimeError(f"clamscan error: {p.stderr.strip()[:200]}")
        hits = [ln for ln in p.stdout.splitlines() if ln.rstrip().endswith("FOUND")]
        for ln in hits:
            sig = ln.rsplit(": ", 1)[-1].replace(" FOUND", "").strip()
            self.family_hints.append(sig)
            self.add_detection("antivirus", f"ClamAV: {sig}", 3, signature=sig, engine="clamav")
        if not hits:
            log.info("CLEAN - no signatures matched")

    @scan_step("maldet", "Linux Malware Detect (maldet)", "🔬")
    def run_maldet(self, log):
        exe = require_tool("maldet", extra_paths=["/usr/local/sbin/maldet"])
        p = self.run_cmd(log, [exe, "--scan-all", self.file_path], CONFIG["TIMEOUTS"]["maldet"])
        out = p.stdout + "\n" + p.stderr
        m = re.search(r"malware hits\s+(\d+)", out, re.I)
        hit_count = int(m.group(1)) if m else 0
        sigs = re.findall(r"\{[A-Za-z0-9]+\}[\w.\-]+", out)
        if hit_count > 0 or sigs:
            for sig in sigs or ["malware detected"]:
                self.family_hints.append(sig)
                self.add_detection("antivirus", f"maldet: {sig}", 3, signature=sig, engine="maldet")
        else:
            if not m:
                log.warning("no 'malware hits' summary line found - output format may differ")
            log.info("CLEAN - 0 malware hits")

    @scan_step("semantics_av", "semantics-av (AI engine)", "🧠")
    def run_semantics_av(self, log):
        exe = require_tool("semantics-av")
        p = self.run_cmd(log, [exe, "scan", self.file_path], CONFIG["TIMEOUTS"]["semantics_av"])
        rx = re.compile(r"\[DETECTION\]\s+(.+?)(?:\s+\((\d+(?:\.\d+)?)%[^)]*\))?\s*$", re.I)
        found = False
        for ln in p.stdout.splitlines():
            m = rx.search(ln)
            if m:
                found, name, conf = True, m.group(1).strip(), m.group(2)
                score = 4.0 if conf is None else min(5.0, 2 + float(conf) / 100 * 3)
                self.family_hints.append(name)
                self.add_detection("antivirus", f"semantics-av: {name} ({conf or '?'}% confidence)", score,
                                   signature=name, confidence=conf, engine="semantics-av")
            elif "[ERROR]" in ln.upper():
                log.warning("tool error line: %s", ln.strip())
        if not found:
            if p.returncode not in (0, 1):
                raise RuntimeError(f"exit code {p.returncode}: {p.stderr.strip()[:150]}")
            log.info("CLEAN - no threats detected")

    # ---- YARA -------------------------------------------------------------- #
    @staticmethod
    def _yara_score(meta):
        if isinstance(meta.get("score"), (int, float)):
            return min(4.0, meta["score"] / 25)
        sev = str(meta.get("severity", "")).lower()
        return {"critical": 4, "high": 3, "medium": 2, "low": 1}.get(sev, 2)

    @scan_step("yara", "YARA Scan", "🧬")
    def yara_scan(self, log):
        y = need(yara, "yara-python")
        sources = {}
        if os.path.isfile(CONFIG["YARA_RULES_FILE"]):
            sources["main"] = CONFIG["YARA_RULES_FILE"]
        d = CONFIG["YARA_RULES_DIR"]
        if d and os.path.isdir(d):
            for i, p in enumerate(sorted(Path(d).rglob("*"))):
                if p.suffix.lower() in (".yar", ".yara"):
                    sources[f"r{i}"] = str(p)
        if not sources:
            raise ToolSkipped("no YARA rules (set --yara-rules / --yara-dir)")
        log.info("loading %d rule file(s)", len(sources))
        try:
            rules = y.compile(filepaths=sources)
        except y.Error as e:
            log.warning("bulk compile failed (%s); compiling files individually", e)
            ok = {}
            for ns, p in sources.items():
                try:
                    y.compile(filepath=p)
                    ok[ns] = p
                except y.Error as ee:
                    log.error("  skipping %s: %s", p, ee)
            if not ok:
                raise
            rules = y.compile(filepaths=ok)
        matches = rules.match(self.file_path, timeout=60)
        log.info("%d rule(s) matched", len(matches))
        for m in matches:
            desc = m.meta.get("description", "")
            self.family_hints.append(m.rule)
            self.add_detection("yara", f"{m.rule}" + (f" - {desc}" if desc else ""), self._yara_score(m.meta),
                               rule=m.rule, description=desc, tags=list(m.tags))
            for s in m.strings[:5]:
                try:
                    log.debug("   string %s @0x%x", s.identifier, s.instances[0].offset)
                except Exception:
                    log.debug("   string %s", s)

    # ---- PE / ELF / Mach-O ------------------------------------------------- #
    def register_api_hits(self, per_cat):
        for cat, funcs in per_cat.items():
            shown = ", ".join(funcs[:4]) + ("…" if len(funcs) > 4 else "")
            self.add_detection("suspicious_import", f"{cat.replace('_', ' ')}: {len(funcs)} API(s) - {shown}",
                               min(2.5, API_CATEGORIES[cat]["weight"] * len(funcs)), category=cat, functions=funcs)

    @scan_step("pe", "PE Analysis", "📦")
    def analyze_pe(self, log):
        self.require_type("pe")
        pf = need(pefile, "pefile")
        try:
            pe = pf.PE(self.file_path)
        except pf.PEFormatError as e:
            raise ToolSkipped(f"not a valid PE ({e})", applicable=False)
        try:
            oh, ep = pe.OPTIONAL_HEADER, pe.OPTIONAL_HEADER.AddressOfEntryPoint
            info = {"entry_point": hex(ep), "image_base": hex(oh.ImageBase), "subsystem": oh.Subsystem,
                    "machine": hex(pe.FILE_HEADER.Machine), "is_dll": pe.is_dll(), "sections": [],
                    "suspicious_imports": []}
            log.info("machine=%s subsystem=%s entry=0x%X imagebase=0x%X dll=%s", info["machine"],
                     oh.Subsystem, ep, oh.ImageBase, info["is_dll"])
            # timestamp
            ts = pe.FILE_HEADER.TimeDateStamp
            if ts:
                ct = datetime.fromtimestamp(ts, timezone.utc)
                info["compile_time"] = ct.isoformat(timespec="seconds")
                log.info("compile time: %s", info["compile_time"])
                if ct > datetime.now(timezone.utc):
                    self.add_detection("pe_anomaly", "PE timestamp is in the future (forged?)", 0.5)
            else:
                log.info("compile timestamp is zero (stripped/reproducible build)")
            # imphash / signature / version info
            try:
                self.results["hashes"]["imphash"] = pe.get_imphash()
                log.info("imphash: %s", self.results["hashes"]["imphash"])
            except Exception:
                pass
            info["signed"] = len(oh.DATA_DIRECTORY) > 4 and oh.DATA_DIRECTORY[4].Size > 0
            log.info("Authenticode signature present: %s (not cryptographically verified here)", info["signed"])
            vi = {}
            try:
                for fi in getattr(pe, "FileInfo", None) or []:
                    for e in (fi if isinstance(fi, list) else [fi]):
                        for st in getattr(e, "StringTable", []) or []:
                            for k, v in st.entries.items():
                                vi[k.decode(errors="ignore")] = v.decode(errors="ignore")
            except Exception:
                pass
            info["version_info"] = {k: vi[k] for k in ("CompanyName", "ProductName", "FileDescription", "OriginalFilename", "FileVersion") if k in vi}
            # sections
            ep_sec = pe.get_section_by_rva(ep)
            for s in pe.sections:
                name = s.Name.rstrip(b"\x00").decode("utf-8", "ignore")
                ent, ch = s.get_entropy(), s.Characteristics
                r, w, x = bool(ch & 0x40000000), bool(ch & 0x80000000), bool(ch & 0x20000000)
                rec = {"name": name, "virtual_address": hex(s.VirtualAddress), "vsize": s.Misc_VirtualSize,
                       "size": s.SizeOfRawData, "entropy": round(ent, 2),
                       "flags": ("R" if r else "-") + ("W" if w else "-") + ("X" if x else "-")}
                self.sections.append(rec)
                info["sections"].append(rec)
                log.info("section %-8s VA=0x%-8X raw=%-9d entropy=%.2f flags=%s", name, s.VirtualAddress,
                         s.SizeOfRawData, ent, rec["flags"])
                if name.lower() in PACKER_SECTIONS:
                    self.add_detection("packing", f"Known packer section '{name}'", 2.5, section=name)
                elif ent > 7.0 and s.SizeOfRawData >= 1024:
                    self.add_detection("packing", f"High-entropy section '{name}' ({ent:.2f}) - packed/encrypted", 2.0,
                                       section=name, entropy=ent)
                if w and x:
                    self.add_detection("pe_anomaly", f"Section '{name}' is writable AND executable", 1.5)
                if s.SizeOfRawData == 0 and s.Misc_VirtualSize > 0x10000:
                    self.add_detection("pe_anomaly", f"Section '{name}' has no raw data but large virtual size (unpacking stub)", 1.0)
            if ep_sec is not None and len(pe.sections) > 1 and ep_sec is pe.sections[-1]:
                self.add_detection("pe_anomaly", "Entry point lies in the LAST section (common in packers)", 1.0)
            # overlay
            off = pe.get_overlay_data_start_offset()
            if off and off < self.file_size:
                size = self.file_size - off
                info["overlay_size"] = size
                with open(self.file_path, "rb") as f:
                    f.seek(off)
                    oe = shannon_entropy(f.read(65536))
                log.info("overlay: %s, entropy %.2f", human_size(size), oe)
                if size > 1024 * 1024 and oe > 7.2:
                    self.add_detection("pe_anomaly", f"Large high-entropy overlay ({human_size(size)}) - possible embedded payload", 1.0)
            # TLS callbacks
            tls = getattr(pe, "DIRECTORY_ENTRY_TLS", None)
            if tls is not None and tls.struct.AddressOfCallBacks:
                self.add_detection("pe_anomaly", "TLS callbacks present (runs before entry point; anti-debug trick)", 0.5)
            # imports
            total, per_cat, names = 0, defaultdict(list), set()
            for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
                dll = entry.dll.decode("utf-8", "ignore")
                for imp in entry.imports:
                    total += 1
                    if not imp.name:
                        continue
                    fn = imp.name.decode("utf-8", "ignore")
                    names.add(normalize_api(fn))
                    log.debug("import %s!%s", dll, fn)
                    cat = classify_api(fn)
                    if cat:
                        per_cat[cat].append(f"{dll}!{fn}")
                        self.imports.append({"dll": dll, "function": fn, "category": cat})
                        info["suspicious_imports"].append({"dll": dll, "function": fn, "category": cat})
            log.info("%d imports, %d flagged in %d categories", total, len(self.imports), len(per_cat))
            self.register_api_hits(per_cat)
            if 0 < total <= 6 and "getprocaddress" in names:
                self.add_detection("pe_anomaly", f"Tiny import table ({total}) with GetProcAddress - runtime API resolution", 1.0)
            info["import_count"] = total
            self.results["context"]["pe_analysis"] = info
        finally:
            pe.close()

    @scan_step("lief", "LIEF Analysis (ELF / Mach-O)", "📦")
    def analyze_lief(self, log):
        self.require_type("elf", "macho")
        lf = need(lief, "lief")
        b = lf.parse(self.file_path)
        if b is None:
            raise ToolSkipped("LIEF could not parse the file")
        for s in b.sections:
            ent = getattr(s, "entropy", 0.0)
            rec = {"name": s.name, "vsize": getattr(s, "virtual_size", 0), "size": s.size,
                   "entropy": round(ent, 2), "flags": ""}
            self.sections.append(rec)
            log.debug("section %-14s size=%-9d entropy=%.2f", s.name, s.size, ent)
            if ent > 7.0 and s.size >= 1024:
                self.add_detection("packing", f"High-entropy section '{s.name}' ({ent:.2f})", 2.0)
        per_cat = defaultdict(list)
        for f in getattr(b, "imported_functions", []):
            fn = getattr(f, "name", str(f))
            cat = classify_api(fn)
            if cat:
                per_cat[cat].append(fn)
                self.imports.append({"dll": "", "function": fn, "category": cat})
        log.info("%d flagged imported functions", len(self.imports))
        self.register_api_hits(per_cat)

    # ---- extra external tools --------------------------------------------- #
    @scan_step("die", "Detect It Easy (packer / compiler ID)", "🧩")
    def run_die(self, log):
        exe = require_tool("diec", "die")
        p = self.run_cmd(log, [exe, self.file_path], CONFIG["TIMEOUTS"]["die"])
        info = {}
        for ln in p.stdout.splitlines():
            m = re.search(r"(Packer|Protector|Cryptor|Obfuscator|Compiler|Linker|Language|Installer|Library)\s*:\s*(.+)", ln.strip(), re.I)
            if not m:
                continue
            kind, val = m.group(1).capitalize(), m.group(2).strip()
            info.setdefault(kind, []).append(val)
            if kind in ("Packer", "Protector", "Cryptor", "Obfuscator"):
                self.add_detection("packer", f"DIE: {kind} detected - {val}", 1.5, kind=kind, value=val)
        self.results["file_info"]["die"] = info
        log.info("DIE summary: %s", info or "nothing recognised")

    @scan_step("binwalk", "Binwalk (embedded content)", "🪓")
    def run_binwalk(self, log):
        exe = require_tool("binwalk")
        p = self.run_cmd(log, [exe, self.file_path], CONFIG["TIMEOUTS"]["binwalk"])
        embedded = []
        for ln in p.stdout.splitlines():
            m = re.match(r"^\s*(\d+)\s+0x[0-9A-Fa-f]+\s+(.+)$", ln)
            if m and int(m.group(1)) > 0 and re.search(r"executable|\bELF\b|PE32|\bDLL\b", m.group(2), re.I):
                embedded.append((int(m.group(1)), m.group(2).strip()))
        log.info("%d embedded executable signature(s) at non-zero offsets", len(embedded))
        if embedded:
            self.add_detection("embedded", f"{len(embedded)} embedded executable(s), e.g. @{embedded[0][0]}: {embedded[0][1][:60]}",
                               min(2.0, 0.7 * len(embedded)), items=embedded[:10])

    @scan_step("oletools", "Office Macro Analysis (oletools)", "📄")
    def run_oletools(self, log):
        self.require_type("ole", "ooxml")
        exe = shutil.which("olevba")
        cmd = [exe] if exe else ([sys.executable, "-m", "oletools.olevba"] if importlib.util.find_spec("oletools") else None)
        if not cmd:
            raise ToolSkipped("'olevba' not found (pip install oletools)")
        p = self.run_cmd(log, cmd + [self.file_path], CONFIG["TIMEOUTS"]["oletools"])
        out = p.stdout
        if "No VBA or XLM macros found" in out:
            log.info("no VBA/XLM macros found")
            return
        counts, ex = Counter(), defaultdict(list)
        for ln in out.splitlines():
            m = re.match(r"\|\s*(AutoExec|Suspicious|IOC|Hex String|Base64 String|Dridex String|VBA obfuscated Strings)\s*\|\s*([^|]+)\|", ln)
            if m:
                counts[m.group(1)] += 1
                ex[m.group(1)].append(m.group(2).strip())
        score = 0.5
        if counts["AutoExec"]:
            score += 1.5
        score += min(2.5, 0.4 * counts["Suspicious"])
        if counts["IOC"]:
            score += 0.5
        if counts["Hex String"] + counts["Base64 String"] + counts["Dridex String"] + counts["VBA obfuscated Strings"]:
            score += 1.0
        self.add_detection("macro", f"Macros present - {dict(counts)}", score, counts=dict(counts),
                           examples={k: v[:5] for k, v in ex.items()})

    @scan_step("pdf", "PDF Structure Analysis", "📑")
    def analyze_pdf(self, log):
        self.require_type("pdf")
        with open(self.file_path, "rb") as f:
            data = f.read(50 * 1024 * 1024)
        tok = Counter()
        obf = 0
        for m in re.finditer(rb"/[A-Za-z0-9#]+", data):
            raw = m.group(0)
            norm = re.sub(rb"#([0-9a-fA-F]{2})", lambda x: bytes([int(x.group(1), 16)]), raw)
            if norm != raw:
                obf += 1
            tok[norm.decode("latin-1")] += 1
        keys = ["/JavaScript", "/JS", "/OpenAction", "/AA", "/Launch", "/EmbeddedFile", "/RichMedia",
                "/AcroForm", "/XFA", "/JBIG2Decode", "/URI", "/ObjStm"]
        for k in keys:
            if tok[k]:
                log.info("%-14s x%d", k, tok[k])
        weights = {"/Launch": 2.0, "/EmbeddedFile": 1.0, "/RichMedia": 1.0, "/JBIG2Decode": 0.8,
                   "/XFA": 0.5, "/OpenAction": 0.8, "/AA": 0.4}
        score = sum(w for k, w in weights.items() if tok[k])
        js = tok["/JavaScript"] + tok["/JS"]
        if js:
            score += 1.5
            if tok["/OpenAction"] or tok["/AA"]:
                score += 1.0
        if obf:
            score += 0.5
            log.warning("%d hex-obfuscated PDF names (#xx)", obf)
        if score:
            self.add_detection("pdf", "Risky PDF features: " + ", ".join(f"{k}x{tok[k]}" for k in keys if tok[k] and k in weights or (k in ("/JavaScript", "/JS") and tok[k])),
                               min(4.0, score), counts={k: tok[k] for k in keys if tok[k]})
        else:
            log.info("no risky PDF keywords found")

    @scan_step("capa", "CAPA Capability Analysis", "🎯")
    def run_capa(self, log):
        self.require_type("pe", "elf")
        exe = require_tool("capa")
        cmd = [exe, "-j"]
        if os.path.isdir(CONFIG["CAPA_RULES"]):
            cmd += ["-r", CONFIG["CAPA_RULES"]]
        if os.path.isdir(CONFIG["CAPA_SIGS"]):
            cmd += ["-s", CONFIG["CAPA_SIGS"]]
        p = self.run_cmd(log, cmd + [self.file_path], CONFIG["TIMEOUTS"]["capa"])
        try:
            data = json.loads(p.stdout)
        except json.JSONDecodeError:
            raise RuntimeError(f"capa produced no JSON (exit {p.returncode}): {p.stderr.strip()[-200:]}")
        hot = ("impact", "persistence", "anti-analysis", "c2", "collection", "credential-access", "defense-evasion")
        caps = []
        for name, rule in (data.get("rules") or {}).items():
            meta = rule.get("meta", {})
            if meta.get("lib"):
                continue
            ns = meta.get("namespace", "")
            w = 1.0 if ns.startswith(hot) else 0.3
            caps.append((name, ns, w))
            for a in meta.get("attack", []) or []:
                self.capa_attack.append({"tactic": a.get("tactic", ""), "id": a.get("id", ""),
                                         "name": a.get("technique", ""), "evidence": f"capa: {name}"})
        log.info("%d capabilities matched", len(caps))
        for name, ns, w in sorted(caps, key=lambda c: -c[2]):
            log.info("  %-60s [%s]", name[:60], ns)
        if caps:
            self.add_detection("capa", f"{len(caps)} capabilities ({sum(1 for c in caps if c[2] >= 1)} high-signal)",
                               min(5.0, sum(c[2] for c in caps)), capabilities=[c[0] for c in caps])

    @scan_step("floss", "FLOSS Obfuscated Strings", "🧵")
    def run_floss(self, log):
        self.require_type("pe", "elf")
        exe = require_tool("floss", extra_paths=["./floss"])
        p = self.run_cmd(log, [exe, "--only", "stack", "tight", "decoded", "-q", "--", self.file_path],
                         CONFIG["TIMEOUTS"]["floss"])
        lines = [ln.strip() for ln in p.stdout.splitlines()
                 if len(ln.strip()) >= 4 and not ln.startswith(("FLOSS", "Finished", "INFO", "WARNING", "ERROR", "extracting"))]
        log.info("%d decoded/stack/tight strings", len(lines))
        self.results["context"]["floss_strings"] = lines[:20]
        counts, hits, weighted = self._analyze_strings(lines)
        if weighted > 0:
            self.results["context"]["obfuscated_strings"] = {k: v[:10] for k, v in hits.items()}
            self.add_detection("obfuscated_strings", f"{sum(counts.values())} suspicious strings recovered by FLOSS",
                               min(2.0, weighted / 2), counts=counts)

    @scan_step("pepper", "Pepper Analysis", "🌶️")
    def run_pepper(self, log):
        script = CONFIG["PEPPER_SCRIPT"]
        if not os.path.exists(script):
            raise ToolSkipped(f"{script} not found", applicable=False)
        p = self.run_cmd(log, [sys.executable, script, self.file_path], CONFIG["TIMEOUTS"]["pepper"])
        key = [ln.strip() for ln in p.stdout.splitlines() if any(x in ln.lower() for x in ("suspicious", "malicious", "score", "risk"))]
        for ln in key:
            log.info("pepper: %s", ln)
        if key:
            self.results["context"]["pepper_findings"] = key

    # ---- threat intel ------------------------------------------------------ #
    def _http_get(self, log, url, headers):
        r = need(requests, "requests").get(url, headers=headers, timeout=CONFIG["TIMEOUTS"]["http"])
        log.info("GET %s -> HTTP %s", url.split("?")[0], r.status_code)
        return r

    @scan_step("virustotal", "VirusTotal Lookup", "🌐")
    def virustotal_check(self, log):
        if not CONFIG["VT_API_KEY"]:
            raise ToolSkipped("VT_API_KEY env var not set")
        r = self._http_get(log, f"https://www.virustotal.com/api/v3/files/{self.file_hash}",
                           {"x-apikey": CONFIG["VT_API_KEY"], "User-Agent": "MalwareScanner/3.0"})
        if r.status_code == 404:
            log.info("hash unknown to VirusTotal (only the hash was sent - file not uploaded)")
            return
        if r.status_code == 429:
            raise RuntimeError("rate limited (HTTP 429)")
        if r.status_code != 200:
            raise RuntimeError(f"HTTP {r.status_code}")
        a = r.json()["data"]["attributes"]
        st = a["last_analysis_stats"]
        mal, total = st.get("malicious", 0), sum(st.values())
        label = dig_dict(a, "popular_threat_classification", "suggested_threat_label")
        names = [{"engine": e, "result": v["result"]} for e, v in a["last_analysis_results"].items() if v["category"] == "malicious"]
        for n in names[:10]:
            log.debug("  %s: %s", n["engine"], n["result"])
        log.info("detections: %d/%d  suspicious: %d  label: %s", mal, total, st.get("suspicious", 0), label)
        log.info("permalink: https://www.virustotal.com/gui/file/%s", self.file_hash)
        self.results["context"]["vt_detections"] = {"count": mal, "total": total, "label": label, "detection_names": names[:10]}
        self.results["comparative_analysis"]["virustotal"] = {"detections": mal, "total": total, "label": label}
        if label:
            self.family_hints.append(label)
        for n in names[:10]:
            self.family_hints.append(n["result"] or "")
        if mal:
            self.add_detection("antivirus", f"VirusTotal: {mal}/{total} engines" + (f" ({label})" if label else ""),
                               0.5 if mal == 1 else min(5.0, mal / 6), engine="virustotal", detections=mal, total=total)

    @scan_step("malwarebazaar", "MalwareBazaar Lookup (abuse.ch)", "🧪")
    def malwarebazaar_check(self, log):
        if not CONFIG["ABUSECH_API_KEY"]:
            raise ToolSkipped("ABUSECH_API_KEY env var not set")
        r = need(requests, "requests").post("https://mb-api.abuse.ch/api/v1/", data={"query": "get_info", "hash": self.file_hash},
                                            headers={"Auth-Key": CONFIG["ABUSECH_API_KEY"]}, timeout=CONFIG["TIMEOUTS"]["http"])
        log.info("POST mb-api.abuse.ch -> HTTP %s", r.status_code)
        j = r.json() if r.status_code == 200 else {}
        if j.get("query_status") != "ok":
            log.info("not found in MalwareBazaar (%s)", j.get("query_status", f"HTTP {r.status_code}"))
            return
        d = j["data"][0]
        sig = d.get("signature") or "unknown family"
        self.family_hints.append(sig)
        self.results["context"]["malwarebazaar"] = {k: d.get(k) for k in ("signature", "file_type", "tags", "first_seen", "delivery_method")}
        self.add_detection("threat_intel", f"MalwareBazaar: known malware sample - {sig}", 5.0, source_db="malwarebazaar", signature=sig)

    @scan_step("otx", "AlienVault OTX Lookup", "👽")
    def otx_check(self, log):
        if not CONFIG["OTX_API_KEY"]:
            raise ToolSkipped("OTX_API_KEY env var not set")
        r = self._http_get(log, f"https://otx.alienvault.com/api/v1/indicators/file/{self.file_hash}/general",
                           {"X-OTX-API-KEY": CONFIG["OTX_API_KEY"]})
        if r.status_code == 404:
            log.info("hash not found in OTX")
            return
        r.raise_for_status()
        pulses = (r.json().get("pulse_info") or {})
        n = pulses.get("count", 0)
        log.info("%d OTX pulse(s) reference this hash", n)
        if n:
            names = [p.get("name", "") for p in pulses.get("pulses", [])[:5]]
            self.family_hints.extend(names)
            self.add_detection("threat_intel", f"OTX: referenced in {n} threat pulse(s) - {names[0][:60]}", min(3.0, 1 + n / 5), pulses=names)

    # ---- permissions ------------------------------------------------------- #
    @scan_step("behavior", "File Permission Analysis", "🔍")
    def basic_behavioral_analysis(self, log):
        st = os.stat(self.file_path)
        b = {"platform": sys.platform, "permissions": oct(st.st_mode), "executable": bool(st.st_mode & 0o111),
             "setuid": bool(st.st_mode & 0o4000), "setgid": bool(st.st_mode & 0o2000),
             "world_writable": bool(st.st_mode & 0o002), "hidden": os.path.basename(self.file_path).startswith(".")}
        log.info("mode=%s exec=%s setuid=%s setgid=%s world-writable=%s hidden=%s", b["permissions"],
                 b["executable"], b["setuid"], b["setgid"], b["world_writable"], b["hidden"])
        if b["setuid"] or b["setgid"]:
            self.add_detection("suspicious_permissions", f"SetUID={b['setuid']} SetGID={b['setgid']}", 1.5)
        self.results["context"]["behavioral"] = b

    # ---- AI ---------------------------------------------------------------- #
    def _ai_chunks(self, max_chunks=3, max_chars=1400):
        pri = []
        for cat, (_rx, w) in sorted(STRING_PATTERNS.items(), key=lambda kv: -kv[1][1]):
            if w >= 0.6:
                pri += self.string_hits.get(cat, [])
        rest = [s for s in self.strings if 12 <= len(s) <= 160 and s not in pri][:60]
        items = [s[:160] for s in pri + rest]
        if len(items) < 5:
            return []
        chunks, cur = [], ""
        for s in items:
            if len(cur) + len(s) + 2 > max_chars:
                chunks.append(cur)
                cur = ""
                if len(chunks) >= max_chunks:
                    break
            cur += s + "\n"
        if cur and len(chunks) < max_chunks:
            chunks.append(cur)
        return chunks

    def _record_ai(self, **kw):
        self.results["ai"].append(kw)

    @scan_step("ai_zeroshot", "AI Zero-Shot Triage (HuggingFace)", "🤖")
    def run_ai_zeroshot(self, log):
        chunks = self._ai_chunks()
        if not chunks:
            raise ToolSkipped("not enough readable text for AI triage", applicable=False)
        model, labels = CONFIG["AI"]["ZEROSHOT_MODEL"], CONFIG["AI"]["ZEROSHOT_LABELS"]
        pipe = get_hf_pipeline("zero-shot-classification", model, resolve_device(self.args.ai_device if self.args else "auto"), log)
        best_p, best = 0.0, None
        for i, ch in enumerate(chunks, 1):
            t0 = time.time()
            res = pipe(ch, candidate_labels=labels, multi_label=False)
            sc = dict(zip(res["labels"], res["scores"]))
            p_mal = 1.0 - sc.get(labels[-1], 0.0)
            log.info("chunk %d/%d (%d chars) %.2fs -> %s", i, len(chunks), len(ch), time.time() - t0,
                     ", ".join(f"{l[:22]}={s:.2f}" for l, s in sc.items()))
            if p_mal > best_p:
                best_p, best = p_mal, res["labels"][0]
        self._record_ai(model=model, task="zero-shot text triage", label=best, score=round(best_p, 3),
                        note="probability the extracted text is non-benign")
        if best_p >= 0.6:
            self.add_detection("ai_model", f"Zero-shot model rates extracted text as '{best}' (p_malicious={best_p:.2f})",
                               0.8 + 1.2 * (best_p - 0.6) / 0.4, model=model)
        else:
            log.info("text judged benign-leaning (p_malicious=%.2f)", best_p)

    @scan_step("ai_url", "AI Malicious-URL Classifier (HuggingFace)", "🤖")
    def run_ai_url(self, log):
        urls = self.string_hits.get("urls", [])[:15]
        if not urls:
            raise ToolSkipped("no URLs found in strings", applicable=False)
        model = CONFIG["AI"]["URL_MODEL"]
        pipe = get_hf_pipeline("text-classification", model, resolve_device(self.args.ai_device if self.args else "auto"), log)
        positives = {x.strip().lower() for x in (self.args.hf_malicious_labels if self.args else "malicious,malware,label_1,1").split(",")}
        flagged = []
        for u, r in zip(urls, pipe(urls, truncation=True, max_length=128, batch_size=8)):
            bad = is_malicious_label(r["label"], positives)
            log.info("%-60s -> %s (%.2f)%s", u[:60], r["label"], r["score"], "  <-- FLAGGED" if bad else "")
            if bad and r["score"] >= 0.8:
                flagged.append((u, r["score"]))
        self._record_ai(model=model, task="URL classification", label=f"{len(flagged)}/{len(urls)} flagged",
                        score=max((s for _, s in flagged), default=0), note="verify label mapping for your model")
        if flagged:
            self.add_detection("ai_model", f"URL model flagged {len(flagged)}/{len(urls)} URL(s), e.g. {flagged[0][0][:60]}",
                               min(2.0, 1.0 + 0.4 * len(flagged)), model=model, urls=[u for u, _ in flagged])

    @scan_step("ai_custom", "AI Custom HuggingFace Model", "🤖")
    def run_ai_custom(self, log):
        if not (self.args and self.args.hf_model):
            raise ToolSkipped("no --hf-model given", applicable=False)
        chunks = self._ai_chunks(max_chunks=3, max_chars=1000)
        if not chunks:
            raise ToolSkipped("not enough readable text", applicable=False)
        pipe = get_hf_pipeline("text-classification", self.args.hf_model, resolve_device(self.args.ai_device), log)
        positives = {x.strip().lower() for x in self.args.hf_malicious_labels.split(",")}
        best = (0.0, "")
        for i, r in enumerate(pipe(chunks, truncation=True, max_length=512)):
            log.info("chunk %d -> %s (%.3f)", i + 1, r["label"], r["score"])
            if is_malicious_label(r["label"], positives) and r["score"] > best[0]:
                best = (r["score"], r["label"])
        self._record_ai(model=self.args.hf_model, task="custom text classification", label=best[1] or "none flagged", score=round(best[0], 3), note="")
        if best[0] >= 0.6:
            self.add_detection("ai_model", f"{self.args.hf_model} flagged text as '{best[1]}' ({best[0]:.2f})",
                               0.8 + 1.2 * (best[0] - 0.6) / 0.4, model=self.args.hf_model)

    # ---- post analysis ----------------------------------------------------- #
    def run_post_analysis(self):
        self._current_tool = "analysis"
        log = logging.getLogger("scan.analysis")
        log.info("running context / comparative / threat-model / confidence / verdict")
        self.perform_context_analysis()
        self.perform_comparative_analysis()
        self.analyze_api_intent()
        self.perform_threat_modeling()
        self.generate_detection_recommendations()
        self.generate_yara_rule()
        self.identify_limitations()
        self.calculate_confidence_score()
        self.determine_verdict()
        log.info("verdict=%s score=%s/%s confidence=%s%%", self.results["verdict"],
                 self.results["normalized_score"], CONFIG["MAX_SCORE"], self.results["confidence_score"])

    def _cats(self):
        return {d["category"] for d in self.results["detections"] if d["type"] == "suspicious_import"}

    def perform_context_analysis(self):
        dets, cats = self.results["detections"], self._cats()
        origin = {"pe": "Windows PE executable", "elf": "Linux ELF binary", "macho": "macOS Mach-O binary",
                  "pdf": "PDF document - common phishing/exploit vector",
                  "ole": "Office (OLE) document - potential macro malware",
                  "ooxml": "Office (OOXML) document - check for macros/remote templates",
                  "script": "Script file", "zip": "Archive", "rtf": "RTF document - exploit vector"}.get(self.ftype, "Unknown type")
        ind = [origin]
        if self.string_counts.get("urls"):
            ind.append("contains URLs (possible downloader)")
        if self.string_counts.get("ips"):
            ind.append("contains IP addresses (possible C2)")
        env = [lbl for c, lbl in (("process_injection", "process injection"), ("persistence", "persistence"),
                                  ("evasion", "evasion / anti-debug"), ("network", "network communication")) if c in cats]
        if any(d["type"] == "packing" for d in dets):
            env.append("packed/obfuscated")
        high = sum(1 for d in dets if d["score"] >= 2.5)
        med = sum(1 for d in dets if 1.5 <= d["score"] < 2.5)
        level = "Critical" if high >= 2 else "High" if high else "Medium" if med >= 3 else "Low"
        fams = self._family_matches()
        targets = []
        if cats & {"process_injection", "persistence"}:
            targets.append("System-level")
        if "crypto" in cats or self.string_counts.get("ransomware"):
            targets.append("Data theft / encryption")
        if "keylogging" in cats or self.string_counts.get("credential_theft"):
            targets.append("Credential harvesting")
        if "network" in cats:
            targets.append("Network communication")
        self.results["context"].update(
            file_origin=" | ".join(ind), execution_environment=" | ".join(env) or "Standard",
            threat_landscape=level + (f" - possible families: {', '.join(fams[:3])}" if fams else ""),
            target_profile=" | ".join(targets) or "General purpose")

    def _family_matches(self):
        text = " ".join(self.family_hints).lower().replace(" ", "")
        return sorted({f for f in KNOWN_FAMILIES if f in text})

    def perform_comparative_analysis(self):
        dets = self.results["detections"]
        sources = {d["source"] for d in dets if d["score"] > 0}
        av = [d for d in dets if d["type"] == "antivirus"]
        similar = []
        if len(sources) >= 3:
            similar.append(f"{len(sources)} independent tools flagged the file - increased confidence")
        if len(av) >= 2:
            similar.append(f"{len(av)} AV/intel sources agree")
        evo = []
        if any(d["type"] in ("packing", "packer") for d in dets):
            evo.append("Uses packing/protection (evasion)")
        if any(d["type"] == "obfuscated_strings" for d in dets):
            evo.append("String obfuscation")
        if "evasion" in self._cats():
            evo.append("Anti-debugging APIs")
        # false-positive risk
        risk = 0
        if dets:
            if len(sources) == 1:
                risk += 2
            if any(re.search(r"generic|heur|pua|riskware", (d.get("signature") or d["summary"]).lower()) for d in av):
                risk += 1
            if self.results["context"].get("pe_analysis", {}).get("signed"):
                risk += 1
            if len(av) >= 2:
                risk -= 1
        fp = "N/A (no detections)" if not dets else {0: "Very Low", 1: "Low", 2: "Medium"}.get(max(0, risk), "High")
        self.results["comparative_analysis"].update(known_families=self._family_matches(), similar_indicators=similar,
                                                    evolution_patterns=evo, false_positive_risk=fp)

    def analyze_api_intent(self):
        out = {c: [] for c in API_CATEGORIES}
        for i in self.imports:
            out[i["category"]].append(f"{i['dll']}!{i['function']}" if i["dll"] else i["function"])
        self.results["api_intent_breakdown"] = out

    def perform_threat_modeling(self):
        tactics, techniques = defaultdict(set), []
        for i in self.imports:
            for t in API_CATEGORIES[i["category"]]["tactics"]:
                tactics[t].add(i["category"].replace("_", " "))
            tech = TECHNIQUES.get(normalize_api(i["function"]))
            if tech:
                techniques.append({"id": tech[0], "name": tech[1], "evidence": i["function"]})
        for cat in self.string_counts:
            if cat in STRING_ATTACK:
                tac, tid, name = STRING_ATTACK[cat]
                tactics[tac].add(f"strings:{cat}")
                techniques.append({"id": tid, "name": name, "evidence": f"strings:{cat}"})
        for a in self.capa_attack:
            if a["tactic"]:
                tactics[a["tactic"].title()].add("capa")
            techniques.append({"id": a["id"], "name": a["name"], "evidence": a["evidence"]})
        for d in self.results["detections"]:
            if d["type"] in ("macro", "pdf"):
                tactics["Execution"].add(d["type"])
                techniques.append({"id": "T1204.002", "name": "User Execution: Malicious File", "evidence": d["type"]})
        uniq = {(t["id"], t["evidence"]): t for t in techniques}
        score, factors = 0, []
        cats, dets = self._cats(), self.results["detections"]
        for cond, pts, lbl in ((any(d["type"] in ("packing", "packer") for d in dets), 1, "code obfuscation"),
                               ("persistence" in cats, 2, "persistence"),
                               (bool(cats & {"keylogging", "crypto"}) or bool(self.string_counts.get("credential_theft")), 2, "data theft"),
                               ("network" in cats, 1, "network comms"),
                               (bool(self.string_counts.get("ransomware")), 3, "ransomware indicators")):
            if cond:
                score += pts
                factors.append(lbl)
        impact = ("CRITICAL" if score >= 5 else "HIGH" if score >= 3 else "MODERATE" if score >= 1 else "LOW")
        prop = []
        if self.string_counts.get("ransomware"):
            prop.append("File-encryption (ransomware-like)")
        if "process_injection" in cats:
            prop.append("Process injection")
        if "network" in cats and (self.string_counts.get("urls") or self.string_counts.get("ips")):
            prop.append("Network downloader / C2")
        if any(d["type"] in ("macro", "pdf") for d in dets):
            prop.append("Malicious document delivery")
        self.results["threat_model"] = {
            "tactics": {k: sorted(v) for k, v in tactics.items()}, "techniques": list(uniq.values()),
            "impact_assessment": f"{impact}" + (f" ({', '.join(factors)})" if factors else ""),
            "propagation_methods": prop or ["Unknown"]}

    def generate_detection_recommendations(self):
        recs, dets, cats = [], self.results["detections"], self._cats()
        add = lambda t, r, p: recs.append({"type": t, "rule": r, "priority": p})
        if any(d["type"] in ("packing", "packer") for d in dets):
            add("yara", "Write a YARA rule on packed-section names/entropy (see generated rule)", "High")
        if "process_injection" in cats:
            add("endpoint", "Alert on CreateRemoteThread / WriteProcessMemory cross-process activity (Sysmon EID 8/10)", "High")
        if "keylogging" in cats:
            add("endpoint", "Monitor SetWindowsHookEx / GetAsyncKeyState usage by untrusted processes", "High")
        if "persistence" in cats or self.string_counts.get("persistence"):
            add("endpoint", "Monitor Run keys, new services and scheduled tasks (Sysmon EID 12/13, 4698)", "Medium")
        net = [u for k in ("urls", "ips", "onion") for u in self.string_hits.get(k, [])[:3]]
        if net:
            add("network", f"Block/alert on: {', '.join(net[:4])}", "Medium")
        if self.string_counts.get("ransomware"):
            add("endpoint", "Alert on `vssadmin delete shadows`, bcdedit recovery changes, mass file renames", "High")
        if any(d["type"] in ("macro", "pdf") for d in dets):
            add("email/gateway", "Block macro-enabled Office docs / PDFs with JS from external senders", "High")
        if self.results["hashes"].get("imphash"):
            add("hunting", f"Hunt on imphash {self.results['hashes']['imphash']} across your fleet", "Low")
        self.results["detection_recommendations"] = recs

    def generate_yara_rule(self):
        sha, stem = self.file_hash, re.sub(r"\W", "_", Path(self.file_path).stem)[:20]
        strs = []
        for cat in ("ransomware", "credential_theft", "injection", "defense_evasion", "obfuscation_script", "packer", "lolbins", "persistence", "onion"):
            for s in self.string_hits.get(cat, [])[:3]:
                m = STRING_PATTERNS[cat][0].search(s)
                frag = m.group(0).strip() if m else s
                if 6 <= len(frag) <= 120 and frag not in strs:
                    strs.append(frag)
        strs = strs[:8]
        q = lambda s: s.replace("\\", "\\\\").replace('"', '\\"')
        rule = f'import "hash"\n\nrule auto_hash_{stem}_{sha[:8]}\n{{\n  meta:\n    description = "Exact match for {os.path.basename(self.file_path)}"\n    sha256 = "{sha}"\n  condition:\n    hash.sha256(0, filesize) == "{sha}"\n}}\n'
        if strs:
            body = "\n".join(f'    $s{i} = "{q(s)}" ascii wide' for i, s in enumerate(strs))
            pre = "uint16(0) == 0x5A4D and " if self.ftype == "pe" else ""
            rule += f'\nrule auto_heur_{stem}_{sha[:8]}\n{{\n  meta:\n    description = "Auto-generated heuristic - REVIEW before deployment"\n    sha256 = "{sha}"\n  strings:\n{body}\n  condition:\n    {pre}{min(3, len(strs))} of ($s*)\n}}\n'
        self.results["generated_yara"] = rule
        if self.args and self.args.yara_out:
            with open(self.args.yara_out, "a", encoding="utf-8") as f:
                f.write(rule + "\n")

    def identify_limitations(self):
        lim = ["Static analysis only - no sandbox/dynamic execution"]
        if any(d["type"] in ("packing", "packer") for d in self.results["detections"]):
            lim.append("File appears packed - static analysis may miss hidden behaviour")
        if self.results["ai"]:
            lim.append("AI model scores are experimental and low-weighted; treat them as hints, not verdicts")
        if self.file_size > 100 * 1024 * 1024:
            lim.append("Large file - strings/entropy were sampled")
        self.results["limitations"] = lim + [x for x in self.results["limitations"] if x not in lim]

    def calculate_confidence_score(self):
        applicable = [t for t in self.tool_status if t["applicable"] and t["key"] not in CORE_KEYS]
        ok = [t for t in applicable if t["status"] == "ok"]
        coverage = len(ok) / max(1, len(applicable))
        dets = [d for d in self.results["detections"] if d["score"] > 0]
        if dets:
            sources = {d["source"] for d in dets}
            fp = {"Very Low": 1, "Low": .8, "Medium": .5, "High": .25}.get(self.results["comparative_analysis"].get("false_positive_risk"), .5)
            factors = {"tool coverage": coverage, "corroboration": min(1, len(sources) / 3),
                       "signal strength": min(1, max(d["score"] for d in dets) / 3), "false-positive outlook": fp}
            conf = sum(factors.values()) / len(factors)
        else:
            factors = {"tool coverage": coverage}
            conf = 0.9 * coverage  # a "clean" verdict is only as good as the tools that ran
        self.results["confidence_score"] = round(conf * 100, 1)
        self.results["confidence_factors"] = {k: round(v * 100) for k, v in factors.items()}

    def determine_verdict(self):
        caps, by_type = CONFIG["CATEGORY_CAPS"], defaultdict(float)
        for d in self.results["detections"]:
            by_type[d["type"]] += d.get("score", 0)
        raw, breakdown = 0.0, []
        for t, s in by_type.items():
            cap = caps.get(t, caps["_default"])
            raw += min(s, cap)
            breakdown.append({"type": t, "raw": round(s, 2), "cap": cap, "counted": round(min(s, cap), 2)})
        self.results["score_breakdown"] = sorted(breakdown, key=lambda b: -b["counted"])
        self.results["raw_score"] = round(raw, 2)
        mx = CONFIG["MAX_SCORE"]
        norm = 0 if raw <= 0 else min(round(mx * math.log(raw + 1) / math.log(31), 2), mx)
        self.results["normalized_score"] = norm
        self.results["score_percentage"] = round(norm / mx * 100, 1)
        self.results["score"] = round(norm * self.results["confidence_score"] / 100, 2)
        reasons = []
        if norm >= CONFIG["MALICIOUS_THRESHOLD"]:
            verdict = "MALICIOUS"
            reasons.append(f"score {norm} ≥ {CONFIG['MALICIOUS_THRESHOLD']}")
        elif norm >= CONFIG["SUSPICIOUS_THRESHOLD"]:
            verdict = "SUSPICIOUS"
            reasons.append(f"score {norm} ≥ {CONFIG['SUSPICIOUS_THRESHOLD']}")
        else:
            verdict = "CLEAN"
        dets = self.results["detections"]
        local_av = [d for d in dets if d["type"] == "antivirus" and d.get("engine") in ("clamav", "maldet", "semantics-av")]
        vt = self.results["context"].get("vt_detections", {}).get("count", 0)
        mb = any(d["type"] == "threat_intel" and d.get("source_db") == "malwarebazaar" for d in dets)
        if verdict != "MALICIOUS" and (mb or vt >= 10 or len({d["engine"] for d in local_av}) >= 2):
            verdict = "MALICIOUS"
            reasons.append("confirmed by threat intel / multiple AV engines (override)")
        self.results["verdict"], self.results["verdict_reasons"] = verdict, reasons

    # ---- report ------------------------------------------------------------ #
    def render_report(self):
        r, c = self.results, console
        color, icon, desc = VERDICTS[r["verdict"]]
        mx, norm = CONFIG["MAX_SCORE"], r["normalized_score"]
        conf = r["confidence_score"]
        c.print()
        c.rule(Text("🔍  FINAL REPORT", style="bold cyan"), style="cyan")
        body = [Text(f"{icon} {r['verdict']}", style=f"bold {color}"), Text(desc), Text(""),
                Text.assemble(("Threat score  ", "bold"), bar(norm, mx, 40, color), (f"  {norm}/{mx}  (raw {r['raw_score']})", "dim")),
                Text.assemble(("Confidence    ", "bold"), bar(conf, 100, 40, "green" if conf >= 70 else "yellow" if conf >= 40 else "red"), (f"  {conf}%", "dim"))]
        body += [Text(f"• {x}", style="dim") for x in r["verdict_reasons"]]
        c.print(Panel(Group(*body), title=Text(os.path.basename(self.file_path), style="bold"), border_style=color, box=box.HEAVY))

        # file panel
        fi, h, pe = r["file_info"], r["hashes"], r["context"].get("pe_analysis", {})
        t = Table.grid(padding=(0, 2))
        t.add_column(style="bold cyan", no_wrap=True)
        t.add_column(overflow="fold")
        rows = [("Name", fi.get("name")), ("Size", f"{human_size(fi.get('size', 0))} ({fi.get('size', 0):,} B)"),
                ("Type", fi.get("type")), ("Detected", self.ftype)]
        if fi.get("magika"):
            rows.append(("Magika (AI)", f"{fi['magika']['label']}  (confidence {fi['magika']['score']:.2f})" if isinstance(fi["magika"]["score"], float) else fi["magika"]["label"]))
        for k, lbl in (("md5", "MD5"), ("sha1", "SHA1"), ("sha256", "SHA256"), ("imphash", "Imphash"), ("ssdeep", "SSDEEP"), ("tlsh", "TLSH")):
            if h.get(k):
                rows.append((lbl, h[k]))
        if pe:
            rows += [("Compiled", pe.get("compile_time", "n/a")), ("Signed", "yes (unverified)" if pe.get("signed") else "no")]
            for k, v in pe.get("version_info", {}).items():
                rows.append((k, v))
        for k, v in rows:
            t.add_row(k, Text(str(v)))
        t.add_row("Entropy map", Text.assemble(sparkline(self.entropy_blocks), (f"  avg {fi.get('entropy_avg', 0):.2f}", "dim")))
        c.print(Panel(t, title="📂 File", border_style="blue"))

        # tools table
        tt = Table(title="🧰 Scan tools - what ran", box=box.SIMPLE_HEAVY, header_style="bold")
        for col in ("Tool", "Status", "Time", "Findings", "Notes"):
            tt.add_column(col, overflow="fold")
        stat = {"ok": ("✅ ok", "green"), "skipped": ("⏭  skipped", "yellow"), "timeout": ("⏱  timeout", "red"), "error": ("❌ error", "red")}
        for s in self.tool_status:
            lbl, col = stat[s["status"]]
            tt.add_row(Text(s["title"]), Text(lbl, style=col), f"{s['duration']:.2f}s",
                       Text(str(s["findings"]), style="bold red" if s["findings"] else "dim"), Text(s["note"], style="dim"))
        c.print(tt)

        # score breakdown
        if r["score_breakdown"]:
            sb = Table(title="📊 Score breakdown (per-type caps prevent noisy categories from dominating)", box=box.SIMPLE_HEAVY, header_style="bold")
            for col in ("Type", "Raw", "Cap", "Counted", ""):
                sb.add_column(col)
            for b in r["score_breakdown"]:
                sb.add_row(b["type"], f"{b['raw']:.1f}", f"{b['cap']}", f"{b['counted']:.1f}", bar(b["counted"], max(b["cap"], 0.1), 24, "red" if b["counted"] >= 3 else "yellow" if b["counted"] >= 1.5 else "blue"))
            c.print(sb)

        # sections
        if self.sections:
            st = Table(title="🧱 Sections", box=box.SIMPLE_HEAVY, header_style="bold")
            for col in ("Name", "Size", "Flags", "Entropy", ""):
                st.add_column(col)
            for s in [x for x in self.sections if x["name"]][:30]:
                st.add_row(s["name"], f"{s['size']:,}", s["flags"], f"{s['entropy']:.2f}", bar(s["entropy"], 8, 24, "green" if s["entropy"] < 6 else "yellow" if s["entropy"] < 7 else "red"))
            c.print(st)

        # API intent
        api = {k: v for k, v in r["api_intent_breakdown"].items() if v}
        if api:
            at = Table(title="🔧 API intent breakdown", box=box.SIMPLE_HEAVY, header_style="bold")
            for col in ("Category", "Count", "", "Examples"):
                at.add_column(col, overflow="fold")
            mxn = max(len(v) for v in api.values())
            for k, v in sorted(api.items(), key=lambda kv: -len(kv[1])):
                at.add_row(k.replace("_", " ").title(), str(len(v)), bar(len(v), mxn, 20, "magenta"), Text(", ".join(x.split("!")[-1] for x in v[:4]), style="dim"))
            c.print(at)

        # detections tree
        dets = r["detections"]
        if dets:
            tree = Tree(Text(f"🚨 Detections ({len(dets)})", style="bold"))
            grouped = defaultdict(list)
            for d in dets:
                grouped[d["type"]].append(d)
            limit = 50 if self.verbose else 5
            for dtype, items in sorted(grouped.items(), key=lambda kv: -sum(d["score"] for d in kv[1])):
                tot = sum(d["score"] for d in items)
                avg = tot / len(items)
                col = "red" if avg >= 2.5 else "yellow" if avg >= 1.5 else "blue"
                br = tree.add(Text.assemble((("🔴 " if col == "red" else "🟡 " if col == "yellow" else "🔵 ") + dtype.upper() + "  ", f"bold {col}"), (f"+{tot:.1f} pts · {len(items)} item(s)", "dim")))
                for d in items[:limit]:
                    br.add(Text.assemble((f"[{d['score']:+.1f}] ", "dim"), d["summary"], (f"  ({d['source']})", "dim")))
                if len(items) > limit:
                    br.add(Text(f"… {len(items) - limit} more (use -v)", style="dim"))
            c.print(tree)
        else:
            c.print(Panel("[green]No detections from any tool that ran.[/]", border_style="green"))

        # AI
        if r["ai"]:
            ai = Table(title="🤖 AI models", box=box.SIMPLE_HEAVY, header_style="bold")
            for col in ("Model", "Task", "Result", "Score"):
                ai.add_column(col, overflow="fold")
            for a in r["ai"]:
                ai.add_row(Text(a["model"]), a["task"], Text(str(a["label"])), f"{a['score']}")
            c.print(ai)

        # MITRE
        tm = r["threat_model"]
        if tm.get("techniques") or tm.get("tactics"):
            mt = Table(title="🎯 MITRE ATT&CK mapping", box=box.SIMPLE_HEAVY, header_style="bold")
            for col in ("Tactic", "Evidence"):
                mt.add_column(col, overflow="fold")
            for tac, ev in sorted(tm["tactics"].items()):
                mt.add_row(Text(tac, style="bold red"), Text(", ".join(ev[:6])))
            c.print(mt)
            if tm["techniques"]:
                tq = Table(box=box.MINIMAL, header_style="bold")
                for col in ("ID", "Technique", "Evidence"):
                    tq.add_column(col)
                for x in tm["techniques"][:12]:
                    tq.add_row(Text(x["id"], style="cyan"), Text(x["name"]), Text(str(x["evidence"]), style="dim"))
                c.print(tq)
        c.print(Text.assemble(("💥 Impact: ", "bold red"), tm.get("impact_assessment", "n/a"), ("   🌐 Spread: ", "bold"), ", ".join(tm.get("propagation_methods", []))))

        # context
        ctx = r["context"]
        ct = Table.grid(padding=(0, 2))
        ct.add_column(style="bold cyan", no_wrap=True)
        ct.add_column(overflow="fold")
        for k, lbl in (("file_origin", "Origin"), ("execution_environment", "Environment"), ("threat_landscape", "Threat level"), ("target_profile", "Targets")):
            ct.add_row(lbl, Text(str(ctx.get(k, ""))))
        ct.add_row("FP risk", Text(str(r["comparative_analysis"].get("false_positive_risk", ""))))
        c.print(Panel(ct, title="🧭 Context", border_style="cyan"))

        # IOCs
        iocs = {k: v for k, v in r["iocs"].items() if v}
        if iocs:
            it = Table(title="🕸  Indicators of compromise (from strings)", box=box.SIMPLE_HEAVY, header_style="bold")
            it.add_column("Kind")
            it.add_column("Values", overflow="fold")
            for k, v in iocs.items():
                it.add_row(k, Text("\n".join(x[:100] for x in v[:6]) + (f"\n… +{len(v) - 6}" if len(v) > 6 else "")))
            c.print(it)

        # recs
        if r["detection_recommendations"]:
            rt = Table(title="💡 Detection recommendations", box=box.SIMPLE_HEAVY, header_style="bold")
            for col in ("Priority", "Type", "Recommendation"):
                rt.add_column(col, overflow="fold")
            for x in r["detection_recommendations"]:
                rt.add_row(Text(x["priority"], style="bold red" if x["priority"] == "High" else "yellow"), x["type"].upper(), Text(x["rule"]))
            c.print(rt)
        if self.verbose or (self.args and self.args.yara_out):
            from rich.syntax import Syntax
            c.print(Panel(Syntax(r["generated_yara"], "text", theme="ansi_dark"), title="🧬 Auto-generated YARA (review before use)", border_style="magenta"))

        c.print(Panel("\n".join("• " + esc(x) for x in r["limitations"][:10]) or "none", title="⚠️  Limitations", border_style="cyan"))
        footer = f"⏱  {time.time() - self.started:.1f}s"
        if self.log_path:
            footer += f"   📝 full log: {self.log_path}"
        c.print(Text(footer, style="dim"))


def dig_dict(d, *keys):
    for k in keys:
        if not isinstance(d, dict):
            return None
        d = d.get(k)
    return d


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #
def collect_targets(paths, recursive):
    out = []
    for p in paths:
        if os.path.isfile(p):
            out.append(p)
        elif os.path.isdir(p):
            if not recursive:
                console.print(f"[yellow]⚠ {esc(p)} is a directory - use -r to scan recursively[/]")
                continue
            for root, _d, files in os.walk(p):
                out += [os.path.join(root, f) for f in files]
        else:
            console.print(f"[bold red]❌ {esc(p)} does not exist[/]")
    return out


def main():
    ap = argparse.ArgumentParser(description="Enhanced Malware Analysis Tool",
                                 formatter_class=argparse.ArgumentDefaultsHelpFormatter)
    ap.add_argument("files", nargs="*", help="file(s) or directories to analyze")
    ap.add_argument("-r", "--recursive", action="store_true", help="recurse into directories")
    ap.add_argument("-v", "--verbose", action="store_true", help="DEBUG logs (raw tool stdout/stderr) + full detection list")
    ap.add_argument("-s", "--silent", action="store_true", help="only print the final report")
    ap.add_argument("-o", "--output", help="write JSON results here")
    ap.add_argument("--html", help="save the report as HTML (multiple files get a hash suffix)")
    ap.add_argument("--log-dir", default="/tmp/KYGnusAV_scan_logs", help="directory for per-scan log files")
    ap.add_argument("--skip", default="", help=f"comma-separated tools to skip: {','.join(TOOL_KEYS)}")
    ap.add_argument("--only", default="", help="run only these tools (core steps always run)")
    ap.add_argument("--list-tools", action="store_true", help="list tool keys and exit")
    ap.add_argument("--yara-rules", help="YARA rules file")
    ap.add_argument("--yara-dir", help="directory of YARA rules (.yar/.yara)")
    ap.add_argument("--yara-out", help="append auto-generated YARA rules to this file")
    ap.add_argument("--max-size-mb", type=int, help="override max file size")
    ap.add_argument("--no-ai", action="store_true", help="disable all AI/ML steps (Magika is separate: --skip magika)")
    ap.add_argument("--ai-device", choices=["auto", "cpu", "cuda"], default="auto")
    ap.add_argument("--hf-zeroshot-model", help=f"zero-shot model id (default {CONFIG['AI']['ZEROSHOT_MODEL']})")
    ap.add_argument("--hf-url-model", help=f"URL classifier model id (default {CONFIG['AI']['URL_MODEL']})")
    ap.add_argument("--hf-model", help="your own HuggingFace text-classification model id")
    ap.add_argument("--hf-malicious-labels", default="malicious,malware,label_1,1,phishing,defacement",
                    help="labels (lowercase) that mean 'bad' for URL/custom models")
    args = ap.parse_args()

    if args.list_tools:
        console.print("\n".join(TOOL_KEYS))
        return 0
    if not args.files:
        ap.error("no files given")
    if args.verbose and args.silent:
        console.print("[bold red]❌ Cannot use --verbose and --silent together[/]")
        return 1
    args.skip = [x.strip() for x in args.skip.split(",") if x.strip()] + [x.strip() for x in os.getenv("SCAN_SKIP", "").split(",") if x.strip()]
    args.only = [x.strip() for x in args.only.split(",") if x.strip()]
    for k in args.skip + args.only:
        if k not in TOOL_KEYS:
            ap.error(f"unknown tool key '{k}' (see --list-tools)")
    if args.yara_rules:
        CONFIG["YARA_RULES_FILE"] = args.yara_rules
    if args.yara_dir:
        CONFIG["YARA_RULES_DIR"] = args.yara_dir
    if args.max_size_mb:
        CONFIG["MAX_FILE_SIZE"] = args.max_size_mb * 1024 * 1024
    if args.hf_zeroshot_model:
        CONFIG["AI"]["ZEROSHOT_MODEL"] = args.hf_zeroshot_model
    if args.hf_url_model:
        CONFIG["AI"]["URL_MODEL"] = args.hf_url_model

    setup_logging(args.silent, args.verbose)
    targets = collect_targets(args.files, args.recursive)
    if not targets:
        return 1
    all_results, worst = [], 0
    for path in targets:
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        log_path = os.path.join(args.log_dir, f"scan_{re.sub(r'[^A-Za-z0-9._-]', '_', os.path.basename(path))}_{stamp}.log")
        fh = attach_file_log(log_path)
        try:
            an = EnhancedMalwareAnalyzer(path, args=args, verbose=args.verbose, silent=args.silent)
            an.log_path = log_path
            res = an.run_analysis()
        except Exception as e:  # noqa: BLE001
            console.print(f"[bold red]💥 {esc(path)}: {esc(e)}[/]")
            res = {"verdict": "UNKNOWN", "error": str(e), "file_info": {"name": os.path.basename(path)}}
        finally:
            logging.getLogger("scan").removeHandler(fh)
            fh.close()
        res["log_file"] = log_path
        all_results.append(res)
        if args.html:
            out = args.html if len(targets) == 1 else f"{os.path.splitext(args.html)[0]}_{(res.get('hashes') or {}).get('sha256', 'x')[:8]}.html"
            console.save_html(out)
            console.print(f"[dim]📄 HTML report: {esc(out)}[/]")
        else:
            console.export_text(clear=True)  # keep memory bounded
        worst = max(worst, {"MALICIOUS": 2, "SUSPICIOUS": 1, "CLEAN": 0}.get(res["verdict"], 3))

    if len(all_results) > 1:
        t = Table(title="📋 Scan summary", box=box.HEAVY_HEAD, header_style="bold")
        for col in ("File", "Verdict", "Score", "Confidence", "Detections"):
            t.add_column(col)
        for r in all_results:
            col = VERDICTS.get(r["verdict"], VERDICTS["UNKNOWN"])[0]
            t.add_row(Text(r.get("file_info", {}).get("name", "?")), Text(r["verdict"], style=f"bold {col}"),
                      str(r.get("normalized_score", "-")), f"{r.get('confidence_score', '-')}%", str(len(r.get("detections", []))))
        console.print(t)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            json.dump(all_results[0] if len(all_results) == 1 else all_results, f, indent=2, default=str)
        console.print(f"[dim]📁 JSON results saved to {esc(args.output)}[/]")
    return worst  # 0 clean, 1 suspicious, 2 malicious, 3 unknown/error


if __name__ == "__main__":
    sys.exit(main())