#!/usr/bin/env python3
"""ASL Live: real-time Android security scanning with a browser dashboard.

    python3 tools/asl_live.py /path/to/AndroidProject --open       # live dashboard
    python3 tools/asl_live.py . --once --fail-on high               # CI / one-shot gate
    python3 tools/asl_live.py . --once --staged --fail-on high      # only git-staged files
    python3 tools/asl_live.py . --install-hook                      # block bad commits
    python3 tools/asl_live.py . --write-baseline asl-baseline.json  # accept today's findings
    python3 tools/asl_live.py . --baseline asl-baseline.json        # only show NEW findings

What it does
  * Watches the project (polls file timestamps, so it works on every OS with no extra install).
  * Re-scans only the files that changed, using the extra rule pack (examples/asl-extra-rules.json).
  * If the full ASL scanner is next to this tool, it also runs it in the background after
    changes settle and merges those findings in (disable with --no-asl).
  * Serves a live page at http://127.0.0.1:8765 that updates on every save, shows what is
    NEW and what you just FIXED, and can raise desktop alerts for high findings.

Standard library only. Exit codes: 0 clean, 1 findings at/above --fail-on, 2 usage error.
"""
import argparse
import fnmatch
import hashlib
import http.server
import json
import os
import re
import subprocess
import sys
import tempfile
import threading
import time
import webbrowser
from collections import deque
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from asl_report_md import LEVEL_TO_SEV, _sev_from_score  # noqa: E402

SEV_ORDER = ["critical", "high", "medium", "low", "info"]
SKIP_DIRS = {".git", ".gradle", ".idea", "build", "node_modules", ".asl-tool", "__pycache__",
             "asl-reports", ".venv", "venv", ".cxx", ".dart_tool"}
MAX_FILE_BYTES = 2_000_000
MAX_LINE_CHARS = 2_000
IGNORE_RX = re.compile(r"asl-ignore(?::\s*([A-Za-z0-9_,\s\-]+))?")
DEFAULT_RULES = Path(__file__).resolve().parent.parent / "examples" / "asl-extra-rules.json"


# --------------------------------------------------------------------------- rules / scanning
def load_rules(path):
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    rules = data["custom_rules"] if isinstance(data, dict) else data
    out = []
    for r in rules:
        try:
            rx = re.compile(r["pattern"])
        except (re.error, KeyError) as exc:
            raise ValueError(f"bad rule {r.get('id', '?')}: {exc}")
        sev = r.get("severity", "medium")
        if sev not in SEV_ORDER:
            raise ValueError(f"bad severity in {r.get('id', '?')}: {sev}")
        out.append({"id": r["id"], "title": r.get("title", r["id"]), "severity": sev, "rx": rx,
                    "globs": r.get("files") or ["*"], "cwe": r.get("cwe", ""),
                    "fix": r.get("remediation", "")})
    return out


def _ignored(rule_id, lines, idx):
    for j in (idx, idx - 1):
        if 0 <= j < len(lines):
            m = IGNORE_RX.search(lines[j])
            if m:
                ids = m.group(1)
                if not ids or not ids.strip():
                    return True
                if rule_id in re.split(r"[,\s]+", ids.strip()):
                    return True
    return False


def _fp(*parts):
    return hashlib.sha1("|".join(parts).encode("utf-8", "replace")).hexdigest()[:12]


def scan_file(full_path, rel, rules):
    """Return findings for one file. Never raises on unreadable files."""
    name = os.path.basename(rel)
    todo = [r for r in rules if any(fnmatch.fnmatch(name, g) for g in r["globs"])]
    if not todo:
        return []
    try:
        if os.path.getsize(full_path) > MAX_FILE_BYTES:
            return []
        with open(full_path, encoding="utf-8", errors="replace") as fh:
            lines = fh.read().splitlines()
    except OSError:
        return []
    found, seen = [], {}
    for i, line in enumerate(lines):
        if len(line) > MAX_LINE_CHARS:
            continue
        for r in todo:
            if r["rx"].search(line) and not _ignored(r["id"], lines, i):
                text = line.strip()[:200]
                key = (r["id"], text)
                seen[key] = seen.get(key, 0) + 1
                found.append({"id": r["id"], "severity": r["severity"], "title": r["title"],
                              "cwe": r["cwe"], "file": rel.replace(os.sep, "/"), "line": i + 1,
                              "text": text, "fix": r["fix"], "source": "pack",
                              "fp": _fp(r["id"], rel.replace(os.sep, "/"), text, str(seen[key]))})
    return found


def sev_rank(s):
    return SEV_ORDER.index(s) if s in SEV_ORDER else len(SEV_ORDER)


def at_or_above(sev, threshold):
    return sev_rank(sev) <= sev_rank(threshold)


# --------------------------------------------------------------------------- engine
class Engine:
    def __init__(self, root, rules, use_asl=False, asl_dir=None, baseline=None,
                 interval=1.0, only=None, console=False):
        self.root = Path(root).resolve()
        self.rules = rules
        self.use_asl = use_asl
        self.asl_dir = Path(asl_dir) if asl_dir else Path(__file__).resolve().parent.parent
        self.baseline = set(baseline or [])
        self.interval = interval
        self.only = only            # set of relative paths (staged mode) or None
        self.console = console
        self.cond = threading.Condition(threading.RLock())
        self.stop = threading.Event()
        self.version = 0
        self.stamps = {}            # rel -> (mtime_ns, size)
        self.by_file = {}           # rel -> [findings] from the rule pack
        self.asl_findings = []
        self.asl_status = "off" if not use_asl else "waiting"
        self.events = deque(maxlen=200)
        self.event_n = 0
        self.scanned_files = 0
        self.last_scan_ms = 0
        self.updated = time.time()
        self._asl_dirty = time.time() if use_asl else None
        self._asl_running = False
        self._initial = True

    # ---- public helpers
    def all_findings(self):
        with self.cond:
            items = [f for fs in self.by_file.values() for f in fs] + list(self.asl_findings)
        items = [f for f in items if f["fp"] not in self.baseline]
        items.sort(key=lambda f: (sev_rank(f["severity"]), f["file"], f["line"], f["id"]))
        return items

    def suppressed_count(self):
        with self.cond:
            items = [f for fs in self.by_file.values() for f in fs] + list(self.asl_findings)
        return sum(1 for f in items if f["fp"] in self.baseline)

    def snapshot(self):
        items = self.all_findings()
        counts = {s: 0 for s in SEV_ORDER}
        for f in items:
            counts[f["severity"]] = counts.get(f["severity"], 0) + 1
        with self.cond:
            return {"version": self.version, "root": str(self.root), "updated": self.updated,
                    "scanned_files": self.scanned_files, "last_scan_ms": self.last_scan_ms,
                    "asl_status": self.asl_status, "rules": len(self.rules),
                    "suppressed": self.suppressed_count(), "counts": counts,
                    "total": len(items), "findings": items, "events": list(self.events)}

    # ---- scanning
    def _walk(self):
        if self.only is not None:
            for rel in sorted(self.only):
                full = self.root / rel
                if full.is_file():
                    yield rel, str(full)
            return
        for base, dirs, files in os.walk(self.root):
            dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
            for name in files:
                full = os.path.join(base, name)
                yield os.path.relpath(full, self.root), full

    def poll(self):
        """One pass: find changed/new/removed files and rescan them. Returns True if anything changed."""
        t0 = time.time()
        current, changed = {}, []
        for rel, full in self._walk():
            try:
                st = os.stat(full)
            except OSError:
                continue
            current[rel] = (st.st_mtime_ns, st.st_size)
            if self.stamps.get(rel) != current[rel]:
                changed.append((rel, full))
        removed = [r for r in self.stamps if r not in current]
        if not changed and not removed:
            return False
        new_events = []
        with self.cond:
            for rel in removed:
                old = self.by_file.pop(rel, [])
                new_events += self._diff(old, [])
            for rel, full in changed:
                old = self.by_file.get(rel, [])
                new = scan_file(full, rel, self.rules)
                if new or old:
                    self.by_file[rel] = new
                else:
                    self.by_file.pop(rel, None)
                new_events += self._diff(old, new)
            self.stamps = current
            self.scanned_files = sum(
                1 for rel in current
                if any(fnmatch.fnmatch(os.path.basename(rel), g) for r in self.rules for g in r["globs"]))
            self.last_scan_ms = int((time.time() - t0) * 1000)
            self.updated = time.time()
            if self.use_asl and not self._initial:
                self._asl_dirty = time.time()
            if self._initial:
                self._initial = False
            else:
                self._record(new_events)
            self.version += 1
            self.cond.notify_all()
        return True

    def _diff(self, old, new):
        old_fp, new_fp = {f["fp"]: f for f in old}, {f["fp"]: f for f in new}
        ev = [("new", f) for k, f in new_fp.items() if k not in old_fp]
        ev += [("fixed", f) for k, f in old_fp.items() if k not in new_fp]
        return ev

    def _record(self, evs):
        for kind, f in evs:
            if f["fp"] in self.baseline:
                continue
            self.event_n += 1
            self.events.appendleft({"n": self.event_n, "t": time.time(), "kind": kind,
                                    "severity": f["severity"], "id": f["id"], "title": f["title"],
                                    "file": f["file"], "line": f["line"]})
            if self.console:
                self._print_event(kind, f)

    def _print_event(self, kind, f):
        tag = "NEW  " if kind == "new" else "FIXED"
        color = {"new": "31", "fixed": "32"}[kind]
        use = sys.stdout.isatty()
        t = time.strftime("%H:%M:%S")
        msg = f"{t} {tag} {f['severity']:<8} {f['id']:<7} {f['file']}:{f['line']}  {f['title']}"
        print(f"\033[{color}m{msg}\033[0m" if use else msg, flush=True)

    # ---- full ASL scanner (optional, background)
    def _run_asl_once(self):
        main = self.asl_dir / "asl" / "__main__.py"
        if not main.exists():
            return None, "asl package not found next to this tool"
        with tempfile.TemporaryDirectory() as out:
            env = dict(os.environ, PYTHONPATH=str(self.asl_dir))
            try:
                res = subprocess.run(
                    [sys.executable, "-m", "asl", "scan", str(self.root), "--format", "sarif",
                     "--output-dir", out, "--fail-on", "none"],
                    cwd=str(self.asl_dir), env=env, capture_output=True, text=True, timeout=600)
            except (OSError, subprocess.TimeoutExpired) as exc:
                return None, f"asl failed: {exc}"
            files = sorted(Path(out).glob("*.sarif"))
            if not files:
                tail = (res.stderr or res.stdout or "").strip().splitlines()[-1:] or ["no SARIF produced"]
                return None, f"asl produced no SARIF ({tail[0][:120]})"
            try:
                with open(files[0], encoding="utf-8") as fh:
                    return parse_sarif(json.load(fh), self.root), "ok"
            except (OSError, ValueError) as exc:
                return None, f"bad SARIF: {exc}"

    def asl_worker(self):
        while not self.stop.wait(0.5):
            with self.cond:
                due = (self._asl_dirty is not None and not self._asl_running
                       and time.time() - self._asl_dirty >= 1.5)
                if due:
                    self._asl_dirty = None
                    self._asl_running = True
                    self.asl_status = "scanning"
                    self.version += 1
                    self.cond.notify_all()
            if not due:
                continue
            found, status = self._run_asl_once()
            with self.cond:
                self._asl_running = False
                self.asl_status = status
                if found is not None:
                    first = not hasattr(self, "_asl_seen")
                    self._asl_seen = True
                    evs = self._diff(self.asl_findings, found)
                    self.asl_findings = found
                    if not first:
                        self._record(evs)
                self.updated = time.time()
                self.version += 1
                self.cond.notify_all()

    def run_forever(self):
        self.poll()
        if self.use_asl:
            threading.Thread(target=self.asl_worker, daemon=True).start()
        while not self.stop.wait(self.interval):
            try:
                self.poll()
            except Exception as exc:  # keep watching no matter what
                print(f"asl-live: scan error: {exc}", file=sys.stderr)


def parse_sarif(sarif, root=None):
    out = []
    for run in sarif.get("runs", []):
        rules = {r.get("id"): r for r in run.get("tool", {}).get("driver", {}).get("rules", [])}
        for res in run.get("results", []):
            rid = res.get("ruleId", "?")
            rule = rules.get(rid, {})
            props = {**rule.get("properties", {}), **res.get("properties", {})}
            sev = _sev_from_score(props.get("security-severity")) or LEVEL_TO_SEV.get(res.get("level", "warning"), "medium")
            loc = (res.get("locations") or [{}])[0].get("physicalLocation", {})
            uri = loc.get("artifactLocation", {}).get("uri", "") or ""
            uri = uri[7:] if uri.startswith("file://") else uri
            if root and os.path.isabs(uri):
                try:
                    uri = os.path.relpath(uri, root)
                except ValueError:
                    pass
            uri = uri.replace(os.sep, "/")
            line = loc.get("region", {}).get("startLine") or 0
            msg = res.get("message", {}).get("text", "")
            cwe = next((t for t in props.get("tags", []) if str(t).upper().startswith("CWE-")), "")
            out.append({"id": rid, "severity": sev, "cwe": cwe, "file": uri or "-", "line": line,
                        "title": rule.get("shortDescription", {}).get("text") or rule.get("name") or rid,
                        "text": msg[:200], "fix": "", "source": "asl", "fp": _fp(rid, uri, msg)})
    return out


# --------------------------------------------------------------------------- web server
PAGE = r"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>ASL Live</title>
<style>
:root{--bg:#f6f7f9;--card:#fff;--fg:#1c2330;--mut:#667085;--line:#e3e6eb;--accent:#2f6fed;
--critical:#7c3aed;--high:#dc2626;--medium:#ea8a00;--low:#b59a00;--info:#6b7280;--ok:#16a34a;color-scheme:light}
@media (prefers-color-scheme:dark){:root{--bg:#10141b;--card:#171c26;--fg:#e8ecf3;--mut:#93a0b4;--line:#283042;
--accent:#6b9bff;--critical:#a78bfa;--high:#f87171;--medium:#fbad3b;--low:#e3c84a;--info:#9aa3b2;--ok:#4ade80;color-scheme:dark}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:14px/1.45 system-ui,-apple-system,Segoe UI,Roboto,sans-serif}
header{display:flex;flex-wrap:wrap;gap:12px;align-items:center;padding:14px 20px;border-bottom:1px solid var(--line);background:var(--card)}
h1{font-size:17px;margin:0;font-weight:650}.sub{color:var(--mut);font-size:12px}
.dot{width:9px;height:9px;border-radius:50%;background:var(--info);display:inline-block;margin-right:6px}.dot.on{background:var(--ok)}
main{display:grid;grid-template-columns:minmax(0,1fr) 300px;gap:16px;padding:16px 20px;max-width:1400px;margin:0 auto}
@media (max-width:900px){main{grid-template-columns:1fr}}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px}
.chips{display:flex;flex-wrap:wrap;gap:8px;padding:12px}
.chip{border:1px solid var(--line);background:transparent;color:var(--fg);border-radius:999px;padding:5px 12px;cursor:pointer;font:inherit}
.chip b{margin-left:6px}.chip.off{opacity:.4}.chip[data-s=critical] b{color:var(--critical)}.chip[data-s=high] b{color:var(--high)}
.chip[data-s=medium] b{color:var(--medium)}.chip[data-s=low] b{color:var(--low)}.chip[data-s=info] b{color:var(--info)}
input[type=search]{flex:1;min-width:160px;border:1px solid var(--line);border-radius:8px;padding:6px 10px;background:var(--bg);color:var(--fg);font:inherit}
button.btn{border:1px solid var(--line);background:var(--card);color:var(--fg);border-radius:8px;padding:6px 12px;cursor:pointer;font:inherit}
.tablewrap{overflow-x:auto}table{width:100%;border-collapse:collapse}th,td{text-align:left;padding:8px 12px;border-top:1px solid var(--line);vertical-align:top}
th{color:var(--mut);font-weight:600;font-size:12px}tr.row{cursor:pointer}tr.row:hover{background:var(--bg)}
.sev{font-weight:650;text-transform:capitalize}.sev.critical{color:var(--critical)}.sev.high{color:var(--high)}.sev.medium{color:var(--medium)}.sev.low{color:var(--low)}.sev.info{color:var(--info)}
code{font:12px ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;overflow-wrap:anywhere}
td:nth-child(4){min-width:200px}
.detail td{background:var(--bg);color:var(--mut)}.detail b{color:var(--fg)}
.feed{padding:4px 0;max-height:70vh;overflow:auto}.ev{padding:8px 14px;border-top:1px solid var(--line);font-size:13px}.ev:first-child{border-top:0}
.ev .k{font-weight:700;margin-right:6px}.ev.new .k{color:var(--high)}.ev.fixed .k{color:var(--ok)}.ev small{display:block;color:var(--mut);overflow-wrap:anywhere}
.empty{padding:28px;text-align:center;color:var(--mut)}h2{font-size:13px;margin:0;padding:12px 14px;color:var(--mut);text-transform:uppercase;letter-spacing:.04em}
</style></head><body>
<header><div><h1>ASL Live</h1><div class="sub" id="root"></div></div>
<div class="sub"><span class="dot" id="dot"></span><span id="live">connecting…</span></div>
<div class="sub" id="meta"></div><div style="flex:1"></div>
<button class="btn" id="alerts">Enable alerts</button></header>
<main><section class="card"><div class="chips" id="chips"></div>
<div class="chips" style="padding-top:0"><input type="search" id="q" placeholder="Filter by file, rule, text…"></div>
<div class="tablewrap"><table><thead><tr><th>Severity</th><th>Rule</th><th>Location</th><th>Code</th></tr></thead><tbody id="rows"></tbody></table></div>
<div class="empty" id="empty" hidden>No findings. Nice.</div></section>
<aside class="card"><h2>Activity</h2><div class="feed" id="feed"></div></aside></main>
<script>
const SEV=["critical","high","medium","low","info"];let S=null,active=new Set(SEV),q="",openFp=new Set(),lastN=null;
const $=id=>document.getElementById(id);
function el(t,c,x){const e=document.createElement(t);if(c)e.className=c;if(x!==undefined)e.textContent=x;return e}
function ago(t){const s=Math.max(0,Math.round(Date.now()/1000-t));return s<60?s+"s ago":s<3600?Math.floor(s/60)+"m ago":Math.floor(s/3600)+"h ago"}
async function load(){try{const r=await fetch("/api/state",{cache:"no-store"});S=await r.json();render();notify()}catch(e){}}
function notify(){if(!S)return;const top=S.events.length?S.events[0].n:0;
 if(lastN!==null&&"Notification" in window&&Notification.permission==="granted"){
  S.events.filter(e=>e.n>lastN&&e.kind==="new"&&(e.severity==="high"||e.severity==="critical")).reverse()
   .forEach(e=>new Notification("New "+e.severity+" finding: "+e.id,{body:e.title+"\n"+e.file+":"+e.line}))}
 lastN=Math.max(top,lastN||0)}
function render(){
 $("root").textContent=S.root;
 const total=S.total;document.title=(total?"("+total+") ":"")+"ASL Live";
 $("meta").textContent=S.scanned_files+" files · "+S.rules+" extra rules · last scan "+S.last_scan_ms+" ms · full scan: "+S.asl_status+(S.suppressed?" · "+S.suppressed+" baselined":"");
 const chips=$("chips");chips.textContent="";
 SEV.forEach(s=>{const b=el("button","chip"+(active.has(s)?"":" off"),s);b.dataset.s=s;b.appendChild(el("b","",String(S.counts[s]||0)));
  b.onclick=()=>{active.has(s)?active.delete(s):active.add(s);render()};chips.appendChild(b)});
 const rows=$("rows");rows.textContent="";const needle=q.toLowerCase();let shown=0;
 S.findings.forEach(f=>{if(!active.has(f.severity))return;
  if(needle&&!(f.file+" "+f.id+" "+f.title+" "+f.text).toLowerCase().includes(needle))return;shown++;
  const tr=el("tr","row");tr.appendChild(el("td","sev "+f.severity,f.severity));
  const c2=el("td");c2.appendChild(el("div","",f.id));c2.appendChild(el("div","sub",f.title));tr.appendChild(c2);
  const c3=el("td");const segs=f.file.split("/");const short=segs.length>3?"…/"+segs.slice(-2).join("/"):f.file;const pc=el("code","",short+":"+f.line);pc.title=f.file+":"+f.line;c3.appendChild(pc);tr.appendChild(c3);
  const c4=el("td");c4.appendChild(el("code","",f.text));tr.appendChild(c4);
  tr.onclick=()=>{openFp.has(f.fp)?openFp.delete(f.fp):openFp.add(f.fp);render()};rows.appendChild(tr);
  if(openFp.has(f.fp)){const d=el("tr","detail");const td=el("td");td.colSpan=4;
   td.appendChild(el("b","","File: "));td.appendChild(document.createTextNode(f.file+":"+f.line));td.appendChild(document.createElement("br"));td.appendChild(el("b","","Why it matters: "));td.appendChild(document.createTextNode(f.title+(f.cwe?" ("+f.cwe+")":"")));
   if(f.fix){td.appendChild(document.createElement("br"));td.appendChild(el("b","","How to fix: "));td.appendChild(document.createTextNode(f.fix))}
   td.appendChild(document.createElement("br"));td.appendChild(el("span","sub","Source: "+(f.source==="asl"?"full ASL scan":"extra rule pack")+" · add // asl-ignore: "+f.id+" to silence"));
   d.appendChild(td);rows.appendChild(d)}});
 $("empty").hidden=shown!==0;
 const feed=$("feed");feed.textContent="";
 if(!S.events.length)feed.appendChild(el("div","empty","Waiting for changes. Save a file."));
 S.events.slice(0,60).forEach(e=>{const d=el("div","ev "+e.kind);d.appendChild(el("span","k",e.kind==="new"?"NEW":"FIXED"));
  d.appendChild(document.createTextNode(e.severity+" "+e.id));d.appendChild(el("small","",e.file+":"+e.line+" · "+ago(e.t)));feed.appendChild(d)})}
$("q").oninput=e=>{q=e.target.value;if(S)render()};
$("alerts").onclick=async()=>{if("Notification" in window){const p=await Notification.requestPermission();$("alerts").textContent=p==="granted"?"Alerts on":"Alerts blocked"}};
if("Notification" in window&&Notification.permission==="granted")$("alerts").textContent="Alerts on";
function connect(){const es=new EventSource("/events");es.onopen=()=>{$("dot").className="dot on";$("live").textContent="live"};
 es.onmessage=load;es.onerror=()=>{$("dot").className="dot";$("live").textContent="reconnecting…"}}
load();connect();setInterval(()=>{if(S)render()},30000);
</script></body></html>
"""


def make_handler(engine, bind_host):
    loopback = bind_host in ("127.0.0.1", "localhost", "::1")

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _host_ok(self):
            if not loopback:
                return True
            host = (self.headers.get("Host") or "").rsplit(":", 1)[0].strip("[]")
            return host in ("127.0.0.1", "localhost", "::1")

        def _send(self, code, body, ctype, extra=None):
            data = body.encode("utf-8") if isinstance(body, str) else body
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            if not self._host_ok():
                return self._send(403, "forbidden host", "text/plain")
            path = self.path.split("?", 1)[0]
            if path == "/":
                csp = ("default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; "
                       "connect-src 'self'; base-uri 'none'; frame-ancestors 'none'")
                return self._send(200, PAGE, "text/html; charset=utf-8", {"Content-Security-Policy": csp})
            if path == "/api/state":
                return self._send(200, json.dumps(engine.snapshot()), "application/json")
            if path == "/events":
                return self._sse()
            self._send(404, "not found", "text/plain")

        def _sse(self):
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-cache")
            self.end_headers()
            last = -1
            try:
                while not engine.stop.is_set():
                    with engine.cond:
                        if engine.version == last:
                            engine.cond.wait(timeout=15)
                        v = engine.version
                    self.wfile.write((f"data: {v}\n\n" if v != last else ": ping\n\n").encode())
                    self.wfile.flush()
                    last = v
            except OSError:
                pass

    return Handler


def make_server(engine, host="127.0.0.1", port=8765):
    class Server(http.server.ThreadingHTTPServer):
        daemon_threads = True
        allow_reuse_address = True
    return Server((host, port), make_handler(engine, host))


# --------------------------------------------------------------------------- CLI
def git_staged(root):
    try:
        out = subprocess.run(["git", "diff", "--cached", "--name-only", "--diff-filter=ACM"],
                             cwd=root, capture_output=True, text=True, check=True).stdout
    except (OSError, subprocess.CalledProcessError) as exc:
        raise SystemExit(f"asl-live: cannot read staged files: {exc}")
    return {line.strip() for line in out.splitlines() if line.strip()}


def install_hook(root, fail_on, force):
    git = Path(root) / ".git"
    if not git.is_dir():
        print("asl-live: no .git folder here", file=sys.stderr)
        return 2
    hook = git / "hooks" / "pre-commit"
    if hook.exists() and not force:
        print(f"asl-live: {hook} already exists (use --force to overwrite)", file=sys.stderr)
        return 2
    hook.parent.mkdir(exist_ok=True)
    script = Path(__file__).resolve().as_posix()
    py = Path(sys.executable).resolve().as_posix()      # the Python that installed it (python3 may not exist on Windows)
    hook.write_text(f'#!/bin/sh\n# installed by asl_live.py\nexec "{py}" "{script}" "{Path(root).resolve().as_posix()}" '
                    f'--once --staged --no-asl --fail-on {fail_on}\n')
    hook.chmod(0o755)
    print(f"Installed pre-commit hook: {hook}\nCommits with {fail_on}+ findings in staged files will be blocked. "
          f"Bypass once with: git commit --no-verify")
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(description="Real-time Android security scanning with a live dashboard.")
    ap.add_argument("path", help="Android project folder")
    ap.add_argument("--rules", default=str(DEFAULT_RULES), help="rule pack JSON (default: examples/asl-extra-rules.json)")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8765)
    ap.add_argument("--interval", type=float, default=1.0, help="seconds between file checks")
    ap.add_argument("--open", action="store_true", help="open the dashboard in your browser")
    ap.add_argument("--no-asl", action="store_true", help="do not run the full ASL scanner in the background")
    ap.add_argument("--asl-dir", help="folder that contains the asl/ package (default: this repo)")
    ap.add_argument("--baseline", help="hide findings listed in this baseline file")
    ap.add_argument("--write-baseline", metavar="FILE", help="scan once and save all findings as a baseline")
    ap.add_argument("--once", action="store_true", help="scan once, print, exit (CI / pre-commit)")
    ap.add_argument("--staged", action="store_true", help="with --once: only git-staged files")
    ap.add_argument("--fail-on", default="high", choices=SEV_ORDER + ["none"])
    ap.add_argument("--format", default="text", choices=["text", "json"])
    ap.add_argument("--install-hook", action="store_true", help="install a git pre-commit hook")
    ap.add_argument("--force", action="store_true")
    a = ap.parse_args(argv)

    root = Path(a.path)
    if not root.is_dir():
        print(f"asl-live: not a folder: {a.path}", file=sys.stderr)
        return 2
    if a.install_hook:
        return install_hook(root, a.fail_on if a.fail_on != "none" else "high", a.force)
    try:
        rules = load_rules(a.rules)
    except (OSError, ValueError) as exc:
        print(f"asl-live: cannot load rules: {exc}", file=sys.stderr)
        return 2
    baseline = []
    if a.baseline:
        try:
            with open(a.baseline, encoding="utf-8") as fh:
                baseline = json.load(fh)["fingerprints"]
        except (OSError, ValueError, KeyError) as exc:
            print(f"asl-live: cannot read baseline: {exc}", file=sys.stderr)
            return 2

    asl_ok = Path(a.asl_dir) if a.asl_dir else Path(__file__).resolve().parent.parent
    use_asl = not a.no_asl and (asl_ok / "asl" / "__main__.py").exists() and not a.staged
    only = git_staged(root) if (a.once and a.staged) else None
    eng = Engine(root, rules, use_asl=use_asl, asl_dir=asl_ok, baseline=baseline,
                 interval=a.interval, only=only, console=not a.once)

    if a.once or a.write_baseline:
        eng.poll()
        if use_asl:
            found, status = eng._run_asl_once()
            if found is not None:
                eng.asl_findings = found
            else:
                print(f"asl-live: full scan skipped ({status})", file=sys.stderr)
        if a.write_baseline:
            allf = [f for fs in eng.by_file.values() for f in fs] + eng.asl_findings
            Path(a.write_baseline).write_text(json.dumps({"fingerprints": sorted({f["fp"] for f in allf})}, indent=1))
            print(f"Baseline of {len(allf)} finding(s) written to {a.write_baseline}")
            return 0
        items = eng.all_findings()
        if a.format == "json":
            print(json.dumps(items, indent=1))
        else:
            for f in items:
                print(f"{f['severity']:<8} {f['id']:<7} {f['file']}:{f['line']}  {f['title']}")
            print(f"{len(items)} finding(s) in {eng.scanned_files} scanned file(s)")
        bad = a.fail_on != "none" and any(at_or_above(f["severity"], a.fail_on) for f in items)
        return 1 if bad else 0

    try:
        server = make_server(eng, a.host, a.port)
    except OSError as exc:
        print(f"asl-live: cannot listen on {a.host}:{a.port}: {exc}", file=sys.stderr)
        return 2
    url = f"http://{a.host}:{server.server_address[1]}"
    threading.Thread(target=eng.run_forever, daemon=True).start()
    threading.Thread(target=server.serve_forever, daemon=True).start()
    print(f"ASL Live watching {eng.root}\n  dashboard: {url}\n  extra rules: {len(rules)}   "
          f"full ASL scan: {'on' if use_asl else 'off'}\n  Ctrl+C to stop", flush=True)
    if a.open:
        webbrowser.open(url)
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        eng.stop.set()
        print("\nstopped")
        return 0


if __name__ == "__main__":
    sys.exit(main())
