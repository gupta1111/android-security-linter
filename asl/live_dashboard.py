"""ASL Live: real-time Android security scanning with a browser dashboard.

    python3 -m asl.live_dashboard /path/to/AndroidProject --open     (or: asl-live, tools/asl_live.py)
    asl-live . --once --fail-on high --min-score 70                  one-shot gate for CI
    asl-live . --once --staged                                       only git-staged files
    asl-live . --install-hook                                        block bad commits
    asl-live . --write-baseline asl-baseline.json                    accept today's findings

What it does
  * Watches the project (polls file timestamps; works everywhere, nothing to install).
  * Re-scans only the files that changed, using the extra rule pack (EXT001 to EXT023).
  * If the full ASL scanner is installed it also runs it in the background and merges the results.
  * Serves a live page (default http://127.0.0.1:8765): findings, a 0-100 security score with a
    trend graph, an activity feed of NEW / FIXED / IGNORED findings, desktop alerts,
    "Open in editor", "Ignore this" (with Undo) and export to Markdown / JSON / CSV / SARIF.

Standard library only. Exit codes: 0 clean, 1 findings at/above --fail-on or score below
--min-score, 2 usage error.
"""
import argparse
import csv
import fnmatch
import hashlib
import hmac
import http.server
import importlib.util
import io
import json
import os
import re
import secrets
import shlex
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import webbrowser
from collections import deque
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from asl import owasp
from asl.live_page import PAGE
from asl.sarif_markdown import LEVEL_TO_SEV, _sev_from_score

SEV_ORDER = ["critical", "high", "medium", "low", "info"]
SKIP_DIRS = {".git", ".gradle", ".idea", "build", "node_modules", ".asl-tool", "__pycache__",
             "asl-reports", ".venv", "venv", ".cxx", ".dart_tool"}
MAX_FILE_BYTES = 2_000_000
MAX_LINE_CHARS = 2_000
IGNORE_RX = re.compile(r"asl-ignore(?::\s*([A-Za-z0-9_,\s\-]+))?")

# Security score: score = round(100 * 0.99 ** penalty). Each point of penalty costs about 1 %.
WEIGHTS = {"critical": 15, "high": 8, "medium": 3, "low": 1, "info": 0}
GRADES = [(90, "A"), (75, "B"), (60, "C"), (40, "D"), (0, "F")]
HISTORY_MAX = 300

SLASH_COMMENT = {".java", ".kt", ".kts", ".gradle", ".groovy", ".scala", ".js", ".ts"}
HASH_COMMENT = {".properties", ".yml", ".yaml", ".toml", ".sh", ".conf", ".cfg"}
XML_COMMENT = {".xml", ".html"}
CMD_UNSAFE = set('&|<>^%!"')


class ActionError(Exception):
    """A dashboard action that cannot be done; carries an HTTP status and a friendly message."""

    def __init__(self, message, status=400):
        super().__init__(message)
        self.status = status


# --------------------------------------------------------------------------- score
def compute_score(counts):
    penalty = sum(WEIGHTS.get(s, 0) * n for s, n in counts.items())
    return int(round(100 * (0.99 ** penalty)))


def grade_for(score):
    for floor, letter in GRADES:
        if score >= floor:
            return letter
    return "F"


# --------------------------------------------------------------------------- rules / scanning
def _compile_rules(rules):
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


def load_rules(path=None):
    """Load the built-in extra pack, or a JSON file with a `custom_rules` list."""
    if path is None:
        from asl.extra_pack import RULES
        return _compile_rules(RULES)
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    return _compile_rules(data["custom_rules"] if isinstance(data, dict) else data)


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


# --------------------------------------------------------------------------- exports
def to_sarif(findings):
    rules, results = {}, []
    score_of = {"critical": "9.5", "high": "8.0", "medium": "5.0", "low": "2.0", "info": "0.5"}
    level_of = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
    for f in findings:
        if f["id"] not in rules:
            tags = ["security"] + ([f["cwe"]] if f.get("cwe") else [])
            props = {"security-severity": score_of[f["severity"]], "tags": tags}
            if f.get("owasp"):
                tags.append("OWASP-" + f["owasp"])
                props["owasp"] = f["owasp"]
                props["owasp-name"] = "OWASP Mobile Top 10 2024 " + f["owasp"] + ": " + owasp.NAMES[f["owasp"]]
            rules[f["id"]] = {"id": f["id"], "name": f["id"], "shortDescription": {"text": f["title"]},
                              "help": {"text": f.get("fix") or f["title"]}, "properties": props}
        msg = f["title"] + (f" | {f['text']}" if f.get("text") else "")
        results.append({"ruleId": f["id"], "level": level_of[f["severity"]], "message": {"text": msg},
                        "partialFingerprints": {"aslFingerprint": f["fp"]},
                        "locations": [{"physicalLocation": {
                            "artifactLocation": {"uri": f["file"]},
                            "region": {"startLine": max(1, int(f["line"] or 1))}}}]})
    return {"version": "2.1.0",
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "runs": [{"tool": {"driver": {"name": "ASL Live", "rules": list(rules.values())}},
                      "results": results}]}


def to_csv(findings):
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(["severity", "rule", "title", "cwe", "file", "line", "code", "fix", "source", "owasp"])
    for f in findings:
        row = [f["severity"], f["id"], f["title"], f.get("cwe", ""), f["file"], f["line"],
               f.get("text", ""), f.get("fix", ""), f.get("source", ""), f.get("owasp") or ""]
        # neutralise spreadsheet formulas in data that came from scanned files
        w.writerow([("'" + c) if isinstance(c, str) and c[:1] in ("=", "+", "-", "@") else c for c in row])
    return buf.getvalue()


def to_markdown(snap):
    c = snap["counts"]
    out = [f"## ASL Live report", "",
           f"**Security score: {snap['score']}/100 (grade {snap['grade']})** for `{snap['root']}`", ""]
    if not snap["findings"]:
        out.append("No findings.")
        return "\n".join(out) + "\n"
    out.append(", ".join(f"{c[s]} {s}" for s in SEV_ORDER if c.get(s)))
    cats = [f"{x['id']} x{x['count']}" for x in snap["owasp"]["categories"] if x["count"]]
    if cats:
        out += ["", "OWASP Mobile Top 10 (2024): " + ", ".join(cats)
                + (f", {snap['owasp']['unmapped']} unmapped" if snap["owasp"]["unmapped"] else "")]
    out += ["", "| Severity | Rule | OWASP | Title | Location |", "|---|---|---|---|---|"]
    for f in snap["findings"]:
        esc = lambda t: str(t).replace("|", "\\|").replace("\n", " ")
        out.append(f"| {f['severity']} | `{esc(f['id'])}` | {f.get('owasp') or '-'} | {esc(f['title'])} | `{esc(f['file'])}:{f['line']}` |")
    return "\n".join(out) + "\n"


# --------------------------------------------------------------------------- editing helpers
def _comment_line(path, target_line, idx, rule_id, reason):
    """Build the asl-ignore comment line for `path`, or raise ActionError if unsafe."""
    ext = os.path.splitext(path)[1].lower()
    indent = target_line[: len(target_line) - len(target_line.lstrip())]
    reason = re.sub(r"[\x00-\x1f\x7f]", " ", reason or "reviewed").strip()[:100] or "reviewed"
    reason = reason.replace("*/", "* /").replace("-->", "- ->").replace("--", "- -")
    if ext in SLASH_COMMENT:
        return f"{indent}// asl-ignore: {rule_id}  ({reason})"
    if ext in HASH_COMMENT:
        return f"{indent}# asl-ignore: {rule_id}  ({reason})"
    if ext in XML_COMMENT:
        stripped = target_line.lstrip()
        if idx == 0 or not stripped.startswith("<") or stripped.startswith(("<?", "<!--", "<![CDATA[")):
            raise ActionError("This line is inside an XML tag or at the top of the file, so a comment cannot "
                              "be inserted safely. Add the asl-ignore comment above the tag yourself.", 409)
        return f"{indent}<!-- asl-ignore: {rule_id}  ({reason}) -->"
    raise ActionError(f"Cannot add an ignore comment to a {ext or 'this'} file automatically.", 409)


def _write_atomic(path, text):
    tmp = path.with_name(path.name + ".asl-tmp")
    with open(tmp, "w", encoding="utf-8", newline="") as fh:
        fh.write(text)
    try:
        shutil.copymode(path, tmp)
    except OSError:
        pass
    os.replace(tmp, path)


def _resolve_editor(spec):
    """Turn --editor text into an argv template, or None. 'auto' tries VS Code."""
    if spec in (None, "none", "off"):
        return None
    if spec == "auto":
        exe = shutil.which("code")
        return [exe, "-g", "{file}:{line}"] if exe else None
    parts = shlex.split(spec, posix=(os.name != "nt"))
    parts = [p.strip('"') for p in parts]
    if not parts:
        return None
    exe = shutil.which(parts[0]) or (parts[0] if os.path.isfile(parts[0]) else None)
    if not exe:
        raise ValueError(f"editor program not found: {parts[0]}")
    return [exe] + parts[1:]


# --------------------------------------------------------------------------- engine
class Engine:
    def __init__(self, root, rules, use_asl=False, asl_dir=None, baseline=None, interval=1.0,
                 only=None, console=False, editor=None, history_path=None, owasp_map=None):
        self.root = Path(root).resolve()
        self.rules = rules
        self.use_asl = use_asl
        self.asl_dir = Path(asl_dir) if asl_dir else None
        self.baseline = set(baseline or [])
        self.interval = interval
        self.only = only
        self.console = console
        self.editor = editor                      # argv template or None
        self.history_path = Path(history_path) if history_path else None
        self.owasp_map = dict(owasp_map or {})
        self.token = secrets.token_urlsafe(18)
        self.cond = threading.Condition(threading.RLock())
        self.stop = threading.Event()
        self.version = 0
        self.stamps = {}
        self.by_file = {}
        self.asl_findings = []
        self.asl_status = "off" if not use_asl else "waiting"
        self.events = deque(maxlen=200)
        self.event_n = 0
        self.scanned_files = 0
        self.last_scan_ms = 0
        self.updated = time.time()
        self.history = deque(maxlen=HISTORY_MAX)
        self._history_saved = 0.0
        self._asl_dirty = time.time() if use_asl else None
        self._asl_running = False
        self._asl_started = 0.0
        self._initial = True
        self._ignore_pending = set()
        self._undo = None
        self._load_history()

    # ---- history (score trend), stored outside the project so it never dirties your repo
    def _load_history(self):
        if not self.history_path:
            return
        try:
            with open(self.history_path, encoding="utf-8") as fh:
                data = json.load(fh)
            for t, sc, tot in data.get("history", [])[-HISTORY_MAX:]:
                self.history.append([float(t), int(sc), int(tot)])
        except (OSError, ValueError, TypeError):
            pass

    def _save_history(self, force=False):
        if not self.history_path or (not force and time.time() - self._history_saved < 3):
            return
        try:
            self.history_path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.history_path.with_name(self.history_path.name + ".tmp")
            with open(tmp, "w", encoding="utf-8") as fh:
                json.dump({"root": str(self.root), "history": list(self.history)}, fh)
            os.replace(tmp, self.history_path)
            self._history_saved = time.time()
        except OSError:
            pass

    def _log_point(self):
        items = self.all_findings()
        counts = {s: 0 for s in SEV_ORDER}
        for f in items:
            counts[f["severity"]] = counts.get(f["severity"], 0) + 1
        sc = compute_score(counts)
        if not self.history or (self.history[-1][1], self.history[-1][2]) != (sc, len(items)):
            self.history.append([time.time(), sc, len(items)])
            self._save_history()

    # ---- views
    def all_findings(self):
        with self.cond:
            items = [f for fs in self.by_file.values() for f in fs] + list(self.asl_findings)
        items = [dict(f, owasp=owasp.category_for(f["id"], f.get("cwe"), self.owasp_map, f.get("owasp_hint")))
                 for f in items if f["fp"] not in self.baseline]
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
        sc = compute_score(counts)
        shown = []
        for f in items:
            g = dict(f)
            full = self.root / f["file"]
            g["owasp_name"] = owasp.NAMES.get(f.get("owasp"), "")
            g["abs"] = full.as_posix()
            g["exists"] = full.is_file()
            shown.append(g)
        with self.cond:
            return {"version": self.version, "root": str(self.root), "updated": self.updated,
                    "scanned_files": self.scanned_files, "last_scan_ms": self.last_scan_ms,
                    "asl_status": self.asl_status, "rules": len(self.rules),
                    "suppressed": self.suppressed_count(), "counts": counts, "total": len(items),
                    "score": sc, "grade": grade_for(sc), "history": list(self.history)[-120:],
                    "owasp": owasp.summarize(items),
                    "editor": bool(self.editor), "findings": shown, "events": list(self.events)}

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
            self._log_point()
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
            if kind == "fixed" and f["fp"] in self._ignore_pending:
                kind = "ignored"
                self._ignore_pending.discard(f["fp"])
            self.event_n += 1
            self.events.appendleft({"n": self.event_n, "t": time.time(), "kind": kind,
                                    "severity": f["severity"], "id": f["id"], "title": f["title"],
                                    "file": f["file"], "line": f["line"]})
            if self.console:
                self._print_event(kind, f)

    def _print_event(self, kind, f):
        tag = {"new": "NEW    ", "fixed": "FIXED  ", "ignored": "IGNORED"}[kind]
        color = {"new": "31", "fixed": "32", "ignored": "90"}[kind]
        t = time.strftime("%H:%M:%S")
        msg = f"{t} {tag} {f['severity']:<8} {f['id']:<7} {f['file']}:{f['line']}  {f['title']}"
        print(f"\033[{color}m{msg}\033[0m" if sys.stdout.isatty() else msg, flush=True)

    # ---- dashboard actions (all paths are validated against the project root)
    def _safe_path(self, rel):
        if not isinstance(rel, str) or not rel or "\x00" in rel:
            raise ActionError("Bad file name.")
        p = (self.root / rel).resolve()
        try:
            p.relative_to(self.root)
        except ValueError:
            raise ActionError("That file is outside the project.", 400)
        if not p.is_file():
            raise ActionError("File not found.", 404)
        return p

    def open_in_editor(self, rel, line):
        path = self._safe_path(rel)
        if not self.editor:
            raise ActionError("No editor command is set. Start with --editor (see docs/LIVE.md).", 409)
        try:
            line = max(1, int(line))
        except (TypeError, ValueError):
            line = 1
        argv = [re.sub(r"\{(file|line)\}", lambda m: str(path) if m.group(1) == "file" else str(line), a)
                for a in self.editor]
        if os.name == "nt" and argv[0].lower().endswith((".cmd", ".bat")) and any(c in CMD_UNSAFE for c in str(path)):
            raise ActionError("This file name has characters that are unsafe to pass to a .cmd launcher. "
                              "Open it manually.", 400)
        flags = getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0
        try:
            proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                    stderr=subprocess.DEVNULL, creationflags=flags)
        except OSError as exc:
            raise ActionError(f"Could not start the editor: {exc}", 500)
        threading.Thread(target=proc.wait, daemon=True).start()     # reap it so no zombie process is left behind
        return {"ok": True}

    def ignore_finding(self, fp, reason):
        with self.cond:
            f = next((x for x in self.all_findings() if x["fp"] == fp), None)
            if f is None:
                raise ActionError("That finding is no longer present.", 404)
            if not f.get("line"):
                raise ActionError("This finding has no line number, so it cannot be ignored automatically.", 409)
            path = self._safe_path(f["file"])
            if f["source"] == "asl" and os.stat(path).st_mtime > self._asl_started:
                raise ActionError("The file changed since the full scan ran. Wait a moment and try again.", 409)
            try:
                raw = path.read_bytes().decode("utf-8")
            except (OSError, UnicodeDecodeError):
                raise ActionError("Cannot edit this file safely (not UTF-8 text).", 409)
            lines = raw.splitlines(keepends=True)
            idx = f["line"] - 1
            if not (0 <= idx < len(lines)):
                raise ActionError("The file changed. Try again.", 409)
            target = lines[idx].rstrip("\r\n")
            if f["source"] == "pack" and target.strip()[:200] != f["text"]:
                raise ActionError("The line changed since it was scanned. Try again in a moment.", 409)
            comment = _comment_line(str(path), target, idx, f["id"], reason)
            eol = "\r\n" if "\r\n" in raw else "\n"
            lines.insert(idx, comment + eol)
            self._ignore_pending.add(fp)
            try:
                _write_atomic(path, "".join(lines))
            except OSError as exc:
                self._ignore_pending.discard(fp)
                raise ActionError(f"Could not write the file: {exc}", 500)
            self._undo = {"file": f["file"], "idx": idx, "comment": comment, "fp": fp}
        self.poll()
        return {"ok": True, "file": f["file"], "line": f["line"], "comment": comment.strip(), "can_undo": True}

    def undo_ignore(self):
        with self.cond:
            u = self._undo
            if not u:
                raise ActionError("Nothing to undo.", 404)
            path = self._safe_path(u["file"])
            try:
                raw = path.read_bytes().decode("utf-8")
            except (OSError, UnicodeDecodeError):
                raise ActionError("Cannot edit this file safely.", 409)
            lines = raw.splitlines(keepends=True)
            if u["idx"] >= len(lines) or lines[u["idx"]].rstrip("\r\n") != u["comment"]:
                self._undo = None
                raise ActionError("The comment was moved or edited, so it was left alone. Remove it by hand.", 409)
            del lines[u["idx"]]
            _write_atomic(path, "".join(lines))
            self._ignore_pending.discard(u["fp"])
            self._undo = None
        self.poll()
        return {"ok": True}

    # ---- full ASL scanner (optional, background)
    def _run_asl_once(self):
        env = dict(os.environ)
        if self.asl_dir:
            env["PYTHONPATH"] = str(self.asl_dir) + os.pathsep + env.get("PYTHONPATH", "")
        with tempfile.TemporaryDirectory() as out:
            try:
                res = subprocess.run(
                    [sys.executable, "-m", "asl", "scan", str(self.root), "--format", "sarif",
                     "--output-dir", out, "--fail-on", "none"],
                    env=env, cwd=str(self.asl_dir) if self.asl_dir else None,
                    capture_output=True, text=True, timeout=600)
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
                    self._asl_started = time.time()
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
                    self._log_point()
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
            num = owasp.extract_cwe(rule.get("properties"), res.get("properties"))
            cwe = f"CWE-{num}" if num else ""
            hint = owasp.hint_from_props(rule.get("properties"), res.get("properties"))
            out.append({"id": rid, "severity": sev, "cwe": cwe, "owasp_hint": hint, "file": uri or "-", "line": line,
                        "title": rule.get("shortDescription", {}).get("text") or rule.get("name") or rid,
                        "text": msg[:200], "fix": "", "source": "asl", "fp": _fp(rid, uri, msg)})
    return out


# --------------------------------------------------------------------------- web server
def make_handler(engine, bind_host):
    loopback = bind_host in ("127.0.0.1", "localhost", "::1")
    LOCAL = ("127.0.0.1", "localhost", "::1")

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _host_ok(self):
            if not loopback:
                return True
            host = (self.headers.get("Host") or "").rsplit(":", 1)[0].strip("[]")
            return host in LOCAL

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

        def _json(self, code, obj):
            self._send(code, json.dumps(obj), "application/json")

        def do_GET(self):
            if not self._host_ok():
                return self._send(403, "forbidden host", "text/plain")
            parts = urlsplit(self.path)
            if parts.path == "/":
                csp = ("default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; "
                       "connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
                return self._send(200, PAGE.replace("__TOKEN__", engine.token), "text/html; charset=utf-8",
                                  {"Content-Security-Policy": csp})
            if parts.path == "/api/state":
                return self._json(200, engine.snapshot())
            if parts.path == "/events":
                return self._sse()
            if parts.path == "/export":
                return self._export(parse_qs(parts.query).get("fmt", ["json"])[0])
            self._send(404, "not found", "text/plain")

        def _export(self, fmt):
            snap = engine.snapshot()
            stamp = time.strftime("%Y%m%d-%H%M%S")
            table = {
                "json": (json.dumps({"score": snap["score"], "grade": snap["grade"], "counts": snap["counts"],
                                     "findings": snap["findings"]}, indent=2), "application/json", "json"),
                "csv": (to_csv(snap["findings"]), "text/csv; charset=utf-8", "csv"),
                "md": (to_markdown(snap), "text/markdown; charset=utf-8", "md"),
                "sarif": (json.dumps(to_sarif(snap["findings"]), indent=2), "application/sarif+json", "sarif"),
            }
            if fmt not in table:
                return self._send(400, "fmt must be json, csv, md or sarif", "text/plain")
            body, ctype, ext = table[fmt]
            self._send(200, body, ctype,
                       {"Content-Disposition": f'attachment; filename="asl-report-{stamp}.{ext}"'})

        def do_POST(self):
            if not self._host_ok():
                return self._send(403, "forbidden host", "text/plain")
            origin = self.headers.get("Origin")
            if origin and loopback and urlsplit(origin).hostname not in LOCAL:
                return self._json(403, {"ok": False, "error": "bad origin"})
            if not hmac.compare_digest(self.headers.get("X-ASL-Token", ""), engine.token):
                return self._json(403, {"ok": False, "error": "bad token (reload the page)"})
            if not (self.headers.get("Content-Type") or "").startswith("application/json"):
                return self._json(415, {"ok": False, "error": "JSON only"})
            try:
                length = int(self.headers.get("Content-Length") or 0)
                if length > 10_000:
                    return self._json(413, {"ok": False, "error": "too large"})
                body = json.loads(self.rfile.read(length) or b"{}")
                if not isinstance(body, dict):
                    raise ValueError
            except (ValueError, TypeError):
                return self._json(400, {"ok": False, "error": "bad JSON"})
            try:
                if self.path == "/api/open":
                    res = engine.open_in_editor(body.get("file"), body.get("line"))
                elif self.path == "/api/ignore":
                    res = engine.ignore_finding(str(body.get("fp", "")), str(body.get("reason", "")))
                elif self.path == "/api/undo":
                    res = engine.undo_ignore()
                else:
                    return self._json(404, {"ok": False, "error": "unknown action"})
            except ActionError as exc:
                return self._json(exc.status, {"ok": False, "error": str(exc)})
            self._json(200, res)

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


def _hook_command():
    """Command the pre-commit hook runs: the git checkout's tools/ script if present, else the module."""
    py = Path(sys.executable).resolve().as_posix()
    wrapper = Path(__file__).resolve().parent.parent / "tools" / "asl_live.py"
    if wrapper.is_file():
        return f'"{py}" "{wrapper.as_posix()}"'
    return f'"{py}" -m asl.live_dashboard'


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
    hook.write_text(f'#!/bin/sh\n# installed by asl-live\nexec {_hook_command()} "{Path(root).resolve().as_posix()}" '
                    f'--once --staged --no-asl --fail-on {fail_on}\n')
    hook.chmod(0o755)
    print(f"Installed pre-commit hook: {hook}\nCommits with {fail_on}+ findings in staged files will be blocked. "
          f"Bypass once with: git commit --no-verify")
    return 0


def default_history_path(root):
    key = hashlib.sha1(str(Path(root).resolve()).encode("utf-8", "replace")).hexdigest()[:12]
    return Path.home() / ".asl-live" / f"{key}.json"


def asl_available():
    try:
        return importlib.util.find_spec("asl.__main__") is not None
    except (ImportError, ValueError):
        return False


def _safe_stdio():
    """A finding title or file name with an unusual character must never crash the console output."""
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")
        except (AttributeError, ValueError):
            pass


def main(argv=None):
    _safe_stdio()
    ap = argparse.ArgumentParser(prog="asl-live", description="Real-time Android security scanning with a live dashboard.")
    ap.add_argument("path", help="Android project folder")
    ap.add_argument("--rules", help="rule pack JSON (default: the built-in extra pack, EXT001-EXT023)")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8765)
    ap.add_argument("--interval", type=float, default=1.0, help="seconds between file checks")
    ap.add_argument("--open", action="store_true", help="open the dashboard in your browser")
    ap.add_argument("--editor", default="auto",
                    help='command for the "Open in editor" button, e.g. \'code -g {file}:{line}\' or '
                         '\'"C:/Program Files/Android/Android Studio/bin/studio64.exe" --line {line} {file}\'. '
                         "'auto' tries VS Code, 'none' disables it")
    ap.add_argument("--owasp-map", metavar="FILE",
                    help='JSON {"RULE_ID": "M1".."M10"} to set or fix the OWASP Mobile Top 10 category of any rule')
    ap.add_argument("--no-history", action="store_true", help="do not remember the score trend between runs")
    ap.add_argument("--no-asl", action="store_true", help="do not run the full ASL scanner in the background")
    ap.add_argument("--asl-dir", help="folder that contains the asl/ package, if it is not installed")
    ap.add_argument("--baseline", help="hide findings listed in this baseline file")
    ap.add_argument("--write-baseline", metavar="FILE", help="scan once and save all findings as a baseline")
    ap.add_argument("--once", action="store_true", help="scan once, print, exit (CI / pre-commit)")
    ap.add_argument("--staged", action="store_true", help="with --once: only git-staged files")
    ap.add_argument("--fail-on", default="high", choices=SEV_ORDER + ["none"])
    ap.add_argument("--min-score", type=int, metavar="N", help="with --once: exit 1 if the security score is below N")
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
    except (OSError, ValueError, KeyError) as exc:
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
    owasp_map = {}
    if a.owasp_map:
        try:
            owasp_map = owasp.load_overrides(a.owasp_map)
        except (OSError, ValueError) as exc:
            print(f"asl-live: cannot read the OWASP map: {exc}", file=sys.stderr)
            return 2
    try:
        editor = _resolve_editor(a.editor)
    except ValueError as exc:
        print(f"asl-live: {exc} (the Open in editor button will fall back to a vscode:// link)", file=sys.stderr)
        editor = None

    asl_dir = Path(a.asl_dir) if a.asl_dir else Path(__file__).resolve().parent.parent   # folder that contains asl/
    use_asl = (not a.no_asl and not a.staged and
               (asl_available() or (asl_dir is not None and (asl_dir / "asl" / "__main__.py").exists())))
    only = git_staged(root) if (a.once and a.staged) else None
    live = not (a.once or a.write_baseline)
    eng = Engine(root, rules, use_asl=use_asl, asl_dir=asl_dir, baseline=baseline, interval=a.interval,
                 only=only, console=live, editor=editor, owasp_map=owasp_map,
                 history_path=None if (a.no_history or not live) else default_history_path(root))

    if not live:
        eng.poll()
        if use_asl:
            eng._asl_started = time.time()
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
        counts = {s: sum(1 for f in items if f["severity"] == s) for s in SEV_ORDER}
        score = compute_score(counts)
        if a.format == "json":
            print(json.dumps(items, indent=1))
        else:
            for f in items:
                print(f"{f['severity']:<8} {f['id']:<7} {(f['owasp'] or '-'):<4} {f['file']}:{f['line']}  {f['title']}")
            print(f"{len(items)} finding(s) in {eng.scanned_files} scanned file(s)")
            summary = owasp.summarize(items)
            parts = [f"{c['id']} x{c['count']}" for c in summary["categories"] if c["count"]]
            if summary["unmapped"]:
                parts.append(f"unmapped x{summary['unmapped']}")
            if parts:
                print("OWASP Mobile Top 10 (2024): " + ", ".join(parts))
            print(f"Security score: {score}/100 (grade {grade_for(score)})")
        bad = a.fail_on != "none" and any(at_or_above(f["severity"], a.fail_on) for f in items)
        low = a.min_score is not None and score < a.min_score
        if low and a.format == "text":
            print(f"Score {score} is below the required minimum of {a.min_score}.", file=sys.stderr)
        return 1 if (bad or low) else 0

    try:
        server = make_server(eng, a.host, a.port)
    except OSError as exc:
        print(f"asl-live: cannot listen on {a.host}:{a.port}: {exc}", file=sys.stderr)
        return 2
    url = f"http://{a.host}:{server.server_address[1]}"
    threading.Thread(target=eng.run_forever, daemon=True).start()
    threading.Thread(target=server.serve_forever, daemon=True).start()
    print(f"ASL Live watching {eng.root}\n  dashboard: {url}\n  extra rules: {len(rules)}   "
          f"full ASL scan: {'on' if use_asl else 'off'}   editor button: {'on' if editor else 'vscode:// link'}\n"
          f"  Ctrl+C to stop", flush=True)
    if a.open:
        webbrowser.open(url)
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        eng.stop.set()
        eng._save_history(force=True)
        print("\nstopped")
        return 0


if __name__ == "__main__":
    sys.exit(main())
