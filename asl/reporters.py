"""Output formats: text, JSON, SARIF 2.1.0 and a self-contained HTML report."""
from __future__ import annotations

import html
import json
from datetime import datetime
from typing import Any, Dict, List, Optional

from . import __version__
from .models import Severity
from .rules import RULES
from .scanner import ScanResult

REPO_URL = "https://github.com/YOUR_USERNAME/android-security-linter"

_ANSI = {
    Severity.CRITICAL: "\033[1;35m",
    Severity.HIGH: "\033[31m",
    Severity.MEDIUM: "\033[33m",
    Severity.LOW: "\033[36m",
    Severity.INFO: "\033[90m",
}
_RESET = "\033[0m"


# --------------------------------------------------------------------- text
def to_text(result: ScanResult, color: bool = False) -> str:
    out: List[str] = []
    for f in result.findings:
        tag = f"[{f.severity.label.upper()}]"
        if color:
            tag = f"{_ANSI[f.severity]}{tag}{_RESET}"
        out.append(f"{tag} {f.rule_id} {f.title}")
        out.append(f"    {f.file}:{f.line}   ({f.category}, {f.cwe})")
        if f.snippet:
            out.append(f"    > {f.snippet}")
        out.append(f"    {f.message}")
        out.append(f"    Fix: {f.remediation}")
        out.append("")
    for w in result.warnings:
        out.append(f"warning: {w}")
    counts = result.counts()
    summary = ", ".join(f"{n} {label}" for label, n in counts.items() if n)
    out.append(f"Scanned {result.files_scanned} file(s): {len(result.findings)} finding(s)"
               + (f" ({summary})" if summary else ""))
    if result.baselined:
        out.append(f"{result.baselined} existing finding(s) hidden by the baseline")
    return "\n".join(out)


# --------------------------------------------------------------------- json
def to_json(result: ScanResult) -> str:
    doc: Dict[str, Any] = {
        "tool": {"name": "android-security-linter", "version": __version__},
        "scanned_path": result.root,
        "files_scanned": result.files_scanned,
        "summary": {"total": len(result.findings), "by_severity": result.counts(),
                    "hidden_by_baseline": result.baselined},
        "findings": [f.to_dict() for f in result.findings],
        "warnings": result.warnings,
    }
    return json.dumps(doc, indent=2)


# -------------------------------------------------------------------- sarif
_SARIF_LEVEL = {
    Severity.CRITICAL: "error", Severity.HIGH: "error",
    Severity.MEDIUM: "warning", Severity.LOW: "note", Severity.INFO: "note",
}
_SECURITY_SEVERITY = {
    Severity.CRITICAL: "9.5", Severity.HIGH: "8.0", Severity.MEDIUM: "5.5",
    Severity.LOW: "3.0", Severity.INFO: "0.5",
}


def to_sarif(result: ScanResult) -> str:
    rule_list = sorted(RULES.values(), key=lambda r: r.id)
    index = {r.id: i for i, r in enumerate(rule_list)}
    rules = [{
        "id": r.id,
        "name": r.title.replace(" ", ""),
        "shortDescription": {"text": r.title},
        "fullDescription": {"text": r.description},
        "help": {"text": f"{r.description}\n\nFix: {r.remediation}"},
        "defaultConfiguration": {"level": _SARIF_LEVEL[r.severity]},
        "properties": {
            "tags": ["security", r.category, r.cwe],
            "security-severity": _SECURITY_SEVERITY[r.severity],
        },
    } for r in rule_list]

    results = [{
        "ruleId": f.rule_id,
        "ruleIndex": index[f.rule_id],
        "level": _SARIF_LEVEL[f.severity],
        "message": {"text": f"{f.message} Fix: {f.remediation}"},
        "locations": [{
            "physicalLocation": {
                "artifactLocation": {"uri": f.file, "uriBaseId": "%SRCROOT%"},
                "region": {"startLine": max(f.line, 1), "snippet": {"text": f.snippet}},
            }
        }],
    } for f in result.findings]

    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "android-security-linter",
                "version": __version__,
                "informationUri": REPO_URL,
                "rules": rules,
            }},
            "results": results,
        }],
    }
    return json.dumps(doc, indent=2)


# --------------------------------------------------------------------- html
_CSS = """
:root{--bg:#f6f7f9;--fg:#1c2330;--card:#fff;--line:#e2e6ec;--muted:#5d6879;
--critical:#8e24aa;--high:#d32f2f;--medium:#ed8b00;--low:#0288d1;--info:#78909c}
@media (prefers-color-scheme:dark){:root{--bg:#10151c;--fg:#e6eaf0;--card:#18202b;--line:#2a3442;--muted:#9aa6b8}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);
font:15px/1.5 system-ui,-apple-system,Segoe UI,Roboto,sans-serif}
header,main{max-width:1100px;margin:0 auto;padding:20px 16px}
h1{margin:0 0 4px;font-size:26px}.sub{color:var(--muted);margin:0}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:12px;margin:18px 0}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:12px 14px}
.card b{display:block;font-size:26px}.card span{color:var(--muted);font-size:13px;text-transform:uppercase;letter-spacing:.04em}
.filters{display:flex;flex-wrap:wrap;gap:8px;margin:8px 0 14px}
.filters button{border:1px solid var(--line);background:var(--card);color:var(--fg);border-radius:999px;
padding:5px 12px;cursor:pointer;font:inherit}.filters button.on{background:var(--fg);color:var(--bg)}
.finding{background:var(--card);border:1px solid var(--line);border-left:5px solid var(--info);
border-radius:8px;padding:12px 14px;margin:10px 0}
.finding.critical{border-left-color:var(--critical)}.finding.high{border-left-color:var(--high)}
.finding.medium{border-left-color:var(--medium)}.finding.low{border-left-color:var(--low)}
.badge{display:inline-block;color:#fff;border-radius:4px;padding:1px 8px;font-size:12px;font-weight:600;
text-transform:uppercase;margin-right:8px}
.badge.critical{background:var(--critical)}.badge.high{background:var(--high)}
.badge.medium{background:var(--medium)}.badge.low{background:var(--low)}.badge.info{background:var(--info)}
.title{font-weight:600}.loc,.meta{color:var(--muted);font-size:13px}
code{display:block;margin:8px 0;padding:8px 10px;background:var(--bg);border:1px solid var(--line);
border-radius:6px;overflow-x:auto;font:13px/1.4 ui-monospace,Menlo,Consolas,monospace;white-space:pre}
.fix{font-size:14px}.empty{padding:30px;text-align:center;color:var(--muted)}
"""

_JS = """
const btns=document.querySelectorAll('.filters button');
btns.forEach(b=>b.addEventListener('click',()=>{
  btns.forEach(x=>x.classList.remove('on'));b.classList.add('on');
  const s=b.dataset.sev;
  document.querySelectorAll('.finding').forEach(f=>{f.style.display=(s==='all'||f.dataset.sev===s)?'':'none'});
}));
"""


def to_html(result: ScanResult, refresh_seconds: Optional[int] = None) -> str:
    esc = html.escape
    counts = result.counts()
    cards = "".join(
        f'<div class="card"><b>{n}</b><span>{label}</span></div>' for label, n in counts.items()
    )
    cards = f'<div class="card"><b>{len(result.findings)}</b><span>total</span></div>' + cards
    filters = '<button class="on" data-sev="all">All</button>' + "".join(
        f'<button data-sev="{label}">{label.title()} ({n})</button>' for label, n in counts.items() if n
    )

    items: List[str] = []
    for f in result.findings:
        snippet = f"<code>{esc(f.snippet)}</code>" if f.snippet else ""
        items.append(
            f'<div class="finding {f.severity.label}" data-sev="{f.severity.label}">'
            f'<div><span class="badge {f.severity.label}">{f.severity.label}</span>'
            f'<span class="title">{esc(f.rule_id)} &middot; {esc(f.title)}</span></div>'
            f'<div class="loc">{esc(f.file)}:{f.line}</div>{snippet}'
            f'<div>{esc(f.message)}</div>'
            f'<div class="fix"><b>Fix:</b> {esc(f.remediation)}</div>'
            f'<div class="meta">{esc(f.category)} &middot; {esc(f.cwe)}</div></div>'
        )
    body = "".join(items) if items else '<div class="empty">No findings. Nice work.</div>'
    warn = ""
    if result.warnings:
        warn = "<h3>Warnings</h3><ul>" + "".join(f"<li>{esc(w)}</li>" for w in result.warnings) + "</ul>"

    head_extra = (f'<meta http-equiv="refresh" content="{int(refresh_seconds)}">'
                  if refresh_seconds else "")
    stamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    return (
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
        "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
        f"{head_extra}<title>Android Security Linter report</title>"
        f"<style>{_CSS}</style></head><body>"
        "<header><h1>Android Security Linter</h1>"
        f"<p class=\"sub\">{esc(result.root)} &middot; {result.files_scanned} files scanned "
        f"&middot; v{__version__} &middot; {stamp}</p></header><main>"
        f"<div class=\"cards\">{cards}</div>"
        f"<div class=\"filters\">{filters}</div>{body}{warn}</main>"
        f"<script>{_JS}</script></body></html>"
    )
