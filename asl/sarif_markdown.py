"""Turn an ASL SARIF report into Markdown.

Use it for GitHub job summaries, pull request comments, chat messages or plain notes.
Standard library only.

    python3 -m asl.sarif_markdown asl-reports/report.sarif
    python3 -m asl.sarif_markdown report.sarif -o summary.md --max-findings 50
    python3 -m asl.sarif_markdown report.sarif >> "$GITHUB_STEP_SUMMARY"
    asl-report-md report.sarif                  (after `pip install`)
    python3 tools/asl_report_md.py report.sarif (from a git checkout)

Exit codes: 0 ok, 2 file missing or not valid SARIF.
"""
import argparse
import json
import sys
from collections import Counter

from asl import owasp

ORDER = ["critical", "high", "medium", "low", "info"]
LEVEL_TO_SEV = {"error": "high", "warning": "medium", "note": "low", "none": "info"}
ICON = {"critical": "🟣", "high": "🔴", "medium": "🟠", "low": "🟡", "info": "⚪"}


def _sev_from_score(score):
    try:
        score = float(score)
    except (TypeError, ValueError):
        return None
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0:
        return "low"
    return "info"


def _esc(text):
    """Make text safe inside a Markdown table cell."""
    return str(text).replace("|", "\\|").replace("\n", " ").strip()


def _collect(sarif):
    findings = []
    for run in sarif.get("runs", []):
        rules = {r.get("id"): r for r in run.get("tool", {}).get("driver", {}).get("rules", [])}
        for res in run.get("results", []):
            rid = res.get("ruleId", "?")
            rule = rules.get(rid, {})
            props = {**rule.get("properties", {}), **res.get("properties", {})}
            sev = _sev_from_score(props.get("security-severity")) \
                or LEVEL_TO_SEV.get(res.get("level", "warning"), "medium")
            loc = (res.get("locations") or [{}])[0].get("physicalLocation", {})
            path = loc.get("artifactLocation", {}).get("uri", "")
            line = loc.get("region", {}).get("startLine")
            cwe = owasp.extract_cwe(rule.get("properties"), res.get("properties"))
            findings.append({
                "id": rid,
                "owasp": owasp.category_for(rid, cwe, hint=owasp.hint_from_props(rule.get("properties"),
                                                                                  res.get("properties"))),
                "sev": sev,
                "title": rule.get("shortDescription", {}).get("text") or rule.get("name") or rid,
                "message": res.get("message", {}).get("text", ""),
                "where": f"{path}:{line}" if path and line else path or "-",
            })
    findings.sort(key=lambda f: (ORDER.index(f["sev"]), f["id"], f["where"]))
    return findings


def render(sarif, max_findings=200, title="Android Security Linter report"):
    findings = _collect(sarif)
    out = [f"## {title}", ""]
    if not findings:
        out.append("✅ No findings.")
        return "\n".join(out) + "\n"
    counts = Counter(f["sev"] for f in findings)
    summary = ", ".join(f"{ICON[s]} {counts[s]} {s}" for s in ORDER if counts[s])
    out += [f"**{len(findings)} finding(s):** {summary}", ""]
    with_owasp = any(f["owasp"] for f in findings)
    if with_owasp:
        cats = Counter(f["owasp"] for f in findings if f["owasp"])
        listed = ", ".join(f"{cid} x{cats[cid]}" for cid, _ in owasp.CATEGORIES if cats.get(cid))
        out += [f"**OWASP Mobile Top 10 (2024):** {listed}", ""]
        out += ["| Severity | Rule | OWASP | Title | Location |", "|---|---|---|---|---|"]
    else:
        out += ["| Severity | Rule | Title | Location |", "|---|---|---|---|"]
    shown = findings[:max_findings]
    for f in shown:
        mid = f" {f['owasp'] or '-'} |" if with_owasp else ""
        out.append(f"| {ICON[f['sev']]} {f['sev']} | `{_esc(f['id'])}` |{mid} {_esc(f['title'])} | `{_esc(f['where'])}` |")
    hidden = len(findings) - len(shown)
    if hidden > 0:
        out += ["", f"_…and {hidden} more not shown. Open the HTML or SARIF report for the full list._"]
    return "\n".join(out) + "\n"


def main(argv=None):
    ap = argparse.ArgumentParser(prog="asl-report-md", description=__doc__.split("\n")[0])
    ap.add_argument("sarif", help="SARIF file written by `asl scan --format sarif`")
    ap.add_argument("-o", "--output", help="write to this file instead of stdout")
    ap.add_argument("--max-findings", type=int, default=200, help="rows to show (default 200)")
    ap.add_argument("--title", default="Android Security Linter report")
    args = ap.parse_args(argv)
    try:
        with open(args.sarif, encoding="utf-8") as fh:
            data = json.load(fh)
        md = render(data, args.max_findings, args.title)
    except (OSError, ValueError, AttributeError) as exc:
        print(f"asl_report_md: cannot read {args.sarif}: {exc}", file=sys.stderr)
        return 2
    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(md)
    else:
        try:        # Windows pipes/consoles default to cp1252, which cannot print the severity emoji
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass
        sys.stdout.write(md)
    return 0


if __name__ == "__main__":
    sys.exit(main())
