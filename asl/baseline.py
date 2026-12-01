"""Baselines: accept today's findings so that only NEW ones are shown (and can fail the build).

Typical use on an existing app with hundreds of old findings:
    asl baseline .                       # once: record what exists today
    asl scan . --baseline asl-baseline.json   # from now on: only new problems
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Dict, Iterable, List, Tuple

from .models import Finding
from .scanner import ScanResult

VERSION = 1


class BaselineError(ValueError):
    """The baseline file is missing or invalid."""


def fingerprint(f: Finding) -> str:
    """Stable id of a finding. Uses the code snippet, not the line number, so edits above it do not matter."""
    raw = f"{f.rule_id}|{f.file}|{f.snippet}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def write_baseline(findings: Iterable[Finding], path: str) -> int:
    entries: Dict[str, dict] = {}
    for f in findings:
        fp = fingerprint(f)
        entry = entries.setdefault(fp, {"fingerprint": fp, "rule_id": f.rule_id, "file": f.file, "count": 0})
        entry["count"] += 1
    doc = {"version": VERSION, "findings": sorted(entries.values(), key=lambda e: (e["file"], e["rule_id"]))}
    Path(path).write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    return sum(e["count"] for e in entries.values())


def load_baseline(path: str) -> Dict[str, dict]:
    try:
        doc = json.loads(Path(path).read_text(encoding="utf-8-sig"))
    except FileNotFoundError:
        raise BaselineError(f"baseline file not found: {path} (create it with: asl baseline <path>)")
    except json.JSONDecodeError as exc:
        raise BaselineError(f"{path} is not valid JSON: {exc}")
    if not isinstance(doc, dict) or not isinstance(doc.get("findings"), list):
        raise BaselineError(f"{path} is not an ASL baseline file")
    entries: Dict[str, dict] = {}
    for entry in doc["findings"]:
        try:
            entries[str(entry["fingerprint"])] = {
                "rule_id": str(entry.get("rule_id", "")), "file": str(entry.get("file", "")),
                "count": int(entry.get("count", 1))}
        except (KeyError, TypeError, ValueError, AttributeError):
            raise BaselineError(f"{path} contains a malformed entry")
    return entries


def apply_baseline(result: ScanResult, entries: Dict[str, dict]) -> int:
    """Remove findings that are in the baseline. Returns how many were hidden.

    Two passes, like watch mode, so ordinary editing is not mistaken for a new problem:
      1. exact match on the fingerprint (rule, file, code snippet) - survives lines moving;
      2. a leftover finding is matched with a leftover baseline entry of the same rule and file,
         meaning "the old issue is still there, its line was edited".
    Anything still unmatched is genuinely new.
    """
    remaining = {fp: e["count"] for fp, e in entries.items()}
    unmatched: List[Finding] = []
    hidden = 0
    for f in result.findings:
        fp = fingerprint(f)
        if remaining.get(fp, 0) > 0:
            remaining[fp] -= 1
            hidden += 1
        else:
            unmatched.append(f)

    spare: Dict[Tuple[str, str], int] = {}
    for fp, entry in entries.items():
        if remaining.get(fp, 0) > 0:
            key = (entry["rule_id"], entry["file"])
            spare[key] = spare.get(key, 0) + remaining[fp]

    kept: List[Finding] = []
    for f in unmatched:
        key = (f.rule_id, f.file)
        if spare.get(key, 0) > 0:
            spare[key] -= 1
            hidden += 1
        else:
            kept.append(f)
    result.findings = kept
    result.baselined = hidden
    return hidden
