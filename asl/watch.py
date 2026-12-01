"""Live mode: re-scan whenever a project file changes and show what is new or fixed."""
from __future__ import annotations

import time
from datetime import datetime
from typing import Callable, Dict, List, Optional, Tuple

from .models import Finding
from .reporters import _ANSI, _RESET, to_text
from .scanner import ScanResult, Scanner

Signature = Tuple[int, int]  # (mtime_ns, size)
FindingKey = Tuple[str, str, str]  # (rule id, file, code snippet) - stable when lines shift


def snapshot(scanner: Scanner, path: str) -> Dict[str, Signature]:
    """Modification signature of every file the scanner cares about."""
    snap: Dict[str, Signature] = {}
    for p, rel in scanner.relevant_files(path):
        try:
            st = p.stat()
        except OSError:
            continue
        snap[rel] = (st.st_mtime_ns, st.st_size)
    return snap


def finding_key(f: Finding) -> FindingKey:
    return (f.rule_id, f.file, f.snippet)


def diff_findings(old: List[Finding], new: List[Finding]) -> Tuple[List[Finding], List[Finding]]:
    """Return (added, removed) between two scans.

    Findings are matched in two passes so that ordinary editing does not look like a change:
      1. exact match on (rule, file, code snippet) - survives lines moving up or down;
      2. leftovers with the same (rule, file) are paired up as "same issue, line was edited".
    Whatever is still unpaired is genuinely new or genuinely fixed.
    """
    exact: Dict[FindingKey, List[Finding]] = {}
    for f in old:
        exact.setdefault(finding_key(f), []).append(f)

    unmatched_new: List[Finding] = []
    for f in new:
        bucket = exact.get(finding_key(f))
        if bucket:
            bucket.pop()
        else:
            unmatched_new.append(f)

    pool: Dict[Tuple[str, str], List[Finding]] = {}
    for bucket in exact.values():
        for f in bucket:
            pool.setdefault((f.rule_id, f.file), []).append(f)

    added: List[Finding] = []
    for f in unmatched_new:
        bucket = pool.get((f.rule_id, f.file))
        if bucket:
            bucket.pop()
        else:
            added.append(f)
    removed = [f for bucket in pool.values() for f in bucket]

    order = lambda f: (-int(f.severity), f.file, f.line)  # noqa: E731
    return sorted(added, key=order), sorted(removed, key=order)


def _tag(f: Finding, color: bool) -> str:
    tag = f"[{f.severity.label.upper()}]"
    return f"{_ANSI[f.severity]}{tag}{_RESET}" if color else tag


def _summary(result: ScanResult) -> str:
    counts = ", ".join(f"{n} {label}" for label, n in result.counts().items() if n)
    return f"{len(result.findings)} finding(s)" + (f" ({counts})" if counts else "")


def watch(
    path: str,
    scanner: Scanner,
    interval: float = 1.0,
    out: Callable[[str], None] = print,
    on_result: Optional[Callable[[ScanResult], None]] = None,
    color: bool = False,
    max_cycles: Optional[int] = None,
    sleep: Callable[[float], None] = time.sleep,
) -> ScanResult:
    """Scan once, then poll for changes until interrupted (or `max_cycles` polls, for tests)."""
    result = scanner.scan(path)
    out(to_text(result, color=color))
    if on_result:
        on_result(result)

    last_snap = snapshot(scanner, path)
    cycles = 0
    while max_cycles is None or cycles < max_cycles:
        sleep(interval)
        cycles += 1
        snap = snapshot(scanner, path)
        if snap == last_snap:
            continue

        changed = sorted(r for r in set(snap) | set(last_snap) if snap.get(r) != last_snap.get(r))
        last_snap = snap
        previous = result
        result = scanner.scan(path)
        added, removed = diff_findings(previous.findings, result.findings)

        stamp = datetime.now().strftime("%H:%M:%S")
        shown = ", ".join(changed[:3]) + (f" (+{len(changed) - 3} more)" if len(changed) > 3 else "")
        lines = [f"\n[{stamp}] change detected: {shown}"]
        for f in added:
            lines.append(f"  + NEW    {_tag(f, color)} {f.rule_id} {f.title}  {f.file}:{f.line}")
            if f.snippet:
                lines.append(f"           > {f.snippet}")
            lines.append(f"           Fix: {f.remediation}")
        for f in removed:
            lines.append(f"  - FIXED  {_tag(f, color)} {f.rule_id} {f.title}  {f.file}")
        if not added and not removed:
            lines.append("  no change in findings")
        lines.append(f"  now: {_summary(result)}")
        out("\n".join(lines))
        if on_result:
            on_result(result)

    return result
