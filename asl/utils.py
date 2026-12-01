"""Small helpers shared by the rule modules."""
from __future__ import annotations

import re
from typing import List

_SUPPRESS = re.compile(r"asl-ignore(?::\s*(?P<ids>[A-Za-z0-9_,\s]+))?")
_COMMENT_PREFIXES = ("//", "/*", "*", "#", "<!--")


def line_of(text: str, index: int) -> int:
    """1-based line number of a character offset."""
    return text.count("\n", 0, index) + 1


def snippet_for(lines: List[str], line: int, limit: int = 160) -> str:
    if 1 <= line <= len(lines):
        s = lines[line - 1].strip()
        return s if len(s) <= limit else s[: limit - 1] + "..."
    return ""


def find_line(lines: List[str], needle: str, start: int = 0) -> int:
    """1-based line of the first line (from index `start`) containing needle, else 1."""
    for i in range(start, len(lines)):
        if needle in lines[i]:
            return i + 1
    return 1


def is_suppressed(lines: List[str], line: int, rule_id: str) -> bool:
    """True when the line (or a comment-only line above it) has `asl-ignore`.

    Usage:  // asl-ignore: ASL101      (one rule)
            // asl-ignore              (all rules on that line)
    """
    candidates = [line]
    if line - 2 >= 0 and line - 2 < len(lines):
        prev = lines[line - 2].strip()
        if prev.startswith(_COMMENT_PREFIXES):
            candidates.append(line - 1)
    for ln in candidates:
        if not 1 <= ln <= len(lines):
            continue
        m = _SUPPRESS.search(lines[ln - 1])
        if not m:
            continue
        ids = m.group("ids")
        if not ids or not ids.strip():
            return True
        wanted = {i.strip().upper() for i in re.split(r"[,\s]+", ids) if i.strip()}
        if rule_id.upper() in wanted:
            return True
    return False


def call_args(text: str, open_idx: int) -> str:
    """Text between the parenthesis at open_idx and its matching close."""
    depth = 0
    limit = min(len(text), open_idx + 2000)
    for i in range(open_idx, limit):
        c = text[i]
        if c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                return text[open_idx + 1 : i]
    return text[open_idx + 1 : open_idx + 400]


def block_end(text: str, open_brace_idx: int) -> int:
    """Index of the brace that closes the one at open_brace_idx (or len(text))."""
    depth = 0
    for i in range(open_brace_idx, len(text)):
        c = text[i]
        if c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return i
    return len(text)
