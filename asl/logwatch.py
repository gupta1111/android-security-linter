"""Find secrets and tokens in live device log lines (used by `asl device monitor`)."""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from typing import List, Tuple

from .apk_scan import _is_harmless_url
from .source_rules import PATTERN_RULES

_KEY_FORMATS = next(r.pattern for r in PATTERN_RULES if r.rule_id == "ASL102")

_CRED = re.compile(
    r"""(?ix)\b(?:password|passwd|pwd|secret|api[_-]?key|
        (?:access|auth|refresh|id|session|bearer)[_-]?token|token|session[_-]?id|otp|pin)\b
        ["']?\s*[:=]\s*["']?(?P<value>[^\s"',;&}\])]{4,})""")
_JWT = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")
_BEARER = re.compile(r"(?i)\b(?:bearer|basic)\s+(?P<value>[A-Za-z0-9\-._~+/]{16,}=*)")
_URL = re.compile(r"\bhttp://[A-Za-z0-9][^\s\"'<>]*")
_BENIGN = {"null", "none", "true", "false", "empty", "undefined", "nil", "redacted", "hidden",
           "masked", "n/a", "unknown", "string", "password", "token"}


@dataclass(frozen=True)
class LogHit:
    rule_id: str
    key: Tuple[str, str]   # (rule id, hash of the secret): used to report each secret only once
    line: str              # the log line with secrets masked


def _mask(value: str) -> str:
    return value[:2] + "***" if len(value) > 2 else "***"


def _is_benign(value: str) -> bool:
    core = value.strip("<>[]()*xX").lower()
    return not core or core in _BENIGN or value.lower() in _BENIGN


def scan_log_line(line: str) -> List[LogHit]:
    """Return the leaks found in one log line. Secret values are never returned, only masked text."""
    text = line.rstrip("\r\n")
    found: List[Tuple[str, str, str]] = []  # (rule id, secret, replacement shown to the user)

    for m in _KEY_FORMATS.finditer(text):
        found.append(("ASL102", m.group(0), _mask(m.group(0))))
    for m in _CRED.finditer(text):
        value = m.group("value")
        if not _is_benign(value):
            found.append(("ASL401", value, _mask(value)))
    for m in _JWT.finditer(text):
        found.append(("ASL402", m.group(0), _mask(m.group(0))))
    for m in _BEARER.finditer(text):
        found.append(("ASL402", m.group("value"), _mask(m.group("value"))))
    for m in _URL.finditer(text):
        url = m.group(0).rstrip(".,);]'\"")
        if _is_harmless_url(url):
            continue
        shown = url.split("?", 1)[0] + ("?***" if "?" in url else "")
        found.append(("ASL403", url, shown))

    masked = text
    for _rule, secret, replacement in sorted(found, key=lambda t: -len(t[1])):
        masked = masked.replace(secret, replacement)

    hits: List[LogHit] = []
    seen = set()
    for rule_id, secret, _ in found:
        key = (rule_id, hashlib.sha1(secret.encode("utf-8")).hexdigest()[:12])
        if key not in seen:
            seen.add(key)
            hits.append(LogHit(rule_id, key, masked.strip()))
    return hits
