"""Checks for build.gradle / build.gradle.kts files (text based)."""
from __future__ import annotations

import re
from typing import List

from .models import Hit
from . import rules
from .utils import block_end, line_of

_BUILD_TYPES = re.compile(r"\bbuildTypes\s*\{")
_RELEASE = re.compile(r"""(?:\brelease|\b(?:getByName|named|create|maybeCreate)\(\s*["']release["']\s*\))\s*\{""")
_MINIFY_ON = re.compile(r"(?:minifyEnabled|isMinifyEnabled)\s*(?:=\s*)?true")
_DEBUGGABLE_ON = re.compile(r"(?:\bdebuggable|\bisDebuggable)\s*(?:=\s*)?true")
_SIGNING_PW = re.compile(r"""(?:storePassword|keyPassword)\s*(?:=\s*)?["'](?P<value>[^"'\n]+)["']""")
_TARGET_SDK = re.compile(r"\btargetSdk(?:Version)?\s*(?:=\s*)?(\d+)")
_MIN_SDK = re.compile(r"\bminSdk(?:Version)?\s*(?:=\s*)?(\d+)")


def scan_gradle(text: str) -> List[Hit]:
    hits: List[Hit] = []
    lines = text.splitlines()

    # Hard-coded signing secrets (skip values that interpolate a property).
    for m in _SIGNING_PW.finditer(text):
        value = m.group("value")
        if "$" in value:
            continue
        line = line_of(text, m.start())
        raw = lines[line - 1].strip() if line <= len(lines) else ""
        hits.append(Hit("ASL203", line, snippet=raw.replace(value, value[:2] + "***")))

    # Release build type checks.
    for bt in _BUILD_TYPES.finditer(text):
        bt_open = bt.end() - 1
        bt_close = block_end(text, bt_open)
        body = text[bt_open:bt_close]
        for rel in _RELEASE.finditer(body):
            rel_open = bt_open + rel.end() - 1
            rel_close = block_end(text, rel_open)
            rel_body = text[rel_open:rel_close]
            rel_line = line_of(text, bt_open + rel.start())

            if not _MINIFY_ON.search(rel_body):
                hits.append(Hit("ASL201", rel_line,
                                message="The release build type does not enable minification (R8/ProGuard)."))
            dbg = _DEBUGGABLE_ON.search(rel_body)
            if dbg:
                hits.append(Hit("ASL202", line_of(text, rel_open + dbg.start())))

    target_min = rules.THRESHOLDS["target_sdk"]
    m = _TARGET_SDK.search(text)
    if m and int(m.group(1)) < target_min:
        hits.append(Hit("ASL204", line_of(text, m.start()),
                        message=f"targetSdk {m.group(1)} is below the required/recommended {target_min}."))

    sdk_min = rules.THRESHOLDS["min_sdk"]
    m = _MIN_SDK.search(text)
    if m and int(m.group(1)) < sdk_min:
        hits.append(Hit("ASL205", line_of(text, m.start()),
                        message=f"minSdk {m.group(1)} supports Android versions older than API {sdk_min}."))

    return hits
