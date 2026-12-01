"""Checks for res/xml network security configuration files."""
from __future__ import annotations

import xml.etree.ElementTree as ET
from typing import Dict, List, Tuple

from .models import Hit, Severity


def is_network_config(text: str) -> bool:
    return "<network-security-config" in text


def scan_network_config(text: str) -> Tuple[List[Hit], List[str]]:
    hits: List[Hit] = []
    lines = text.splitlines()

    try:
        root = ET.fromstring(text)
    except ET.ParseError as exc:
        return hits, [f"could not parse network security config: {exc}"]

    parent: Dict[ET.Element, ET.Element] = {c: p for p in root.iter() for c in p}

    def inside_debug_overrides(el: ET.Element) -> bool:
        cur = el
        while cur in parent:
            cur = parent[cur]
            if cur.tag == "debug-overrides":
                return True
        return False

    cursor: Dict[str, int] = {}

    def next_line(needle: str) -> int:
        start = cursor.get(needle, 0)
        for i in range(start, len(lines)):
            if needle in lines[i]:
                cursor[needle] = i + 1
                return i + 1
        return 1

    for el in root.iter():
        if el.tag in ("base-config", "domain-config"):
            if (el.get("cleartextTrafficPermitted") or "").lower() == "true" and not inside_debug_overrides(el):
                domains = [d.text.strip() for d in el.findall("domain") if d.text]
                scope = "all domains" if el.tag == "base-config" else ", ".join(domains) or "a domain"
                hits.append(Hit("ASL020", next_line("cleartextTrafficPermitted"),
                                severity=Severity.HIGH if el.tag == "base-config" else Severity.MEDIUM,
                                message=f"Cleartext HTTP is permitted for {scope}."))
        elif el.tag == "certificates" and el.get("src") == "user" and not inside_debug_overrides(el):
            hits.append(Hit("ASL021", next_line('src="user"')))

    return hits, []
