"""Scan a compiled APK: binary manifest, network security config and DEX string tables.

No source code is needed, so this works on any app (your own build output, a client's
APK, a downloaded sample).  Limits: only what is visible in the manifest, in XML
resources and in DEX string constants / API names.  It cannot see how an API is called
(for example the argument passed to setJavaScriptEnabled), so API-name findings are
reported at reduced severity with a "verify" note.
"""
from __future__ import annotations

import re
import zipfile
from typing import Iterable, List, Set, Tuple

from .axml import AxmlError, decode_axml, is_binary_xml
from .dex import DexError, dex_strings
from .manifest_scan import scan_manifest
from .models import Finding, Hit, Severity
from .netconfig_scan import is_network_config, scan_network_config
from .rules import make_finding
from .scanner import ScanResult
from .source_rules import PATTERN_RULES

MAX_ENTRY_BYTES = 200 * 1024 * 1024
MAX_URLS = 50
_SKIP_RES_DIRS = ("res/layout", "res/drawable", "res/anim", "res/color", "res/mipmap",
                  "res/menu", "res/animator", "res/interpolator", "res/transition", "res/raw")

_KEY_FORMATS = next(r.pattern for r in PATTERN_RULES if r.rule_id == "ASL102")
_WEAK_CIPHER = re.compile(r"^(?:DES|DESede|TripleDES|3DES|RC2|RC4|ARCFOUR|Blowfish)(?:/[A-Za-z0-9/]*)?$")
_ECB = re.compile(r"^AES/ECB/[A-Za-z0-9]+$")
_WEAK_HASH = re.compile(r"^(?:MD2|MD4|MD5|SHA-?1)$", re.IGNORECASE)
_URL = re.compile(r"^http://[A-Za-z0-9][^\s\"'<>]*$")
_HARMLESS_HOSTS = (
    "schemas.android.com", "www.w3.org", "schemas.microsoft.com", "xmlpull.org", "www.apache.org",
    "apache.org", "java.sun.com", "xml.org", "ns.adobe.com", "purl.org", "www.opengis.net",
    "www.iana.org", "localhost", "127.0.0.1", "10.0.2.2", "www.example.com", "example.com",
)

# API names that show up in the DEX string table when the app (or a library) references them.
_API_REFERENCES = {
    "setAllowFileAccessFromFileURLs": ("ASL110", Severity.LOW),
    "setAllowUniversalAccessFromFileURLs": ("ASL110", Severity.LOW),
    "addJavascriptInterface": ("ASL111", Severity.LOW),
    "setWebContentsDebuggingEnabled": ("ASL112", Severity.LOW),
    "setJavaScriptEnabled": ("ASL109", Severity.INFO),
    "ALLOW_ALL_HOSTNAME_VERIFIER": ("ASL116", Severity.MEDIUM),
}


def _is_harmless_url(url: str) -> bool:
    host = url[len("http://"):].split("/", 1)[0].split(":", 1)[0].lower()
    return host in _HARMLESS_HOSTS


def string_hits(strings: Iterable[str]) -> List[Hit]:
    """Checks on DEX string constants.  Each distinct string is reported once."""
    hits: List[Hit] = []
    seen: Set[Tuple[str, str]] = set()
    urls = 0

    def add(hit: Hit, text: str) -> None:
        key = (hit.rule_id, text)
        if key not in seen:
            seen.add(key)
            hits.append(hit)

    for text in strings:
        if not text or len(text) > 8192:
            continue
        if _KEY_FORMATS.search(text):
            add(Hit("ASL102", 1, snippet=text[:3] + "***",
                    message="A string constant in the compiled code matches a well-known credential format "
                            "(AWS, Google, Slack, GitHub, Stripe or private key)."), text)
            continue
        if _WEAK_CIPHER.match(text):
            add(Hit("ASL103", 1, snippet=text,
                    message=f'The string "{text}" is a weak cipher transformation used by the app.'), text)
        elif _ECB.match(text):
            add(Hit("ASL104", 1, snippet=text,
                    message=f'The string "{text}" selects ECB mode encryption.'), text)
        elif _WEAK_HASH.match(text):
            add(Hit("ASL105", 1, snippet=text, severity=Severity.LOW,
                    message=f'The hash algorithm "{text}" is referenced. It is weak for security use; '
                            "verify it is not protecting passwords, signatures or integrity."), text)
        elif _URL.match(text) and not _is_harmless_url(text):
            if urls < MAX_URLS:
                urls += 1
                add(Hit("ASL124", 1, snippet=text[:120],
                        message="A plain http:// URL is hard-coded in the compiled app."), text)
        elif text in _API_REFERENCES:
            rule_id, severity = _API_REFERENCES[text]
            add(Hit(rule_id, 1, snippet=text, severity=severity,
                    message=f"The API '{text}' is referenced in the compiled code. Arguments cannot be "
                            "seen in a string table, so verify how it is called."), text)
    return hits


def _wanted_xml(name: str) -> bool:
    return name.endswith(".xml") and name.startswith("res/") and not name.startswith(_SKIP_RES_DIRS)


def scan_apk(path: str, ignore_rules: Iterable[str] = (), min_severity: Severity = Severity.INFO) -> ScanResult:
    if not zipfile.is_zipfile(path):
        raise ValueError(f"not a valid APK (zip) file: {path}")

    ignore = {r.strip().upper() for r in ignore_rules if r.strip()}
    result = ScanResult(root=path)
    seen: Set[Tuple[str, str, int, str]] = set()

    def collect(hits: Iterable[Hit], label: str, lines: List[str]) -> None:
        for hit in hits:
            if hit.rule_id in ignore:
                continue
            snippet = hit.snippet
            if snippet is None:
                snippet = lines[hit.line - 1].strip() if 1 <= hit.line <= len(lines) else ""
            f: Finding = make_finding(hit.rule_id, label, hit.line, snippet,
                                      message=hit.message, severity=hit.severity)
            if f.severity < min_severity:
                continue
            key = (f.rule_id, f.file, f.line, f.snippet + f.message)
            if key not in seen:
                seen.add(key)
                result.findings.append(f)

    with zipfile.ZipFile(path) as z:
        entries = {i.filename: i for i in z.infolist()}

        def read(name: str) -> bytes:
            info = entries[name]
            if info.file_size > MAX_ENTRY_BYTES:
                raise ValueError("entry larger than 200 MB, skipped")
            return z.read(name)

        # ---- manifest
        if "AndroidManifest.xml" not in entries:
            result.warnings.append("no AndroidManifest.xml found: is this an APK? "
                                   "(Android App Bundles .aab are not supported)")
        else:
            try:
                raw = read("AndroidManifest.xml")
                text = decode_axml(raw) if is_binary_xml(raw) else raw.decode("utf-8", "replace")
                hits, warns = scan_manifest(text)
                result.warnings.extend(f"AndroidManifest.xml: {w}" for w in warns)
                collect(hits, "AndroidManifest.xml", text.splitlines())
                result.files_scanned += 1
            except (AxmlError, ValueError, zipfile.BadZipFile) as exc:
                result.warnings.append(f"AndroidManifest.xml: {exc}")

        # ---- network security config (file name is often shortened by resource shrinking)
        for name in sorted(n for n in entries if _wanted_xml(n)):
            try:
                raw = read(name)
                if not is_binary_xml(raw):
                    continue
                text = decode_axml(raw)
            except (AxmlError, ValueError, zipfile.BadZipFile):
                continue
            if is_network_config(text):
                hits, warns = scan_network_config(text)
                result.warnings.extend(f"{name}: {w}" for w in warns)
                collect(hits, name, text.splitlines())
                result.files_scanned += 1

        # ---- DEX string tables
        dex_names = sorted(n for n in entries if re.fullmatch(r"classes\d*\.dex", n))
        if not dex_names:
            result.warnings.append("no classes.dex found: code checks were skipped")
        for name in dex_names:
            try:
                strings = dex_strings(read(name))
            except (DexError, ValueError, zipfile.BadZipFile) as exc:
                result.warnings.append(f"{name}: {exc}")
                continue
            collect(string_hits(strings), name, [])
            result.files_scanned += 1

    result.findings.sort(key=lambda f: (-int(f.severity), f.file, f.line, f.rule_id))
    return result
