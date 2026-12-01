"""Checks for AndroidManifest.xml."""
from __future__ import annotations

import xml.etree.ElementTree as ET
from typing import List, Optional, Tuple

from .models import Hit, Severity
from .utils import find_line

ANDROID_NS = "http://schemas.android.com/apk/res/android"

RISKY_PERMISSIONS = {
    "android.permission.READ_SMS": "read every SMS message",
    "android.permission.RECEIVE_SMS": "intercept incoming SMS (OTP theft)",
    "android.permission.SEND_SMS": "send SMS messages (premium-rate fraud)",
    "android.permission.READ_CALL_LOG": "read the call history",
    "android.permission.WRITE_CALL_LOG": "modify the call history",
    "android.permission.PROCESS_OUTGOING_CALLS": "see and redirect outgoing calls",
    "android.permission.MANAGE_EXTERNAL_STORAGE": "access all files on shared storage",
    "android.permission.SYSTEM_ALERT_WINDOW": "draw over other apps (overlay / tapjacking attacks)",
    "android.permission.REQUEST_INSTALL_PACKAGES": "prompt to install other APKs",
    "android.permission.QUERY_ALL_PACKAGES": "list every installed app",
    "android.permission.BIND_ACCESSIBILITY_SERVICE": "read the screen and perform taps (accessibility abuse)",
}

COMPONENT_TAGS = ("activity", "activity-alias", "service", "receiver", "provider")


def _attr(el: ET.Element, name: str) -> Optional[str]:
    return el.get("{%s}%s" % (ANDROID_NS, name))


def _filter_values(el: ET.Element, child: str) -> List[str]:
    values: List[str] = []
    for f in el.findall("intent-filter"):
        for c in f.findall(child):
            v = _attr(c, "name")
            if v:
                values.append(v)
    return values


def scan_manifest(text: str) -> Tuple[List[Hit], List[str]]:
    hits: List[Hit] = []
    warnings: List[str] = []
    lines = text.splitlines()

    try:
        root = ET.fromstring(text)
    except ET.ParseError as exc:
        return hits, [f"could not parse manifest: {exc}"]

    # ---- <uses-permission>
    for perm in root.findall("uses-permission"):
        name = _attr(perm, "name") or ""
        if name in RISKY_PERMISSIONS:
            line = find_line(lines, f'"{name}"')
            hits.append(Hit("ASL006", line,
                            message=f"{name} lets the app {RISKY_PERMISSIONS[name]}."))

    # ---- <permission> (custom)
    for perm in root.findall("permission"):
        name = _attr(perm, "name") or "(unnamed)"
        level = (_attr(perm, "protectionLevel") or "normal").lower()
        if level in ("normal", "dangerous"):
            hits.append(Hit("ASL009", find_line(lines, f'"{name}"'),
                            message=f"Custom permission {name} uses protectionLevel '{level}', "
                                    "so any installed app can request it."))

    app = root.find("application")
    if app is None:
        return hits, warnings

    app_line = find_line(lines, "<application")

    if (_attr(app, "debuggable") or "").lower() == "true":
        hits.append(Hit("ASL001", find_line(lines, "debuggable")))

    allow_backup = (_attr(app, "allowBackup") or "").lower()
    has_rules = bool(_attr(app, "dataExtractionRules") or _attr(app, "fullBackupContent"))
    if allow_backup == "true":
        hits.append(Hit("ASL002", find_line(lines, "allowBackup"),
                        severity=Severity.LOW if has_rules else None,
                        message="allowBackup is true"
                                + (" (restricted by backup rules, verify they exclude sensitive data)."
                                   if has_rules else ", so app data can be pulled with adb backup.")))
    elif allow_backup == "" and not has_rules:
        hits.append(Hit("ASL002", app_line, severity=Severity.LOW,
                        message="allowBackup is not set; it defaults to true, so app data can be backed up."))

    if (_attr(app, "usesCleartextTraffic") or "").lower() == "true":
        hits.append(Hit("ASL003", find_line(lines, "usesCleartextTraffic")))

    # ---- components
    for tag in COMPONENT_TAGS:
        for el in app.findall(tag):
            _check_component(el, tag, lines, hits)

    return hits, warnings


def _check_component(el: ET.Element, tag: str, lines: List[str], hits: List[Hit]) -> None:
    name = _attr(el, "name") or "(unnamed)"
    line = find_line(lines, f'"{name}"')
    exported = (_attr(el, "exported") or "").lower() or None
    filters = el.findall("intent-filter")
    actions = _filter_values(el, "action")
    categories = _filter_values(el, "category")

    protected = bool(_attr(el, "permission"))
    if tag == "provider":
        protected = protected or bool(_attr(el, "readPermission") or _attr(el, "writePermission"))

    is_launcher = ("android.intent.action.MAIN" in actions
                   and "android.intent.category.LAUNCHER" in categories)
    is_deep_link = ("android.intent.action.VIEW" in actions
                    and "android.intent.category.BROWSABLE" in categories)

    if tag == "provider":
        effectively_exported = exported == "true"
    else:
        effectively_exported = exported == "true" or (exported is None and bool(filters))

    if exported is None and filters and tag != "provider":
        hits.append(Hit("ASL005", line,
                        message=f"<{tag}> {name} has an intent-filter but no android:exported attribute."))
    elif effectively_exported and not protected and not is_launcher and not (is_deep_link and tag.startswith("activity")):
        if tag == "provider":
            sev = Severity.HIGH
        elif tag == "receiver" and actions and all(a.startswith("android.") for a in actions):
            sev = Severity.LOW
        else:
            sev = Severity.MEDIUM
        hits.append(Hit("ASL004", line, severity=sev,
                        message=f"<{tag}> {name} is exported and not protected by a permission."))

    # A private FileProvider (exported=false, grantUriPermissions=true) is the
    # recommended pattern, so only flag providers that are also exported.
    if (tag == "provider" and exported == "true"
            and (_attr(el, "grantUriPermissions") or "").lower() == "true"):
        hits.append(Hit("ASL008", find_line(lines, "grantUriPermissions", max(line - 1, 0)),
                        message=f"Exported provider {name} sets grantUriPermissions=\"true\"."))

    for f in filters:
        cats = [_attr(c, "name") for c in f.findall("category")]
        if "android.intent.category.BROWSABLE" not in cats:
            continue
        schemes = sorted({s for s in (_attr(d, "scheme") for d in f.findall("data")) if s})
        shown = ", ".join(schemes) if schemes else "(none declared)"
        extra = ""
        if any(s in ("http", "https") for s in schemes) and (_attr(f, "autoVerify") or "").lower() != "true":
            extra = " The http(s) link is not verified (no android:autoVerify), so other apps can claim it."
        hits.append(Hit("ASL007", line,
                        message=f"{name} handles the deep link scheme(s): {shown}. "
                                f"Treat every URI parameter as untrusted input.{extra}"))
