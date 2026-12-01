"""Optional settings file (asl.json): thresholds, ignores, severity overrides and your own rules.

This is what keeps the linter useful as Android changes: when Google raises the required target
API level, or your team bans a new API, you edit asl.json instead of the code.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional

from . import rules as rules_mod
from .models import Rule, Severity

CONFIG_NAME = "asl.json"

_ALLOWED = {"min_target_sdk", "min_min_sdk", "fail_on", "min_severity", "ignore_rules", "exclude",
            "severity_overrides", "custom_rules"}
_ALLOWED_RULE = {"id", "title", "severity", "pattern", "files", "category", "cwe", "description", "remediation"}
_RULE_ID = re.compile(r"^[A-Za-z][A-Za-z0-9_-]{2,31}$")
DEFAULT_FILES = ["*.java", "*.kt"]


class ConfigError(ValueError):
    """The settings file is missing or invalid."""


@dataclass
class CustomRule:
    rule: Rule
    pattern: "re.Pattern[str]"
    files: List[str]


@dataclass
class Config:
    path: str = ""
    min_target_sdk: Optional[int] = None
    min_min_sdk: Optional[int] = None
    fail_on: Optional[str] = None
    min_severity: Optional[str] = None
    ignore_rules: List[str] = field(default_factory=list)
    exclude: List[str] = field(default_factory=list)
    severity_overrides: Dict[str, Severity] = field(default_factory=dict)
    custom_rules: List[CustomRule] = field(default_factory=list)
    _saved: Dict[str, int] = field(default_factory=dict, repr=False)

    def register(self) -> None:
        """Apply thresholds and add custom rules to the global rule catalogue."""
        self._saved = dict(rules_mod.THRESHOLDS)
        if self.min_target_sdk is not None:
            rules_mod.THRESHOLDS["target_sdk"] = self.min_target_sdk
        if self.min_min_sdk is not None:
            rules_mod.THRESHOLDS["min_sdk"] = self.min_min_sdk
        for cr in self.custom_rules:
            rules_mod.RULES[cr.rule.id] = cr.rule

    def unregister(self) -> None:
        if self._saved:
            rules_mod.THRESHOLDS.clear()
            rules_mod.THRESHOLDS.update(self._saved)
        for cr in self.custom_rules:
            rules_mod.RULES.pop(cr.rule.id, None)


def find_config(path: str) -> Optional[str]:
    """asl.json inside the scanned folder, if there is one."""
    p = Path(path)
    if not p.is_dir():
        return None
    candidate = p / CONFIG_NAME
    return str(candidate) if candidate.is_file() else None


def _str_list(raw: dict, key: str, path: str) -> List[str]:
    value = raw.get(key, [])
    if not isinstance(value, list) or not all(isinstance(x, str) for x in value):
        raise ConfigError(f"{path}: '{key}' must be a list of strings")
    return value


def _sdk(raw: dict, key: str, path: str) -> Optional[int]:
    if key not in raw:
        return None
    value = raw[key]
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 99:
        raise ConfigError(f"{path}: '{key}' must be a whole number such as 36")
    return value


def load_config(path: str) -> Config:
    try:
        raw = json.loads(Path(path).read_text(encoding="utf-8-sig"))  # utf-8-sig: Notepad adds a BOM
    except FileNotFoundError:
        raise ConfigError(f"settings file not found: {path}")
    except json.JSONDecodeError as exc:
        raise ConfigError(f"{path} is not valid JSON: {exc}")
    if not isinstance(raw, dict):
        raise ConfigError(f"{path}: the top level must be a JSON object")

    unknown = sorted(set(raw) - _ALLOWED)
    if unknown:
        raise ConfigError(f"{path}: unknown setting(s): {', '.join(unknown)}. "
                          f"Allowed: {', '.join(sorted(_ALLOWED))}")

    cfg = Config(path=str(path))
    cfg.min_target_sdk = _sdk(raw, "min_target_sdk", path)
    cfg.min_min_sdk = _sdk(raw, "min_min_sdk", path)

    for key in ("fail_on", "min_severity"):
        if key in raw:
            value = raw[key]
            if not isinstance(value, str) or not (value.lower() == "none" and key == "fail_on"):
                try:
                    Severity.parse(str(value))
                except ValueError as exc:
                    raise ConfigError(f"{path}: '{key}': {exc}")
            setattr(cfg, key, value)

    cfg.ignore_rules = [r.strip().upper() for r in _str_list(raw, "ignore_rules", path) if r.strip()]
    cfg.exclude = _str_list(raw, "exclude", path)

    # ---- custom rules
    seen = set()
    for i, item in enumerate(raw.get("custom_rules", []) or []):
        where = f"{path}: custom_rules[{i}]"
        if not isinstance(item, dict):
            raise ConfigError(f"{where} must be an object")
        bad = sorted(set(item) - _ALLOWED_RULE)
        if bad:
            raise ConfigError(f"{where}: unknown key(s): {', '.join(bad)}")
        missing = [k for k in ("id", "title", "severity", "pattern") if k not in item]
        if missing:
            raise ConfigError(f"{where}: missing {', '.join(missing)}")
        rid = str(item["id"]).strip().upper()
        if not _RULE_ID.match(rid):
            raise ConfigError(f"{where}: id '{item['id']}' must be 3-32 letters, digits, '-' or '_'")
        if rid in rules_mod.RULES or rid in seen:
            raise ConfigError(f"{where}: id '{rid}' is already used")
        seen.add(rid)
        try:
            severity = Severity.parse(str(item["severity"]))
            pattern = re.compile(str(item["pattern"]), re.MULTILINE)
        except ValueError as exc:
            raise ConfigError(f"{where}: {exc}")
        except re.error as exc:
            raise ConfigError(f"{where}: pattern is not a valid regular expression: {exc}")
        files = item.get("files") or DEFAULT_FILES
        if not isinstance(files, list) or not all(isinstance(x, str) for x in files):
            raise ConfigError(f"{where}: 'files' must be a list of globs such as [\"*.kt\"]")
        title = str(item["title"])
        rule = Rule(rid, title, severity, str(item.get("category", "CUSTOM")), str(item.get("cwe", "n/a")),
                    str(item.get("description", title)),
                    str(item.get("remediation", "Follow your team's guideline for this rule.")))
        cfg.custom_rules.append(CustomRule(rule, pattern, files))

    # ---- severity overrides (checked last so they can point at custom rules too)
    overrides = raw.get("severity_overrides", {})
    if not isinstance(overrides, dict):
        raise ConfigError(f"{path}: 'severity_overrides' must be an object like {{\"ASL106\": \"info\"}}")
    known = set(rules_mod.RULES) | seen
    for rid, sev in overrides.items():
        rid_u = str(rid).strip().upper()
        if rid_u not in known:
            raise ConfigError(f"{path}: severity_overrides: unknown rule '{rid}' (see: asl rules)")
        try:
            cfg.severity_overrides[rid_u] = Severity.parse(str(sev))
        except ValueError as exc:
            raise ConfigError(f"{path}: severity_overrides['{rid}']: {exc}")
    return cfg


def starter_config() -> str:
    """Text of the file written by `asl init`."""
    doc = {
        "min_target_sdk": rules_mod.THRESHOLDS["target_sdk"],
        "min_min_sdk": rules_mod.THRESHOLDS["min_sdk"],
        "fail_on": "high",
        "ignore_rules": [],
        "exclude": ["app/src/test/*", "app/src/androidTest/*"],
        "severity_overrides": {},
        "custom_rules": [{
            "id": "CUSTOM001",
            "title": "Personal data sent to analytics",
            "severity": "high",
            "pattern": "Analytics\\.track\\([^)]*(email|phone|aadhaar)",
            "files": ["*.kt", "*.java"],
            "category": "MASVS-PRIVACY",
            "cwe": "CWE-359",
            "description": "Personal data is passed to the analytics SDK.",
            "remediation": "Remove personal data from analytics events, or hash it first.",
        }],
    }
    return json.dumps(doc, indent=2) + "\n"
