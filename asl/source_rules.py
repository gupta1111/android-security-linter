"""Pattern based checks for Java and Kotlin source files."""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Callable, List, Optional

from .models import Hit, Severity
from .utils import call_args, line_of

Validator = Callable[["re.Match[str]", str], bool]


@dataclass
class PatternRule:
    rule_id: str
    pattern: "re.Pattern[str]"
    message: Optional[str] = None
    severity: Optional[Severity] = None
    scan_comments: bool = False   # secrets in comments are still leaked secrets
    mask: bool = False            # hide the matched secret in the report
    redact_literals: bool = False  # hide string literals passed as a value, e.g. putString("k", "VALUE")
    validator: Optional[Validator] = None


# ----------------------------------------------------------------- validators
_PLACEHOLDER = re.compile(r"(?i)your[_\-]|example|placeholder|x{4,}|\*{3,}|<[^>]+>|changeme|dummy|todo|\$\{|\{\{|%s")
_PLAIN_WORDS = re.compile(r"[a-z]+(?:[_.\-][a-z]+)*")
_PLAIN_CONSTANT = re.compile(r"[A-Z]+(?:_[A-Z]+)*")


def _looks_like_secret(m: "re.Match[str]", text: str) -> bool:
    value = m.group("value")
    if _PLACEHOLDER.search(value):
        return False
    if _PLAIN_WORDS.fullmatch(value) or _PLAIN_CONSTANT.fullmatch(value):
        return False  # identifier / resource key, not a secret value
    if value.startswith(("http://", "https://", "R.", "@")):
        return False
    return True


def _not_using_encrypted_prefs(m: "re.Match[str]", text: str) -> bool:
    return "EncryptedSharedPreferences" not in text and "EncryptedFile" not in text


def _receiver_without_flag(m: "re.Match[str]", text: str) -> bool:
    args = call_args(text, m.end() - 1)
    return "RECEIVER_" not in args


def _pending_intent_mutable(m: "re.Match[str]", text: str) -> bool:
    args = call_args(text, m.end() - 1)
    return "FLAG_IMMUTABLE" not in args and "FLAG_MUTABLE" not in args


def _p(rule_id: str, regex: str, flags: int = re.MULTILINE, **kw) -> PatternRule:
    return PatternRule(rule_id, re.compile(regex, flags), **kw)


_SENSITIVE = r"(?i:password|passwd|pwd|token|secret|apikey|api_key|credential|otp)"

PATTERN_RULES: List[PatternRule] = [
    # ---- secrets
    _p("ASL101", r'''
        \b[\w.]*?
        (?:api[_-]?key|secret|passw(?:or)?d|pwd|private[_-]?key|(?:auth|access|api|refresh|bearer|session|jwt)[_-]?token)
        \w*
        \s*(?::\s*[\w<>?.]+\s*)?
        (?:=|:)\s*
        "(?P<value>[^"\s]{8,})"
        ''', re.VERBOSE | re.IGNORECASE,
       scan_comments=True, mask=True, validator=_looks_like_secret,
       message="A secret-looking value is assigned to a credential variable in source code."),
    _p("ASL102",
       r'\bAKIA[0-9A-Z]{16}\b'
       r'|\bAIza[0-9A-Za-z_\-]{35}\b'
       r'|-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----'
       r'|\bxox[baprs]-[0-9A-Za-z\-]{10,}'
       r'|\bgh[pousr]_[A-Za-z0-9]{36,}'
       r'|\bsk_live_[0-9a-zA-Z]{24,}',
       scan_comments=True, mask=True),

    # ---- crypto
    _p("ASL103", r'Cipher\.getInstance\(\s*"(?:DES|DESede|TripleDES|3DES|RC2|RC4|ARCFOUR|Blowfish)\b[^"]*"'),
    _p("ASL104", r'Cipher\.getInstance\(\s*"AES(?:"|/ECB/)'),
    _p("ASL105", r'MessageDigest\.getInstance\(\s*"(?:MD2|MD4|MD5|SHA-?1)"', re.MULTILINE | re.IGNORECASE),
    _p("ASL106", r'\bnew\s+(?:java\.util\.)?Random\s*\(|\bMath\.random\s*\(|\bjava\.util\.Random\s*\('),
    _p("ASL107", r'SecretKeySpec\(\s*"[^"]+"\s*\.'),
    _p("ASL108", r'IvParameterSpec\(\s*(?:"[^"]*"\s*\.(?:toByteArray|getBytes)|byteArrayOf|new\s+byte\s*\[\s*\]\s*\{|new\s+byte\s*\[\s*\d+\s*\]\s*\))'),

    # ---- WebView
    _p("ASL109", r'setJavaScriptEnabled\(\s*true\s*\)|\bjavaScriptEnabled\s*=\s*true\b'),
    _p("ASL110", r'setAllow(?:FileAccessFromFileURLs|UniversalAccessFromFileURLs)\(\s*true\s*\)'
                 r'|\ballow(?:FileAccessFromFileURLs|UniversalAccessFromFileURLs)\s*=\s*true\b'),
    _p("ASL111", r'\baddJavascriptInterface\s*\('),
    _p("ASL112", r'setWebContentsDebuggingEnabled\(\s*true\s*\)'),
    _p("ASL125", r'\bMIXED_CONTENT_ALWAYS_ALLOW\b'),

    # ---- TLS
    _p("ASL114", r'onReceivedSslError\b[\s\S]{0,400}?\.proceed\s*\(\s*\)'),
    _p("ASL115", r'checkServerTrusted\s*\([^)]*\)[^{;]*\{\s*(?://[^\n]*\n\s*)*\}'),
    _p("ASL116",
       r'verify\s*\([^)]*\)\s*(?::\s*Boolean\s*)?\{\s*return\s+true\s*;?\s*\}'
       r'|verify\s*\([^)]*\)\s*(?::\s*Boolean\s*)?=\s*true\b'
       r'|HostnameVerifier\s*\{\s*\w+\s*,\s*\w+\s*->\s*true\s*\}'
       r'|ALLOW_ALL_HOSTNAME_VERIFIER'),
    _p("ASL124", r'"http://(?!(?:localhost|127\.0\.0\.1|10\.0\.2\.2|schemas\.android\.com|www\.w3\.org'
                 r'|schemas\.microsoft\.com|xmlpull\.org|www\.apache\.org|tools\.android\.com)\b)[^"\s]+"'),

    # ---- storage
    _p("ASL117", r'\bMODE_WORLD_(?:READABLE|WRITEABLE)\b'),
    _p("ASL118", r'Environment\.(?:getExternalStorageDirectory\s*\(|externalStorageDirectory\b)'),
    _p("ASL120", r'\b(?:Log|Timber)\.[dviwe]\s*\([^;\n]*?(?:(?:\+\s*|\$\{?|,\s*)[\w.]*' + _SENSITIVE + r'\w*)'),
    _p("ASL121", r'\.put(?:String|Int|Long)\s*\(\s*"(?i:password|passwd|pwd|pin|token|access_?token|auth_?token|refresh_?token|secret|api_?key)"',
       redact_literals=True, validator=_not_using_encrypted_prefs),

    # ---- injection
    _p("ASL119", r'(?i:"\s*(?:select\b[^"]*\bfrom|insert\s+into|update\s+\w+\s+set|delete\s+from)\b[^"]*(?:"\s*\+|\$\{?\w))'),

    # ---- platform
    _p("ASL122", r'\bPendingIntent\.get(?:Activity|Activities|Broadcast|Service|ForegroundService)\s*\(',
       validator=_pending_intent_mutable),
    _p("ASL123", r'\bregisterReceiver\s*\(', validator=_receiver_without_flag),
]

# ---------------------------------------------------- intent -> WebView.loadUrl
_INTENT_VAR = re.compile(
    r"\b(?P<var>\w+)\s*(?::\s*[\w?.<>]+\s*)?=\s*(?:this\.)?(?:getIntent\(\)|intent)\s*\??\.\s*"
    r"(?:getStringExtra|getDataString|getData|data|dataString)\b[^\n]*"
)
_DIRECT_LOAD = re.compile(r"\.loadUrl\s*\(\s*(?:this\.)?(?:getIntent\(\)|intent)\b")


def _intent_to_webview(text: str) -> List[Hit]:
    hits: List[Hit] = []
    for m in _DIRECT_LOAD.finditer(text):
        hits.append(Hit("ASL113", line_of(text, m.start())))
    tainted = {m.group("var") for m in _INTENT_VAR.finditer(text)}
    for var in tainted:
        for m in re.finditer(r"\.loadUrl\s*\(\s*" + re.escape(var) + r"\b", text):
            hits.append(Hit("ASL113", line_of(text, m.start()),
                            message=f"'{var}' comes from the incoming Intent and is passed to WebView.loadUrl."))
    return hits


def _is_comment_line(line: str) -> bool:
    s = line.strip()
    return s.startswith(("//", "/*", "*"))


def scan_source(text: str) -> List[Hit]:
    lines = text.splitlines()
    hits: List[Hit] = []

    for rule in PATTERN_RULES:
        for m in rule.pattern.finditer(text):
            if rule.validator is not None and not rule.validator(m, text):
                continue
            line = line_of(text, m.start())
            src = lines[line - 1] if 1 <= line <= len(lines) else ""
            if not rule.scan_comments and _is_comment_line(src):
                continue
            snippet = None
            if rule.mask:
                secret = m.groupdict().get("value") or m.group(0)
                snippet = src.strip().replace(secret, secret[:3] + "***")
                if len(snippet) > 160:
                    snippet = snippet[:157] + "..."
            if rule.redact_literals:
                snippet = re.sub(r'("\s*,\s*)"[^"]*"', r'\1"***"', src.strip())
                if len(snippet) > 160:
                    snippet = snippet[:157] + "..."
            hits.append(Hit(rule.rule_id, line, message=rule.message,
                            severity=rule.severity, snippet=snippet))

    hits.extend(_intent_to_webview(text))
    return hits
