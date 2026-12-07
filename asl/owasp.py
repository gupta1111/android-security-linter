"""OWASP Mobile Top 10 (2024) mapping for ASL findings.

Source of the categories: https://owasp.org/www-project-mobile-top-10/ (final 2024 list).

How a finding gets its category, in this order:
  1. a per-rule mapping you supply (`--owasp-map FILE`, or OVERRIDES below),
  2. ASL's own table for the extra rule pack (RULE_MAP: EXT001 to EXT023),
  3. a category already written in the SARIF file (property 'owasp' or tag 'OWASP-M5'),
  4. the finding's CWE number, looked up in CWE_MAP,
  5. otherwise "unmapped" (shown honestly as such, never guessed).

This is ASL's own best-effort crosswalk, not an official OWASP one. Where a weakness fits two
categories, the one that best matches the fix is used. Edit the tables below, or pass
--owasp-map, if you disagree with a choice.
"""
import json
import re

CATEGORIES = [
    ("M1", "Improper Credential Usage"),
    ("M2", "Inadequate Supply Chain Security"),
    ("M3", "Insecure Authentication/Authorization"),
    ("M4", "Insufficient Input/Output Validation"),
    ("M5", "Insecure Communication"),
    ("M6", "Inadequate Privacy Controls"),
    ("M7", "Insufficient Binary Protections"),
    ("M8", "Security Misconfiguration"),
    ("M9", "Insecure Data Storage"),
    ("M10", "Insufficient Cryptography"),
]
NAMES = dict(CATEGORIES)

# How much a regex/static scan can usually say about a category (about the technique, not a promise).
STATIC_VISIBILITY = {
    "M1": "good", "M2": "partial", "M3": "limited", "M4": "partial", "M5": "good",
    "M6": "limited", "M7": "limited", "M8": "good", "M9": "partial", "M10": "good",
}

# The 23 extra rules (examples/asl-extra-rules.json). Every EXT rule must be listed: a test enforces it.
RULE_MAP = {
    "EXT001": "M4",   # intent redirection
    "EXT002": "M4",   # Intent.parseUri on untrusted input
    "EXT003": "M4",   # OS command injection
    "EXT004": "M4",   # unsafe Java deserialization
    "EXT005": "M10",  # NullCipher
    "EXT006": "M5",   # legacy SSL/TLS protocol
    "EXT007": "M5",   # allow-all hostname verifier
    "EXT008": "M8",   # WebView universal access from file URLs
    "EXT009": "M3",   # Keystore key without user authentication
    "EXT010": "M10",  # predictable random seed
    "EXT011": "M9",   # secret copied to the clipboard
    "EXT012": "M4",   # JavaScript injection via evaluateJavascript
    "EXT013": "M3",   # biometric prompt without CryptoObject
    "EXT014": "M8",   # android:testOnly
    "EXT015": "M8",   # powerful permissions
    "EXT016": "M2",   # unpinned dependency versions
    "EXT017": "M2",   # dependencies fetched over HTTP
    "EXT018": "M1",   # hard-coded Basic credentials
    "EXT019": "M1",   # hard-coded JWT
    "EXT020": "M10",  # AES defaults to ECB
    "EXT021": "M10",  # RSA without padding
    "EXT022": "M2",   # dynamic code loading
    "EXT023": "M6",   # hardware identifiers
}

# Fallback for findings that carry a CWE (built-in ASL rules, Semgrep, other SARIF).
CWE_MAP = {
    # M1 credentials
    798: "M1", 259: "M1", 321: "M1", 256: "M1", 257: "M1", 260: "M1", 522: "M1",
    # M2 supply chain
    1104: "M2", 829: "M2", 494: "M2", 1357: "M2",
    # M3 authentication / authorization
    287: "M3", 285: "M3", 306: "M3", 862: "M3", 863: "M3", 284: "M3", 308: "M3", 302: "M3",
    294: "M3", 521: "M3", 613: "M3", 639: "M3", 640: "M3",
    # M4 input / output validation
    20: "M4", 79: "M4", 89: "M4", 78: "M4", 77: "M4", 74: "M4", 22: "M4", 23: "M4", 36: "M4",
    94: "M4", 502: "M4", 601: "M4", 927: "M4", 926: "M4", 917: "M4", 611: "M4", 918: "M4", 470: "M4",
    # M5 communication
    319: "M5", 295: "M5", 297: "M5", 296: "M5", 299: "M5", 300: "M5",
    # M6 privacy
    359: "M6", 200: "M6", 201: "M6",
    # M7 binary protections
    693: "M7", 656: "M7",
    # M8 misconfiguration
    16: "M8", 489: "M8", 250: "M8", 276: "M8", 732: "M8", 15: "M8", 1188: "M8", 668: "M8",
    # M9 data storage
    312: "M9", 313: "M9", 922: "M9", 532: "M9", 316: "M9", 315: "M9", 311: "M9",
    # M10 cryptography
    327: "M10", 328: "M10", 329: "M10", 330: "M10", 331: "M10", 335: "M10", 336: "M10",
    337: "M10", 338: "M10", 326: "M10", 780: "M10", 916: "M10", 759: "M10", 760: "M10", 310: "M10",
}

OVERRIDES = {}        # rule id -> "M1".."M10". Filled from --owasp-map at startup.

_CWE_RX = re.compile(r"cwe[-_/ ]?(\d{1,5})", re.I)


def cwe_number(value):
    """Return the CWE number inside 'CWE-327', 'cwe/327', 327 ... or None."""
    if value is None:
        return None
    if isinstance(value, int):
        return value
    m = _CWE_RX.search(str(value)) or re.fullmatch(r"\s*(\d{1,5})\s*", str(value))
    return int(m.group(1)) if m else None


def extract_cwe(*sources):
    """Find a CWE number in rule/result property dicts, trying the shapes real SARIF files use."""
    for src in sources:
        if not isinstance(src, dict):
            continue
        for key in ("cwe", "CWE", "cwe-id", "cweId"):
            n = cwe_number(src.get(key))
            if n:
                return n
        tags = src.get("tags") or []
        if isinstance(tags, str):
            tags = [tags]
        for tag in tags:
            n = cwe_number(tag) if re.search(r"cwe", str(tag), re.I) else None
            if n:
                return n
    return None


def hint_from_props(*sources):
    """An explicit category already present in SARIF properties ('owasp': 'M5' or tag 'OWASP-M5')."""
    for src in sources:
        if not isinstance(src, dict):
            continue
        cat = str(src.get("owasp", "")).upper()
        if cat in NAMES:
            return cat
        tags = src.get("tags") or []
        for tag in ([tags] if isinstance(tags, str) else tags):
            m = re.fullmatch(r"OWASP[-_ ]?(M\d{1,2})", str(tag).strip(), re.I)
            if m and m.group(1).upper() in NAMES:
                return m.group(1).upper()
    return None


def category_for(rule_id, cwe=None, overrides=None, hint=None):
    """Return 'M1'..'M10' or None. Order: your overrides, ASL's rule table, an explicit hint, the CWE table."""
    for table in (overrides or {}, OVERRIDES, RULE_MAP):
        cat = table.get(rule_id)
        if cat in NAMES:
            return cat
    if hint in NAMES:
        return hint
    n = cwe_number(cwe)
    return CWE_MAP.get(n) if n else None


def load_overrides(path):
    """Read a JSON file like {"ASL001": "M8", "ASL103": "M10"}. Raises ValueError on mistakes."""
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    if not isinstance(data, dict):
        raise ValueError("the OWASP map must be a JSON object: {\"RULE_ID\": \"M1\", ...}")
    bad = {k: v for k, v in data.items() if v not in NAMES}
    if bad:
        raise ValueError(f"unknown OWASP category in {bad} (use M1 to M10)")
    return dict(data)


def summarize(findings):
    """Counts per category, in OWASP order. `findings` need an 'owasp' key (or None)."""
    counts = {cid: 0 for cid, _ in CATEGORIES}
    unmapped = 0
    for f in findings:
        cat = f.get("owasp")
        if cat in counts:
            counts[cat] += 1
        else:
            unmapped += 1
    return {"categories": [{"id": cid, "name": name, "count": counts[cid],
                            "visibility": STATIC_VISIBILITY[cid]} for cid, name in CATEGORIES],
            "unmapped": unmapped}
