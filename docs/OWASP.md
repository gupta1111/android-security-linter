# OWASP Mobile Top 10 (2024) in ASL

ASL tags every finding with the **OWASP Mobile Top 10 (2024)** category it belongs to, next to the existing OWASP MASVS area and CWE number. You see it in the live dashboard, the exports and the command-line output.

> Looking for the *web* OWASP Top 10 (injection, broken access control, ...)? That list is about web applications and APIs. ASL scans Android apps, so the Mobile Top 10 is the matching one. If your app talks to your own backend, scan that backend with a web-focused tool as well.

## The ten categories

| ID | Category | Typical Android examples | What a static scan can see |
|---|---|---|---|
| M1 | Improper Credential Usage | hard-coded passwords, API keys, tokens | good |
| M2 | Inadequate Supply Chain Security | unpinned or HTTP dependencies, code loaded at runtime | partial |
| M3 | Insecure Authentication/Authorization | keys usable without user authentication, weak biometric use | limited |
| M4 | Insufficient Input/Output Validation | intent redirection, command or JavaScript injection, unsafe deserialization | partial |
| M5 | Insecure Communication | cleartext HTTP, legacy TLS, disabled host name checks | good |
| M6 | Inadequate Privacy Controls | reading device identifiers, collecting personal data | limited |
| M7 | Insufficient Binary Protections | no obfuscation, no tamper or root checks | limited |
| M8 | Security Misconfiguration | debuggable or test-only builds, exported components, risky permissions, WebView settings | good |
| M9 | Insecure Data Storage | secrets in shared preferences, logs, the clipboard or external storage | partial |
| M10 | Insufficient Cryptography | DES, ECB mode, MD5, `NullCipher`, predictable randomness | good |

Category names and numbers are from the official list: https://owasp.org/www-project-mobile-top-10/

**Be honest with yourself about coverage.** The last column describes what pattern-based scanning can usually see in general, not a promise about ASL. A category showing **0 findings does not mean it is safe**. M3, M6 and M7 are mostly about logic, behaviour and runtime protections that a source scan cannot judge. The dashboard says this under the panel.

## Where you see it

- **Dashboard:** the *OWASP Mobile Top 10 (2024)* panel lists all ten categories with counts. Click one to filter the findings, click again (or the pill above the table) to clear it. Each finding has a small `M10`-style badge, and the expanded view names the category.
- **Command line:** `asl-live . --once` adds a column and a summary line, for example `OWASP Mobile Top 10 (2024): M1 x1, M5 x1, M10 x1`. `--format json` includes an `owasp` field.
- **Exports:** CSV has an `owasp` column, Markdown has an OWASP column and summary, SARIF rules get the tag `OWASP-M10` and an `owasp` property, JSON has the field.
- **Reports from the main scanner:** `asl-report-md report.sarif` adds an OWASP column when the findings carry a CWE (or an OWASP tag) it can map.

## How a finding gets its category

In this order:

1. **Your own mapping**, if you pass `--owasp-map` (below).
2. **ASL's rule table** for the 23 extra rules (EXT001 to EXT023), in `asl/owasp.py`.
3. **A category already written in the SARIF file** (property `owasp`, or a tag such as `OWASP-M5`).
4. **The finding's CWE number**, looked up in a table (CWE-327 gives M10, CWE-798 gives M1, CWE-319 gives M5, and so on).
5. Otherwise it is shown as **unmapped**. ASL never guesses.

This is ASL's own best-effort crosswalk, not an official OWASP one. Many weaknesses could sit in two categories, and the table picks the one that best matches the fix. If you disagree with a choice, change it (below).

### The extra rules

| Category | Rules |
|---|---|
| M1 | EXT018 hard-coded Basic credentials, EXT019 hard-coded JWT |
| M2 | EXT016 unpinned dependencies, EXT017 HTTP repositories, EXT022 dynamic code loading |
| M3 | EXT009 key without user authentication, EXT013 biometric prompt without CryptoObject |
| M4 | EXT001 intent redirection, EXT002 `Intent.parseUri`, EXT003 command injection, EXT004 deserialization, EXT012 `evaluateJavascript` injection |
| M5 | EXT006 legacy SSL/TLS, EXT007 allow-all host name verifier |
| M6 | EXT023 hardware identifiers |
| M7 | none (binary protections are mostly outside what these rules can see) |
| M8 | EXT008 WebView universal file access, EXT014 `testOnly`, EXT015 powerful permissions |
| M9 | EXT011 secrets on the clipboard |
| M10 | EXT005 `NullCipher`, EXT010 predictable seed, EXT020 AES default ECB, EXT021 RSA without padding |

## Fixing or extending the mapping

**One rule, no code change.** Create a small JSON file and pass it in:

```json
{ "ASL001": "M8", "ASL103": "M10", "CUSTOM001": "M6" }
```

```bash
asl-live . --owasp-map owasp-map.json
```

Use it for built-in ASL rules that show up as *unmapped* in the dashboard (the panel tells you how many), and for your own `custom_rules`. A wrong category name is rejected with a clear message.

**A new extra rule.** Add the rule to `asl/extra_pack.py`, then add its id to `RULE_MAP` in `asl/owasp.py`. A test fails if an `EXTnnn` rule has no category, so you cannot forget.

**A new CWE.** Add it to `CWE_MAP` in `asl/owasp.py`.

## Using it in a report or an interview

Say it plainly: "ASL maps findings to the OWASP Mobile Top 10 (2024) and MASVS so a developer can see which kind of risk they have. It is a static linter, so it covers some categories well (credentials, communication, configuration, cryptography) and others only partly or not at all (authentication logic, privacy, binary protections)."
