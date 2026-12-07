# Extra rule pack (EXT001 to EXT023)

Extra checks that run **on top of** the built-in ASL rules. They use the documented `custom_rules` feature, so no scanner code is changed.

## Use it

Three ways, same rules:

```
# 1. In the live dashboard / commit hook: nothing to do, the pack is built in
asl-live /path/to/app --open

# 2. With the main scanner, as a config file
python3 -m asl scan /path/to/app --config examples/asl-extra-rules.json

# 3. Merged into your own asl.json: copy the "custom_rules" array from
#    examples/asl-extra-rules.json into it (--config replaces an asl.json that would be auto-detected)
```

Same checks for Semgrep users: `semgrep --config semgrep-rules/android-extra.yml <path>` (11 of the 23, Java only).

Suppress a false positive the usual way: `// asl-ignore: EXT011  (reason)`. Change a severity with `"severity_overrides": {"EXT013": "info"}`.

Some rules may overlap with a built-in rule (for example EXT015 and the built-in risky-permission check). If you see the same issue twice, add the extra rule id to `ignore_rules`.

| ID | Severity | CWE | MASVS area | OWASP Mobile | What it finds | Files |
|---|---|---|---|---|---|---|
| EXT001 | high | CWE-927 | PLATFORM | M4 | Nested Intent from the caller is launched (intent redirection) | java, kt |
| EXT002 | medium | CWE-927 | PLATFORM | M4 | `Intent.parseUri` | java, kt |
| EXT003 | high | CWE-78 | CODE | M4 | `exec` / `ProcessBuilder` built with `+` or string templates | java, kt |
| EXT004 | medium | CWE-502 | CODE | M4 | `ObjectInputStream` deserialization | java, kt |
| EXT005 | high | CWE-327 | CRYPTO | M10 | `NullCipher` | java, kt |
| EXT006 | high | CWE-327 | NETWORK | M5 | `SSLContext.getInstance` with SSL, SSLv3, TLSv1, TLSv1.1 | java, kt |
| EXT007 | high | CWE-297 | NETWORK | M5 | `ALLOW_ALL_HOSTNAME_VERIFIER` | java, kt |
| EXT008 | high | CWE-200 | PLATFORM | M8 | WebView universal access from file URLs | java, kt |
| EXT009 | medium | CWE-287 | AUTH | M3 | Keystore key without user authentication | java, kt |
| EXT010 | medium | CWE-336 | CRYPTO | M10 | `setSeed` with a constant or the clock | java, kt |
| EXT011 | medium | CWE-200 | STORAGE | M9 | Password/token/OTP/card copied to the clipboard | java, kt |
| EXT012 | medium | CWE-79 | PLATFORM | M4 | `evaluateJavascript` built by concatenation | java, kt |
| EXT013 | low | CWE-287 | AUTH | M3 | `BiometricPrompt` without a CryptoObject (verify) | java, kt |
| EXT014 | medium | CWE-489 | RESILIENCE | M8 | `android:testOnly="true"` | AndroidManifest.xml |
| EXT015 | low | CWE-250 | PLATFORM | M8 | REQUEST_INSTALL_PACKAGES, MANAGE_EXTERNAL_STORAGE, SYSTEM_ALERT_WINDOW | AndroidManifest.xml |
| EXT016 | medium | CWE-1104 | CODE | M2 | Dynamic dependency versions (`4.+`, `latest.release`) | gradle |
| EXT017 | high | CWE-319 | NETWORK | M2 | HTTP repositories / `allowInsecureProtocol` | gradle |
| EXT018 | high | CWE-798 | CRYPTO | M1 | Hard-coded `"Basic ..."` credentials | java, kt |
| EXT019 | high | CWE-798 | CRYPTO | M1 | Hard-coded JSON Web Token | java, kt |
| EXT020 | high | CWE-327 | CRYPTO | M10 | `Cipher.getInstance("AES")` (defaults to ECB) | java, kt |
| EXT021 | high | CWE-780 | CRYPTO | M10 | RSA with `NoPadding` | java, kt |
| EXT022 | medium | CWE-94 | CODE | M2 | `DexClassLoader`, `System.load` | java, kt |
| EXT023 | low | CWE-359 | PRIVACY | M6 | IMEI / device ID / subscriber ID reads | java, kt |

See [OWASP.md](OWASP.md) for what the categories mean and how to change a mapping.

## Limits

These are single-line regular expressions, like the other pattern rules. They will miss code split across lines and can flag safe uses (EXT013 and EXT023 especially, hence "low"). Treat findings as leads.

## Markdown summary of a report

```
python3 -m asl scan app --format sarif --output-dir asl-reports --fail-on none
asl-report-md asl-reports/report.sarif                 # print   (or: python3 -m asl.sarif_markdown ...)
asl-report-md asl-reports/report.sarif -o summary.md --max-findings 50
```

In GitHub Actions, append it to `$GITHUB_STEP_SUMMARY` (see `examples/android-security-summary.yml`).

## Editing the pack

`asl/extra_pack.py` is the source of truth (it is a Python file so `pip install` ships it with no extra settings). After editing it, regenerate the JSON that `--config` uses:

```
python3 -m asl.extra_pack --write-json examples/asl-extra-rules.json
```

A test fails if the two ever differ. See [CONTRIBUTING.md](../CONTRIBUTING.md) for the full checklist.
