# Android Security Linter (ASL)

[![CI](https://github.com/gupta1111/android-security-linter/actions/workflows/ci.yml/badge.svg)](https://github.com/gupta1111/android-security-linter/actions/workflows/ci.yml)
[![Cross-platform tests](https://github.com/gupta1111/android-security-linter/actions/workflows/test-matrix.yml/badge.svg)](https://github.com/gupta1111/android-security-linter/actions/workflows/test-matrix.yml)
[![License: MIT](https://img.shields.io/github/license/gupta1111/android-security-linter)](LICENSE)
![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue)
![Dependencies: none](https://img.shields.io/badge/dependencies-none-brightgreen)
![OWASP MASVS](https://img.shields.io/badge/OWASP-MASVS-orange)

**Find Android security bugs while you type, with no heavy setup and no pip packages.**

Static security checks for Android projects. It finds insecure manifest settings, weak crypto, risky WebView code, broken TLS handling, hard-coded secrets, SQL injection patterns and insecure Gradle configuration, and maps every finding to **OWASP MASVS**, the **OWASP Mobile Top 10 (2024)** and a **CWE**.

![Live dashboard: findings update the moment you save a file](docs/images/live-demo.gif)

*Save a file with a bug and it appears in the dashboard within a second. Fix it and it moves to FIXED.*

## Why ASL?

- **Nothing to install.** Python 3.9+ and the standard library. `git clone`, then run.
- **Source code, compiled APKs and running apps.** Scan a project folder, an `.apk`, or any app on a phone or emulator (`asl device`).
- **Real time.** Re-scans on every save, with a live browser dashboard: a 0-100 **security score** and trend graph, one-click **Ignore** (with Undo), **Open in editor**, export to Markdown/JSON/CSV/SARIF, desktop alerts for new high findings, and a git pre-commit gate.
- **Explains and fixes.** Each finding has a MASVS area, an OWASP Mobile Top 10 category (M1 to M10), a CWE, a plain explanation and fix text. Reports come as text, JSON, HTML and SARIF (GitHub Security tab).
- **Easy to adopt on an old app.** A baseline hides today's findings so only *new* problems fail the build. Custom rules and severity overrides live in one `asl.json`.
- **Fits your workflow.** CI exit codes, a Gradle `securityScan` task, Semgrep rules and Android Lint checks for the IDE.

### Where it fits

ASL is a fast, lightweight everyday check. It is not a replacement for deeper tools.

| Tool | Best at | How ASL relates |
|---|---|---|
| [MobSF](https://github.com/MobSF/Mobile-Security-Framework-MobSF) | Deep all-in-one mobile analysis, including dynamic testing | Heavier to set up. Use it for deep dives; use ASL for the quick check on every save and every commit |
| [Semgrep](https://semgrep.dev) | General-purpose code scanning with large rule sets | ASL ships Android-specific rules, and the same ideas as Semgrep YAML in `semgrep-rules/` |
| Android Lint | Built into Android Studio and Gradle | ASL adds MASVS/CWE-mapped reports and APK scanning, and includes custom Lint detectors in `lint-rules/` |
| jadx, Frida, Burp | Decompiling, runtime hooking, traffic interception | Complementary. ASL does not do these |

It ships in three parts that work together or on their own:

| Part | Folder | Needs | What it is for |
|---|---|---|---|
| **ASL scanner** | `asl/` | Python 3.9+ only (no pip packages) | Scans a project folder **or a compiled APK**: manifest, `network_security_config.xml`, Java/Kotlin, Gradle, DEX strings. **Live watch mode.** Outputs text, JSON, SARIF and HTML. 44 rules (41 static + 3 runtime). Settings file, custom rules, baseline. **`asl device`: scan or live-monitor any app on a phone/emulator.** |
| **Semgrep rules** | `semgrep-rules/` | [Semgrep](https://semgrep.dev) | The same ideas as Semgrep YAML (17 rules, plus 11 extra in `android-extra.yml`), for teams that already use Semgrep. |
| **Android Lint checks** | `lint-rules/` | JDK 17 + Gradle | Custom Lint detectors that show warnings inside Android Studio as you type (8 issues). |

Plus `gradle/asl-security.gradle.kts`, which adds a `securityScan` task to any Gradle module and hooks it into `./gradlew check`, and the real-time dashboard `asl-live` with its scripted demo `asl-demo` (section 3).

---

## 1. Quick start (2 minutes)

```bash
git clone https://github.com/gupta1111/android-security-linter.git
cd android-security-linter

# run the unit tests
python3 -m unittest discover -s tests -t . -v

# scan the intentionally vulnerable demo app
python3 -m asl scan sample-vulnerable-app

# scan the secure fixture: should report 0 findings
python3 -m asl scan tests/fixtures/safe-app
```

On Windows use `python` (or `py`) instead of `python3`.

Optional: `pip install .` gives you the commands `asl`, `asl-live` (live dashboard), `asl-demo` (scripted demo) and `asl-report-md` from anywhere. You can also install straight from GitHub: `pip install git+https://github.com/gupta1111/android-security-linter.git`. More in [`docs/INSTALL.md`](docs/INSTALL.md).

**See the live dashboard in 30 seconds, no project needed:**

```bash
python3 tools/asl_demo.py        # or: asl-demo
```

A pre-generated run is in `sample-output/` (open `sample-output/report.html` in a browser).

## 2. Scan your own project

```bash
python3 -m asl scan /path/to/your/AndroidProject --format all --output-dir asl-reports
```

Useful options:

```text
--format text,json,sarif,html | all    which report files to write (default: text on screen only)
--output-dir DIR                       where report files go (default: asl-reports)
--fail-on none|info|low|medium|high|critical
                                       exit code 1 if a finding is at/above this level (default: high)
--min-severity LEVEL                   hide findings below this level
--ignore ASL007,ASL201                 skip rules
--exclude "app/src/test/*"             skip paths (repeatable)
asl rules [--markdown]                 list every rule
asl apk app.apk                        scan a compiled APK (same report options)
asl watch <folder> [--live-report]     live mode, see section 3
asl init / asl baseline                settings file and baseline, see section 4
asl device list|scan|scan-all|monitor  any app on a phone or emulator, see section 5
```

Exit codes: `0` clean (or below threshold), `1` findings at/above `--fail-on`, `2` bad arguments or path.

**Suppress a known false positive** with a comment on the same line or the line above:

```kotlin
// asl-ignore: ASL106  (not security related, only used for UI jitter)
val jitter = Random().nextInt(10)
```

A bare `// asl-ignore` suppresses every rule on that line. Always add the reason.

## 3. Scan any app: APK files and live mode

### Scan a compiled APK (no source code needed)

```powershell
python -m asl apk "C:\path\to\app-debug.apk" --format all --fail-on none
```

`asl scan file.apk` does the same. Where to find an APK: after a build in Android Studio, look in `YourApp/app/build/outputs/apk/debug/app-debug.apk`; for someone else's app, use an APK you are authorised to test (your own, a client's, or a practice app such as DIVA or InsecureBankv2).

What it reads, with no dependencies (pure Python):

- the **binary AndroidManifest.xml** (decoded, then the same manifest rules as for source projects)
- the **network security config** inside the APK
- the **DEX string tables** of `classes.dex`, `classes2.dex`, ...: weak cipher and ECB strings, MD5/SHA-1, hard-coded `http://` URLs, well-known key formats (AWS, Google, Slack, GitHub, Stripe, private keys), and risky WebView API names

Limits to keep in mind (also say them in interviews):

- It sees names and string constants, not how an API is *called*. For example it can tell that `setJavaScriptEnabled` is referenced, but not whether it is called with `true`. API-name findings are therefore reported at lower severity with a "verify" note.
- Line numbers for `AndroidManifest.xml` refer to the decoded text of the manifest, and DEX findings show line 1.
- Heavily obfuscated or packed apps hide strings. Android App Bundles (`.aab`) are not supported.
- Debug builds from Android Studio are `debuggable` by design, so ASL001 on `app-debug.apk` is expected.

### Live mode: scan every time you save a file

```powershell
python -m asl watch "C:\Users\Bhola\AndroidStudioProjects\MyApp" --live-report
```

Leave it running next to Android Studio. When you save a file it re-scans in milliseconds and prints only what changed:

```text
[15:05:12] change detected: app/src/main/java/CryptoUtil.java
  + NEW    [HIGH] ASL103 Weak cipher algorithm  app/src/main/java/CryptoUtil.java:13
           > Cipher cipher = Cipher.getInstance("DES/CBC/PKCS5Padding");
           Fix: Use AES-256 in GCM mode ("AES/GCM/NoPadding") with a fresh random IV for every message.
  now: 1 finding(s) (1 high)

[15:05:40] change detected: app/src/main/java/CryptoUtil.java
  - FIXED  [HIGH] ASL103 Weak cipher algorithm  app/src/main/java/CryptoUtil.java
  now: 0 finding(s)
```

With `--live-report`, open `asl-reports/live.html` in a browser: it refreshes itself every 2 seconds, so you get a live dashboard. Options: `--interval 0.5` (seconds between checks), `--exclude`, `--ignore`, `--min-severity`. Stop with Ctrl+C.

For warnings *inside* Android Studio while you type, use the Android Lint checks (section 10).

### Live dashboard: security score, one-click ignore, export (`asl-live`)

A second real-time tool, standard library only. It scans with the [extra rule pack](#extra-rule-pack-23-more-checks) and, if the `asl/` scanner is installed, also runs the full scan in the background and merges both sets of findings.

```bash
asl-live /path/to/AndroidProject --open                   # live dashboard at http://127.0.0.1:8765
asl-demo                                                  # 40-second scripted demo, no project needed
asl-live . --install-hook                                 # block commits that add high findings
asl-live . --once --fail-on high --min-score 70           # one-shot gate for scripts and CI
asl-live . --write-baseline asl-baseline.json             # accept today's findings, show only new ones
```

Without `pip install`, use `python3 tools/asl_live.py ...` or `python3 -m asl.live_dashboard ...` from a checkout.

![Dashboard with the security score, trend graph and action buttons](docs/images/live-dashboard.png)

- **OWASP Mobile Top 10 (2024) panel.** Findings are counted per category (M1 to M10) and you can click a category to filter. It is honest about limits: static checks cannot see some categories, so zero does not mean safe. See [`docs/OWASP.md`](docs/OWASP.md).
- **Security score** (0 to 100, grade A to F) with a trend graph that is remembered between sessions. It is stored in `~/.asl-live/`, never in your project. One high finding costs about 8 %. It is a lint score, not a guarantee; the formula is in [`docs/LIVE.md`](docs/LIVE.md).
- **Activity feed** of NEW, FIXED and IGNORED findings, severity filters, search and desktop alerts.
- **Open in editor** jumps to the exact line (VS Code automatically, any editor with `--editor`).
- **Ignore this finding** adds an `asl-ignore` comment above the line with your reason, and **Undo** restores the file exactly.
- **Export** the current findings as Markdown, JSON, CSV or SARIF.
- **Commit gate and CI gate** (`--install-hook`, `--once`, `--min-score`) and a **baseline** for old apps.

| | `asl watch` | `asl-live` |
|---|---|---|
| Rules | the 44 built-in rules | the 23 extra rules, plus the built-in ones in the background |
| Output | terminal diff, self-refreshing `live.html` | push-updated dashboard, score and trend, activity feed, desktop alerts |
| Actions | none | open in editor, ignore with undo, export |
| Commit gate | no | yes: scans only staged files |

The dashboard listens on `127.0.0.1` only, checks the `Host` and `Origin` of every request, and protects its actions with a random per-run token. Full guide: [`docs/LIVE.md`](docs/LIVE.md). To record your own demo GIF: [`docs/DEMO.md`](docs/DEMO.md).

### Markdown summary of a report

```bash
python3 -m asl scan app --format sarif --output-dir asl-reports --fail-on none
asl-report-md asl-reports/report.sarif >> "$GITHUB_STEP_SUMMARY"      # or: python3 -m asl.sarif_markdown ...
```

Turns a SARIF report into a findings table for GitHub job summaries, pull request comments or chat.

## 4. Keep it working in the future: settings, custom rules, baseline

Android changes every year (Google raises the required `targetSdk`, new APIs appear, your company makes new rules). Nothing here is hard-coded: you change a settings file, not the code.

```bash
python -m asl init MyApp          # creates MyApp/asl.json with sensible defaults
```

`asl.json` is picked up automatically when it sits in the folder you scan (or pass `--config file.json`, or `--no-config` to ignore it):

```json
{
  "min_target_sdk": 36,
  "min_min_sdk": 23,
  "fail_on": "high",
  "ignore_rules": ["ASL007"],
  "exclude": ["app/src/test/*", "app/src/androidTest/*"],
  "severity_overrides": { "ASL106": "info" },
  "custom_rules": [{
    "id": "CUSTOM001",
    "title": "Personal data sent to analytics",
    "severity": "high",
    "pattern": "Analytics\\.track\\([^)]*(email|phone|aadhaar)",
    "files": ["*.kt", "*.java"],
    "cwe": "CWE-359",
    "remediation": "Remove personal data from analytics events, or hash it first."
  }]
}
```

- **`min_target_sdk`**: when Google Play raises the requirement (API 36 for new apps and updates from 31 Aug 2026, see [Google's page](https://developer.android.com/google/play/requirements/target-sdk)), change this one number. The built-in default is 36.
- **`custom_rules`**: your own regular-expression rules, for any file type (`"files": ["*.xml"]`), with your own id, severity and fix text. They appear in every report format, including SARIF. Mistakes in the file (typos, bad regex, duplicate ids) are reported with a clear message and exit code 2.
- **`severity_overrides`**: make a rule louder or quieter for your team.

### Extra rule pack (23 more checks)

`examples/asl-extra-rules.json` is a ready-made set of `custom_rules` (EXT001 to EXT023): intent redirection, command injection, `NullCipher`, legacy SSL/TLS, hard-coded JWT and Basic credentials, dynamic code loading, `testOnly`, HTTP Gradle repositories, unpinned dependencies and more. The full list is in [`docs/EXTRA_RULES.md`](docs/EXTRA_RULES.md).

```bash
python3 -m asl scan MyApp --config examples/asl-extra-rules.json
```

`--config` replaces an `asl.json` that would otherwise be picked up automatically, so if you already have one, copy the `custom_rules` entries from the pack into it instead. `asl-live` has the pack built in and needs no config. The pack's source is `asl/extra_pack.py`, so `pip install` ships it with no extra settings.

### Baseline: adopt it on an old app without 300 failing findings

```bash
python -m asl baseline MyApp                           # once: accept what exists today (asl-baseline.json)
python -m asl scan MyApp --baseline asl-baseline.json  # from now on: only NEW problems are shown / fail the build
```

Findings are matched by rule, file and code (not line number), so moving code around does not bring old findings back. If you edit a baselined line, the old issue stays hidden but anything new on it is reported.

**Yearly checklist:** update `min_target_sdk`; add custom rules for new problems you meet in code review; run the tests (`python -m unittest discover -s tests -t .`); update the defaults in `asl/rules.py` (`THRESHOLDS`).

## 5. Real time on any app: phone or emulator (adb)

Works with any app installed on an emulator (Android Studio, Genymotion) or a phone with USB debugging, with no source code. It needs **adb**, which comes with Android Studio; ASL finds it in the usual SDK folder (`%LOCALAPPDATA%\Android\Sdk\platform-tools`) or from PATH. Otherwise pass `--adb "C:\full\path\adb.exe"`. For Genymotion, point its Settings > ADB to your Android SDK so that `adb devices` lists the emulator.

```bash
python -m asl device list                         # connected devices and user-installed apps
python -m asl device scan com.example.myapp       # pull that app's APK from the device and scan it
python -m asl device scan-all --output-dir apps   # scan EVERY user-installed app, risk table + HTML per app
python -m asl device monitor com.example.myapp    # live: watch the running app's log for leaks
```

`monitor` follows the app's live log and alerts the moment it prints a password, token, API key, Bearer/JWT or a plain `http://` URL, each shown once, with the secret masked:

```text
[15:05:12] [HIGH] ASL401 Credential written to logcat at runtime
    11-24 15:05:12.123 D/Login( 4242): login ok password=Su***
    Fix: Remove the log call, or never log secrets; strip logging from release builds with R8 rules.
```

Open the app on the device and use it (log in, pay, etc.) while the monitor runs. Options: `--clear` (empty the log first), `--wait 30` (seconds to wait for the app to start), `--duration 120` (stop automatically), `--serial NAME` (when several devices are connected). Exit code 1 means leaks were seen.

Limits: the app must be running (needs Android 8+ for `pidof`); if it restarts, restart the monitor. `device scan` pulls the base APK only (not split APKs). It only reads what the log and APK contain; it does not intercept network traffic (use Burp for that). Use it only on devices and apps you own or are authorised to test.

## 6. What it checks

Every finding also carries an **OWASP Mobile Top 10 (2024)** category, shown in the dashboard, the exports and `asl-live` output. How the mapping works and how to change it: [`docs/OWASP.md`](docs/OWASP.md).

See [`docs/RULES.md`](docs/RULES.md) for the full catalogue with severity, MASVS area, CWE, explanation and fix for each rule. Highlights:

- **Manifest:** debuggable, allowBackup, cleartext traffic, exported components without permission, missing `android:exported`, risky permissions, browsable deep links, exported providers with `grantUriPermissions`, weak custom permissions
- **Network security config:** cleartext allowed, user CAs trusted (`debug-overrides` is correctly ignored)
- **Crypto:** DES/RC4/Blowfish, AES-ECB, MD5/SHA-1, `java.util.Random`, hard-coded keys and IVs
- **WebView:** JavaScript, file access, JS bridge, debugging, mixed content, SSL errors ignored, Intent data loaded into `loadUrl`
- **TLS:** trust-all `TrustManager`, accept-all `HostnameVerifier`
- **Secrets:** credential variables, AWS/Google/Slack/GitHub/Stripe key formats, private keys (values are masked in reports)
- **Storage and platform:** world-readable files, external storage, secrets in plain `SharedPreferences`, sensitive logging, mutable `PendingIntent`, receivers without export flag, SQL concatenation
- **Gradle:** release not minified, debuggable release, signing passwords in the script, old `targetSdk`, low `minSdk`
- **Extra pack (EXT001 to EXT023):** intent redirection, OS command injection, `NullCipher`, legacy SSL/TLS protocols, hard-coded JWT and Basic credentials, dynamic code loading, `testOnly` apps, HTTP and unpinned Gradle dependencies, and more (see [`docs/EXTRA_RULES.md`](docs/EXTRA_RULES.md))

## 7. Add it to a Gradle build

In your app module's `build.gradle.kts`:

```kotlin
apply(from = rootProject.file("android-security-linter/gradle/asl-security.gradle.kts"))
```

Then:

```bash
./gradlew :app:securityScan                 # reports in app/build/reports/security/
./gradlew :app:check                        # now runs the scan too
./gradlew :app:securityScan -Pasl.failOn=none
```

Properties: `asl.home`, `asl.python`, `asl.failOn`, `asl.exclude` (see the comments at the top of the script). The task fails the build when a finding reaches `asl.failOn` (default `high`).

## 8. GitHub Actions + GitHub Security tab

Copy [`examples/android-app-workflow.yml`](examples/android-app-workflow.yml) into your app repo as `.github/workflows/android-security.yml`. SARIF results then appear under **Security > Code scanning**.

For a version that also writes a findings table to the job summary and includes the extra rule pack, use [`examples/android-security-summary.yml`](examples/android-security-summary.yml).

This repo's own CI is in `.github/workflows/ci.yml`; `.github/workflows/test-matrix.yml` runs the tests on Linux, Windows and macOS with several Python versions. `.github/workflows/publish.yml` publishes to PyPI when you create a release (it stays off until you opt in, see [`docs/INSTALL.md`](docs/INSTALL.md)).

## 9. Semgrep rules

```bash
pip install semgrep
semgrep --config semgrep-rules/ /path/to/your/AndroidProject
```

Each rule carries `asl-id`, CWE and MASVS metadata that matches the Python scanner. `semgrep-rules/android-extra.yml` mirrors 11 of the extra-pack rules.

## 10. Android Lint checks (inline IDE warnings)

```bash
gradle -p lint-rules test         # run the detector tests
gradle -p lint-rules jar          # build lint-rules/build/libs/asl-lint-rules.jar
```

Use the jar from an Android module:

```kotlin
dependencies {
    lintChecks(files("../android-security-linter/lint-rules/build/libs/asl-lint-rules.jar"))
}
```

Android Studio then highlights `Cipher.getInstance("DES")`, `proceed()` in `onReceivedSslError`, SQL concatenation, an exported provider and so on while you type. **Match the `lintVersion` in `lint-rules/build.gradle.kts` to your AGP version** (lint = AGP + 23.0.0, so AGP 8.5.2 uses 31.5.2).

## 11. How it works and its limits

- The scanner is **pattern based**, not a full data-flow analyser. It reads the manifest and XML with a real XML parser, and Java/Kotlin/Gradle with carefully tested regular expressions.
- It is tuned to avoid noise (placeholder secrets, key-name constants, debug-only overrides, private FileProviders and commented-out code are ignored) but a pattern tool can still miss a vulnerability that is built up across several methods, or flag a safe use. Treat results as leads to review.
- The extra rule pack and `asl-live` work line by line, so they miss code split across lines. A few of those rules (for example EXT013 and EXT023) are deliberately low severity because they can flag safe uses.
- APK mode reads the manifest, XML resources and DEX string tables; it does not decompile code. For deep analysis of compiled apps use MobSF, jadx or Frida, and use ASL on the source in CI.
- Kotlin property syntax such as `settings.javaScriptEnabled = true` is covered by the Python scanner and the Semgrep rules; the Lint detector currently covers the method-call form (a good first extension).

## 12. Adding your own rule

For rules specific to your team, you do not need to touch the code: add a `custom_rules` entry to `asl.json` (section 4). To add a built-in rule to the tool itself:

1. Describe it once in `asl/rules.py` (`_r("ASL126", ...)`: id, severity, MASVS area, CWE, explanation, fix).
2. Add the detection: a `_p("ASL126", r"regex")` line in `asl/source_rules.py` (source), or code in `manifest_scan.py` / `gradle_scan.py`.
3. Add a vulnerable example to `sample-vulnerable-app/` and a safe one to `tests/fixtures/safe-app/`.
4. Add a test in `tests/test_scanner.py` and run the suite. `test_every_rule_fires_on_the_sample` fails if you forget step 3.
5. Regenerate the catalogue: `python3 -m asl rules --markdown > docs/RULES.md`.

More detail in [`CONTRIBUTING.md`](CONTRIBUTING.md).

## 13. Project layout

```text
android-security-linter/
├── asl/                      Python scanner (rules, APK/AXML/DEX, watch, config, baseline, device/adb, reporters, CLI)
│                             + live_dashboard.py, live_page.py, live_demo.py, sarif_markdown.py, extra_pack.py, owasp.py (live dashboard, demo, extra rules, OWASP mapping)
├── tools/                    thin wrappers (asl_live.py, asl_demo.py, asl_report_md.py), enable_pip_commands.py, record_demo_gif.py
├── semgrep-rules/            Semgrep YAML rules
├── lint-rules/               Android Lint detectors (Kotlin) + Gradle build
├── gradle/                   asl-security.gradle.kts (securityScan task)
├── sample-vulnerable-app/    intentionally insecure demo project (all credentials are fake)
├── sample-output/            pre-generated reports (txt, json, sarif, html)
├── tests/                    unit tests + safe-app fixture
├── docs/                     RULES.md (generated catalogue), EXTRA_RULES.md, OWASP.md, LIVE.md, DEMO.md, INSTALL.md, images/
├── examples/                 GitHub Actions workflows and the extra rule pack for your own app
└── .github/                  CI workflows, issue and pull request templates
```

## 14. Responsible use

Run it on code you own or are authorised to review. The demo app is deliberately insecure and every secret in it is fake; never copy its code into a real app.

## Roadmap

Ideas that would make good contributions (see [`CONTRIBUTING.md`](CONTRIBUTING.md)):

- [ ] Android App Bundle (`.aab`) scanning
- [ ] Kotlin property-syntax detection in the Android Lint checks
- [ ] Rules for Jetpack Compose and for Firebase misconfiguration
- [ ] Multi-line detection for the extra rule pack
- [ ] Suggested fixes shown as ready-to-paste diffs
- [ ] A native `--format markdown` output for `asl scan` (today: `asl-report-md` converts SARIF)
- [ ] IDE plugin that shows the live score inside Android Studio

## Contributing and security

Bug reports, false positives and new rules are welcome. Read [`CONTRIBUTING.md`](CONTRIBUTING.md) first. To report a vulnerability in ASL itself, see [`SECURITY.md`](SECURITY.md). All participants follow the [Code of Conduct](CODE_OF_CONDUCT.md).

## License

MIT. See [`LICENSE`](LICENSE).
