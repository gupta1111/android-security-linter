# Android Security Linter (ASL)

Static security checks for Android projects. It finds insecure manifest settings, weak crypto, risky WebView code, broken TLS handling, hard-coded secrets, SQL injection patterns and insecure Gradle configuration, and maps every finding to **OWASP MASVS** and a **CWE**.

It ships in three parts that work together or on their own:

| Part | Folder | Needs | What it is for |
|------|--------|-------|----------------|
| **ASL scanner** | `asl/` | Python 3.9+ only (no pip packages) | Scans a project folder **or a compiled APK**: manifest, `network_security_config.xml`, Java/Kotlin, Gradle, DEX strings. **Live watch mode.** Outputs text, JSON, SARIF and HTML. 44 rules (41 static + 3 runtime). Settings file, custom rules, baseline. **`asl device`: scan or live-monitor any app on a phone/emulator.** |
| **Semgrep rules** | `semgrep-rules/` | [Semgrep](https://semgrep.dev) | The same ideas as Semgrep YAML (17 rules), for teams that already use Semgrep. |
| **Android Lint checks** | `lint-rules/` | JDK 17 + Gradle | Custom Lint detectors that show warnings inside Android Studio as you type (8 issues). |

Plus `gradle/asl-security.gradle.kts`, which adds a `securityScan` task to any Gradle module and hooks it into `./gradlew check`.

---

## 1. Quick start (2 minutes)

```bash
cd android-security-linter

# run the unit tests (103 tests)
python3 -m unittest discover -s tests -t . -v

# scan the intentionally vulnerable demo app
python3 -m asl scan sample-vulnerable-app

# scan the secure fixture: should report 0 findings
python3 -m asl scan tests/fixtures/safe-app
```

Optional: `pip install .` gives you an `asl` command, so `asl scan <path>` works from anywhere.

A pre-generated run is in `sample-output/` (open `sample-output/report.html` in a browser).

## 2. Scan your own project

```bash
python3 -m asl scan /path/to/your/AndroidProject --format all --output-dir asl-reports
```

Useful options:

```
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

```bash
python -m asl apk "C:\path\to\app-debug.apk" --format all --fail-on none
```

`asl scan file.apk` does the same. Where to find an APK: after a build in Android Studio, look in
`YourApp/app/build/outputs/apk/debug/app-debug.apk`; for someone else's app, use an APK you are
authorised to test (your own, a client's, or a practice app such as DIVA or InsecureBankv2).

What it reads, with no dependencies (pure Python):

* the **binary AndroidManifest.xml** (decoded, then the same manifest rules as for source projects)
* the **network security config** inside the APK
* the **DEX string tables** of `classes.dex`, `classes2.dex`, ...: weak cipher and ECB strings, MD5/SHA-1,
  hard-coded `http://` URLs, well-known key formats (AWS, Google, Slack, GitHub, Stripe, private keys), and
  risky WebView API names

Limits to keep in mind (also say them in interviews):

* It sees names and string constants, not how an API is *called*. For example it can tell that
  `setJavaScriptEnabled` is referenced, but not whether it is called with `true`. API-name findings are therefore
  reported at lower severity with a "verify" note.
* Line numbers for `AndroidManifest.xml` refer to the decoded text of the manifest, and DEX findings show line 1.
* Heavily obfuscated or packed apps hide strings. Android App Bundles (`.aab`) are not supported.
* Debug builds from Android Studio are `debuggable` by design, so ASL001 on `app-debug.apk` is expected.

### Live mode: scan every time you save a file

```bash
python -m asl watch "C:\Users\Bhola\AndroidStudioProjects\MyApp" --live-report
```

Leave it running next to Android Studio. When you save a file it re-scans in milliseconds and prints only what changed:

```
[15:05:12] change detected: app/src/main/java/CryptoUtil.java
  + NEW    [HIGH] ASL103 Weak cipher algorithm  app/src/main/java/CryptoUtil.java:13
           > Cipher cipher = Cipher.getInstance("DES/CBC/PKCS5Padding");
           Fix: Use AES-256 in GCM mode ("AES/GCM/NoPadding") with a fresh random IV for every message.
  now: 1 finding(s) (1 high)

[15:05:40] change detected: app/src/main/java/CryptoUtil.java
  - FIXED  [HIGH] ASL103 Weak cipher algorithm  app/src/main/java/CryptoUtil.java
  now: 0 finding(s)
```

With `--live-report`, open `asl-reports/live.html` in a browser: it refreshes itself every 2 seconds, so you get a
live dashboard. Options: `--interval 0.5` (seconds between checks), `--exclude`, `--ignore`, `--min-severity`. Stop with Ctrl+C.

For warnings *inside* Android Studio while you type, use the Android Lint checks (section 10).

## 4. Keep it working in the future: settings, custom rules, baseline

Android changes every year (Google raises the required `targetSdk`, new APIs appear, your company makes new
rules). Nothing here is hard-coded: you change a settings file, not the code.

```bash
python -m asl init MyApp          # creates MyApp/asl.json with sensible defaults
```

`asl.json` is picked up automatically when it sits in the folder you scan (or pass `--config file.json`, or
`--no-config` to ignore it):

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

* **`min_target_sdk`**: when Google Play raises the requirement (API 36 for new apps and updates from
  31 Aug 2026, see [Google's page](https://developer.android.com/google/play/requirements/target-sdk)), change
  this one number. The built-in default is 36.
* **`custom_rules`**: your own regular-expression rules, for any file type (`"files": ["*.xml"]`), with your own id,
  severity and fix text. They appear in every report format, including SARIF. Mistakes in the file (typos, bad
  regex, duplicate ids) are reported with a clear message and exit code 2.
* **`severity_overrides`**: make a rule louder or quieter for your team.

### Baseline: adopt it on an old app without 300 failing findings

```bash
python -m asl baseline MyApp                           # once: accept what exists today (asl-baseline.json)
python -m asl scan MyApp --baseline asl-baseline.json  # from now on: only NEW problems are shown / fail the build
```

Findings are matched by rule, file and code (not line number), so moving code around does not bring old findings back.
If you edit a baselined line, the old issue stays hidden but anything new on it is reported.

**Yearly checklist:** update `min_target_sdk`; add custom rules for new problems you meet in code review; run the
tests (`python -m unittest discover -s tests -t .`); update the defaults in `asl/rules.py` (`THRESHOLDS`).

## 5. Real time on any app: phone or emulator (adb)

Works with any app installed on an emulator (Android Studio, Genymotion) or a phone with USB debugging, with no
source code. It needs **adb**, which comes with Android Studio; ASL finds it in the usual SDK folder
(`%LOCALAPPDATA%\Android\Sdk\platform-tools`) or from PATH. Otherwise pass `--adb "C:\full\path\adb.exe"`.
For Genymotion, point its Settings > ADB to your Android SDK so that `adb devices` lists the emulator.

```bash
python -m asl device list                         # connected devices and user-installed apps
python -m asl device scan com.example.myapp       # pull that app's APK from the device and scan it
python -m asl device scan-all --output-dir apps   # scan EVERY user-installed app, risk table + HTML per app
python -m asl device monitor com.example.myapp    # live: watch the running app's log for leaks
```

`monitor` follows the app's live log and alerts the moment it prints a password, token, API key, Bearer/JWT or a
plain `http://` URL, each shown once, with the secret masked:

```
[15:05:12] [HIGH] ASL401 Credential written to logcat at runtime
    11-24 15:05:12.123 D/Login( 4242): login ok password=Su***
    Fix: Remove the log call, or never log secrets; strip logging from release builds with R8 rules.
```

Open the app on the device and use it (log in, pay, etc.) while the monitor runs. Options: `--clear` (empty the log
first), `--wait 30` (seconds to wait for the app to start), `--duration 120` (stop automatically),
`--serial NAME` (when several devices are connected). Exit code 1 means leaks were seen.

Limits: the app must be running (needs Android 8+ for `pidof`); if it restarts, restart the monitor. `device scan` pulls
the base APK only (not split APKs). It only reads what the log and APK contain; it does not intercept network traffic
(use Burp for that). Use it only on devices and apps you own or are authorised to test.

## 6. What it checks

See [`docs/RULES.md`](docs/RULES.md) for the full catalogue with severity, MASVS area, CWE, explanation and fix for each rule. Highlights:

* **Manifest:** debuggable, allowBackup, cleartext traffic, exported components without permission, missing `android:exported`, risky permissions, browsable deep links, exported providers with `grantUriPermissions`, weak custom permissions
* **Network security config:** cleartext allowed, user CAs trusted (`debug-overrides` is correctly ignored)
* **Crypto:** DES/RC4/Blowfish, AES-ECB, MD5/SHA-1, `java.util.Random`, hard-coded keys and IVs
* **WebView:** JavaScript, file access, JS bridge, debugging, mixed content, SSL errors ignored, Intent data loaded into `loadUrl`
* **TLS:** trust-all `TrustManager`, accept-all `HostnameVerifier`
* **Secrets:** credential variables, AWS/Google/Slack/GitHub/Stripe key formats, private keys (values are masked in reports)
* **Storage and platform:** world-readable files, external storage, secrets in plain `SharedPreferences`, sensitive logging, mutable `PendingIntent`, receivers without export flag, SQL concatenation
* **Gradle:** release not minified, debuggable release, signing passwords in the script, old `targetSdk`, low `minSdk`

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

Copy [`examples/android-app-workflow.yml`](examples/android-app-workflow.yml) into your app repo as `.github/workflows/android-security.yml` and replace `YOUR_USERNAME`. SARIF results then appear under **Security > Code scanning**. This repo's own CI is in `.github/workflows/ci.yml`.

## 9. Semgrep rules

```bash
pip install semgrep
semgrep --config semgrep-rules/ /path/to/your/AndroidProject
```

Each rule carries `asl-id`, CWE and MASVS metadata that matches the Python scanner.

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

* The scanner is **pattern based**, not a full data-flow analyser. It reads the manifest and XML with a real XML parser, and Java/Kotlin/Gradle with carefully tested regular expressions.
* It is tuned to avoid noise (placeholder secrets, key-name constants, debug-only overrides, private FileProviders and commented-out code are ignored) but a pattern tool can still miss a vulnerability that is built up across several methods, or flag a safe use. Treat results as leads to review.
* APK mode reads the manifest, XML resources and DEX string tables; it does not decompile code. For deep analysis of compiled apps use MobSF, jadx or Frida, and use ASL on the source in CI.
* Kotlin property syntax such as `settings.javaScriptEnabled = true` is covered by the Python scanner and the Semgrep rules; the Lint detector currently covers the method-call form (a good first extension).

## 12. Adding your own rule

For rules specific to your team, you do not need to touch the code: add a `custom_rules` entry to `asl.json` (section 4). To add a built-in rule to the tool itself:

1. Describe it once in `asl/rules.py` (`_r("ASL126", ...)`: id, severity, MASVS area, CWE, explanation, fix).
2. Add the detection: a `_p("ASL126", r"regex")` line in `asl/source_rules.py` (source), or code in `manifest_scan.py` / `gradle_scan.py`.
3. Add a vulnerable example to `sample-vulnerable-app/` and a safe one to `tests/fixtures/safe-app/`.
4. Add a test in `tests/test_scanner.py` and run the suite. `test_every_rule_fires_on_the_sample` fails if you forget step 3.
5. Regenerate the catalogue: `python3 -m asl rules --markdown > docs/RULES.md`.

## 13. Project layout

```
android-security-linter/
├── asl/                      Python scanner (rules, APK/AXML/DEX, watch, config, baseline, device/adb, reporters, CLI)
├── semgrep-rules/            Semgrep YAML rules
├── lint-rules/               Android Lint detectors (Kotlin) + Gradle build
├── gradle/                   asl-security.gradle.kts (securityScan task)
├── sample-vulnerable-app/    intentionally insecure demo project (all credentials are fake)
├── sample-output/            pre-generated reports (txt, json, sarif, html)
├── tests/                    103 unit tests + safe-app fixture
├── docs/RULES.md             generated rule catalogue
├── examples/                 GitHub Actions workflow for your own app
└── .github/workflows/ci.yml  CI for this repository
```

## 14. Responsible use

Run it on code you own or are authorised to review. The demo app is deliberately insecure and every secret in it is fake; never copy its code into a real app.

## License

MIT. Replace `YOUR NAME` in `LICENSE` and `YOUR_USERNAME` in the URLs with your own details.
