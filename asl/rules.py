"""Rule catalogue.

Every check the linter can report is described here once (id, severity,
OWASP MASVS area, CWE, explanation and fix).  The detection logic lives in
the *_scan / source_rules modules and refers to rules by id.
"""
from __future__ import annotations

from typing import Dict, Optional

from .models import Finding, Rule, Severity

# Values that change over time live here, so they can be overridden from asl.json without
# touching code. Google Play raises the required target API level every year:
# API 36 is required for new apps and updates from 31 Aug 2026
# (source: https://developer.android.com/google/play/requirements/target-sdk).
THRESHOLDS = {"target_sdk": 36, "min_sdk": 23}

RULES: Dict[str, Rule] = {}


def _r(rule_id, title, severity, category, cwe, description, remediation):
    RULES[rule_id] = Rule(rule_id, title, severity, category, cwe, description, remediation)


S = Severity

# ----------------------------------------------------------------- manifest
_r("ASL001", "App is debuggable", S.HIGH, "MASVS-RESILIENCE", "CWE-489",
   "android:debuggable=\"true\" lets anyone attach a debugger, dump memory and run code inside the app.",
   "Remove the attribute (release builds are non-debuggable by default) and never ship debug builds.")
_r("ASL002", "Backups are enabled", S.MEDIUM, "MASVS-STORAGE", "CWE-921",
   "With allowBackup enabled, app data can be extracted with 'adb backup' or cloud backup.",
   "Set android:allowBackup=\"false\" or define dataExtractionRules / fullBackupContent that exclude sensitive files.")
_r("ASL003", "Cleartext HTTP traffic allowed", S.HIGH, "MASVS-NETWORK", "CWE-319",
   "android:usesCleartextTraffic=\"true\" lets the app talk plain HTTP, which can be read or modified on the network.",
   "Remove the attribute (HTTPS-only is the default on API 28+) and serve every endpoint over TLS.")
_r("ASL004", "Exported component without permission", S.MEDIUM, "MASVS-PLATFORM", "CWE-926",
   "Any app on the device can start or bind to this component, send it crafted intents or read its data.",
   "Set android:exported=\"false\", or protect the component with android:permission (signature level) and validate all input.")
_r("ASL005", "Intent-filter without android:exported", S.MEDIUM, "MASVS-PLATFORM", "CWE-926",
   "A component with an intent-filter is implicitly exported on older Android versions, and builds fail on targetSdk 31+.",
   "Declare android:exported explicitly: true only if other apps must reach it, otherwise false.")
_r("ASL006", "High-risk permission requested", S.LOW, "MASVS-PRIVACY", "CWE-250",
   "The permission gives broad access to sensitive data or system behaviour and is often abused by malware.",
   "Request only permissions you strictly need and prefer scoped APIs (photo picker, SMS retriever, etc.).")
_r("ASL007", "Browsable deep link", S.INFO, "MASVS-PLATFORM", "CWE-939",
   "Deep links can be triggered by any web page or app, so every parameter is attacker-controlled.",
   "Validate and allow-list all deep link parameters, never load them blindly in a WebView, and use verified App Links for https.")
_r("ASL008", "Content provider grants URI permissions", S.MEDIUM, "MASVS-PLATFORM", "CWE-266",
   "grantUriPermissions=\"true\" lets any caller be handed access to arbitrary URIs from this provider.",
   "Use <grant-uri-permission> to limit paths, or disable grantUriPermissions and grant access per intent.")
_r("ASL009", "Custom permission has weak protection level", S.MEDIUM, "MASVS-PLATFORM", "CWE-276",
   "A custom permission with protectionLevel normal/dangerous can be obtained by any installed app.",
   "Use android:protectionLevel=\"signature\" for permissions that guard your own components.")

# --------------------------------------------------- network security config
_r("ASL020", "Network security config permits cleartext", S.HIGH, "MASVS-NETWORK", "CWE-319",
   "cleartextTrafficPermitted=\"true\" disables TLS enforcement for the covered domains.",
   "Set cleartextTrafficPermitted=\"false\" and migrate those hosts to HTTPS.")
_r("ASL021", "User-installed CAs are trusted", S.MEDIUM, "MASVS-NETWORK", "CWE-295",
   "Trusting user certificates makes man-in-the-middle attacks with a user-installed CA possible.",
   "Trust only system CAs (and pin your own certificates) outside debug-overrides.")

# ------------------------------------------------------------------- source
_r("ASL101", "Hard-coded secret", S.HIGH, "MASVS-CRYPTO", "CWE-798",
   "A password, API key or token is stored in source code and ships inside every APK, where it is trivially extracted.",
   "Keep secrets on the server, fetch short-lived tokens at runtime, or protect local secrets with the Android Keystore.")
_r("ASL102", "Credential in a well-known format", S.CRITICAL, "MASVS-CRYPTO", "CWE-798",
   "A string matches the format of a cloud, API or private key (AWS, Google, Slack, GitHub, Stripe, PEM).",
   "Revoke and rotate the credential immediately, remove it from the repository history and load secrets from a secure store.")
_r("ASL103", "Weak cipher algorithm", S.HIGH, "MASVS-CRYPTO", "CWE-327",
   "DES, 3DES, RC2, RC4 and Blowfish are broken or deprecated.",
   "Use AES-256 in GCM mode (\"AES/GCM/NoPadding\") with a fresh random IV for every message.")
_r("ASL104", "ECB mode encryption", S.HIGH, "MASVS-CRYPTO", "CWE-327",
   "Cipher.getInstance(\"AES\") defaults to ECB, which leaks patterns in the plaintext and is not authenticated.",
   "Use \"AES/GCM/NoPadding\" and a unique random 12-byte IV per encryption.")
_r("ASL105", "Weak hash function", S.MEDIUM, "MASVS-CRYPTO", "CWE-328",
   "MD5 and SHA-1 are collision-prone and unsuitable for integrity, signatures or password storage.",
   "Use SHA-256 or better for integrity, and a password KDF (PBKDF2, scrypt, Argon2) for passwords.")
_r("ASL106", "Insecure random number generator", S.LOW, "MASVS-CRYPTO", "CWE-330",
   "java.util.Random and Math.random() are predictable and must not be used for tokens, keys, IVs or nonces.",
   "Use java.security.SecureRandom for anything security-related.")
_r("ASL107", "Hard-coded encryption key", S.HIGH, "MASVS-CRYPTO", "CWE-321",
   "A SecretKeySpec is built from a literal, so the key can be recovered from the APK.",
   "Generate keys with KeyGenerator inside the Android Keystore so they never leave secure hardware.")
_r("ASL108", "Static or zero IV", S.MEDIUM, "MASVS-CRYPTO", "CWE-329",
   "A constant IV makes encryption deterministic and breaks the security of CBC/CTR/GCM.",
   "Generate a new random IV for every encryption and store it alongside the ciphertext.")
_r("ASL109", "JavaScript enabled in WebView", S.MEDIUM, "MASVS-PLATFORM", "CWE-79",
   "Enabling JavaScript exposes the app to XSS if the WebView ever loads untrusted content.",
   "Enable JavaScript only when required, load trusted https origins only, and set a Content-Security-Policy.")
_r("ASL110", "WebView file access from file URLs", S.HIGH, "MASVS-PLATFORM", "CWE-200",
   "allowFileAccessFromFileURLs / allowUniversalAccessFromFileURLs let local pages read any file or origin.",
   "Leave both settings false (the default on modern Android) and serve local content with WebViewAssetLoader.")
_r("ASL111", "JavaScript interface exposed to WebView", S.MEDIUM, "MASVS-PLATFORM", "CWE-749",
   "addJavascriptInterface exposes native methods to every page loaded in the WebView.",
   "Expose the minimum surface, annotate with @JavascriptInterface, and never combine it with untrusted content.")
_r("ASL112", "WebView debugging enabled", S.MEDIUM, "MASVS-RESILIENCE", "CWE-489",
   "WebView.setWebContentsDebuggingEnabled(true) lets Chrome DevTools inspect and modify the app's web content.",
   "Enable only for debug builds, e.g. guarded by BuildConfig.DEBUG.")
_r("ASL113", "Intent data loaded into WebView", S.HIGH, "MASVS-PLATFORM", "CWE-939",
   "A URL taken from an incoming Intent reaches WebView.loadUrl, so another app or web page can load arbitrary content.",
   "Allow-list hosts/schemes before loading, and reject anything not https or not on your own domains.")
_r("ASL114", "SSL errors ignored in WebView", S.HIGH, "MASVS-NETWORK", "CWE-295",
   "Calling SslErrorHandler.proceed() accepts invalid certificates and defeats TLS.",
   "Call handler.cancel() in onReceivedSslError and fix the certificate problem on the server.")
_r("ASL115", "TrustManager accepts every certificate", S.HIGH, "MASVS-NETWORK", "CWE-295",
   "An empty checkServerTrusted trusts any certificate, so a man-in-the-middle can read all traffic.",
   "Use the platform default trust manager and add certificate pinning (OkHttp CertificatePinner or network security config).")
_r("ASL116", "HostnameVerifier accepts every host", S.HIGH, "MASVS-NETWORK", "CWE-297",
   "A verifier that always returns true disables hostname validation.",
   "Remove the custom verifier and rely on the default HttpsURLConnection / OkHttp verification.")
_r("ASL117", "World-readable or world-writable file mode", S.HIGH, "MASVS-STORAGE", "CWE-732",
   "MODE_WORLD_READABLE / MODE_WORLD_WRITEABLE let any app read or modify the file.",
   "Use MODE_PRIVATE and share data through FileProvider or a protected ContentProvider.")
_r("ASL118", "Data stored on shared external storage", S.MEDIUM, "MASVS-STORAGE", "CWE-922",
   "Files in the public external storage directory can be read by other apps and users.",
   "Store private data in internal storage (filesDir) or app-specific directories and encrypt anything sensitive.")
_r("ASL119", "Possible SQL injection", S.HIGH, "MASVS-CODE", "CWE-89",
   "A SQL statement is built with string concatenation or interpolation, so input can change the query.",
   "Use bind arguments (rawQuery(sql, arrayOf(value))), ContentValues helpers or Room parameters.")
_r("ASL120", "Sensitive data written to logs", S.MEDIUM, "MASVS-STORAGE", "CWE-532",
   "Log output is readable through logcat and by apps with log access on older devices.",
   "Never log passwords, tokens, OTPs or personal data; strip logging from release builds.")
_r("ASL121", "Secret stored in SharedPreferences", S.MEDIUM, "MASVS-STORAGE", "CWE-312",
   "Plain SharedPreferences are stored unencrypted and are readable on rooted devices and in backups.",
   "Use EncryptedSharedPreferences or a Keystore-backed key to protect secrets at rest.")
_r("ASL122", "PendingIntent without immutability flag", S.MEDIUM, "MASVS-PLATFORM", "CWE-927",
   "A mutable PendingIntent can be modified by the app that receives it. Android 12+ requires an explicit flag.",
   "Add PendingIntent.FLAG_IMMUTABLE unless you truly need mutability, and never wrap an implicit Intent.")
_r("ASL123", "Receiver registered without export flag", S.LOW, "MASVS-PLATFORM", "CWE-926",
   "A dynamically registered receiver without RECEIVER_EXPORTED / RECEIVER_NOT_EXPORTED may accept broadcasts from any app.",
   "Pass ContextCompat.RECEIVER_NOT_EXPORTED (or a permission) to registerReceiver.")
_r("ASL124", "Plain HTTP URL in code", S.MEDIUM, "MASVS-NETWORK", "CWE-319",
   "A hard-coded http:// URL sends data in clear text.",
   "Switch the endpoint to https:// and enforce it with the network security config.")
_r("ASL125", "WebView allows mixed content", S.MEDIUM, "MASVS-NETWORK", "CWE-319",
   "MIXED_CONTENT_ALWAYS_ALLOW lets an https page load insecure http resources.",
   "Use MIXED_CONTENT_NEVER_ALLOW (the default on API 21+).")

# ------------------------------------------------------------------- gradle
_r("ASL201", "Release build is not minified", S.LOW, "MASVS-RESILIENCE", "CWE-693",
   "Without R8/ProGuard the release APK keeps readable class and method names and unused code.",
   "Set minifyEnabled true (isMinifyEnabled = true) and shrinkResources true for release.")
_r("ASL202", "Release build is debuggable", S.HIGH, "MASVS-RESILIENCE", "CWE-489",
   "debuggable true in the release build type ships an app that can be attached to and inspected.",
   "Remove debuggable from the release build type.")
_r("ASL203", "Signing password in build script", S.HIGH, "MASVS-CRYPTO", "CWE-798",
   "A keystore or key password is committed to version control.",
   "Read signing secrets from environment variables or an untracked keystore.properties file.")
_r("ASL204", "Outdated targetSdk", S.MEDIUM, "MASVS-PLATFORM", "CWE-1104",
   "Old target API levels opt the app out of newer platform security and privacy protections.",
   "Raise targetSdk to the current Google Play requirement and test the behaviour changes.")
_r("ASL205", "Very low minSdk", S.LOW, "MASVS-PLATFORM", "CWE-1104",
   "Supporting very old Android versions means missing modern TLS defaults, scoped storage and runtime permissions.",
   "Raise minSdk to at least the level your user base needs and consider API 24+ for stronger defaults.")


# ------------------------------------------------- runtime (device monitor)
_r("ASL401", "Credential written to logcat at runtime", S.HIGH, "MASVS-STORAGE", "CWE-532",
   "While the app was running, a password, key or token value appeared in the device log, where other tools "
   "and (on older Android versions) other apps can read it.",
   "Remove the log call, or never log secrets; strip logging from release builds with R8 rules.")
_r("ASL402", "Auth token written to logcat at runtime", S.HIGH, "MASVS-STORAGE", "CWE-532",
   "A Bearer/Basic token or JWT appeared in the device log while the app was running.",
   "Do not log request headers or tokens; use an interceptor that redacts the Authorization header.")
_r("ASL403", "Cleartext HTTP request seen at runtime", S.MEDIUM, "MASVS-NETWORK", "CWE-319",
   "A plain http:// URL appeared in the device log while the app was running, so data is sent unencrypted.",
   "Use https:// for every endpoint and enforce it with the network security config.")


def make_finding(rule_id: str, file: str, line: int, snippet: str,
                 message: Optional[str] = None,
                 severity: Optional[Severity] = None) -> Finding:
    rule = RULES[rule_id]
    return Finding(
        rule_id=rule.id,
        title=rule.title,
        severity=severity if severity is not None else rule.severity,
        category=rule.category,
        cwe=rule.cwe,
        file=file,
        line=line,
        snippet=snippet,
        message=message or rule.description,
        remediation=rule.remediation,
    )
