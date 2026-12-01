# Rule catalogue

| ID | Severity | Title | MASVS | CWE |
|----|----------|-------|-------|-----|
| ASL001 | high | App is debuggable | MASVS-RESILIENCE | CWE-489 |
| ASL002 | medium | Backups are enabled | MASVS-STORAGE | CWE-921 |
| ASL003 | high | Cleartext HTTP traffic allowed | MASVS-NETWORK | CWE-319 |
| ASL004 | medium | Exported component without permission | MASVS-PLATFORM | CWE-926 |
| ASL005 | medium | Intent-filter without android:exported | MASVS-PLATFORM | CWE-926 |
| ASL006 | low | High-risk permission requested | MASVS-PRIVACY | CWE-250 |
| ASL007 | info | Browsable deep link | MASVS-PLATFORM | CWE-939 |
| ASL008 | medium | Content provider grants URI permissions | MASVS-PLATFORM | CWE-266 |
| ASL009 | medium | Custom permission has weak protection level | MASVS-PLATFORM | CWE-276 |
| ASL020 | high | Network security config permits cleartext | MASVS-NETWORK | CWE-319 |
| ASL021 | medium | User-installed CAs are trusted | MASVS-NETWORK | CWE-295 |
| ASL101 | high | Hard-coded secret | MASVS-CRYPTO | CWE-798 |
| ASL102 | critical | Credential in a well-known format | MASVS-CRYPTO | CWE-798 |
| ASL103 | high | Weak cipher algorithm | MASVS-CRYPTO | CWE-327 |
| ASL104 | high | ECB mode encryption | MASVS-CRYPTO | CWE-327 |
| ASL105 | medium | Weak hash function | MASVS-CRYPTO | CWE-328 |
| ASL106 | low | Insecure random number generator | MASVS-CRYPTO | CWE-330 |
| ASL107 | high | Hard-coded encryption key | MASVS-CRYPTO | CWE-321 |
| ASL108 | medium | Static or zero IV | MASVS-CRYPTO | CWE-329 |
| ASL109 | medium | JavaScript enabled in WebView | MASVS-PLATFORM | CWE-79 |
| ASL110 | high | WebView file access from file URLs | MASVS-PLATFORM | CWE-200 |
| ASL111 | medium | JavaScript interface exposed to WebView | MASVS-PLATFORM | CWE-749 |
| ASL112 | medium | WebView debugging enabled | MASVS-RESILIENCE | CWE-489 |
| ASL113 | high | Intent data loaded into WebView | MASVS-PLATFORM | CWE-939 |
| ASL114 | high | SSL errors ignored in WebView | MASVS-NETWORK | CWE-295 |
| ASL115 | high | TrustManager accepts every certificate | MASVS-NETWORK | CWE-295 |
| ASL116 | high | HostnameVerifier accepts every host | MASVS-NETWORK | CWE-297 |
| ASL117 | high | World-readable or world-writable file mode | MASVS-STORAGE | CWE-732 |
| ASL118 | medium | Data stored on shared external storage | MASVS-STORAGE | CWE-922 |
| ASL119 | high | Possible SQL injection | MASVS-CODE | CWE-89 |
| ASL120 | medium | Sensitive data written to logs | MASVS-STORAGE | CWE-532 |
| ASL121 | medium | Secret stored in SharedPreferences | MASVS-STORAGE | CWE-312 |
| ASL122 | medium | PendingIntent without immutability flag | MASVS-PLATFORM | CWE-927 |
| ASL123 | low | Receiver registered without export flag | MASVS-PLATFORM | CWE-926 |
| ASL124 | medium | Plain HTTP URL in code | MASVS-NETWORK | CWE-319 |
| ASL125 | medium | WebView allows mixed content | MASVS-NETWORK | CWE-319 |
| ASL201 | low | Release build is not minified | MASVS-RESILIENCE | CWE-693 |
| ASL202 | high | Release build is debuggable | MASVS-RESILIENCE | CWE-489 |
| ASL203 | high | Signing password in build script | MASVS-CRYPTO | CWE-798 |
| ASL204 | medium | Outdated targetSdk | MASVS-PLATFORM | CWE-1104 |
| ASL205 | low | Very low minSdk | MASVS-PLATFORM | CWE-1104 |
| ASL401 | high | Credential written to logcat at runtime | MASVS-STORAGE | CWE-532 |
| ASL402 | high | Auth token written to logcat at runtime | MASVS-STORAGE | CWE-532 |
| ASL403 | medium | Cleartext HTTP request seen at runtime | MASVS-NETWORK | CWE-319 |

## Details

### ASL001 - App is debuggable

- **Severity:** high
- **Category:** MASVS-RESILIENCE / CWE-489
- **Why it matters:** android:debuggable="true" lets anyone attach a debugger, dump memory and run code inside the app.
- **Fix:** Remove the attribute (release builds are non-debuggable by default) and never ship debug builds.

### ASL002 - Backups are enabled

- **Severity:** medium
- **Category:** MASVS-STORAGE / CWE-921
- **Why it matters:** With allowBackup enabled, app data can be extracted with 'adb backup' or cloud backup.
- **Fix:** Set android:allowBackup="false" or define dataExtractionRules / fullBackupContent that exclude sensitive files.

### ASL003 - Cleartext HTTP traffic allowed

- **Severity:** high
- **Category:** MASVS-NETWORK / CWE-319
- **Why it matters:** android:usesCleartextTraffic="true" lets the app talk plain HTTP, which can be read or modified on the network.
- **Fix:** Remove the attribute (HTTPS-only is the default on API 28+) and serve every endpoint over TLS.

### ASL004 - Exported component without permission

- **Severity:** medium
- **Category:** MASVS-PLATFORM / CWE-926
- **Why it matters:** Any app on the device can start or bind to this component, send it crafted intents or read its data.
- **Fix:** Set android:exported="false", or protect the component with android:permission (signature level) and validate all input.

### ASL005 - Intent-filter without android:exported

- **Severity:** medium
- **Category:** MASVS-PLATFORM / CWE-926
- **Why it matters:** A component with an intent-filter is implicitly exported on older Android versions, and builds fail on targetSdk 31+.
- **Fix:** Declare android:exported explicitly: true only if other apps must reach it, otherwise false.

### ASL006 - High-risk permission requested

- **Severity:** low
- **Category:** MASVS-PRIVACY / CWE-250
- **Why it matters:** The permission gives broad access to sensitive data or system behaviour and is often abused by malware.
- **Fix:** Request only permissions you strictly need and prefer scoped APIs (photo picker, SMS retriever, etc.).

### ASL007 - Browsable deep link

- **Severity:** info
- **Category:** MASVS-PLATFORM / CWE-939
- **Why it matters:** Deep links can be triggered by any web page or app, so every parameter is attacker-controlled.
- **Fix:** Validate and allow-list all deep link parameters, never load them blindly in a WebView, and use verified App Links for https.

### ASL008 - Content provider grants URI permissions

- **Severity:** medium
- **Category:** MASVS-PLATFORM / CWE-266
- **Why it matters:** grantUriPermissions="true" lets any caller be handed access to arbitrary URIs from this provider.
- **Fix:** Use <grant-uri-permission> to limit paths, or disable grantUriPermissions and grant access per intent.

### ASL009 - Custom permission has weak protection level

- **Severity:** medium
- **Category:** MASVS-PLATFORM / CWE-276
- **Why it matters:** A custom permission with protectionLevel normal/dangerous can be obtained by any installed app.
- **Fix:** Use android:protectionLevel="signature" for permissions that guard your own components.

### ASL020 - Network security config permits cleartext

- **Severity:** high
- **Category:** MASVS-NETWORK / CWE-319
- **Why it matters:** cleartextTrafficPermitted="true" disables TLS enforcement for the covered domains.
- **Fix:** Set cleartextTrafficPermitted="false" and migrate those hosts to HTTPS.

### ASL021 - User-installed CAs are trusted

- **Severity:** medium
- **Category:** MASVS-NETWORK / CWE-295
- **Why it matters:** Trusting user certificates makes man-in-the-middle attacks with a user-installed CA possible.
- **Fix:** Trust only system CAs (and pin your own certificates) outside debug-overrides.

### ASL101 - Hard-coded secret

- **Severity:** high
- **Category:** MASVS-CRYPTO / CWE-798
- **Why it matters:** A password, API key or token is stored in source code and ships inside every APK, where it is trivially extracted.
- **Fix:** Keep secrets on the server, fetch short-lived tokens at runtime, or protect local secrets with the Android Keystore.

### ASL102 - Credential in a well-known format

- **Severity:** critical
- **Category:** MASVS-CRYPTO / CWE-798
- **Why it matters:** A string matches the format of a cloud, API or private key (AWS, Google, Slack, GitHub, Stripe, PEM).
- **Fix:** Revoke and rotate the credential immediately, remove it from the repository history and load secrets from a secure store.

### ASL103 - Weak cipher algorithm

- **Severity:** high
- **Category:** MASVS-CRYPTO / CWE-327
- **Why it matters:** DES, 3DES, RC2, RC4 and Blowfish are broken or deprecated.
- **Fix:** Use AES-256 in GCM mode ("AES/GCM/NoPadding") with a fresh random IV for every message.

### ASL104 - ECB mode encryption

- **Severity:** high
- **Category:** MASVS-CRYPTO / CWE-327
- **Why it matters:** Cipher.getInstance("AES") defaults to ECB, which leaks patterns in the plaintext and is not authenticated.
- **Fix:** Use "AES/GCM/NoPadding" and a unique random 12-byte IV per encryption.

### ASL105 - Weak hash function

- **Severity:** medium
- **Category:** MASVS-CRYPTO / CWE-328
- **Why it matters:** MD5 and SHA-1 are collision-prone and unsuitable for integrity, signatures or password storage.
- **Fix:** Use SHA-256 or better for integrity, and a password KDF (PBKDF2, scrypt, Argon2) for passwords.

### ASL106 - Insecure random number generator

- **Severity:** low
- **Category:** MASVS-CRYPTO / CWE-330
- **Why it matters:** java.util.Random and Math.random() are predictable and must not be used for tokens, keys, IVs or nonces.
- **Fix:** Use java.security.SecureRandom for anything security-related.

### ASL107 - Hard-coded encryption key

- **Severity:** high
- **Category:** MASVS-CRYPTO / CWE-321
- **Why it matters:** A SecretKeySpec is built from a literal, so the key can be recovered from the APK.
- **Fix:** Generate keys with KeyGenerator inside the Android Keystore so they never leave secure hardware.

### ASL108 - Static or zero IV

- **Severity:** medium
- **Category:** MASVS-CRYPTO / CWE-329
- **Why it matters:** A constant IV makes encryption deterministic and breaks the security of CBC/CTR/GCM.
- **Fix:** Generate a new random IV for every encryption and store it alongside the ciphertext.

### ASL109 - JavaScript enabled in WebView

- **Severity:** medium
- **Category:** MASVS-PLATFORM / CWE-79
- **Why it matters:** Enabling JavaScript exposes the app to XSS if the WebView ever loads untrusted content.
- **Fix:** Enable JavaScript only when required, load trusted https origins only, and set a Content-Security-Policy.

### ASL110 - WebView file access from file URLs

- **Severity:** high
- **Category:** MASVS-PLATFORM / CWE-200
- **Why it matters:** allowFileAccessFromFileURLs / allowUniversalAccessFromFileURLs let local pages read any file or origin.
- **Fix:** Leave both settings false (the default on modern Android) and serve local content with WebViewAssetLoader.

### ASL111 - JavaScript interface exposed to WebView

- **Severity:** medium
- **Category:** MASVS-PLATFORM / CWE-749
- **Why it matters:** addJavascriptInterface exposes native methods to every page loaded in the WebView.
- **Fix:** Expose the minimum surface, annotate with @JavascriptInterface, and never combine it with untrusted content.

### ASL112 - WebView debugging enabled

- **Severity:** medium
- **Category:** MASVS-RESILIENCE / CWE-489
- **Why it matters:** WebView.setWebContentsDebuggingEnabled(true) lets Chrome DevTools inspect and modify the app's web content.
- **Fix:** Enable only for debug builds, e.g. guarded by BuildConfig.DEBUG.

### ASL113 - Intent data loaded into WebView

- **Severity:** high
- **Category:** MASVS-PLATFORM / CWE-939
- **Why it matters:** A URL taken from an incoming Intent reaches WebView.loadUrl, so another app or web page can load arbitrary content.
- **Fix:** Allow-list hosts/schemes before loading, and reject anything not https or not on your own domains.

### ASL114 - SSL errors ignored in WebView

- **Severity:** high
- **Category:** MASVS-NETWORK / CWE-295
- **Why it matters:** Calling SslErrorHandler.proceed() accepts invalid certificates and defeats TLS.
- **Fix:** Call handler.cancel() in onReceivedSslError and fix the certificate problem on the server.

### ASL115 - TrustManager accepts every certificate

- **Severity:** high
- **Category:** MASVS-NETWORK / CWE-295
- **Why it matters:** An empty checkServerTrusted trusts any certificate, so a man-in-the-middle can read all traffic.
- **Fix:** Use the platform default trust manager and add certificate pinning (OkHttp CertificatePinner or network security config).

### ASL116 - HostnameVerifier accepts every host

- **Severity:** high
- **Category:** MASVS-NETWORK / CWE-297
- **Why it matters:** A verifier that always returns true disables hostname validation.
- **Fix:** Remove the custom verifier and rely on the default HttpsURLConnection / OkHttp verification.

### ASL117 - World-readable or world-writable file mode

- **Severity:** high
- **Category:** MASVS-STORAGE / CWE-732
- **Why it matters:** MODE_WORLD_READABLE / MODE_WORLD_WRITEABLE let any app read or modify the file.
- **Fix:** Use MODE_PRIVATE and share data through FileProvider or a protected ContentProvider.

### ASL118 - Data stored on shared external storage

- **Severity:** medium
- **Category:** MASVS-STORAGE / CWE-922
- **Why it matters:** Files in the public external storage directory can be read by other apps and users.
- **Fix:** Store private data in internal storage (filesDir) or app-specific directories and encrypt anything sensitive.

### ASL119 - Possible SQL injection

- **Severity:** high
- **Category:** MASVS-CODE / CWE-89
- **Why it matters:** A SQL statement is built with string concatenation or interpolation, so input can change the query.
- **Fix:** Use bind arguments (rawQuery(sql, arrayOf(value))), ContentValues helpers or Room parameters.

### ASL120 - Sensitive data written to logs

- **Severity:** medium
- **Category:** MASVS-STORAGE / CWE-532
- **Why it matters:** Log output is readable through logcat and by apps with log access on older devices.
- **Fix:** Never log passwords, tokens, OTPs or personal data; strip logging from release builds.

### ASL121 - Secret stored in SharedPreferences

- **Severity:** medium
- **Category:** MASVS-STORAGE / CWE-312
- **Why it matters:** Plain SharedPreferences are stored unencrypted and are readable on rooted devices and in backups.
- **Fix:** Use EncryptedSharedPreferences or a Keystore-backed key to protect secrets at rest.

### ASL122 - PendingIntent without immutability flag

- **Severity:** medium
- **Category:** MASVS-PLATFORM / CWE-927
- **Why it matters:** A mutable PendingIntent can be modified by the app that receives it. Android 12+ requires an explicit flag.
- **Fix:** Add PendingIntent.FLAG_IMMUTABLE unless you truly need mutability, and never wrap an implicit Intent.

### ASL123 - Receiver registered without export flag

- **Severity:** low
- **Category:** MASVS-PLATFORM / CWE-926
- **Why it matters:** A dynamically registered receiver without RECEIVER_EXPORTED / RECEIVER_NOT_EXPORTED may accept broadcasts from any app.
- **Fix:** Pass ContextCompat.RECEIVER_NOT_EXPORTED (or a permission) to registerReceiver.

### ASL124 - Plain HTTP URL in code

- **Severity:** medium
- **Category:** MASVS-NETWORK / CWE-319
- **Why it matters:** A hard-coded http:// URL sends data in clear text.
- **Fix:** Switch the endpoint to https:// and enforce it with the network security config.

### ASL125 - WebView allows mixed content

- **Severity:** medium
- **Category:** MASVS-NETWORK / CWE-319
- **Why it matters:** MIXED_CONTENT_ALWAYS_ALLOW lets an https page load insecure http resources.
- **Fix:** Use MIXED_CONTENT_NEVER_ALLOW (the default on API 21+).

### ASL201 - Release build is not minified

- **Severity:** low
- **Category:** MASVS-RESILIENCE / CWE-693
- **Why it matters:** Without R8/ProGuard the release APK keeps readable class and method names and unused code.
- **Fix:** Set minifyEnabled true (isMinifyEnabled = true) and shrinkResources true for release.

### ASL202 - Release build is debuggable

- **Severity:** high
- **Category:** MASVS-RESILIENCE / CWE-489
- **Why it matters:** debuggable true in the release build type ships an app that can be attached to and inspected.
- **Fix:** Remove debuggable from the release build type.

### ASL203 - Signing password in build script

- **Severity:** high
- **Category:** MASVS-CRYPTO / CWE-798
- **Why it matters:** A keystore or key password is committed to version control.
- **Fix:** Read signing secrets from environment variables or an untracked keystore.properties file.

### ASL204 - Outdated targetSdk

- **Severity:** medium
- **Category:** MASVS-PLATFORM / CWE-1104
- **Why it matters:** Old target API levels opt the app out of newer platform security and privacy protections.
- **Fix:** Raise targetSdk to the current Google Play requirement and test the behaviour changes.

### ASL205 - Very low minSdk

- **Severity:** low
- **Category:** MASVS-PLATFORM / CWE-1104
- **Why it matters:** Supporting very old Android versions means missing modern TLS defaults, scoped storage and runtime permissions.
- **Fix:** Raise minSdk to at least the level your user base needs and consider API 24+ for stronger defaults.

### ASL401 - Credential written to logcat at runtime

- **Severity:** high
- **Category:** MASVS-STORAGE / CWE-532
- **Why it matters:** While the app was running, a password, key or token value appeared in the device log, where other tools and (on older Android versions) other apps can read it.
- **Fix:** Remove the log call, or never log secrets; strip logging from release builds with R8 rules.

### ASL402 - Auth token written to logcat at runtime

- **Severity:** high
- **Category:** MASVS-STORAGE / CWE-532
- **Why it matters:** A Bearer/Basic token or JWT appeared in the device log while the app was running.
- **Fix:** Do not log request headers or tokens; use an interceptor that redacts the Authorization header.

### ASL403 - Cleartext HTTP request seen at runtime

- **Severity:** medium
- **Category:** MASVS-NETWORK / CWE-319
- **Why it matters:** A plain http:// URL appeared in the device log while the app was running, so data is sent unencrypted.
- **Fix:** Use https:// for every endpoint and enforce it with the network security config.

