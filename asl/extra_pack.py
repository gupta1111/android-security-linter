"""The extra rule pack (EXT001 to EXT023), as Python data.

THIS FILE is the source of truth. It is a .py file so `pip install` ships it with no
package-data configuration. The JSON copy used by `asl scan --config` is generated from it:

    python3 -m asl.extra_pack --write-json examples/asl-extra-rules.json

A test fails if the two ever differ.
"""
import json
import sys

RULES = [{'id': 'EXT001',
  'title': 'Intent redirection: nested Intent from caller is launched',
  'severity': 'high',
  'pattern': '(?:startActivity|startService|sendBroadcast)(?:ForResult)?\\(\\s*(?:\\(Intent\\)\\s*)?(?:getIntent\\(\\)|intent)\\.getParcelableExtra',
  'files': ['*.java', '*.kt'],
  'cwe': 'CWE-927',
  'remediation': "Never launch an Intent taken from another app's extras. Validate the target component "
                 'against an allow-list, or build a new Intent yourself.'},
 {'id': 'EXT002',
  'title': 'Intent.parseUri on untrusted input',
  'severity': 'medium',
  'pattern': '\\bIntent\\.parseUri\\(',
  'files': ['*.java', '*.kt'],
  'cwe': 'CWE-927',
  'remediation': 'If the URI comes from outside, strip the component and selector (setComponent(null), '
                 'setSelector(null)) and add CATEGORY_BROWSABLE before launching.'},
 {'id': 'EXT003',
  'title': 'OS command built from variable data',
  'severity': 'high',
  'pattern': '(?:Runtime\\.getRuntime\\(\\)\\.exec|ProcessBuilder)\\([^)]*(?:\\+|\\$\\{|\\$\\w)',
  'files': ['*.java', '*.kt'],
  'cwe': 'CWE-78',
  'remediation': 'Avoid running shell commands. If unavoidable, use a fixed command with a fixed argument '
                 'array and validate every argument against an allow-list.'},
 {'id': 'EXT004',
  'title': 'Java deserialization (ObjectInputStream)',
  'severity': 'medium',
  'pattern': '\\bObjectInputStream\\s*\\(',
  'files': ['*.java', '*.kt'],
  'cwe': 'CWE-502',
  'remediation': 'Do not deserialize untrusted data. Use JSON or Protobuf with a schema, or an '
                 'ObjectInputFilter allow-list.'},
 {'id': 'EXT005',
  'title': 'NullCipher performs no encryption',
  'severity': 'high',
  'pattern': '\\bNullCipher\\s*\\(',
  'files': ['*.java', '*.kt'],
  'cwe': 'CWE-327',
  'remediation': 'Remove NullCipher. Use AES-256-GCM ("AES/GCM/NoPadding") with a fresh random IV.'},
 {'id': 'EXT006',
  'title': 'Legacy SSL/TLS protocol requested',
  'severity': 'high',
  'pattern': 'SSLContext\\.getInstance\\(\\s*"(?:SSL|SSLv2|SSLv3|TLSv1|TLSv1\\.1)"\\s*\\)',
  'files': ['*.java', '*.kt'],
  'cwe': 'CWE-327',
  'remediation': 'Request "TLSv1.3" or "TLSv1.2", or use SSLContext.getDefault().'},
 {'id': 'EXT007',
  'title': 'ALLOW_ALL_HOSTNAME_VERIFIER disables host name checks',
  'severity': 'high',
  'pattern': '\\bALLOW_ALL_HOSTNAME_VERIFIER\\b',
  'files': ['*.java', '*.kt'],
  'cwe': 'CWE-297',
  'remediation': 'Use the platform default HostnameVerifier '
                 '(HttpsURLConnection.getDefaultHostnameVerifier()).'},
 {'id': 'EXT008',
  'title': 'WebView allows universal access from file URLs',
  'severity': 'high',
  'pattern': '(?:setAllowUniversalAccessFromFileURLs\\(\\s*true\\s*\\)|allowUniversalAccessFromFileURLs\\s*=\\s*true)',
  'files': ['*.java', '*.kt'],
  'cwe': 'CWE-200',
  'remediation': 'Leave it false (the default). Serve local content with WebViewAssetLoader instead of '
                 'file:// URLs.'},
 {'id': 'EXT009',
  'title': 'Keystore key usable without user authentication',
  'severity': 'medium',
  'pattern': 'setUserAuthenticationRequired\\(\\s*false\\s*\\)',
  'files': ['*.java', '*.kt'],
  'cwe': 'CWE-287',
  'remediation': 'For keys that protect sensitive data, call setUserAuthenticationRequired(true) and use '
                 'BiometricPrompt with a CryptoObject.'},
 {'id': 'EXT010',
  'title': 'Predictable random seed',
  'severity': 'medium',
  'pattern': '\\.setSeed\\(\\s*(?:\\d+L?|System\\.currentTimeMillis\\(\\)|System\\.nanoTime\\(\\))',
  'files': ['*.java', '*.kt'],
  'cwe': 'CWE-336',
  'remediation': 'Do not seed SecureRandom with constants or the clock. Use the default constructor, which '
                 'seeds itself from the OS.'},
 {'id': 'EXT011',
  'title': 'Sensitive value copied to the clipboard',
  'severity': 'medium',
  'pattern': '(?i)ClipData\\.newPlainText\\([^)]*(?:password|passwd|token|secret|otp|\\bpin\\b|cvv|card)',
  'files': ['*.java', '*.kt'],
  'cwe': 'CWE-200',
  'remediation': 'Do not place secrets on the clipboard (other apps and Android 12 and below can read it). '
                 'If you must, mark the clip sensitive (EXTRA_IS_SENSITIVE) and clear it quickly.'},
 {'id': 'EXT012',
  'title': 'evaluateJavascript built by string concatenation',
  'severity': 'medium',
  'pattern': 'evaluateJavascript\\([^)]*(?:\\+|\\$\\{|\\$\\w)',
  'files': ['*.java', '*.kt'],
  'cwe': 'CWE-79',
  'remediation': 'Do not build JavaScript from variable data. Pass data as JSON through a message channel '
                 '(WebMessagePort) or escape it with JSONObject.quote().'},
 {'id': 'EXT013',
  'title': 'BiometricPrompt used without a CryptoObject (verify)',
  'severity': 'low',
  'pattern': '(?i)biometric\\w*\\.authenticate\\(\\s*\\w+\\s*\\)',
  'files': ['*.java', '*.kt'],
  'cwe': 'CWE-287',
  'remediation': 'Pass a CryptoObject tied to a Keystore key so the result cannot be bypassed by hooking the '
                 'callback. Ignore if this is a low-risk screen lock.'},
 {'id': 'EXT014',
  'title': 'App marked android:testOnly',
  'severity': 'medium',
  'pattern': 'android:testOnly\\s*=\\s*"true"',
  'files': ['AndroidManifest.xml'],
  'cwe': 'CWE-489',
  'remediation': 'Remove android:testOnly from builds that are shipped to users.'},
 {'id': 'EXT015',
  'title': 'Powerful permission requested',
  'severity': 'low',
  'pattern': 'android\\.permission\\.(?:REQUEST_INSTALL_PACKAGES|MANAGE_EXTERNAL_STORAGE|SYSTEM_ALERT_WINDOW)',
  'files': ['AndroidManifest.xml'],
  'cwe': 'CWE-250',
  'remediation': 'Request it only if the app truly needs it (Google Play restricts these). Prefer scoped '
                 'storage, the Photo Picker and in-app UI.'},
 {'id': 'EXT016',
  'title': 'Dependency version is not pinned',
  'severity': 'medium',
  'pattern': '["\'][\\w.\\-]+:[\\w.\\-]+:(?:[\\w.\\-]*\\+|latest\\.\\w+)["\']',
  'files': ['*.gradle', '*.gradle.kts'],
  'cwe': 'CWE-1104',
  'remediation': 'Pin exact versions (or use a version catalog with dependency locking) so a new upstream '
                 'release cannot change your build silently.'},
 {'id': 'EXT017',
  'title': 'Dependencies fetched over plain HTTP',
  'severity': 'high',
  'pattern': '(?:\\burl\\s*[=(]?\\s*(?:uri\\(\\s*)?["\']http://|allowInsecureProtocol\\s*=\\s*true)',
  'files': ['*.gradle', '*.gradle.kts'],
  'cwe': 'CWE-319',
  'remediation': 'Use https:// repositories only and remove allowInsecureProtocol.'},
 {'id': 'EXT018',
  'title': 'Hard-coded HTTP Basic credentials',
  'severity': 'high',
  'pattern': '["\']Basic\\s+[A-Za-z0-9+/]{8,}={0,2}["\']',
  'files': ['*.java', '*.kt'],
  'cwe': 'CWE-798',
  'remediation': 'Never ship credentials in the app. Use short-lived tokens issued after the user signs in.'},
 {'id': 'EXT019',
  'title': 'Hard-coded JSON Web Token',
  'severity': 'high',
  'pattern': 'eyJ[A-Za-z0-9_-]{10,}\\.eyJ[A-Za-z0-9_-]{10,}\\.[A-Za-z0-9_-]{10,}',
  'files': ['*.java', '*.kt'],
  'cwe': 'CWE-798',
  'remediation': 'Remove the token and rotate it. Obtain tokens at runtime from your backend.'},
 {'id': 'EXT020',
  'title': 'Cipher.getInstance("AES") defaults to ECB mode',
  'severity': 'high',
  'pattern': 'Cipher\\.getInstance\\(\\s*"AES"\\s*\\)',
  'files': ['*.java', '*.kt'],
  'cwe': 'CWE-327',
  'remediation': 'Name the full transformation: "AES/GCM/NoPadding" with a fresh random IV.'},
 {'id': 'EXT021',
  'title': 'RSA used without padding',
  'severity': 'high',
  'pattern': 'Cipher\\.getInstance\\(\\s*"RSA/[A-Za-z]+/NoPadding"',
  'files': ['*.java', '*.kt'],
  'cwe': 'CWE-780',
  'remediation': 'Use "RSA/ECB/OAEPWithSHA-256AndMGF1Padding".'},
 {'id': 'EXT022',
  'title': 'Dynamic code loading',
  'severity': 'medium',
  'pattern': '\\bDexClassLoader\\s*\\(|\\bSystem\\.load\\(',
  'files': ['*.java', '*.kt'],
  'cwe': 'CWE-94',
  'remediation': 'Do not load code from files the app or other apps can write. Google Play forbids '
                 'downloading executable code.'},
 {'id': 'EXT023',
  'title': 'Hardware identifier read (privacy)',
  'severity': 'low',
  'pattern': '(?i)(?:telephony\\w*|\\btm)\\.(?:getDeviceId|getImei|getMeid|getSubscriberId|getSimSerialNumber)\\(',
  'files': ['*.java', '*.kt'],
  'cwe': 'CWE-359',
  'remediation': 'Avoid persistent device identifiers (they need privileged permissions on Android 10+). Use '
                 'a resettable app-scoped ID instead.'}]


def _main(argv):
    if argv[:1] == ["--write-json"] and len(argv) == 2:
        with open(argv[1], "w", encoding="utf-8") as fh:
            json.dump({"custom_rules": RULES}, fh, indent=2)
        print("wrote", argv[1])
        return 0
    print("usage: python3 -m asl.extra_pack --write-json FILE", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(_main(sys.argv[1:]))
