# Security Policy

## Reporting a vulnerability in ASL itself

Please **do not open a public issue** for a security problem in this tool. Report it privately instead:

1. Go to the repository's **Security** tab.
2. Click **Report a vulnerability**.
3. Describe the problem, how to reproduce it, and what you think the impact is.

If you cannot use that form, open a normal issue that says only "I have a security report, please contact me" (no details), and I will reach out.

I will try to acknowledge a report within **7 days** and to publish a fix or a clear mitigation within **90 days**. This is a volunteer project, so these are goals, not guarantees. You will be credited in the release notes unless you prefer not to be.

## What counts as a vulnerability in ASL

ASL reads files that may come from untrusted places (projects you downloaded, APKs from other people, logs from a device). These are in scope:

- A crafted project, APK, manifest, DEX file or log line that makes ASL run code, write or read files outside the places it should, or hang or crash on purpose (for example a zip bomb or an endless loop in a parser)
- Script injection in the HTML reports or the live dashboard caused by content from a scanned file
- Command injection through values passed to `adb` (package names, serial numbers)
- Access to the live dashboard (`tools/asl_live.py`) from a web page or another machine when it is bound to localhost
- Secrets that should have been masked but appear in a report

## What is not a vulnerability

- **False positives and false negatives.** Use the *False positive* or *Bug report* issue templates. ASL is a pattern-based linter, so misses and false alarms are expected.
- **Findings in `sample-vulnerable-app/`.** It is deliberately insecure and every secret in it is fake.
- Problems that need you to run ASL on a machine you do not control, or to pass `--host 0.0.0.0` on an untrusted network.

## Supported versions

Only the latest commit on `main` and the latest release get fixes.

## Using ASL responsibly

Only scan code, apps and devices you own or are authorised to test. See section 14 of the README.
