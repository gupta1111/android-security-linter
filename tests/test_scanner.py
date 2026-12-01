"""Unit tests (standard library only).  Run:  python -m unittest discover -s tests -t . -v"""
import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from asl.cli import main
from asl.models import Severity
from asl.reporters import to_html, to_json, to_sarif
from asl.rules import RULES
from asl.scanner import Scanner

ROOT = Path(__file__).resolve().parent.parent
SAMPLE = ROOT / "sample-vulnerable-app"
SAFE = ROOT / "tests" / "fixtures" / "safe-app"


def scan_text(filename: str, content: str):
    """Write one file into a temp dir, scan it and return the findings."""
    with tempfile.TemporaryDirectory() as tmp:
        target = Path(tmp) / filename
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
        return Scanner().scan(tmp).findings


def run_cli(*argv):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(io.StringIO()):
        code = main(list(argv))
    return code, buf.getvalue()


class SampleAppTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.result = Scanner().scan(str(SAMPLE))
        cls.ids = {f.rule_id for f in cls.result.findings}

    def test_every_rule_fires_on_the_sample(self):
        static_rules = {r for r in RULES if not r.startswith("ASL4")}  # ASL4xx fire at runtime (device monitor)
        self.assertEqual(static_rules - self.ids, set())

    def test_secrets_are_masked_in_output(self):
        for f in self.result.findings:
            for secret in ("hunter2hunter2", "Adm1n@2024!", "AKIAIOSFODNN7EXAMPLE", "sk_demo_9f8a7b6c5d4e3f2a1b0c"):
                self.assertNotIn(secret, f.snippet, f"{f.rule_id} leaked a secret")

    def test_debug_overrides_are_not_reported(self):
        user_ca = [f for f in self.result.findings if f.rule_id == "ASL021"]
        self.assertEqual(len(user_ca), 1)

    def test_launcher_activity_is_not_flagged_as_exported(self):
        exported = [f for f in self.result.findings if f.rule_id == "ASL004"]
        self.assertFalse(any(".MainActivity" in f.snippet or ".WebActivity" in f.snippet for f in exported))

    def test_exported_provider_is_high(self):
        provider = [f for f in self.result.findings if f.rule_id == "ASL004" and "AccountProvider" in f.snippet]
        self.assertEqual([f.severity for f in provider], [Severity.HIGH])

    def test_asl_ignore_comment_is_respected(self):
        self.assertFalse(any("Ignored-Example" in f.snippet for f in self.result.findings))

    def test_findings_are_sorted_by_severity(self):
        sevs = [int(f.severity) for f in self.result.findings]
        self.assertEqual(sevs, sorted(sevs, reverse=True))


class SafeAppTests(unittest.TestCase):
    def test_secure_project_has_no_findings(self):
        result = Scanner().scan(str(SAFE))
        self.assertGreaterEqual(result.files_scanned, 4)
        self.assertEqual([(f.rule_id, f.file, f.line) for f in result.findings], [])


class FalsePositiveTests(unittest.TestCase):
    def ids(self, filename, content):
        return {f.rule_id for f in scan_text(filename, content)}

    def test_placeholder_secret_is_ignored(self):
        self.assertNotIn("ASL101", self.ids("A.kt", 'const val API_KEY = "YOUR_API_KEY_HERE"\n'))

    def test_resource_key_name_is_not_a_secret(self):
        self.assertNotIn("ASL101", self.ids("A.kt", 'const val PREF_PASSWORD = "pref_password"\n'))

    def test_real_looking_secret_is_found(self):
        self.assertIn("ASL101", self.ids("A.kt", 'val dbPassword = "S3cr3tValue99"\n'))

    def test_encrypted_prefs_do_not_trigger_plain_prefs_rule(self):
        code = "import androidx.security.crypto.EncryptedSharedPreferences\nprefs.edit().putString(\"token\", t)\n"
        self.assertNotIn("ASL121", self.ids("A.kt", code))

    def test_log_message_text_alone_is_fine(self):
        self.assertNotIn("ASL120", self.ids("A.kt", 'Log.d(TAG, "token refreshed")\n'))

    def test_log_of_variable_is_found(self):
        self.assertIn("ASL120", self.ids("A.kt", 'Log.d(TAG, "pw=" + password)\n'))

    def test_immutable_pending_intent_is_fine(self):
        code = "PendingIntent.getActivity(ctx, 0, i, PendingIntent.FLAG_IMMUTABLE)\n"
        self.assertNotIn("ASL122", self.ids("A.java", code))

    def test_parameterised_query_is_fine(self):
        self.assertNotIn("ASL119", self.ids("A.java", 'db.rawQuery("SELECT * FROM t WHERE a = ?", args);\n'))

    def test_commented_code_is_ignored_except_secrets(self):
        ids = self.ids("A.java", '// Cipher.getInstance("DES");\n// String password = "Sup3rS3cretPw";\n')
        self.assertNotIn("ASL103", ids)
        self.assertIn("ASL101", ids)

    def test_private_file_provider_is_fine(self):
        manifest = ('<manifest xmlns:android="http://schemas.android.com/apk/res/android"><application '
                    'android:allowBackup="false"><provider android:name="x.P" android:exported="false" '
                    'android:grantUriPermissions="true"/></application></manifest>')
        self.assertEqual(self.ids("AndroidManifest.xml", manifest), set())


class SuppressionAndFilterTests(unittest.TestCase):
    CODE = 'Cipher.getInstance("DES");\n'

    def test_same_line_suppression(self):
        self.assertEqual(scan_text("A.java", 'Cipher.getInstance("DES"); // asl-ignore: ASL103\n'), [])

    def test_previous_comment_line_suppression(self):
        self.assertEqual(scan_text("A.java", "// asl-ignore: ASL103\n" + self.CODE), [])

    def test_suppression_for_other_rule_does_not_apply(self):
        self.assertEqual(len(scan_text("A.java", "// asl-ignore: ASL999\n" + self.CODE)), 1)

    def test_suppression_does_not_leak_from_code_line_above(self):
        code = 'int x = 1; // asl-ignore\n' + self.CODE
        self.assertEqual(len(scan_text("A.java", code)), 1)

    def test_ignore_rules_option(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "A.java").write_text(self.CODE)
            self.assertEqual(Scanner(ignore_rules=["asl103"]).scan(tmp).findings, [])

    def test_min_severity_option(self):
        result = Scanner(min_severity=Severity.CRITICAL).scan(str(SAMPLE))
        self.assertTrue(result.findings)
        self.assertTrue(all(f.severity == Severity.CRITICAL for f in result.findings))

    def test_exclude_glob(self):
        result = Scanner(excludes=["app/src/main/java/*"]).scan(str(SAMPLE))
        self.assertFalse(any(f.file.endswith((".kt", ".java")) for f in result.findings))


class ReporterTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.result = Scanner().scan(str(SAMPLE))

    def test_json_structure(self):
        doc = json.loads(to_json(self.result))
        self.assertEqual(doc["summary"]["total"], len(self.result.findings))
        self.assertEqual(set(doc["findings"][0]), {
            "rule_id", "title", "severity", "category", "cwe", "file", "line", "snippet", "message", "remediation"})

    def test_sarif_structure(self):
        doc = json.loads(to_sarif(self.result))
        self.assertEqual(doc["version"], "2.1.0")
        run = doc["runs"][0]
        self.assertEqual(len(run["results"]), len(self.result.findings))
        rule_ids = [r["id"] for r in run["tool"]["driver"]["rules"]]
        for res in run["results"]:
            self.assertEqual(rule_ids[res["ruleIndex"]], res["ruleId"])
            self.assertGreaterEqual(res["locations"][0]["physicalLocation"]["region"]["startLine"], 1)

    def test_html_escapes_snippets(self):
        findings = scan_text("A.kt", 'Log.d(TAG, "<b>x</b>" + password)\n')
        self.assertTrue(findings)
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "A.kt").write_text('Log.d(TAG, "<b>x</b>" + password)\n')
            page = to_html(Scanner().scan(tmp))
        self.assertNotIn("<b>x</b>", page)
        self.assertIn("&lt;b&gt;x&lt;/b&gt;", page)


class CliTests(unittest.TestCase):
    def test_exit_code_one_when_findings_reach_threshold(self):
        code, _ = run_cli("scan", str(SAMPLE), "--no-color")
        self.assertEqual(code, 1)

    def test_exit_code_zero_with_fail_on_none(self):
        code, _ = run_cli("scan", str(SAMPLE), "--fail-on", "none", "--quiet")
        self.assertEqual(code, 0)

    def test_exit_code_zero_for_safe_app(self):
        code, out = run_cli("scan", str(SAFE), "--no-color")
        self.assertEqual(code, 0)
        self.assertIn("0 finding(s)", out)

    def test_missing_path_returns_two(self):
        code, _ = run_cli("scan", "/definitely/not/here")
        self.assertEqual(code, 2)

    def test_bad_option_returns_two(self):
        code, _ = run_cli("scan", str(SAFE), "--fail-on", "banana")
        self.assertEqual(code, 2)

    def test_all_formats_write_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            code, _ = run_cli("scan", str(SAMPLE), "--format", "all", "--output-dir", tmp,
                              "--fail-on", "none", "--quiet")
            self.assertEqual(code, 0)
            for name in ("report.json", "report.sarif", "report.html", "report.txt"):
                self.assertTrue((Path(tmp) / name).is_file(), name)

    def test_rules_command_lists_everything(self):
        code, out = run_cli("rules")
        self.assertEqual(code, 0)
        for rule_id in RULES:
            self.assertIn(rule_id, out)


if __name__ == "__main__":
    unittest.main()
