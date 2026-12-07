"""Tests for the extra rule pack and the SARIF -> Markdown tool.

Part 1 and 2 need nothing but the standard library.
Part 3 (integration) runs the real scanner and is skipped if `asl` is not importable
from the repository root.

Run from the repository root:  python3 -m unittest tests.test_extra_rules -v
"""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RULES_FILE = ROOT / "examples" / "asl-extra-rules.json"
sys.path.insert(0, str(ROOT))

# rule id -> (lines that MUST match, lines that must NOT match)
SAMPLES = {
    "EXT001": (['startActivity((Intent) getIntent().getParcelableExtra("next"));',
                'startActivity(intent.getParcelableExtra<Intent>("next"))'],
               ['startActivity(new Intent(this, Home.class));']),
    "EXT002": (['Intent i = Intent.parseUri(link, 0);'],
               ['import android.content.Intent;']),
    "EXT003": (['Runtime.getRuntime().exec("ping " + host);',
                'Runtime.getRuntime().exec("ping $host")',
                'new ProcessBuilder("sh", "-c", cmd + arg)'],
               ['Runtime.getRuntime().exec("ls");',
                'new ProcessBuilder("ls", "-l")']),
    "EXT004": (['ObjectInputStream in = new ObjectInputStream(stream);'],
               ['import java.io.ObjectInputStream;']),
    "EXT005": (['Cipher c = new NullCipher();'], ['Cipher c = Cipher.getInstance("AES/GCM/NoPadding");']),
    "EXT006": (['SSLContext.getInstance("TLSv1")', 'SSLContext.getInstance("SSL")'],
               ['SSLContext.getInstance("TLSv1.2")', 'SSLContext.getInstance("TLSv1.3")']),
    "EXT007": (['SSLSocketFactory.ALLOW_ALL_HOSTNAME_VERIFIER'], ['STRICT_HOSTNAME_VERIFIER']),
    "EXT008": (['s.setAllowUniversalAccessFromFileURLs(true);',
                'settings.allowUniversalAccessFromFileURLs = true'],
               ['s.setAllowUniversalAccessFromFileURLs(false);']),
    "EXT009": (['.setUserAuthenticationRequired(false)'], ['.setUserAuthenticationRequired(true)']),
    "EXT010": (['random.setSeed(12345);', 'rnd.setSeed(System.currentTimeMillis())'],
               ['random.setSeed(seedBytes);']),
    "EXT011": (['clipboard.setPrimaryClip(ClipData.newPlainText("pw", password))',
                'ClipData.newPlainText("label", authToken)'],
               ['ClipData.newPlainText("label", "hello")']),
    "EXT012": (['web.evaluateJavascript("setName(\'" + name + "\')", null);',
                'web.evaluateJavascript("setName(\'$name\')", null)'],
               ['web.evaluateJavascript("init()", null);']),
    "EXT013": (['biometricPrompt.authenticate(promptInfo)'],
               ['biometricPrompt.authenticate(promptInfo, crypto)',
                'auth.authenticate(token)']),
    "EXT014": (['<application android:testOnly="true">'], ['<application android:label="x">']),
    "EXT015": (['<uses-permission android:name="android.permission.SYSTEM_ALERT_WINDOW"/>',
                '<uses-permission android:name="android.permission.REQUEST_INSTALL_PACKAGES"/>'],
               ['<uses-permission android:name="android.permission.INTERNET"/>']),
    "EXT016": (['implementation("com.squareup.okhttp3:okhttp:4.+")',
                "implementation 'com.foo:bar:latest.release'",
                'implementation("com.foo:bar:1.+")'],
               ['implementation("com.squareup.okhttp3:okhttp:4.12.0")']),
    "EXT017": (['maven { url "http://repo.example.com/maven" }',
                'maven { url = uri("http://repo.example.com") }',
                'allowInsecureProtocol = true'],
               ['maven { url = uri("https://repo.example.com") }']),
    "EXT018": (['val h = "Basic dXNlcjpwYXNzd29yZA=="'], ['val h = "Basic"']),
    "EXT019": (['val t = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijklmnop"'],
               ['val t = "eyJ"']),
    "EXT020": (['Cipher.getInstance("AES")'], ['Cipher.getInstance("AES/GCM/NoPadding")']),
    "EXT021": (['Cipher.getInstance("RSA/ECB/NoPadding")'],
               ['Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding")']),
    "EXT022": (['new DexClassLoader(path, dir, null, parent)', 'System.load(file.getAbsolutePath());'],
               ['System.loadLibrary("native")']),
    "EXT023": (['String id = telephonyManager.getImei();', 'tm.getDeviceId()'],
               ['val x = format.getImei2()']),
}


def _read_rules():
    with open(RULES_FILE, encoding="utf-8") as fh:
        return json.load(fh)["custom_rules"]


def load_rules():
    return {r["id"]: r for r in _read_rules()}


class TestRulePackShape(unittest.TestCase):
    def test_schema(self):
        rules = _read_rules()
        ids = [r["id"] for r in rules]
        self.assertEqual(len(ids), len(set(ids)), "duplicate ids")
        for r in rules:
            for key in ("id", "title", "severity", "pattern", "files", "cwe", "remediation"):
                self.assertIn(key, r, f"{r['id']} lacks {key}")
            self.assertIn(r["severity"], {"info", "low", "medium", "high", "critical"})
            self.assertRegex(r["cwe"], r"^CWE-\d+$")
            re.compile(r["pattern"])

    def test_python_pack_matches_json(self):
        from asl.extra_pack import RULES
        self.assertEqual(RULES, _read_rules(),
                         "asl/extra_pack.py and examples/asl-extra-rules.json differ. Regenerate the JSON: "
                         "python3 -m asl.extra_pack --write-json examples/asl-extra-rules.json")

    def test_every_rule_has_samples(self):
        self.assertEqual(set(load_rules()), set(SAMPLES))


class TestRulePatterns(unittest.TestCase):
    def test_patterns(self):
        for rid, rule in load_rules().items():
            rx = re.compile(rule["pattern"])
            pos, neg = SAMPLES[rid]
            for line in pos:
                with self.subTest(rule=rid, line=line, expect="match"):
                    self.assertTrue(rx.search(line), f"{rid} should match: {line}")
            for line in neg:
                with self.subTest(rule=rid, line=line, expect="no match"):
                    self.assertFalse(rx.search(line), f"{rid} should NOT match: {line}")


SARIF = {
    "version": "2.1.0",
    "runs": [{
        "tool": {"driver": {"name": "asl", "rules": [
            {"id": "ASL103", "shortDescription": {"text": "Weak cipher | DES"},
             "properties": {"security-severity": "8.0"}},
            {"id": "EXT014", "shortDescription": {"text": "testOnly"}},
        ]}},
        "results": [
            {"ruleId": "ASL103", "level": "error", "message": {"text": "DES used"},
             "locations": [{"physicalLocation": {"artifactLocation": {"uri": "app/Crypto.java"},
                                                 "region": {"startLine": 13}}}]},
            {"ruleId": "EXT014", "level": "warning", "message": {"text": "testOnly set"},
             "locations": [{"physicalLocation": {"artifactLocation": {"uri": "app/AndroidManifest.xml"},
                                                 "region": {"startLine": 4}}}]},
            {"ruleId": "ASL999", "level": "note", "message": {"text": "minor"}, "locations": []},
        ],
    }],
}


class TestMarkdownTool(unittest.TestCase):
    def test_render(self):
        from asl import sarif_markdown as m
        md = m.render(SARIF)
        self.assertIn("3 finding", md)
        self.assertIn("app/Crypto.java:13", md)
        self.assertIn("Weak cipher \\| DES", md)          # pipe escaped for tables
        self.assertLess(md.index("ASL103"), md.index("EXT014"))   # high before medium
        self.assertLess(md.index("EXT014"), md.index("ASL999"))

    def test_empty(self):
        from asl import sarif_markdown as m
        md = m.render({"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "asl"}}, "results": []}]})
        self.assertIn("No findings", md)

    def test_max_findings(self):
        from asl import sarif_markdown as m
        md = m.render(SARIF, max_findings=1)
        self.assertIn("2 more", md)

    def test_cli(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "r.sarif"
            p.write_text(json.dumps(SARIF))
            out = subprocess.run([sys.executable, str(ROOT / "tools" / "asl_report_md.py"), str(p)],
                                 capture_output=True, text=True)
            self.assertEqual(out.returncode, 0, out.stderr)
            self.assertIn("ASL103", out.stdout)
            mod = subprocess.run([sys.executable, "-m", "asl.sarif_markdown", str(p)],
                                 capture_output=True, text=True, cwd=ROOT)
            self.assertEqual(mod.returncode, 0, mod.stderr)
            self.assertIn("ASL103", mod.stdout)
            bad = subprocess.run([sys.executable, str(ROOT / "tools" / "asl_report_md.py"), str(p) + ".nope"],
                                 capture_output=True, text=True)
            self.assertEqual(bad.returncode, 2)


@unittest.skipUnless((ROOT / "asl" / "__main__.py").exists(), "asl package not found in repo root")
class TestIntegration(unittest.TestCase):
    """Runs the real scanner with the rule pack. Exit code 1 (findings) is expected."""

    def test_pack_fires_through_scanner(self):
        with tempfile.TemporaryDirectory() as d:
            proj = Path(d) / "proj"
            src = proj / "app" / "src" / "main" / "java"
            src.mkdir(parents=True)
            (src / "Bad.java").write_text(
                'class Bad {\n  void f() throws Exception {\n'
                '    javax.crypto.Cipher c = new javax.crypto.NullCipher();\n'
                '    Runtime.getRuntime().exec("ping " + host);\n  }\n}\n')
            out = Path(d) / "out"
            res = subprocess.run(
                [sys.executable, "-m", "asl", "scan", str(proj), "--config", str(RULES_FILE), "--format", "sarif", "--output-dir", str(out), "--fail-on", "none"],
                cwd=ROOT, capture_output=True, text=True)
            self.assertIn(res.returncode, (0, 1), res.stderr)
            sarifs = list(out.glob("*.sarif")) + list(out.glob("*.json"))
            self.assertTrue(sarifs, f"no SARIF written; stdout={res.stdout}")
            with open(sarifs[0], encoding="utf-8") as fh:
                data = json.load(fh)
            found = {r["ruleId"] for run in data["runs"] for r in run["results"]}
            self.assertIn("EXT005", found)
            self.assertIn("EXT003", found)


if __name__ == "__main__":
    unittest.main()
