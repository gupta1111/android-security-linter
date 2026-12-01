"""Tests for settings/custom rules, baselines, live-log checks and the adb device features.

adb is replaced by a small fake script (see FAKE_ADB), so no phone or emulator is needed.
The fake is NOT a real device: it proves the logic, not compatibility with every Android version.
"""
import contextlib
import io
import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from asl import rules as rules_mod
from asl.baseline import BaselineError, apply_baseline, fingerprint, load_baseline, write_baseline
from asl.cli import main
from asl.config import ConfigError, find_config, load_config, starter_config
from asl.device import Adb, AdbError, find_adb, format_table, monitor, scan_all, scan_installed
from asl.logwatch import scan_log_line
from asl.models import Severity
from asl.scanner import Scanner
from tests.test_apk_watch import INSECURE_MANIFEST, INSECURE_NETCONFIG, INSECURE_STRINGS, SAFE_MANIFEST, \
    SAFE_STRINGS, make_apk

ROOT = Path(__file__).resolve().parent.parent
SAMPLE = ROOT / "sample-vulnerable-app"


def run_cli(*argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = main(list(argv))
    return code, out.getvalue(), err.getvalue()


def write_json(path: Path, doc) -> str:
    path.write_text(json.dumps(doc), encoding="utf-8")
    return str(path)


# ------------------------------------------------------------------------ settings
class ConfigTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.before_thresholds = dict(rules_mod.THRESHOLDS)
        self.before_rules = set(rules_mod.RULES)

    def tearDown(self):
        self.tmp.cleanup()
        self.assertEqual(rules_mod.THRESHOLDS, self.before_thresholds, "thresholds leaked out of a test")
        self.assertEqual(set(rules_mod.RULES), self.before_rules, "custom rules leaked out of a test")

    def test_default_target_sdk_matches_google_play_requirement(self):
        self.assertEqual(rules_mod.THRESHOLDS["target_sdk"], 36)

    def test_thresholds_can_be_changed_without_code(self):
        (self.dir / "build.gradle.kts").write_text("android { defaultConfig { targetSdk = 35 } }\n")
        self.assertIn("ASL204", {f.rule_id for f in Scanner().scan(str(self.dir)).findings})
        cfg = load_config(write_json(self.dir / "asl.json", {"min_target_sdk": 35}))
        cfg.register()
        try:
            self.assertNotIn("ASL204", {f.rule_id for f in Scanner(config=cfg).scan(str(self.dir)).findings})
        finally:
            cfg.unregister()

    def test_custom_rule_finds_company_specific_problem(self):
        src = self.dir / "Track.kt"
        src.write_text('Analytics.track("signup", email)\nAnalytics.track("open")\n')
        cfg = load_config(write_json(self.dir / "asl.json", {"custom_rules": [{
            "id": "corp001", "title": "PII to analytics", "severity": "high",
            "pattern": r"Analytics\.track\([^)]*email", "cwe": "CWE-359",
            "remediation": "Hash it."}]}))
        cfg.register()
        try:
            findings = Scanner(config=cfg).scan(str(self.dir)).findings
        finally:
            cfg.unregister()
        self.assertEqual([(f.rule_id, f.line, f.severity) for f in findings], [("CORP001", 1, Severity.HIGH)])
        self.assertEqual(findings[0].remediation, "Hash it.")

    def test_custom_rule_can_target_other_file_types(self):
        (self.dir / "strings.xml").write_text('<resources><string name="k">TODO_REMOVE_ME</string></resources>\n')
        (self.dir / "notes.txt").write_text("TODO_REMOVE_ME\n")
        cfg = load_config(write_json(self.dir / "asl.json", {"custom_rules": [{
            "id": "TODO1", "title": "Leftover marker", "severity": "low",
            "pattern": "TODO_REMOVE_ME", "files": ["*.xml"]}]}))
        cfg.register()
        try:
            findings = Scanner(config=cfg).scan(str(self.dir)).findings
        finally:
            cfg.unregister()
        self.assertEqual([f.file for f in findings], ["strings.xml"])

    def test_severity_override_and_ignore_and_exclude(self):
        (self.dir / "A.java").write_text('Cipher.getInstance("DES");\nMessageDigest.getInstance("MD5");\n')
        (self.dir / "skipme").mkdir()
        (self.dir / "skipme" / "B.java").write_text('Cipher.getInstance("DES");\n')
        cfg = load_config(write_json(self.dir / "asl.json", {
            "severity_overrides": {"asl103": "low"}, "ignore_rules": ["ASL105"], "exclude": ["skipme/*"]}))
        findings = Scanner(config=cfg).scan(str(self.dir)).findings
        self.assertEqual([(f.rule_id, f.file, f.severity) for f in findings], [("ASL103", "A.java", Severity.LOW)])

    def test_bad_settings_give_clear_errors(self):
        cases = [
            ({"min_target_sdk_": 36}, "unknown setting"),
            ({"min_target_sdk": "thirty"}, "whole number"),
            ({"fail_on": "banana"}, "fail_on"),
            ({"ignore_rules": "ASL1"}, "list of strings"),
            ({"severity_overrides": {"ASL999": "low"}}, "unknown rule"),
            ({"custom_rules": [{"id": "ASL101", "title": "t", "severity": "low", "pattern": "x"}]}, "already used"),
            ({"custom_rules": [{"id": "X1", "title": "t", "severity": "low", "pattern": "x"}]}, "letters, digits"),
            ({"custom_rules": [{"id": "OKAY1", "title": "t", "severity": "low", "pattern": "("}]}, "regular expression"),
            ({"custom_rules": [{"id": "OKAY1", "title": "t", "severity": "low"}]}, "missing pattern"),
            ({"custom_rules": [{"id": "OKAY1", "title": "t", "severity": "huge", "pattern": "x"}]}, "unknown severity"),
        ]
        for doc, expected in cases:
            with self.subTest(doc=doc), self.assertRaises(ConfigError) as ctx:
                load_config(write_json(self.dir / "bad.json", doc))
            self.assertIn(expected, str(ctx.exception))

    def test_invalid_json_and_missing_file(self):
        (self.dir / "bad.json").write_text("{not json")
        with self.assertRaises(ConfigError):
            load_config(str(self.dir / "bad.json"))
        with self.assertRaises(ConfigError):
            load_config(str(self.dir / "missing.json"))

    def test_notepad_bom_is_accepted(self):
        (self.dir / "asl.json").write_bytes(b"\xef\xbb\xbf" + json.dumps({"fail_on": "low"}).encode())
        self.assertEqual(load_config(str(self.dir / "asl.json")).fail_on, "low")

    def test_starter_config_is_valid_and_find_config(self):
        (self.dir / "asl.json").write_text(starter_config())
        self.assertEqual(find_config(str(self.dir)), str(self.dir / "asl.json"))
        self.assertIsNone(find_config(str(self.dir / "nothing")))
        cfg = load_config(str(self.dir / "asl.json"))
        self.assertEqual(cfg.custom_rules[0].rule.id, "CUSTOM001")

    def test_cli_picks_up_asl_json_automatically_and_cleans_up(self):
        (self.dir / "A.java").write_text('Cipher.getInstance("DES");\n')
        write_json(self.dir / "asl.json", {"ignore_rules": ["ASL103"], "fail_on": "critical"})
        code, out, err = run_cli("scan", str(self.dir), "--no-color")
        self.assertEqual(code, 0)
        self.assertIn("0 finding(s)", out)
        self.assertIn("Using settings from", err)
        code, out, _ = run_cli("scan", str(self.dir), "--no-color", "--no-config")
        self.assertEqual(code, 1)
        self.assertIn("ASL103", out)

    def test_cli_init(self):
        code, out, _ = run_cli("init", str(self.dir))
        self.assertEqual(code, 0)
        self.assertTrue((self.dir / "asl.json").is_file())
        self.assertEqual(run_cli("init", str(self.dir))[0], 2)          # will not overwrite
        self.assertEqual(run_cli("init", str(self.dir), "--force")[0], 0)

    def test_cli_reports_bad_config_with_exit_two(self):
        write_json(self.dir / "asl.json", {"oops": 1})
        (self.dir / "A.java").write_text("class A {}\n")
        code, _, err = run_cli("scan", str(self.dir))
        self.assertEqual(code, 2)
        self.assertIn("unknown setting", err)


# ------------------------------------------------------------------------ baseline
class BaselineTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_baseline_hides_old_findings_and_shows_new_ones(self):
        src = self.dir / "A.java"
        src.write_text('Cipher.getInstance("DES");\n')
        base = str(self.dir / "base.json")
        self.assertEqual(write_baseline(Scanner().scan(str(self.dir)).findings, base), 1)

        src.write_text('// moved down\n\nCipher.getInstance("DES");\nMessageDigest.getInstance("MD5");\n')
        result = Scanner().scan(str(self.dir))
        hidden = apply_baseline(result, load_baseline(base))
        self.assertEqual(hidden, 1)
        self.assertEqual(result.baselined, 1)
        self.assertEqual([f.rule_id for f in result.findings], ["ASL105"])

    def test_editing_a_baselined_line_does_not_resurface_it(self):
        src = self.dir / "A.java"
        src.write_text('void f() { Cipher.getInstance("DES"); }\n')
        base = str(self.dir / "base.json")
        write_baseline(Scanner().scan(str(self.dir)).findings, base)
        # the old issue is on the same, now edited, line; a different new issue was added to it
        src.write_text('void f() { Cipher.getInstance("DES"); MessageDigest.getInstance("MD5"); }\n')
        result = Scanner().scan(str(self.dir))
        apply_baseline(result, load_baseline(base))
        self.assertEqual([f.rule_id for f in result.findings], ["ASL105"])
        self.assertEqual(result.baselined, 1)

    def test_duplicates_are_counted(self):
        src = self.dir / "A.java"
        src.write_text('Cipher.getInstance("DES");\n')
        base = str(self.dir / "base.json")
        write_baseline(Scanner().scan(str(self.dir)).findings, base)
        src.write_text('Cipher.getInstance("DES");\nCipher.getInstance("DES");\n')   # one more of the same
        result = Scanner().scan(str(self.dir))
        apply_baseline(result, load_baseline(base))
        self.assertEqual(len(result.findings), 1)

    def test_fingerprint_ignores_line_number(self):
        src = self.dir / "A.java"
        src.write_text('Cipher.getInstance("DES");\n')
        a = Scanner().scan(str(self.dir)).findings[0]
        src.write_text('\n\n\nCipher.getInstance("DES");\n')
        b = Scanner().scan(str(self.dir)).findings[0]
        self.assertNotEqual(a.line, b.line)
        self.assertEqual(fingerprint(a), fingerprint(b))

    def test_bad_baseline_files(self):
        with self.assertRaises(BaselineError):
            load_baseline(str(self.dir / "missing.json"))
        (self.dir / "x.json").write_text('{"nope": 1}')
        with self.assertRaises(BaselineError):
            load_baseline(str(self.dir / "x.json"))

    def test_cli_baseline_workflow_on_real_sample(self):
        base = str(self.dir / "asl-baseline.json")
        code, out, _ = run_cli("baseline", str(SAMPLE), "-o", base, "--no-config")
        self.assertEqual(code, 0)
        self.assertIn("56 existing finding(s) accepted", out)
        # everything is accepted, so the build passes ...
        code, out, _ = run_cli("scan", str(SAMPLE), "--baseline", base, "--no-color")
        self.assertEqual(code, 0)
        self.assertIn("0 finding(s)", out)
        self.assertIn("56 existing finding(s) hidden by the baseline", out)
        # ... until someone adds new insecure code
        copy = self.dir / "app"
        import shutil
        shutil.copytree(SAMPLE, copy)
        (copy / "app" / "src" / "main" / "java" / "New.java").write_text('Cipher.getInstance("RC4");\n')
        code, out, _ = run_cli("scan", str(copy), "--baseline", base, "--no-color")
        self.assertEqual(code, 1)
        self.assertIn("1 finding(s)", out)
        self.assertIn("ASL103", out)

    def test_cli_missing_baseline_is_exit_two(self):
        code, _, err = run_cli("scan", str(SAMPLE), "--baseline", str(self.dir / "nope.json"))
        self.assertEqual(code, 2)
        self.assertIn("baseline file not found", err)


# ----------------------------------------------------------------- live log checks
class LogWatchTests(unittest.TestCase):
    def rules(self, line):
        return [h.rule_id for h in scan_log_line(line)]

    def test_password_in_log_is_found_and_masked(self):
        hits = scan_log_line("11-24 15:05:12.123 D/Login( 4242): login ok password=Sup3rSecret99\n")
        self.assertEqual([h.rule_id for h in hits], ["ASL401"])
        self.assertNotIn("Sup3rSecret99", hits[0].line)
        self.assertIn("Su***", hits[0].line)

    def test_token_formats(self):
        self.assertEqual(self.rules("Authorization: Bearer abcdef0123456789abcdef0123"), ["ASL402"])
        jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dBjftJeZ4CVPmB92K27uhbUJU1p1r"
        self.assertEqual(self.rules(f"got {jwt}"), ["ASL402"])
        self.assertEqual(self.rules(f"Authorization: Bearer {jwt}"), ["ASL402"])   # same secret, reported once

    def test_cloud_key_and_cleartext_url(self):
        self.assertEqual(self.rules("key=AKIAIOSFODNN7EXAMPLE"), ["ASL102"])
        # a token in the URL is both a leaked credential and a cleartext request
        hits = scan_log_line("GET http://api.example.org/v1/me?token=abc123 200")
        self.assertEqual(sorted(h.rule_id for h in hits), ["ASL401", "ASL403"])
        for h in hits:
            self.assertNotIn("abc123", h.line)

    def test_harmless_lines_are_ignored(self):
        for line in ["password=null", "password: ****", "token=<redacted>", "pin=true",
                     "http://schemas.android.com/apk/res/android", "https://api.example.com/x",
                     "ActivityManager: Start proc 4242", "otp=xxxx"]:
            with self.subTest(line=line):
                self.assertEqual(self.rules(line), [])

    def test_each_secret_hits_once_per_line(self):
        self.assertEqual(len(scan_log_line("password=Abcd1234 password=Abcd1234")), 1)


# ------------------------------------------------------------------------ fake adb
FAKE_ADB = r'''
import os, shutil, sys
args = sys.argv[1:]
if args[:1] == ["-s"]:
    args = args[2:]
packages = [p for p in os.environ.get("FAKE_PACKAGES", "").split(",") if p]
if args == ["devices"]:
    print("List of devices attached")
    mode = os.environ.get("FAKE_DEVICES", "one")
    if mode == "one":
        print("emulator-5554\tdevice")
    elif mode == "two":
        print("emulator-5554\tdevice"); print("emulator-5556\tdevice")
    elif mode == "unauthorized":
        print("R58M123\tunauthorized")
elif args[:4] == ["shell", "pm", "list", "packages"]:
    for p in packages: print("package:" + p)
elif args[:3] == ["shell", "pm", "path"]:
    pkg = args[3]
    if pkg not in packages: sys.exit(1)
    print("package:/data/app/~~x/%s-1/split_config.en.apk" % pkg)
    print("package:/data/app/~~x/%s-1/base.apk" % pkg)
elif args[:1] == ["pull"]:
    pkg = args[1].split("/")[-2].rsplit("-", 1)[0]
    shutil.copy(os.path.join(os.environ["FAKE_APK_DIR"], pkg + ".apk"), args[2])
    print("1 file pulled")
elif args[:2] == ["shell", "pidof"]:
    if args[2] == os.environ.get("FAKE_RUNNING"): print(os.environ.get("FAKE_PID", "4242"))
    else: sys.exit(1)
elif args == ["logcat", "-c"]:
    pass
elif args[:1] == ["logcat"]:
    sys.stdout.write(open(os.environ["FAKE_LOGCAT"], encoding="utf-8").read())
else:
    sys.stderr.write("fake adb: unsupported " + " ".join(args)); sys.exit(2)
'''

LOGCAT = """11-24 15:05:10.001 I/ActivityManager( 100): Start proc 4242
11-24 15:05:12.123 D/Login( 4242): login ok password=Sup3rSecret99
11-24 15:05:12.456 D/Login( 4242): login ok password=Sup3rSecret99
11-24 15:05:13.000 D/Net( 4242): Authorization: Bearer abcdef0123456789abcdef0123
11-24 15:05:14.000 D/Net( 4242): GET http://api.example.org/v1/me?token=abc123 200
11-24 15:05:15.000 D/Login( 4242): password=null
11-24 15:05:16.000 D/Cfg( 4242): key=AKIAIOSFODNN7EXAMPLE
"""


class FakeAdbCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        d = Path(cls.tmp.name)
        cls.fake = d / "fake_adb.py"
        cls.fake.write_text(FAKE_ADB)
        cls.apk_dir = d / "apks"
        cls.apk_dir.mkdir()
        make_apk(str(cls.apk_dir / "com.example.vuln.apk"), INSECURE_MANIFEST, INSECURE_STRINGS, INSECURE_NETCONFIG)
        make_apk(str(cls.apk_dir / "com.example.safe.apk"), SAFE_MANIFEST, SAFE_STRINGS)
        (cls.apk_dir / "com.example.broken.apk").write_bytes(b"not a zip")
        cls.logcat = d / "logcat.txt"
        cls.logcat.write_text(LOGCAT)
        # executable wrapper so the CLI's --adb option (a single path) can be tested on Linux/macOS
        cls.wrapper = d / "adb"
        cls.wrapper.write_text(f"#!{sys.executable}\n" + FAKE_ADB)
        cls.wrapper.chmod(cls.wrapper.stat().st_mode | stat.S_IEXEC)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def setUp(self):
        env = {"FAKE_PACKAGES": "com.example.vuln,com.example.safe,com.example.broken",
               "FAKE_APK_DIR": str(self.apk_dir), "FAKE_LOGCAT": str(self.logcat),
               "FAKE_RUNNING": "com.example.vuln", "FAKE_PID": "4242", "FAKE_DEVICES": "one"}
        patcher = mock.patch.dict(os.environ, env)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.adb = Adb(cmd=[sys.executable, str(self.fake)])


class DeviceTests(FakeAdbCase):
    def test_devices_and_packages(self):
        self.assertEqual(self.adb.devices(), [("emulator-5554", "device")])
        self.assertEqual(self.adb.third_party_packages(),
                         ["com.example.broken", "com.example.safe", "com.example.vuln"])

    def test_no_device_unauthorized_and_two_devices(self):
        for mode, text in [("none", "no device"), ("unauthorized", "unauthorized"), ("two", "more than one")]:
            with self.subTest(mode=mode), mock.patch.dict(os.environ, {"FAKE_DEVICES": mode}):
                with self.assertRaises(AdbError) as ctx:
                    self.adb.require_device()
                self.assertIn(text, str(ctx.exception))
        with mock.patch.dict(os.environ, {"FAKE_DEVICES": "two"}):
            Adb(cmd=[sys.executable, str(self.fake)], serial="emulator-5554").require_device()  # chosen: fine

    def test_missing_adb_binary_has_helpful_message(self):
        with self.assertRaises(AdbError) as ctx:
            Adb(cmd=["/definitely/not/adb"]).devices()
        self.assertIn("--adb", str(ctx.exception))

    def test_scan_installed_app_picks_base_apk_and_finds_issues(self):
        result = scan_installed(self.adb, "com.example.vuln")
        ids = {f.rule_id for f in result.findings}
        self.assertTrue({"ASL001", "ASL003", "ASL103", "ASL102", "ASL020"} <= ids)
        self.assertEqual(result.root, "com.example.vuln (from device)")

    def test_unknown_package(self):
        with self.assertRaises(AdbError) as ctx:
            scan_installed(self.adb, "com.nope.app")
        self.assertIn("not installed", str(ctx.exception))

    def test_scan_all_table_and_reports(self):
        with tempfile.TemporaryDirectory() as out_dir:
            rows = scan_all(self.adb, html_dir=out_dir)
            self.assertEqual({r.package for r in rows},
                             {"com.example.vuln", "com.example.safe", "com.example.broken"})
            broken = next(r for r in rows if r.package == "com.example.broken")
            self.assertIsNone(broken.result)
            self.assertIn("not a valid APK", broken.error)
            table = format_table(rows)
            self.assertLess(table.index("com.example.vuln"), table.index("com.example.safe"))  # riskiest first
            self.assertTrue((Path(out_dir) / "com.example.vuln.html").is_file())
            summary = json.loads((Path(out_dir) / "summary.json").read_text())
            self.assertEqual(len(summary), 3)

    def test_find_adb_uses_sdk_folder(self):
        with tempfile.TemporaryDirectory() as sdk:
            exe = "adb.exe" if os.name == "nt" else "adb"
            tools = Path(sdk) / "platform-tools"
            tools.mkdir()
            (tools / exe).write_text("")
            with mock.patch("shutil.which", return_value=None), \
                    mock.patch.dict(os.environ, {"ANDROID_HOME": sdk}):
                self.assertEqual(find_adb(), str(tools / exe))


class MonitorTests(FakeAdbCase):
    def run_monitor(self, **kw):
        out = []
        alerts = monitor(self.adb, "com.example.vuln", out=out.append, sleep=lambda s: None, **kw)
        return alerts, "\n".join(out)

    def test_leaks_are_reported_once_and_masked(self):
        alerts, text = self.run_monitor()
        self.assertEqual(sorted(a.rule_id for a in alerts), ["ASL102", "ASL401", "ASL401", "ASL402", "ASL403"])
        for secret in ("Sup3rSecret99", "abcdef0123456789abcdef0123", "AKIAIOSFODNN7EXAMPLE", "abc123"):
            self.assertNotIn(secret, text)
        self.assertEqual(text.count("Sup***") + text.count("Su***"), 1)   # duplicate log line reported once
        self.assertIn("Monitoring com.example.vuln (process 4242)", text)

    def test_app_not_running(self):
        with self.assertRaises(AdbError) as ctx:
            monitor(self.adb, "com.example.safe", out=lambda s: None, wait_seconds=2, sleep=lambda s: None)
        self.assertIn("not running", str(ctx.exception))

    def test_waits_for_app_to_start(self):
        calls = {"n": 0}
        real = Adb.pid_of

        def flaky(adb_self, package):
            calls["n"] += 1
            return None if calls["n"] < 3 else real(adb_self, package)

        out = []
        with mock.patch.object(Adb, "pid_of", flaky):
            monitor(self.adb, "com.example.vuln", out=out.append, wait_seconds=5, sleep=lambda s: None)
        self.assertTrue(any("Waiting for com.example.vuln" in line for line in out))
        self.assertGreaterEqual(calls["n"], 3)

    def test_duration_stops_a_quiet_stream(self):
        ticks = iter(range(0, 1000))
        alerts = monitor(self.adb, "com.example.vuln", out=lambda s: None, sleep=lambda s: None,
                         duration=0, clock=lambda: next(ticks))
        self.assertEqual(alerts, [])


@unittest.skipIf(os.name == "nt", "the CLI tests use an executable wrapper script")
class DeviceCliTests(FakeAdbCase):
    def test_list(self):
        code, out, _ = run_cli("device", "list", "--adb", str(self.wrapper))
        self.assertEqual(code, 0)
        self.assertIn("emulator-5554 (device)", out)
        self.assertIn("com.example.vuln", out)

    def test_scan(self):
        code, out, _ = run_cli("device", "scan", "com.example.vuln", "--adb", str(self.wrapper), "--no-color")
        self.assertEqual(code, 1)
        self.assertIn("ASL103", out)
        code, out, _ = run_cli("device", "scan", "com.example.safe", "--adb", str(self.wrapper), "--no-color")
        self.assertEqual(code, 0)
        self.assertIn("0 finding(s)", out)

    def test_scan_all(self):
        code, out, _ = run_cli("device", "scan-all", "--adb", str(self.wrapper))
        self.assertEqual(code, 0)
        self.assertIn("PACKAGE", out)
        self.assertIn("com.example.safe", out)

    def test_monitor_exit_code_and_errors(self):
        code, out, _ = run_cli("device", "monitor", "com.example.vuln", "--adb", str(self.wrapper))
        self.assertEqual(code, 1)
        self.assertIn("5 unique leak(s) seen", out)
        code, _, err = run_cli("device", "monitor", "com.example.safe", "--adb", str(self.wrapper), "--wait", "0")
        self.assertEqual(code, 2)
        self.assertIn("not running", err)
        with mock.patch.dict(os.environ, {"FAKE_DEVICES": "none"}):
            code, _, err = run_cli("device", "list", "--adb", str(self.wrapper))
        self.assertEqual(code, 2)
        self.assertIn("no device", err)


if __name__ == "__main__":
    unittest.main()
