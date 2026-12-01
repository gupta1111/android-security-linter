"""Tests for the APK scanner and the live watch mode (standard library only).

The APKs are built here byte by byte (binary AndroidManifest.xml + DEX string table in a zip),
so no Android SDK is needed.  They are synthetic: good for testing the parsers and rules,
not installable on a phone.
"""
import contextlib
import io
import struct
import tempfile
import unittest
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path

from asl.apk_scan import scan_apk, string_hits
from asl.axml import AxmlError, decode_axml
from asl.cli import main
from asl.dex import DexError, dex_strings
from asl.models import Severity
from asl.scanner import Scanner
from asl.watch import diff_findings, snapshot, watch

NONE = 0xFFFFFFFF
ANDROID_NS = "http://schemas.android.com/apk/res/android"


# ------------------------------------------------------------------ test builders
def _align4(b: bytes) -> bytes:
    return b + b"\x00" * (-len(b) % 4)


def build_axml(tree, utf8=False) -> bytes:
    """tree = (tag, {attr: value}, [children]); 'android:x' keys use the android namespace."""
    strings = []

    def sid(x):
        if x not in strings:
            strings.append(x)
        return strings.index(x)

    prefix_id, uri_id = sid("android"), sid(ANDROID_NS)

    def chunk(kind, payload):
        return struct.pack("<HHIII", kind, 16, 16 + len(payload), 1, NONE) + payload

    parts = [chunk(0x0100, struct.pack("<II", prefix_id, uri_id))]

    def emit(el):
        tag, attrs, kids = el
        packed = b""
        for key, val in attrs.items():
            ns, name = NONE, key
            if key.startswith("android:"):
                ns, name = uri_id, key[len("android:"):]
            if isinstance(val, bool):
                raw, kind, data = NONE, 0x12, (0xFFFFFFFF if val else 0)
            elif isinstance(val, int):
                raw, kind, data = NONE, 0x10, val
            else:
                raw = sid(val)
                kind, data = 0x03, raw
            packed += struct.pack("<IIIHBBI", ns, sid(name), raw, 8, 0, kind, data)
        tid = sid(tag)
        parts.append(chunk(0x0102, struct.pack("<IIHHHHHH", NONE, tid, 20, 20, len(attrs), 0, 0, 0) + packed))
        for kid in kids:
            emit(kid)
        parts.append(chunk(0x0103, struct.pack("<II", NONE, tid)))

    emit(tree)
    parts.append(chunk(0x0101, struct.pack("<II", prefix_id, uri_id)))
    body = b"".join(parts)

    blobs = []
    for s in strings:
        if utf8:
            enc = s.encode("utf-8")
            blobs.append(_align4(bytes([len(s), len(enc)]) + enc + b"\x00"))
        else:
            blobs.append(_align4(struct.pack("<H", len(s)) + s.encode("utf-16-le") + b"\x00\x00"))
    offsets, cur = [], 0
    for b in blobs:
        offsets.append(cur)
        cur += len(b)
    blob = b"".join(blobs)
    n = len(strings)
    strings_start = 28 + 4 * n
    pool = (struct.pack("<HHIIIIII", 1, 28, strings_start + len(blob), n, 0, 0x100 if utf8 else 0,
                        strings_start, 0)
            + struct.pack(f"<{n}I", *offsets) + blob)
    return struct.pack("<HHI", 3, 8, 8 + len(pool) + len(body)) + pool + body


def build_dex(strs) -> bytes:
    header = bytearray(0x70)
    header[0:8] = b"dex\n035\x00"
    n, ids_off = len(strs), 0x70
    cur = ids_off + 4 * n
    entries, offsets = [], []
    for s in strs:
        e = bytes([len(s)]) + s.encode("utf-8") + b"\x00"  # strings here are shorter than 128
        offsets.append(cur)
        cur += len(e)
        entries.append(e)
    struct.pack_into("<II", header, 0x38, n, ids_off)
    return bytes(header) + struct.pack(f"<{n}I", *offsets) + b"".join(entries)


def make_apk(path, manifest, strings, netconfig=None, utf8=False):
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("AndroidManifest.xml", build_axml(manifest, utf8=utf8))
        z.writestr("classes.dex", build_dex(strings))
        if netconfig is not None:
            z.writestr("res/xml/network_security_config.xml", build_axml(netconfig))


LAUNCHER = ("activity", {"android:name": ".Main", "android:exported": True}, [
    ("intent-filter", {}, [
        ("action", {"android:name": "android.intent.action.MAIN"}, []),
        ("category", {"android:name": "android.intent.category.LAUNCHER"}, []),
    ])
])
INSECURE_MANIFEST = ("manifest", {"package": "com.example.vuln"}, [
    ("application", {"android:allowBackup": True, "android:debuggable": True,
                     "android:usesCleartextTraffic": True}, [
        ("service", {"android:name": ".SyncService", "android:exported": True}, []),
        LAUNCHER,
    ])
])
SAFE_MANIFEST = ("manifest", {"package": "com.example.safe"}, [
    ("application", {"android:allowBackup": False}, [
        LAUNCHER,
        ("service", {"android:name": ".Sync", "android:exported": False}, []),
    ])
])
INSECURE_NETCONFIG = ("network-security-config", {}, [
    ("base-config", {"cleartextTrafficPermitted": True}, [])
])
INSECURE_STRINGS = [
    "DES/CBC/PKCS5Padding", "AES/ECB/PKCS5Padding", "MD5", "AKIAIOSFODNN7EXAMPLE",
    "http://api.insecure.example.org/v1", "setAllowFileAccessFromFileURLs", "addJavascriptInterface",
    "http://schemas.android.com/apk/res/android", "hello world",
]
SAFE_STRINGS = ["AES/GCM/NoPadding", "SHA-256", "https://api.example.com/v1", "hello world"]


def run_cli(*argv):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(io.StringIO()):
        code = main(list(argv))
    return code, buf.getvalue()


# ------------------------------------------------------------------------ AXML / DEX
class BinaryFormatTests(unittest.TestCase):
    def test_axml_round_trip_utf16(self):
        xml = decode_axml(build_axml(INSECURE_MANIFEST))
        root = ET.fromstring(xml)
        app = root.find("application")
        self.assertEqual(app.get("{%s}debuggable" % ANDROID_NS), "true")
        self.assertEqual(app.find("service").get("{%s}name" % ANDROID_NS), ".SyncService")
        self.assertEqual(root.get("package"), "com.example.vuln")

    def test_axml_round_trip_utf8_pool(self):
        xml = decode_axml(build_axml(SAFE_MANIFEST, utf8=True))
        self.assertEqual(ET.fromstring(xml).find("application").get("{%s}allowBackup" % ANDROID_NS), "false")

    def test_axml_rejects_text_xml_and_truncated_data(self):
        with self.assertRaises(AxmlError):
            decode_axml(b"<manifest/>")
        with self.assertRaises(AxmlError):
            decode_axml(build_axml(SAFE_MANIFEST)[:60])

    def test_dex_strings(self):
        self.assertEqual(dex_strings(build_dex(["abc", "DES"])), ["abc", "DES"])

    def test_dex_rejects_garbage(self):
        with self.assertRaises(DexError):
            dex_strings(b"not a dex file" * 20)


# --------------------------------------------------------------------------- APK scan
class ApkScanTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.insecure = str(Path(cls.tmp.name) / "insecure.apk")
        cls.safe = str(Path(cls.tmp.name) / "safe.apk")
        make_apk(cls.insecure, INSECURE_MANIFEST, INSECURE_STRINGS, INSECURE_NETCONFIG)
        make_apk(cls.safe, SAFE_MANIFEST, SAFE_STRINGS)
        cls.result = scan_apk(cls.insecure)
        cls.ids = {f.rule_id for f in cls.result.findings}

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_insecure_apk_findings(self):
        expected = {"ASL001", "ASL002", "ASL003", "ASL004",      # manifest
                    "ASL020",                                     # network security config
                    "ASL102", "ASL103", "ASL104", "ASL105", "ASL124", "ASL110", "ASL111"}  # DEX strings
        self.assertEqual(expected - self.ids, set(), "missing detections")

    def test_launcher_not_flagged_but_exported_service_is(self):
        flagged = [f.snippet for f in self.result.findings if f.rule_id == "ASL004"]
        self.assertTrue(any(".SyncService" in s for s in flagged))
        self.assertFalse(any(".Main" in s for s in flagged))

    def test_secret_value_is_masked(self):
        for f in self.result.findings:
            self.assertNotIn("AKIAIOSFODNN7EXAMPLE", f.snippet + f.message)

    def test_harmless_namespace_url_is_ignored(self):
        urls = [f.snippet for f in self.result.findings if f.rule_id == "ASL124"]
        self.assertEqual(urls, ["http://api.insecure.example.org/v1"])

    def test_api_name_findings_are_reduced_severity(self):
        for f in self.result.findings:
            if f.rule_id in ("ASL110", "ASL111"):
                self.assertEqual(f.severity, Severity.LOW)

    def test_safe_apk_is_clean(self):
        result = scan_apk(self.safe)
        self.assertEqual([(f.rule_id, f.snippet) for f in result.findings], [])
        self.assertEqual(result.files_scanned, 2)

    def test_ignore_and_min_severity(self):
        self.assertNotIn("ASL001", {f.rule_id for f in scan_apk(self.insecure, ignore_rules=["asl001"]).findings})
        high = scan_apk(self.insecure, min_severity=Severity.HIGH).findings
        self.assertTrue(high)
        self.assertTrue(all(f.severity >= Severity.HIGH for f in high))

    def test_not_a_zip_raises(self):
        bad = Path(self.tmp.name) / "bad.apk"
        bad.write_bytes(b"this is not a zip")
        with self.assertRaises(ValueError):
            scan_apk(str(bad))

    def test_zip_without_manifest_gives_warning(self):
        path = Path(self.tmp.name) / "empty.apk"
        with zipfile.ZipFile(path, "w") as z:
            z.writestr("readme.txt", "hi")
        result = scan_apk(str(path))
        self.assertTrue(any("AndroidManifest" in w for w in result.warnings))

    def test_string_hits_deduplicates(self):
        self.assertEqual(len(string_hits(["DES", "DES", "DES"])), 1)

    def test_string_hits_ignore_safe_strings(self):
        self.assertEqual(string_hits(["AES", "AES/GCM/NoPadding", "SHA-256", "DESCRIPTION", "https://x.com"]), [])


class ApkCliTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.apk = str(Path(cls.tmp.name) / "insecure.apk")
        make_apk(cls.apk, INSECURE_MANIFEST, INSECURE_STRINGS, INSECURE_NETCONFIG)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_apk_command_fails_on_high(self):
        code, out = run_cli("apk", self.apk, "--no-color")
        self.assertEqual(code, 1)
        self.assertIn("ASL001", out)

    def test_scan_command_routes_apk_files(self):
        code, out = run_cli("scan", self.apk, "--no-color", "--fail-on", "none")
        self.assertEqual(code, 0)
        self.assertIn("ASL103", out)

    def test_apk_reports_written(self):
        with tempfile.TemporaryDirectory() as out_dir:
            code, _ = run_cli("apk", self.apk, "--format", "json,html", "--output-dir", out_dir,
                              "--fail-on", "none", "--quiet")
            self.assertEqual(code, 0)
            self.assertTrue((Path(out_dir) / "report.json").is_file())
            self.assertTrue((Path(out_dir) / "report.html").is_file())

    def test_bad_apk_and_missing_file_return_two(self):
        bad = Path(self.tmp.name) / "bad.apk"
        bad.write_bytes(b"nope")
        self.assertEqual(run_cli("apk", str(bad))[0], 2)
        self.assertEqual(run_cli("apk", str(Path(self.tmp.name) / "missing.apk"))[0], 2)


# ------------------------------------------------------------------------ watch mode
class WatchTests(unittest.TestCase):
    def test_diff_findings(self):
        with tempfile.TemporaryDirectory() as tmp:
            f = Path(tmp) / "A.java"
            f.write_text('Cipher.getInstance("DES");\n')
            before = Scanner().scan(tmp).findings
            f.write_text('Cipher.getInstance("DES");\nMessageDigest.getInstance("MD5");\n')
            after = Scanner().scan(tmp).findings
            added, removed = diff_findings(before, after)
            self.assertEqual([x.rule_id for x in added], ["ASL105"])
            self.assertEqual(removed, [])
            added, removed = diff_findings(after, before)
            self.assertEqual(added, [])
            self.assertEqual([x.rule_id for x in removed], ["ASL105"])

    def test_diff_ignores_line_shifts(self):
        with tempfile.TemporaryDirectory() as tmp:
            f = Path(tmp) / "A.java"
            f.write_text('Cipher.getInstance("DES");\n')
            before = Scanner().scan(tmp).findings
            f.write_text('// a new comment line\n\nCipher.getInstance("DES");\n')
            added, removed = diff_findings(before, Scanner().scan(tmp).findings)
            self.assertEqual((added, removed), ([], []))

    def test_editing_a_flagged_line_is_not_new_plus_fixed(self):
        with tempfile.TemporaryDirectory() as tmp:
            f = Path(tmp) / "A.java"
            f.write_text('void f() { Cipher.getInstance("DES"); }\n')
            before = Scanner().scan(tmp).findings
            # same weak cipher, but the line itself changed and a hard-coded password was added to it
            f.write_text('String password = "Sup3rS3cretPw1"; void f() { Cipher.getInstance("DES"); }\n')
            added, removed = diff_findings(before, Scanner().scan(tmp).findings)
            self.assertEqual([x.rule_id for x in added], ["ASL101"])
            self.assertEqual(removed, [])

    def test_two_identical_findings_one_fixed(self):
        with tempfile.TemporaryDirectory() as tmp:
            f = Path(tmp) / "A.java"
            f.write_text('Cipher.getInstance("DES");\nCipher.getInstance("DES");\n')
            before = Scanner().scan(tmp).findings
            f.write_text('Cipher.getInstance("DES");\n')
            added, removed = diff_findings(before, Scanner().scan(tmp).findings)
            self.assertEqual(added, [])
            self.assertEqual(len(removed), 1)

    def test_snapshot_detects_edits_and_new_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            a = Path(tmp) / "A.java"
            a.write_text("class A {}\n")
            scanner = Scanner()
            first = snapshot(scanner, tmp)
            self.assertEqual(snapshot(scanner, tmp), first)
            a.write_text("class A { int x; }\n")
            self.assertNotEqual(snapshot(scanner, tmp), first)
            (Path(tmp) / "B.kt").write_text("class B\n")
            self.assertIn("B.kt", snapshot(scanner, tmp))
            (Path(tmp) / "notes.txt").write_text("ignored")
            self.assertNotIn("notes.txt", snapshot(scanner, tmp))

    def test_live_session_new_then_fixed(self):
        """Simulates: clean project -> developer writes insecure code -> developer fixes it."""
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "Crypto.java"
            src.write_text("class Crypto {}\n")
            steps = [
                lambda: src.write_text('class Crypto { void f() throws Exception { Cipher.getInstance("DES"); } }\n'),
                lambda: src.write_text('class Crypto { void f() throws Exception { Cipher.getInstance("AES/GCM/NoPadding"); } }\n'),
            ]
            output, published = [], []

            def fake_sleep(_seconds):
                steps.pop(0)()

            final = watch(tmp, Scanner(), interval=0.01, out=output.append,
                          on_result=lambda r: published.append(len(r.findings)),
                          max_cycles=2, sleep=fake_sleep)
            text = "\n".join(output)
            self.assertIn("+ NEW", text)
            self.assertIn("ASL103", text)
            self.assertIn("- FIXED", text)
            self.assertEqual(published, [0, 1, 0])  # initial scan, after insecure edit, after fix
            self.assertEqual(final.findings, [])

    def test_unchanged_project_prints_nothing_new(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "A.java").write_text("class A {}\n")
            output = []
            watch(tmp, Scanner(), out=output.append, max_cycles=3, sleep=lambda s: None)
            self.assertEqual(len(output), 1)  # only the initial report

    def test_watch_cli_rejects_bad_arguments(self):
        self.assertEqual(run_cli("watch", "/definitely/not/here")[0], 2)
        self.assertEqual(run_cli("watch", ".", "--interval", "0")[0], 2)
        self.assertEqual(run_cli("watch", ".", "--min-severity", "banana")[0], 2)

    def test_html_auto_refresh_option(self):
        from asl.reporters import to_html
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "A.java").write_text("class A {}\n")
            result = Scanner().scan(tmp)
        self.assertIn('http-equiv="refresh" content="2"', to_html(result, refresh_seconds=2))
        self.assertNotIn("http-equiv", to_html(result))


if __name__ == "__main__":
    unittest.main()
