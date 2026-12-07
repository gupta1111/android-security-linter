"""Tests for asl/live_dashboard.py, asl/live_demo.py and tools/enable_pip_commands.py.
Run from the repo root:  python3 -m unittest tests.test_live -v
"""
import csv
import http.client
import importlib.util
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))
from asl import live_dashboard as live  # noqa: E402
from asl import live_demo, sarif_markdown  # noqa: E402
import enable_pip_commands as pipcmd  # noqa: E402

TOOL = str(ROOT / "tools" / "asl_live.py")
BAD = 'class A { void f(){ Object c = new NullCipher(); } }\n'
GOOD = 'class A { void f(){ } }\n'
_n = [0]


def write(path, text, bump=0):
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="") as fh:
        fh.write(text)
    _n[0] += 1
    t = time.time() + bump + _n[0] * 0.01        # make sure mtime differs even on coarse filesystems
    os.utime(path, (t, t))


def run_cli(*args):
    return subprocess.run([sys.executable, TOOL, *args], capture_output=True, text=True)


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.rules = live.load_rules()

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def engine(self, **kw):
        kw.setdefault("history_path", None)
        return live.Engine(self.tmp, self.rules, **kw)


# --------------------------------------------------------------------------- scanning
class TestScanFile(Base):
    def test_finds_and_reports_line(self):
        f = self.tmp / "A.java"
        write(f, "x\n" + BAD)
        res = live.scan_file(str(f), "A.java", self.rules)
        self.assertEqual([r["id"] for r in res], ["EXT005"])
        self.assertEqual(res[0]["line"], 2)

    def test_ignore_comments(self):
        f = self.tmp / "A.java"
        write(f, "// asl-ignore: EXT005\n" + BAD)
        self.assertEqual(live.scan_file(str(f), "A.java", self.rules), [])
        write(f, BAD.rstrip() + " // asl-ignore\n")
        self.assertEqual(live.scan_file(str(f), "A.java", self.rules), [])
        write(f, "// asl-ignore: EXT999\n" + BAD)
        self.assertEqual(len(live.scan_file(str(f), "A.java", self.rules)), 1)

    def test_comment_written_by_the_tool_is_recognised_by_the_scanner(self):
        f = self.tmp / "A.java"
        for comment in ("// asl-ignore: EXT005  (demo, reason here)",):
            write(f, comment + "\n" + BAD)
            self.assertEqual(live.scan_file(str(f), "A.java", self.rules), [])
        m = self.tmp / "AndroidManifest.xml"
        write(m, '<!-- asl-ignore: EXT014  (test build) -->\n<application android:testOnly="true"/>\n')
        self.assertEqual(live.scan_file(str(m), "AndroidManifest.xml", self.rules), [])

    def test_glob_limits_rules_to_file_type(self):
        f = self.tmp / "notes.txt"
        write(f, BAD)
        self.assertEqual(live.scan_file(str(f), "notes.txt", self.rules), [])
        m = self.tmp / "AndroidManifest.xml"
        write(m, '<application android:testOnly="true"/>')
        self.assertEqual([r["id"] for r in live.scan_file(str(m), "AndroidManifest.xml", self.rules)], ["EXT014"])

    def test_duplicate_lines_get_distinct_fingerprints(self):
        f = self.tmp / "A.java"
        write(f, BAD + BAD)
        fps = [r["fp"] for r in live.scan_file(str(f), "A.java", self.rules)]
        self.assertEqual(len(set(fps)), 2)

    def test_builtin_pack_equals_json_file(self):
        a = live.load_rules()
        b = live.load_rules(ROOT / "examples" / "asl-extra-rules.json")
        self.assertEqual([r["id"] for r in a], [r["id"] for r in b])


# --------------------------------------------------------------------------- real-time engine
class TestEngineRealTime(Base):
    def test_new_fixed_removed_events(self):
        a = self.tmp / "src" / "A.java"
        write(a, GOOD)
        eng = self.engine()
        self.assertTrue(eng.poll())
        self.assertEqual(eng.snapshot()["total"], 0)
        self.assertFalse(eng.poll(), "nothing changed")
        write(a, BAD, bump=2)
        self.assertTrue(eng.poll())
        snap = eng.snapshot()
        self.assertEqual((snap["total"], snap["events"][0]["kind"], snap["counts"]["high"]), (1, "new", 1))
        write(a, GOOD, bump=4)
        eng.poll()
        self.assertEqual(eng.snapshot()["events"][0]["kind"], "fixed")
        write(a, BAD, bump=6)
        eng.poll()
        a.unlink()
        eng.poll()
        self.assertEqual(eng.snapshot()["total"], 0)
        self.assertEqual(eng.snapshot()["events"][0]["kind"], "fixed")

    def test_moving_a_line_is_not_a_new_finding(self):
        a = self.tmp / "A.java"
        write(a, BAD)
        eng = self.engine()
        eng.poll()
        n = len(eng.snapshot()["events"])
        write(a, "// comment\n" + BAD, bump=2)
        eng.poll()
        self.assertEqual(len(eng.snapshot()["events"]), n)
        self.assertEqual(eng.snapshot()["findings"][0]["line"], 2)

    def test_skips_build_dirs(self):
        write(self.tmp / "build" / "gen" / "A.java", BAD)
        eng = self.engine()
        eng.poll()
        self.assertEqual(eng.snapshot()["total"], 0)

    def test_baseline_hides_known_findings_only(self):
        a = self.tmp / "A.java"
        write(a, BAD)
        eng = self.engine()
        eng.poll()
        fp = eng.snapshot()["findings"][0]["fp"]
        eng2 = self.engine(baseline=[fp])
        eng2.poll()
        self.assertEqual((eng2.snapshot()["total"], eng2.snapshot()["suppressed"]), (0, 1))
        write(a, BAD + 'x = Cipher.getInstance("AES");\n', bump=2)
        eng2.poll()
        self.assertEqual([f["id"] for f in eng2.snapshot()["findings"]], ["EXT020"])

    def test_parse_sarif(self):
        sarif = {"runs": [{"tool": {"driver": {"rules": [{"id": "R1", "shortDescription": {"text": "T"},
                 "properties": {"security-severity": "9.5", "tags": ["CWE-79"]}}]}},
                 "results": [{"ruleId": "R1", "level": "error", "message": {"text": "m"},
                              "locations": [{"physicalLocation": {"artifactLocation": {"uri": str(self.tmp / "x.kt")},
                                                                  "region": {"startLine": 7}}}]}]}]}
        f = live.parse_sarif(sarif, self.tmp)[0]
        self.assertEqual((f["severity"], f["file"], f["line"], f["cwe"]), ("critical", "x.kt", 7, "CWE-79"))


# --------------------------------------------------------------------------- score and trend
class TestScore(Base):
    def test_formula(self):
        self.assertEqual(live.compute_score({}), 100)
        self.assertEqual(live.compute_score({"high": 1}), 92)          # 100 * 0.99^8
        self.assertEqual(live.compute_score({"info": 50}), 100)        # info costs nothing
        self.assertLess(live.compute_score({"critical": 1}), live.compute_score({"high": 1}))
        self.assertLess(live.compute_score({"high": 3}), live.compute_score({"high": 2}))
        self.assertGreaterEqual(live.compute_score({"critical": 500}), 0)

    def test_grades(self):
        self.assertEqual([live.grade_for(s) for s in (100, 90, 89, 75, 74, 60, 59, 40, 39, 0)],
                         ["A", "A", "B", "B", "C", "C", "D", "D", "F", "F"])

    def test_snapshot_score_follows_findings(self):
        a = self.tmp / "A.java"
        write(a, GOOD)
        eng = self.engine()
        eng.poll()
        self.assertEqual((eng.snapshot()["score"], eng.snapshot()["grade"]), (100, "A"))
        write(a, BAD, bump=2)
        eng.poll()
        self.assertEqual(eng.snapshot()["score"], 92)
        write(a, GOOD, bump=4)
        eng.poll()
        self.assertEqual(eng.snapshot()["score"], 100)

    def test_history_records_changes_and_persists(self):
        hp = self.tmp / "home" / "h.json"
        proj = self.tmp / "proj"
        a = proj / "A.java"
        write(a, GOOD)
        e1 = live.Engine(proj, self.rules, history_path=hp)
        e1.poll()
        write(a, BAD, bump=2)
        e1.poll()
        write(a, GOOD, bump=4)
        e1.poll()
        self.assertEqual([p[1] for p in e1.snapshot()["history"]], [100, 92, 100])
        e1._save_history(force=True)
        e2 = live.Engine(proj, self.rules, history_path=hp)       # a new session
        self.assertEqual([p[1] for p in e2.snapshot()["history"]], [100, 92, 100])
        e2.poll()                                                 # unchanged score: no duplicate point
        self.assertEqual(len(e2.snapshot()["history"]), 3)

    def test_history_survives_corrupt_file(self):
        hp = self.tmp / "h.json"
        hp.write_text("{not json")
        eng = live.Engine(self.tmp, self.rules, history_path=hp)
        eng.poll()
        self.assertEqual(eng.snapshot()["history"][0][1], 100)


# --------------------------------------------------------------------------- exports
class TestExports(Base):
    def setUp(self):
        super().setUp()
        write(self.tmp / "app" / "A.java", BAD + 'Cipher.getInstance("AES");\n')
        write(self.tmp / "app" / "AndroidManifest.xml", '<application android:testOnly="true"/>\n')
        self.eng = self.engine()
        self.eng.poll()
        self.snap = self.eng.snapshot()

    def test_sarif_is_valid_and_round_trips(self):
        sarif = live.to_sarif(self.snap["findings"])
        self.assertEqual(sarif["version"], "2.1.0")
        results = sarif["runs"][0]["results"]
        self.assertEqual(len(results), 3)
        self.assertTrue(all(r["locations"][0]["physicalLocation"]["region"]["startLine"] >= 1 for r in results))
        md = sarif_markdown.render(sarif)                      # the Markdown tool can read it
        self.assertIn("EXT005", md)
        back = live.parse_sarif(sarif, self.tmp)               # and so can the dashboard
        self.assertEqual({f["id"] for f in back}, {"EXT005", "EXT020", "EXT014"})
        self.assertEqual({f["severity"] for f in back if f["id"] == "EXT014"}, {"medium"})

    def test_csv_is_parseable_and_formula_safe(self):
        findings = [dict(self.snap["findings"][0], text='=HYPERLINK("http://evil","x")', title="a,b\"c")]
        rows = list(csv.reader(io.StringIO(live.to_csv(findings))))
        self.assertEqual(rows[0][0], "severity")
        self.assertTrue(rows[1][6].startswith("'="))
        self.assertEqual(rows[1][2], 'a,b"c')

    def test_markdown_has_score(self):
        md = live.to_markdown(self.snap)
        self.assertIn(f"{self.snap['score']}/100", md)
        self.assertIn("EXT005", md)


# --------------------------------------------------------------------------- ignore / undo / editor
class TestActions(Base):
    def test_ignore_then_undo_restores_exact_bytes(self):
        a = self.tmp / "A.java"
        original = "class A {\n    void f(){ Object c = new NullCipher(); }\n}\n"
        write(a, original)
        eng = self.engine()
        eng.poll()
        fp = eng.snapshot()["findings"][0]["fp"]
        res = eng.ignore_finding(fp, "test only")
        self.assertTrue(res["ok"])
        text = a.read_text()
        self.assertIn("    // asl-ignore: EXT005  (test only)\n    void f()", text)       # indent kept, line above
        self.assertEqual(eng.snapshot()["total"], 0)
        self.assertEqual(eng.snapshot()["events"][0]["kind"], "ignored")
        eng.undo_ignore()
        self.assertEqual(a.read_bytes(), original.encode())
        self.assertEqual(eng.snapshot()["total"], 1)
        with self.assertRaises(live.ActionError):
            eng.undo_ignore()                                  # nothing left to undo

    def test_crlf_files_keep_crlf(self):
        a = self.tmp / "A.java"
        write(a, "class A {\r\n  void f(){ new NullCipher(); }\r\n}\r\n")
        eng = self.engine()
        eng.poll()
        eng.ignore_finding(eng.snapshot()["findings"][0]["fp"], "x")
        raw = a.read_bytes()
        self.assertEqual(raw.count(b"\r\n"), 4)
        self.assertNotIn(b"\n", raw.replace(b"\r\n", b""))

    def test_refuses_when_line_changed_since_scan(self):
        a = self.tmp / "A.java"
        write(a, "x\n" + BAD)
        eng = self.engine()
        eng.poll()
        fp = eng.snapshot()["findings"][0]["fp"]
        write(a, "y\nSomethingElse();\n", bump=5)              # edited, not yet re-polled
        with self.assertRaises(live.ActionError) as cm:
            eng.ignore_finding(fp, "x")
        self.assertEqual(cm.exception.status, 409)
        self.assertEqual(a.read_text(), "y\nSomethingElse();\n")      # untouched

    def test_xml_comment_only_where_it_is_valid(self):
        m = self.tmp / "AndroidManifest.xml"
        write(m, '<manifest>\n  <application android:testOnly="true"/>\n</manifest>\n')
        eng = self.engine()
        eng.poll()
        eng.ignore_finding(eng.snapshot()["findings"][0]["fp"], "build -- test")
        self.assertIn("  <!-- asl-ignore: EXT014  (build - - test) -->\n  <application", m.read_text())
        # attribute on its own line inside a tag: a comment there would break the XML
        write(m, '<manifest>\n  <application\n      android:testOnly="true"\n      android:label="x"/>\n</manifest>\n', bump=5)
        eng.poll()
        before = m.read_text()
        with self.assertRaises(live.ActionError) as cm:
            eng.ignore_finding(eng.snapshot()["findings"][0]["fp"], "x")
        self.assertEqual(cm.exception.status, 409)
        self.assertEqual(m.read_text(), before)

    def test_reason_cannot_break_out_of_the_comment(self):
        a = self.tmp / "A.java"
        write(a, BAD)
        eng = self.engine()
        eng.poll()
        eng.ignore_finding(eng.snapshot()["findings"][0]["fp"], "ok\nSystem.exit(0); /* x */ */")
        lines = a.read_text().splitlines()
        self.assertEqual(len(lines), 2)
        self.assertTrue(lines[0].startswith("// asl-ignore: EXT005"))

    def test_safe_path_blocks_traversal(self):
        eng = self.engine()
        outside = self.tmp.parent / "outside.txt"
        outside.write_text("x")
        try:
            for bad in ("../outside.txt", "..\\outside.txt", str(outside), "", None, "a\x00b"):
                with self.assertRaises(live.ActionError):
                    eng._safe_path(bad)
        finally:
            outside.unlink()

    def test_open_in_editor_runs_the_configured_command(self):
        stub, out = self.tmp / "stub.py", self.tmp / "out.txt"
        stub.write_text("import sys\nopen(sys.argv[1], 'w').write(sys.argv[2])\n")
        a = self.tmp / "src" / "A.java"
        write(a, GOOD)
        eng = self.engine(editor=[sys.executable, str(stub), str(out), "{file}:{line}"])
        eng.open_in_editor("src/A.java", 7)
        for _ in range(100):
            if out.exists() and out.read_text():
                break
            time.sleep(0.05)
        self.assertEqual(out.read_text(), f"{a.resolve()}:7")
        with self.assertRaises(live.ActionError):
            eng.open_in_editor("../../etc/passwd", 1)
        with self.assertRaises(live.ActionError) as cm:
            self.engine().open_in_editor("src/A.java", 1)      # no editor configured
        self.assertEqual(cm.exception.status, 409)

    def test_resolve_editor(self):
        self.assertIsNone(live._resolve_editor("none"))
        live._resolve_editor("auto")                           # must not raise
        with self.assertRaises(ValueError):
            live._resolve_editor("definitely-not-a-real-program --x")


# --------------------------------------------------------------------------- full ASL scan plumbing
FAKE_MAIN = (
    "import json, sys\n"
    "out = sys.argv[sys.argv.index('--output-dir') + 1]\n"
    "root = sys.argv[sys.argv.index('scan') + 1]\n"
    "sarif = {'version': '2.1.0', 'runs': [{'tool': {'driver': {'name': 'fake', 'rules': [\n"
    "  {'id': 'FAKE1', 'shortDescription': {'text': 'Fake finding'}, 'properties': {'security-severity': '8.0'}}]}},\n"
    "  'results': [{'ruleId': 'FAKE1', 'level': 'error', 'message': {'text': 'fake message'},\n"
    "    'locations': [{'physicalLocation': {'artifactLocation': {'uri': 'src/B.java'}, 'region': {'startLine': 2}}}]}]}]}\n"
    "open(out + '/report.sarif', 'w').write(json.dumps(sarif))\n")


class TestFullScanPlumbing(Base):
    """Uses a stand-in `asl` package so the subprocess, flags, SARIF merge and ignore rules are checked."""

    def setUp(self):
        super().setUp()
        self.fake = self.tmp / "fake"
        (self.fake / "asl").mkdir(parents=True)
        (self.fake / "asl" / "__init__.py").write_text("")
        (self.fake / "asl" / "__main__.py").write_text(FAKE_MAIN)
        self.proj = self.tmp / "proj"
        write(self.proj / "src" / "B.java", "class B {\n    int x = 1;\n}\n")

    def test_merges_findings_and_scores_them(self):
        eng = live.Engine(self.proj, self.rules, use_asl=True, asl_dir=self.fake, history_path=None)
        eng.poll()
        found, status = eng._run_asl_once()
        self.assertEqual(status, "ok")
        self.assertEqual((found[0]["id"], found[0]["severity"], found[0]["file"], found[0]["line"]),
                         ("FAKE1", "high", "src/B.java", 2))
        eng.asl_findings = found
        self.assertEqual(eng.snapshot()["score"], 92)
        self.assertEqual(eng.snapshot()["findings"][0]["source"], "asl")

    def test_asl_finding_can_be_ignored_only_if_file_not_changed_since_scan(self):
        eng = live.Engine(self.proj, self.rules, use_asl=True, asl_dir=self.fake, history_path=None)
        eng.poll()
        eng._asl_started = time.time() + 5            # scan "started" after the last edit
        eng.asl_findings, _ = eng._run_asl_once()
        fp = eng.asl_findings[0]["fp"]
        eng._asl_started = 1.0                        # scan "started" long before the file's last edit
        with self.assertRaises(live.ActionError) as cm:
            eng.ignore_finding(fp, "x")
        self.assertEqual(cm.exception.status, 409)
        eng._asl_started = time.time() + 5
        eng.ignore_finding(fp, "reviewed")
        self.assertIn("    // asl-ignore: FAKE1  (reviewed)\n    int x", (self.proj / "src" / "B.java").read_text())

    def test_failure_is_reported_not_raised(self):
        (self.fake / "asl" / "__main__.py").write_text("import sys\nsys.exit(3)\n")
        eng = live.Engine(self.proj, self.rules, use_asl=True, asl_dir=self.fake, history_path=None)
        found, status = eng._run_asl_once()
        self.assertIsNone(found)
        self.assertIn("no SARIF", status)


# --------------------------------------------------------------------------- HTTP server
class TestServer(Base):
    def setUp(self):
        super().setUp()
        write(self.tmp / "A.java", BAD)
        self.eng = self.engine()
        self.eng.poll()
        self.srv = live.make_server(self.eng, "127.0.0.1", 0)
        self.port = self.srv.server_address[1]
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def tearDown(self):
        self.eng.stop.set()
        with self.eng.cond:
            self.eng.cond.notify_all()
        self.srv.shutdown()
        self.srv.server_close()
        super().tearDown()

    def req(self, method, path, body=None, headers=None):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        h = dict(headers or {})
        data = None
        if body is not None:
            data = json.dumps(body)
            h.setdefault("Content-Type", "application/json")
        c.request(method, path, body=data, headers=h)
        r = c.getresponse()
        text = r.read().decode()
        return r.status, text, r

    def post(self, path, body, token=True, **headers):
        if token:
            headers["X-ASL-Token"] = self.eng.token
        return self.req("POST", path, body, headers)

    def test_page_state_and_token(self):
        st, body, r = self.req("GET", "/")
        self.assertEqual(st, 200)
        self.assertIn(self.eng.token, body)
        self.assertNotIn("__TOKEN__", body)
        self.assertIn("default-src 'none'", r.getheader("Content-Security-Policy"))
        st, body, _ = self.req("GET", "/api/state")
        s = json.loads(body)
        self.assertEqual((s["total"], s["score"], s["grade"]), (1, 92, "A"))
        self.assertIn("abs", s["findings"][0])
        self.assertNotIn(self.eng.token, body)                 # the token never appears in the data API
        self.assertEqual(self.req("GET", "/nope")[0], 404)

    def test_rejects_foreign_host_header(self):
        self.assertEqual(self.req("GET", "/api/state", headers={"Host": "evil.example.com"})[0], 403)
        self.assertEqual(self.req("GET", "/api/state", headers={"Host": f"localhost:{self.port}"})[0], 200)
        self.assertEqual(self.post("/api/undo", {}, Host="evil.example.com")[0], 403)

    def test_actions_need_token_json_and_local_origin(self):
        fp = self.eng.snapshot()["findings"][0]["fp"]
        self.assertEqual(self.post("/api/ignore", {"fp": fp}, token=False)[0], 403)
        self.assertEqual(self.post("/api/ignore", {"fp": fp}, token=False, **{"X-ASL-Token": "wrong"})[0], 403)
        self.assertEqual(self.post("/api/ignore", {"fp": fp}, Origin="http://evil.example.com")[0], 403)
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        c.request("POST", "/api/ignore", body="fp=1", headers={"X-ASL-Token": self.eng.token,
                                                              "Content-Type": "text/plain"})
        self.assertEqual(c.getresponse().status, 415)
        self.assertEqual(self.req("GET", "/api/ignore")[0], 404)         # actions are POST only
        self.assertEqual((self.tmp / "A.java").read_text(), BAD)          # nothing above changed the file
        self.assertEqual(self.post("/api/nope", {})[0], 404)
        self.assertEqual(self.post("/api/ignore", {"fp": "doesnotexist"})[0], 404)

    def test_ignore_and_undo_over_http(self):
        fp = self.eng.snapshot()["findings"][0]["fp"]
        st, body, _ = self.post("/api/ignore", {"fp": fp, "reason": "from test"},
                                Origin=f"http://127.0.0.1:{self.port}")
        self.assertEqual(st, 200, body)
        self.assertTrue(json.loads(body)["ok"])
        self.assertIn("asl-ignore: EXT005", (self.tmp / "A.java").read_text())
        self.assertEqual(json.loads(self.req("GET", "/api/state")[1])["total"], 0)
        st, body, _ = self.post("/api/undo", {})
        self.assertEqual(st, 200, body)
        self.assertEqual((self.tmp / "A.java").read_text(), BAD)

    def test_export_endpoints(self):
        for fmt, ctype, needle in (("md", "text/markdown", "EXT005"), ("csv", "text/csv", "EXT005"),
                                   ("json", "application/json", "EXT005"), ("sarif", "application/sarif+json", "2.1.0")):
            st, body, r = self.req("GET", f"/export?fmt={fmt}")
            self.assertEqual(st, 200, fmt)
            self.assertIn(ctype, r.getheader("Content-Type"))
            self.assertIn(f".{fmt}", r.getheader("Content-Disposition"))
            self.assertIn(needle, body)
        self.assertEqual(self.req("GET", "/export?fmt=exe")[0], 400)
        self.assertEqual(self.req("GET", "/export?fmt=md", headers={"Host": "evil.com"})[0], 403)

    def test_sse_pushes_on_change(self):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=8)
        c.request("GET", "/events")
        r = c.getresponse()
        self.assertEqual(r.getheader("Content-Type"), "text/event-stream")
        first = r.fp.readline().decode()
        self.assertTrue(first.startswith("data: "))
        r.fp.readline()
        write(self.tmp / "B.java", BAD, bump=2)
        self.eng.poll()
        second = r.fp.readline().decode()
        self.assertGreater(int(second[6:]), int(first[6:]))
        c.close()


# --------------------------------------------------------------------------- CLI
class TestCli(Base):
    def test_once_exit_codes_and_score_line(self):
        write(self.tmp / "A.java", BAD)
        r = run_cli(str(self.tmp), "--once", "--no-asl")
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("EXT005", r.stdout)
        self.assertIn("Security score: 92/100 (grade A)", r.stdout)
        self.assertEqual(run_cli(str(self.tmp), "--once", "--no-asl", "--fail-on", "none").returncode, 0)
        write(self.tmp / "A.java", GOOD, bump=2)
        r = run_cli(str(self.tmp), "--once", "--no-asl")
        self.assertEqual(r.returncode, 0)
        self.assertIn("100/100", r.stdout)

    def test_min_score_gate(self):
        write(self.tmp / "A.java", BAD)
        ok = run_cli(str(self.tmp), "--once", "--no-asl", "--fail-on", "none", "--min-score", "90")
        self.assertEqual(ok.returncode, 0, ok.stderr)
        low = run_cli(str(self.tmp), "--once", "--no-asl", "--fail-on", "none", "--min-score", "95")
        self.assertEqual(low.returncode, 1)
        self.assertIn("below the required minimum", low.stderr)

    def test_json_output_and_bad_args(self):
        write(self.tmp / "A.java", BAD)
        r = run_cli(str(self.tmp), "--once", "--no-asl", "--format", "json")
        self.assertEqual(json.loads(r.stdout)[0]["id"], "EXT005")
        self.assertEqual(run_cli(str(self.tmp / "missing"), "--once").returncode, 2)
        self.assertEqual(run_cli(str(self.tmp), "--once", "--rules", str(self.tmp / "no.json")).returncode, 2)

    def test_module_entry_point_matches_wrapper(self):
        write(self.tmp / "A.java", BAD)
        r = subprocess.run([sys.executable, "-m", "asl.live_dashboard", str(self.tmp), "--once", "--no-asl"],
                           capture_output=True, text=True, cwd=ROOT)
        self.assertEqual(r.returncode, 1, r.stderr)
        self.assertIn("EXT005", r.stdout)

    def test_baseline_roundtrip(self):
        write(self.tmp / "A.java", BAD)
        bl = self.tmp / "bl.json"
        self.assertEqual(run_cli(str(self.tmp), "--write-baseline", str(bl), "--no-asl").returncode, 0)
        self.assertEqual(run_cli(str(self.tmp), "--once", "--no-asl", "--baseline", str(bl)).returncode, 0)
        write(self.tmp / "B.java", BAD, bump=2)
        self.assertEqual(run_cli(str(self.tmp), "--once", "--no-asl", "--baseline", str(bl)).returncode, 1)

    @unittest.skipUnless(shutil.which("git"), "git not installed")
    def test_staged_only_and_hook(self):
        env = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@t", GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@t")
        g = lambda *a: subprocess.run(["git", *a], cwd=self.tmp, capture_output=True, text=True, env=env)
        g("init", "-q")
        write(self.tmp / "Bad.java", BAD)
        write(self.tmp / "Good.java", GOOD)
        g("add", "Good.java")
        self.assertEqual(run_cli(str(self.tmp), "--once", "--staged").returncode, 0)
        g("add", "Bad.java")
        self.assertEqual(run_cli(str(self.tmp), "--once", "--staged").returncode, 1)
        self.assertEqual(run_cli(str(self.tmp), "--install-hook").returncode, 0)
        hook = self.tmp / ".git" / "hooks" / "pre-commit"
        self.assertTrue(os.access(hook, os.X_OK))
        self.assertIn(Path(sys.executable).resolve().as_posix(), hook.read_text())
        self.assertEqual(run_cli(str(self.tmp), "--install-hook").returncode, 2)
        self.assertNotEqual(g("commit", "-m", "x").returncode, 0, "hook should block the commit")
        g("reset", "-q", "Bad.java")
        self.assertEqual(g("commit", "-m", "ok").returncode, 0)


# --------------------------------------------------------------------------- scripted demo
class TestDemo(Base):
    def test_script_produces_new_ignored_fixed_and_a_rising_score(self):
        root = live_demo.build_project(self.tmp)
        eng = live.Engine(root, self.rules, history_path=None)
        scores, said = [], []

        def say(msg):
            said.append(msg)
            scores.append(eng.snapshot()["score"])

        live_demo.run_script(eng, root, say=say, sleep=lambda s: None, poll=eng.poll)
        kinds = {e["kind"] for e in eng.snapshot()["events"]}
        self.assertEqual(kinds, {"new", "ignored", "fixed"})
        self.assertEqual(eng.snapshot()["total"], 0, [f["id"] + " " + f["file"] for f in eng.snapshot()["findings"]])
        self.assertEqual(eng.snapshot()["score"], 100)
        self.assertEqual(len(said), 7)
        self.assertLess(min(scores), scores[0], "score should drop when the new bugs arrive")
        self.assertGreater(scores[-1], scores[0], "score should end higher than it started")

    def test_start_project_has_findings_of_mixed_severity(self):
        root = live_demo.build_project(self.tmp)
        eng = live.Engine(root, self.rules, history_path=None)
        eng.poll()
        sev = {f["severity"] for f in eng.snapshot()["findings"]}
        self.assertTrue({"high", "medium", "low"} <= sev, sev)

    def test_cli_runs_with_no_browser_and_exits_on_interrupt(self):
        p = subprocess.Popen([sys.executable, "-m", "asl.live_demo", "--no-browser", "--speed", "50",
                              "--start-delay", "0.2", "--port", "0"],
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, cwd=ROOT)
        out = ""
        t0 = time.time()
        while time.time() - t0 < 25 and "DONE." not in out:
            line = p.stdout.readline()
            if not line:
                break
            out += line
        p.terminate()
        p.wait(10)
        self.assertIn("Dashboard: http://127.0.0.1:", out)
        self.assertIn("DONE.", out)
        self.assertIn("NEW", out)
        self.assertIn("IGNORED", out)
        self.assertIn("FIXED", out)


# --------------------------------------------------------------------------- pip support
SCRIPTS_ONLY = '[project]\nname = "x"\nversion = "1"\n\n[project.scripts]\nasl = "asl.cli:main"\n\n[tool.other]\na = 1\n'


class TestPipHelper(unittest.TestCase):
    def test_adds_to_existing_scripts_table(self):
        new, msg = pipcmd.patch(SCRIPTS_ONLY)
        self.assertIn('asl-live = "asl.live_dashboard:main"', new)
        self.assertIn('asl = "asl.cli:main"', new)
        self.assertTrue(new.index("asl-live") < new.index("[tool.other]"))
        self.assertIn("asl-demo", msg)

    def test_idempotent(self):
        once, _ = pipcmd.patch(SCRIPTS_ONLY)
        again, msg = pipcmd.patch(once)
        self.assertIsNone(again)
        self.assertTrue(msg.startswith("Already"))

    def test_creates_table_when_missing(self):
        new, _ = pipcmd.patch('[project]\nname = "x"\nversion = "1"\n')
        self.assertIn("[project.scripts]\nasl-live", new)

    def test_poetry(self):
        new, _ = pipcmd.patch('[tool.poetry]\nname = "x"\n\n[tool.poetry.scripts]\nasl = "asl.cli:main"\n')
        self.assertIn("[tool.poetry.scripts]\nasl-live", new)

    def test_crlf_kept(self):
        new, _ = pipcmd.patch(SCRIPTS_ONLY.replace("\n", "\r\n"))
        self.assertNotIn("\n", new.replace("\r\n", ""))
        self.assertIn("asl-live", new)

    def test_unknown_layout_is_not_touched(self):
        new, msg = pipcmd.patch("[build-system]\nrequires = []\n")
        self.assertIsNone(new)
        self.assertIn("by hand", msg)

    def test_cli_writes_backup_and_check_writes_nothing(self):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "pyproject.toml"
            f.write_text(SCRIPTS_ONLY)
            subprocess.run([sys.executable, str(ROOT / "tools" / "enable_pip_commands.py"), "--file", str(f), "--check"],
                           capture_output=True, text=True, check=True)
            self.assertEqual(f.read_text(), SCRIPTS_ONLY)
            r = subprocess.run([sys.executable, str(ROOT / "tools" / "enable_pip_commands.py"), "--file", str(f)],
                               capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual((Path(d) / "pyproject.toml.bak").read_text(), SCRIPTS_ONLY)
            self.assertIn("asl-live", f.read_text())
            self.assertEqual(subprocess.run([sys.executable, str(ROOT / "tools" / "enable_pip_commands.py"),
                                             "--file", str(Path(d) / "nope.toml")],
                                            capture_output=True, text=True).returncode, 2)


@unittest.skipUnless(importlib.util.find_spec("setuptools") and importlib.util.find_spec("wheel"),
                     "setuptools/wheel not installed")
class TestPipInstall(unittest.TestCase):
    """Builds a throw-away project from the real asl/ package, installs it, runs the installed commands."""

    def test_install_and_run_console_scripts(self):
        with tempfile.TemporaryDirectory() as d:
            proj, site = Path(d) / "proj", Path(d) / "site"
            shutil.copytree(ROOT / "asl", proj / "asl", ignore=shutil.ignore_patterns("__pycache__"))
            (proj / "pyproject.toml").write_text(
                '[build-system]\nrequires = ["setuptools"]\nbuild-backend = "setuptools.build_meta"\n\n'
                '[project]\nname = "asl-test-install"\nversion = "0.0.1"\nrequires-python = ">=3.9"\n\n'
                '[project.scripts]\nasl = "asl.live_dashboard:main"\n\n[tool.setuptools]\npackages = ["asl"]\n')
            r = subprocess.run([sys.executable, str(ROOT / "tools" / "enable_pip_commands.py"), "--file",
                                str(proj / "pyproject.toml")], capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            r = subprocess.run([sys.executable, "-m", "pip", "install", "--no-build-isolation", "--no-deps",
                                "--disable-pip-version-check", "--target", str(site), str(proj)],
                               capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stdout[-1500:] + r.stderr[-1500:])
            bindir = site / ("Scripts" if os.name == "nt" else "bin")
            names = {p.name.lower() for p in bindir.iterdir()}
            for cmd in ("asl-live", "asl-demo", "asl-report-md"):
                self.assertTrue(any(n.startswith(cmd) for n in names), f"{cmd} missing in {sorted(names)}")
            env = dict(os.environ, PYTHONPATH=str(site))
            scan = Path(d) / "app"
            write(scan / "A.java", BAD)
            out = subprocess.run([sys.executable, "-m", "asl.live_dashboard", str(scan), "--once", "--no-asl"],
                                 capture_output=True, text=True, env=env, cwd=d)
            self.assertEqual(out.returncode, 1, out.stderr)
            self.assertIn("EXT005", out.stdout)                  # the built-in pack works with no data files
            self.assertTrue((site / "asl" / "extra_pack.py").exists())


if __name__ == "__main__":
    unittest.main()
