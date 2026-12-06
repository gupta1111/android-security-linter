"""Tests for tools/asl_live.py (real-time scanner, dashboard server, CLI gate, baseline, hook).
Run from the repo root:  python3 -m unittest tests.test_live -v
"""
import http.client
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
sys.path.insert(0, str(ROOT / "tools"))
import asl_live as live  # noqa: E402

TOOL = str(ROOT / "tools" / "asl_live.py")
BAD = 'class A { void f(){ Object c = new NullCipher(); } }\n'
GOOD = 'class A { void f(){ } }\n'


def write(path, text, bump=0):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    t = time.time() + bump          # make sure mtime differs even on coarse filesystems
    os.utime(path, (t, t))


def run_cli(*args):
    return subprocess.run([sys.executable, TOOL, *args], capture_output=True, text=True)


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.rules = live.load_rules(live.DEFAULT_RULES)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def engine(self, **kw):
        return live.Engine(self.tmp, self.rules, **kw)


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
        self.assertEqual(len(fps), 2)
        self.assertEqual(len(set(fps)), 2)


class TestEngineRealTime(Base):
    def test_new_fixed_removed_events(self):
        a = self.tmp / "src" / "A.java"
        write(a, GOOD)
        eng = self.engine()
        self.assertTrue(eng.poll())
        self.assertEqual(eng.snapshot()["total"], 0)
        self.assertFalse(eng.poll(), "nothing changed")

        write(a, BAD, bump=2)                        # introduce a bug
        self.assertTrue(eng.poll())
        snap = eng.snapshot()
        self.assertEqual(snap["total"], 1)
        self.assertEqual(snap["events"][0]["kind"], "new")
        self.assertEqual(snap["counts"]["high"], 1)

        write(a, GOOD, bump=4)                       # fix it
        eng.poll()
        snap = eng.snapshot()
        self.assertEqual(snap["total"], 0)
        self.assertEqual(snap["events"][0]["kind"], "fixed")

        write(a, BAD, bump=6)
        eng.poll()
        a.unlink()                                   # delete the file = fixed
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
        self.assertEqual(eng2.snapshot()["total"], 0)
        self.assertEqual(eng2.snapshot()["suppressed"], 1)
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


class TestServer(Base):
    def setUp(self):
        super().setUp()
        write(self.tmp / "A.java", GOOD)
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

    def get(self, path, host=None):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        c.request("GET", path, headers={"Host": host} if host else {})
        r = c.getresponse()
        return r.status, r.read().decode(), r

    def test_page_and_state(self):
        st, body, r = self.get("/")
        self.assertEqual(st, 200)
        self.assertIn("ASL Live", body)
        self.assertIn("default-src 'none'", r.getheader("Content-Security-Policy"))
        st, body, _ = self.get("/api/state")
        self.assertEqual(json.loads(body)["total"], 0)
        self.assertEqual(self.get("/nope")[0], 404)

    def test_rejects_foreign_host_header(self):
        self.assertEqual(self.get("/api/state", host="evil.example.com")[0], 403)
        self.assertEqual(self.get("/api/state", host=f"localhost:{self.port}")[0], 200)

    def test_sse_pushes_on_change(self):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=8)
        c.request("GET", "/events")
        r = c.getresponse()
        self.assertEqual(r.getheader("Content-Type"), "text/event-stream")
        first = r.fp.readline().decode()
        self.assertTrue(first.startswith("data: "))
        r.fp.readline()                                   # blank line
        write(self.tmp / "B.java", BAD, bump=2)
        self.eng.poll()
        second = r.fp.readline().decode()
        self.assertTrue(second.startswith("data: "))
        self.assertGreater(int(second[6:]), int(first[6:]))
        c.close()
        _, body, _ = self.get("/api/state")
        self.assertEqual(json.loads(body)["total"], 1)


class TestCli(Base):
    def test_once_exit_codes(self):
        write(self.tmp / "A.java", BAD)
        r = run_cli(str(self.tmp), "--once", "--no-asl")
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("EXT005", r.stdout)
        self.assertEqual(run_cli(str(self.tmp), "--once", "--no-asl", "--fail-on", "none").returncode, 0)
        write(self.tmp / "A.java", GOOD, bump=2)
        self.assertEqual(run_cli(str(self.tmp), "--once", "--no-asl").returncode, 0)

    def test_json_output_and_bad_args(self):
        write(self.tmp / "A.java", BAD)
        r = run_cli(str(self.tmp), "--once", "--no-asl", "--format", "json")
        self.assertEqual(json.loads(r.stdout)[0]["id"], "EXT005")
        self.assertEqual(run_cli(str(self.tmp / "missing"), "--once").returncode, 2)
        self.assertEqual(run_cli(str(self.tmp), "--once", "--rules", str(self.tmp / "no.json")).returncode, 2)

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
        g("add", "Good.java")                                       # bad file NOT staged
        self.assertEqual(run_cli(str(self.tmp), "--once", "--staged").returncode, 0)
        g("add", "Bad.java")
        self.assertEqual(run_cli(str(self.tmp), "--once", "--staged").returncode, 1)
        self.assertEqual(run_cli(str(self.tmp), "--install-hook").returncode, 0)
        hook = self.tmp / ".git" / "hooks" / "pre-commit"
        self.assertTrue(os.access(hook, os.X_OK))
        self.assertEqual(run_cli(str(self.tmp), "--install-hook").returncode, 2)      # refuses to overwrite
        c = g("commit", "-m", "x")
        self.assertNotEqual(c.returncode, 0, "hook should block the commit")
        g("reset", "-q", "Bad.java")
        self.assertEqual(g("commit", "-m", "ok").returncode, 0)


if __name__ == "__main__":
    unittest.main()
