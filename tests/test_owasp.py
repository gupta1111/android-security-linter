"""Tests for the OWASP Mobile Top 10 (2024) mapping and its use in the dashboard, exports and reports.
Run from the repo root:  python3 -m unittest tests.test_owasp -v
"""
import csv
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from asl import live_dashboard as live  # noqa: E402
from asl import owasp, sarif_markdown  # noqa: E402

TOOL = str(ROOT / "tools" / "asl_live.py")
_n = [0]


def write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    _n[0] += 1
    t = time.time() + _n[0] * 0.01
    os.utime(path, (t, t))


class TestMapping(unittest.TestCase):
    def test_the_ten_official_2024_categories(self):
        self.assertEqual([c for c, _ in owasp.CATEGORIES], [f"M{i}" for i in range(1, 11)])
        self.assertEqual(owasp.NAMES["M1"], "Improper Credential Usage")
        self.assertEqual(owasp.NAMES["M7"], "Insufficient Binary Protections")
        self.assertEqual(owasp.NAMES["M10"], "Insufficient Cryptography")
        self.assertEqual(set(owasp.STATIC_VISIBILITY), set(owasp.NAMES))

    def test_every_extra_rule_has_a_category_and_there_are_no_stale_entries(self):
        with open(ROOT / "examples" / "asl-extra-rules.json", encoding="utf-8") as fh:
            ids = {r["id"] for r in json.load(fh)["custom_rules"]}
        self.assertEqual(ids, set(owasp.RULE_MAP),
                         "Add the new rule to RULE_MAP in asl/owasp.py (or remove the stale one)")
        self.assertTrue(set(owasp.RULE_MAP.values()) <= set(owasp.NAMES))
        self.assertTrue(set(owasp.CWE_MAP.values()) <= set(owasp.NAMES))

    def test_known_rules(self):
        self.assertEqual(owasp.category_for("EXT005"), "M10")     # NullCipher
        self.assertEqual(owasp.category_for("EXT018"), "M1")      # hard-coded Basic credentials
        self.assertEqual(owasp.category_for("EXT006"), "M5")      # legacy TLS
        self.assertEqual(owasp.category_for("EXT003"), "M4")      # command injection
        self.assertEqual(owasp.category_for("EXT016"), "M2")      # unpinned dependencies

    def test_cwe_fallback_and_formats(self):
        for value in ("CWE-327", "cwe-327", "CWE_327", 327, "external/cwe/cwe-327"):
            self.assertEqual(owasp.category_for("ASL103", value), "M10", value)
        self.assertEqual(owasp.category_for("X", "CWE-798"), "M1")
        self.assertEqual(owasp.category_for("X", "CWE-89"), "M4")
        self.assertEqual(owasp.category_for("X", "CWE-319"), "M5")
        self.assertIsNone(owasp.category_for("X", "CWE-99999"))
        self.assertIsNone(owasp.category_for("X", None))
        self.assertIsNone(owasp.category_for("X", "not a cwe"))

    def test_precedence_override_then_rule_then_hint_then_cwe(self):
        self.assertEqual(owasp.category_for("EXT005", "CWE-798", {"EXT005": "M8"}), "M8")   # your override wins
        self.assertEqual(owasp.category_for("EXT005", "CWE-798"), "M10")                    # then ASL's rule table
        self.assertEqual(owasp.category_for("ASL9", "CWE-798", hint="M5"), "M5")            # then a SARIF hint
        self.assertEqual(owasp.category_for("ASL9", "CWE-798"), "M1")                       # then the CWE
        self.assertEqual(owasp.category_for("EXT005", None, {"EXT005": "M99"}), "M10")     # a bad override is ignored

    def test_extract_cwe_from_the_shapes_real_sarif_files_use(self):
        self.assertEqual(owasp.extract_cwe({"cwe": "CWE-327"}), 327)
        self.assertEqual(owasp.extract_cwe({"tags": ["security", "CWE-79"]}), 79)
        self.assertEqual(owasp.extract_cwe({"tags": ["external/cwe/cwe-89"]}), 89)
        self.assertEqual(owasp.extract_cwe(None, {"CWE": 22}), 22)
        self.assertIsNone(owasp.extract_cwe({"tags": ["security", "m5"]}))
        self.assertIsNone(owasp.extract_cwe({}, None, "text"))

    def test_hint_from_props(self):
        self.assertEqual(owasp.hint_from_props({"owasp": "m5"}), "M5")
        self.assertEqual(owasp.hint_from_props({"tags": ["security", "OWASP-M10"]}), "M10")
        self.assertIsNone(owasp.hint_from_props({"owasp": "M11"}))
        self.assertIsNone(owasp.hint_from_props({"tags": ["OWASP-M0"]}))

    def test_load_overrides_validates(self):
        with tempfile.TemporaryDirectory() as d:
            ok, bad, notobj = Path(d) / "ok.json", Path(d) / "bad.json", Path(d) / "list.json"
            ok.write_text('{"ASL001": "M8", "ASL103": "M10"}')
            bad.write_text('{"ASL001": "M11"}')
            notobj.write_text('["M1"]')
            self.assertEqual(owasp.load_overrides(ok), {"ASL001": "M8", "ASL103": "M10"})
            with self.assertRaises(ValueError):
                owasp.load_overrides(bad)
            with self.assertRaises(ValueError):
                owasp.load_overrides(notobj)

    def test_summarize_counts_in_official_order_and_flags_unmapped(self):
        s = owasp.summarize([{"owasp": "M10"}, {"owasp": "M10"}, {"owasp": "M1"}, {"owasp": None}, {}])
        self.assertEqual([c["id"] for c in s["categories"]], [f"M{i}" for i in range(1, 11)])
        self.assertEqual({c["id"]: c["count"] for c in s["categories"] if c["count"]}, {"M1": 1, "M10": 2})
        self.assertEqual(s["unmapped"], 2)


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.rules = live.load_rules()
        write(self.tmp / "app" / "A.java",
              'class A {\n  Object c = new NullCipher();\n  Object s = SSLContext.getInstance("TLSv1");\n}\n')
        write(self.tmp / "app" / "B.kt", 'val h = "Basic dXNlcjpwYXNzd29yZA=="\n')

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def engine(self, **kw):
        eng = live.Engine(self.tmp, self.rules, history_path=None, **kw)
        eng.poll()
        return eng


class TestDocsMatchTheCode(unittest.TestCase):
    def test_owasp_md_rule_table_matches_rule_map(self):
        import re
        text = (ROOT / "docs" / "OWASP.md").read_text(encoding="utf-8")
        documented = {}
        for line in text.splitlines():
            m = re.match(r"\|\s*(M\d+)\s*\|(.*)\|\s*$", line)
            if m and "EXT" in m.group(2):
                for rid in re.findall(r"EXT\d{3}", m.group(2)):
                    documented[rid] = m.group(1)
        self.assertEqual(documented, owasp.RULE_MAP, "docs/OWASP.md and RULE_MAP in asl/owasp.py disagree")

    def test_extra_rules_md_column_matches_rule_map(self):
        import re
        text = (ROOT / "docs" / "EXTRA_RULES.md").read_text(encoding="utf-8")
        rows = {}
        for line in text.splitlines():
            if line.startswith("| EXT"):
                cells = [c.strip() for c in line.strip("|").split("|")]
                rows[cells[0]] = cells[4]
        self.assertEqual(rows, owasp.RULE_MAP)


class TestEngineAndExports(Base):
    def test_snapshot_has_categories_and_summary(self):
        snap = self.engine().snapshot()
        by_id = {f["id"]: f for f in snap["findings"]}
        self.assertEqual((by_id["EXT005"]["owasp"], by_id["EXT006"]["owasp"], by_id["EXT018"]["owasp"]),
                         ("M10", "M5", "M1"))
        self.assertEqual(by_id["EXT005"]["owasp_name"], "Insufficient Cryptography")
        counts = {c["id"]: c["count"] for c in snap["owasp"]["categories"]}
        self.assertEqual((counts["M10"], counts["M5"], counts["M1"], counts["M7"]), (1, 1, 1, 0))
        self.assertEqual(snap["owasp"]["unmapped"], 0)

    def test_user_override_changes_the_category(self):
        snap = self.engine(owasp_map={"EXT005": "M8"}).snapshot()
        self.assertEqual({f["id"]: f["owasp"] for f in snap["findings"]}["EXT005"], "M8")

    def test_csv_json_markdown_and_sarif_carry_the_category(self):
        snap = self.engine().snapshot()
        rows = list(csv.DictReader(io.StringIO(live.to_csv(snap["findings"]))))
        self.assertEqual({r["rule"]: r["owasp"] for r in rows}["EXT005"], "M10")
        md = live.to_markdown(snap)
        self.assertIn("OWASP Mobile Top 10 (2024): M1 x1, M5 x1, M10 x1", md)
        self.assertIn("| OWASP |", md)
        sarif = live.to_sarif(snap["findings"])
        rule = {r["id"]: r for r in sarif["runs"][0]["tool"]["driver"]["rules"]}["EXT005"]
        self.assertEqual(rule["properties"]["owasp"], "M10")
        self.assertIn("OWASP-M10", rule["properties"]["tags"])

    def test_sarif_round_trips_the_category_into_the_dashboard_and_the_markdown_tool(self):
        sarif = live.to_sarif(self.engine().snapshot()["findings"])
        back = live.parse_sarif(sarif, self.tmp)
        self.assertEqual({f["id"]: f["owasp_hint"] for f in back}["EXT006"], "M5")
        self.assertIn("OWASP Mobile Top 10 (2024)", sarif_markdown.render(sarif))

    def test_other_sarif_files_are_mapped_through_their_cwe_tags(self):
        sarif = {"runs": [{"tool": {"driver": {"name": "other", "rules": [
            {"id": "ASL103", "shortDescription": {"text": "Weak cipher"}, "properties": {"tags": ["CWE-327"]}},
            {"id": "ASL999", "shortDescription": {"text": "Mystery"}, "properties": {"tags": ["security"]}}]}},
            "results": [
                {"ruleId": "ASL103", "level": "error", "message": {"text": "x"}, "locations": []},
                {"ruleId": "ASL999", "level": "warning", "message": {"text": "y"}, "locations": []}]}]}
        md = sarif_markdown.render(sarif)
        self.assertIn("M10 x1", md)
        self.assertIn("| OWASP |", md)
        back = live.parse_sarif(sarif)
        eng = live.Engine(self.tmp, self.rules, history_path=None)
        eng.asl_findings = back
        cats = {f["id"]: f["owasp"] for f in eng.all_findings()}
        self.assertEqual((cats["ASL103"], cats["ASL999"]), ("M10", None))
        self.assertEqual(eng.snapshot()["owasp"]["unmapped"], 1)          # ASL999 has no CWE: shown as unmapped, not guessed

    def test_markdown_tool_has_no_owasp_column_when_nothing_maps(self):
        sarif = {"runs": [{"tool": {"driver": {"rules": []}},
                           "results": [{"ruleId": "ZZZ", "level": "note", "message": {"text": "m"}, "locations": []}]}]}
        md = sarif_markdown.render(sarif)
        self.assertNotIn("OWASP", md)


class TestPage(unittest.TestCase):
    def test_dashboard_page_has_the_owasp_panel(self):
        from asl.live_page import PAGE
        for needle in ('id="owasp"', "OWASP Mobile Top 10 (2024)", "owaspSel", "renderOwasp"):
            self.assertIn(needle, PAGE)


class TestCli(Base):
    def run_cli(self, *args):
        return subprocess.run([sys.executable, TOOL, str(self.tmp), "--once", "--no-asl", *args],
                              capture_output=True, text=True)

    def test_text_output_shows_categories(self):
        r = self.run_cli()
        self.assertIn("M10", r.stdout)
        self.assertIn("OWASP Mobile Top 10 (2024): M1 x1, M5 x1, M10 x1", r.stdout)

    def test_owasp_map_override_and_errors(self):
        m = self.tmp.parent / (self.tmp.name + "-map.json")
        try:
            m.write_text('{"EXT005": "M8"}')
            r = self.run_cli("--owasp-map", str(m))
            self.assertIn("M1 x1, M5 x1, M8 x1", r.stdout)
            m.write_text('{"EXT005": "M11"}')
            bad = self.run_cli("--owasp-map", str(m))
            self.assertEqual(bad.returncode, 2)
            self.assertIn("unknown OWASP category", bad.stderr)
            self.assertEqual(self.run_cli("--owasp-map", str(m) + ".missing").returncode, 2)
        finally:
            m.unlink(missing_ok=True)

    def test_json_output_includes_the_category(self):
        r = self.run_cli("--format", "json")
        self.assertEqual({f["id"]: f["owasp"] for f in json.loads(r.stdout)}["EXT018"], "M1")


if __name__ == "__main__":
    unittest.main()
