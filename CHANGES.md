# What is in this bundle and how to apply it

Copy these folders into the root of your `android-security-linter` repo (they follow the same layout):

```
examples/asl-extra-rules.json          23 new rules (EXT001-EXT023) using the existing custom_rules feature
examples/android-security-summary.yml  GitHub Actions workflow: scan + job summary + SARIF upload
semgrep-rules/android-extra.yml        11 matching Semgrep rules
tools/asl_report_md.py                 SARIF -> Markdown (job summary / PR comment)
tools/asl_live.py                      REAL-TIME scanner: live dashboard, pre-commit hook, baseline, CI gate
tests/test_extra_rules.py              tests for the rule pack and Markdown tool
tests/test_live.py                     tests for the real-time tool (incl. server, git hook)
docs/EXTRA_RULES.md                    rule catalogue + usage
docs/LIVE.md                           guide to the real-time tool
```

Then:

```
python3 -m unittest tests.test_extra_rules tests.test_live -v   # all new tests (+ one integration test against asl)
python3 -m unittest discover -s tests -t . -v      # your existing 103 tests still pass
```

## Try the real-time mode

```
python3 tools/asl_live.py /path/to/AndroidProject --open
```

See `docs/LIVE.md`.

## README and licence fixes (the "polish" part)

Run from the repo root (Git Bash / macOS / Linux). Replace `Your Real Name`:

```
sed -i 's/YOUR_USERNAME/gupta1111/g' README.md examples/*.yml
sed -i 's/YOUR NAME/Your Real Name/g' LICENSE
```

README.md also needs:

1. In the table at the top, change the Semgrep row to `(17 rules, plus 11 extra in android-extra.yml)`.
2. At the end of section 4, add: `A ready-made pack of 23 extra rules is in examples/asl-extra-rules.json (see docs/EXTRA_RULES.md).`
3. In section 8, add: `For a version with a findings table in the job summary, use examples/android-security-summary.yml.`
4. In section 13 (project layout), add the `tools/` folder.
5. Add a short "Real-time mode" section: `python3 tools/asl_live.py <project> --open`, and link to docs/LIVE.md.

## Not done (needs the scanner source)

- New built-in rules in `asl/rules.py` / `source_rules.py`
- `.aab` (App Bundle) support and auto-fix
- A native `--format markdown` option (the standalone `tools/asl_report_md.py` is the stand-in)
