# Contributing to Android Security Linter

Thanks for helping. Good first contributions: report a false positive, add a rule, improve the docs, or test it on an app and tell me what confused you.

## Set up (one minute)

You need Python 3.9 or newer. There is nothing to `pip install`.

```bash
git clone https://github.com/gupta1111/android-security-linter.git
cd android-security-linter
python3 -m unittest discover -s tests -t . -v      # all tests should pass
python3 -m asl scan sample-vulnerable-app          # see it work
```

On Windows use `python` or `py` instead of `python3`.

## Ground rules

- **Standard library only.** No new dependencies. That is a main feature of the project.
- **Python 3.9 compatible.** No `match` statements, no `X | Y` type hints at runtime.
- **Every change needs a test.** A new rule needs a vulnerable example and a safe example.
- **Keep findings actionable.** A rule must say what is wrong, why it matters, and how to fix it.
- **Prefer fewer false positives over more rules.** A noisy rule makes people stop trusting the tool. If a rule can flag safe code, lower its severity and say "verify".
- **Beware slow regular expressions.** Avoid nested quantifiers like `(a+)+` that can freeze on long lines.
- **Only fake secrets** in examples and tests (for example `AKIAEXAMPLE...`). Never commit a real key.

## Ways to contribute

### Report a false positive or a miss

Open an issue with the *False positive* or *Bug report* template. Include the rule id and a **small** code snippet that triggers it (remove anything private). This is the most valuable kind of feedback.

### Add a built-in rule

1. Describe it once in `asl/rules.py` (`_r("ASL126", ...)`: id, severity, MASVS area, CWE, explanation, fix).
2. Add the detection: a `_p("ASL126", r"regex")` line in `asl/source_rules.py` (source), or code in `manifest_scan.py` / `gradle_scan.py`.
3. Add a vulnerable example to `sample-vulnerable-app/` and a safe one to `tests/fixtures/safe-app/`.
4. Add a test in `tests/test_scanner.py` and run the suite. `test_every_rule_fires_on_the_sample` fails if you forget step 3.
5. Regenerate the catalogue: `python3 -m asl rules --markdown > docs/RULES.md`.

### Add a rule to the extra rule pack

The pack in `examples/asl-extra-rules.json` is plain data, so this is the easiest way to start.

1. Add an entry to the `custom_rules` list with the next free id (`EXT024`, ...). Fields: `id`, `title`, `severity`, `pattern`, `files`, `cwe`, `remediation`.
2. Add a `SAMPLES` entry for it in `tests/test_extra_rules.py`: lines that **must** match and lines that **must not**. The test fails if a rule has no samples.
3. Add a row to `docs/EXTRA_RULES.md`.
4. Run `python3 -m unittest tests.test_extra_rules -v`.

### Improve the tools or docs

`tools/asl_live.py` (live dashboard, pre-commit hook) and `tools/asl_report_md.py` have their own tests in `tests/test_live.py` and `tests/test_extra_rules.py`. The roadmap in the README lists ideas that need help.

## Pull request checklist

- [ ] Tests pass locally: `python3 -m unittest discover -s tests -t .`
- [ ] New behaviour has a test, and rules have a vulnerable and a safe example
- [ ] No new dependencies, and no real secrets
- [ ] Docs updated (README, `docs/`) if behaviour or options changed
- [ ] The PR description says what changed and why

Small, focused pull requests are easier to review than large ones. Commit messages in the imperative are nice (`Add EXT024 for ...`).

## Security issues

Do not report vulnerabilities in ASL itself in public issues. See [SECURITY.md](SECURITY.md).

## Code of conduct

By taking part you agree to follow the [Code of Conduct](CODE_OF_CONDUCT.md).
