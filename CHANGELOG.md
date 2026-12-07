# Changelog

All notable changes to this project are listed here. The format follows [Keep a Changelog](https://keepachangelog.com/).

## [Unreleased]

### Added
- **Extra rule pack** `examples/asl-extra-rules.json`: 23 `custom_rules` (EXT001 to EXT023) covering intent redirection, OS command injection, `NullCipher`, legacy SSL/TLS, hard-coded JWT and Basic credentials, dynamic code loading, `testOnly` apps, HTTP and unpinned Gradle dependencies and more. Catalogue in `docs/EXTRA_RULES.md`.
- **`asl-live`** (`asl/live_dashboard.py`): real-time scanner with a browser dashboard. Push updates, activity feed of NEW, FIXED and IGNORED findings, severity filters, desktop alerts, a git pre-commit hook (`--install-hook`, staged files only), a one-shot gate (`--once`) and baseline support. Guide in `docs/LIVE.md`.
  - **Security score** (0 to 100, grade A to F) with a trend graph that is remembered between sessions, and a `--min-score` CI gate.
  - **Open in editor** button (VS Code automatically, any editor via `--editor`).
  - **Ignore this finding** button that adds an `asl-ignore` comment above the line, with an **Undo**.
  - **Export** to Markdown, JSON, CSV and SARIF.
  - Locked-down local server: localhost only, host and origin checks, a per-run token for actions, project-folder-only file access.
- **`asl-demo`** (`asl/live_demo.py`): a 40-second scripted demo of the dashboard for screen recordings, plus `tools/record_demo_gif.py` to regenerate the README GIF automatically. Guide in `docs/DEMO.md`.
- **`asl-report-md`** (`asl/sarif_markdown.py`): turns a SARIF report into a Markdown findings table for GitHub job summaries and pull requests.
- **pip support**: the new tools live inside the `asl/` package and the extra rule pack ships as Python (`asl/extra_pack.py`), so `pip install` needs no package-data settings. `tools/enable_pip_commands.py` registers the new commands in `pyproject.toml`. `.github/workflows/publish.yml` publishes to PyPI on release (off until `PUBLISH_TO_PYPI` is set). Guide in `docs/INSTALL.md`.
- 11 matching Semgrep rules in `semgrep-rules/android-extra.yml`.
- `examples/android-security-summary.yml`: GitHub Actions workflow with a job summary, SARIF upload and the extra rule pack.
- Cross-platform test workflow (`.github/workflows/test-matrix.yml`).
- `SECURITY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, issue and pull request templates.

### Changed
- `tools/asl_live.py`, `tools/asl_report_md.py` and `tools/asl_demo.py` are now thin wrappers around the packaged modules, so existing commands keep working.
- README rewritten with a project overview, comparison table, demo GIF, new tool documentation and a roadmap. All existing content kept.
