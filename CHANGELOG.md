# Changelog

All notable changes to this project are listed here. The format follows [Keep a Changelog](https://keepachangelog.com/).

## [Unreleased]

### Added
- **Extra rule pack** `examples/asl-extra-rules.json`: 23 `custom_rules` (EXT001 to EXT023) covering intent redirection, OS command injection, `NullCipher`, legacy SSL/TLS, hard-coded JWT and Basic credentials, dynamic code loading, `testOnly` apps, HTTP and unpinned Gradle dependencies and more. Catalogue in `docs/EXTRA_RULES.md`.
- **`tools/asl_live.py`**: real-time scanner with a browser dashboard (push updates, activity feed of new and fixed findings, severity filters, desktop alerts), a git pre-commit hook (`--install-hook`, scans staged files only), a one-shot gate (`--once`) and baseline support. Guide in `docs/LIVE.md`.
- **`tools/asl_report_md.py`**: turns a SARIF report into a Markdown findings table for GitHub job summaries and pull requests.
- 11 matching Semgrep rules in `semgrep-rules/android-extra.yml`.
- `examples/android-security-summary.yml`: GitHub Actions workflow with a job summary, SARIF upload and the extra rule pack.
- Cross-platform test workflow (`.github/workflows/test-matrix.yml`).
- `SECURITY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, issue and pull request templates.

### Changed
- README rewritten with a project overview, comparison table, demo GIF, new tool documentation and a roadmap. All existing content kept.
