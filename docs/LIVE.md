# ASL Live: real-time scanning

`tools/asl_live.py` watches your Android project and tells you about security problems **the moment you save a file**, instead of after a manual scan or a CI run. Python 3.9+, standard library only. Works on Windows, macOS and Linux.

## 1. Live dashboard

```
python3 tools/asl_live.py /path/to/AndroidProject --open
```

Opens http://127.0.0.1:8765. Leave it running next to Android Studio.

- **Updates instantly.** Only the files you changed are rescanned (typically a few milliseconds).
- **Activity feed.** Shows what is NEW and what you just FIXED, with timestamps.
- **Filters.** Click a severity chip to hide or show it; use the search box for a file, rule or code.
- **Click a row** for the explanation, the CWE and how to fix it.
- **Desktop alerts.** Click *Enable alerts* to get a notification when a new high or critical finding appears.
- **Terminal too.** The same NEW / FIXED events are printed in the console.

By default it also runs the **full ASL scanner** in the background a couple of seconds after your edits settle, and merges those findings in. The header shows its status. Turn it off with `--no-asl`; point at another copy with `--asl-dir`.

The server listens on 127.0.0.1 only and rejects requests with a foreign `Host` header, so web pages in your browser cannot read your findings. Use `--host 0.0.0.0` only on a network you trust.

## 2. Block bad commits

```
python3 tools/asl_live.py . --install-hook
```

Installs a git `pre-commit` hook that scans **only the staged files** (fast) and blocks the commit when a `high` or worse finding is in them. Bypass once with `git commit --no-verify`. Choose another threshold with `--fail-on medium`. The hook uses the extra rule pack only (it skips the full scan to stay fast).

## 3. One-shot gate for CI or scripts

```
python3 tools/asl_live.py . --once --fail-on high            # exit 1 if any high+ finding
python3 tools/asl_live.py . --once --format json > out.json
```

## 4. Adopt it on an existing app (baseline)

An old app will have many findings. Accept today's findings, and only get alerted about **new** ones:

```
python3 tools/asl_live.py . --write-baseline asl-baseline.json
python3 tools/asl_live.py . --baseline asl-baseline.json            # live
python3 tools/asl_live.py . --once --baseline asl-baseline.json     # gate
```

Commit `asl-baseline.json`. A finding is identified by rule, file and line text (not line number), so moving code around does not make it "new". Editing the flagged line does, which is the point.

## Silencing a false positive

Add `// asl-ignore: EXT011` (or `# asl-ignore` in Gradle files) on the same line or the line above. Without ids it silences every rule on that line.

## Options

| Option | Meaning |
|---|---|
| `--rules FILE` | rule pack JSON (default `examples/asl-extra-rules.json`; your own `custom_rules` file works too) |
| `--port N`, `--host H` | dashboard address (default 8765 on 127.0.0.1) |
| `--interval S` | seconds between file checks (default 1.0) |
| `--no-asl` | skip the background full scan |
| `--once`, `--staged` | one-shot mode; `--staged` = only git-staged files |
| `--fail-on SEV` | `critical`, `high`, `medium`, `low`, `info` or `none` (default `high`) |
| `--baseline`, `--write-baseline` | see section 4 |
| `--install-hook`, `--force` | install or overwrite the pre-commit hook |

Exit codes: `0` clean, `1` findings at or above `--fail-on`, `2` usage error.

## Limits

Rule-pack checks are single-line regular expressions, so they can miss code split across lines. Change detection uses file timestamps once per second, not OS file events, which keeps it dependency-free and portable.
