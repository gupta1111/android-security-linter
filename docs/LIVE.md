# ASL Live: real-time scanning dashboard

`asl-live` watches your Android project and tells you about security problems **the moment you save a file**, instead of after a manual scan or a CI run. Python 3.9+, standard library only. Works on Windows, macOS and Linux.

```bash
asl-live /path/to/AndroidProject --open                  # after `pip install .`
python3 -m asl.live_dashboard /path/to/AndroidProject --open     # no install needed (from a git checkout)
python3 tools/asl_live.py /path/to/AndroidProject --open         # same thing
```

Opens http://127.0.0.1:8765. Leave it running next to Android Studio. No project handy? Run `asl-demo` (see [DEMO.md](DEMO.md)).

## What you get

![Dashboard](images/live-dashboard.png)

- **Security score.** A number from 0 to 100 with a grade (A to F), a trend graph, and the change since the first time this project was scanned. Hover over it for the formula. See *Score* below.
- **Updates instantly.** Only the files you changed are rescanned (typically a few milliseconds). The page is pushed new data, it does not poll.
- **Activity feed.** What is NEW, what you just FIXED, and what you IGNORED, with timestamps. The same events print in the terminal.
- **OWASP Mobile Top 10 (2024) panel.** Counts per category (M1 to M10); click one to filter. Zero does not mean safe: some categories are mostly invisible to static checks. See [OWASP.md](OWASP.md).
- **Click a finding** for the file, why it matters, the OWASP category, the CWE and how to fix it.
- **Open in editor.** Jumps to the exact file and line. See *Open in editor* below.
- **Ignore this finding.** Adds an `asl-ignore` comment above the line, with a reason you type. An **Undo** button restores the file exactly.
- **Export.** Markdown, JSON, CSV (Excel) or SARIF (GitHub Code Scanning) from the **Export** menu.
- **Filters and search.** Click a severity chip to hide or show it; search by file, rule or code.
- **Desktop alerts.** Click *Enable alerts* to be notified when a new high or critical finding appears.

By default it also runs the **full ASL scanner** in the background a couple of seconds after your edits settle, and merges those findings in. The header shows its status. Turn it off with `--no-asl`.

## Score

```
score = round(100 x 0.99 ^ penalty)
penalty = 15 x critical + 8 x high + 3 x medium + 1 x low      (info costs nothing)
```

Each point of penalty costs about 1 %, so one high finding costs about 8 %. The score never goes below 0 and does not drop to 0 after a few problems, so you can still see progress on an old app.

| Findings | Score | Grade |
|---|---|---|
| none | 100 | A |
| 1 high | 92 | A |
| 2 high, 3 medium | 78 | B |
| 6 high, 3 medium, 1 low | 56 | D |

Grades: **A** 90+, **B** 75+, **C** 60+, **D** 40+, **F** below 40.

It is a *lint score*: it counts what the rules found. A score of 100 does not mean the app is secure, and it ignores everything the rules cannot see. Use it to watch the trend and to set a bar in CI (`--min-score`), not as a certificate.

The trend graph is kept between sessions in `~/.asl-live/<project-hash>.json` (only time, score and finding count, never code), **outside your project** so it never shows up in `git status`. Turn it off with `--no-history`.

## Open in editor

- **VS Code:** works out of the box if the `code` command is on your PATH (the VS Code installer has an *Add to PATH* option). If not, the button falls back to a `vscode://` link that your browser hands to VS Code.
- **Any other editor:** pass a command with `{file}` and `{line}`:

  ```powershell
  # Android Studio on Windows (PowerShell)
  asl-live MyApp --editor '"C:\Program Files\Android\Android Studio\bin\studio64.exe" --line {line} {file}'
  ```
  ```bash
  # IntelliJ-family IDE with a command-line launcher
  asl-live MyApp --editor 'studio --line {line} {file}'
  # Sublime Text
  asl-live MyApp --editor 'subl {file}:{line}'
  ```

  JetBrains IDEs accept `--line N file`. I could not test the Android Studio command against a real install, so if it does nothing, run your IDE's launcher with `--help` and adjust.
- `--editor none` turns the button's server action off (it then uses the `vscode://` link).

## Ignore and Undo

The button inserts one line above the finding, with the same indentation:

```kotlin
// asl-ignore: EXT011  (checked by hand, test string)
clipboard.setPrimaryClip(ClipData.newPlainText("pw", password))
```

Comment style follows the file type (`//` for Java/Kotlin/Gradle, `#` for properties and YAML, `<!-- -->` for XML). It is deliberately careful:

- It only edits the line the scan found. If the file changed since the scan, it refuses and asks you to try again.
- In XML it only inserts a comment above a whole tag. If the finding is on an attribute line inside a tag (where a comment would break the file), it refuses and tells you to add the comment by hand.
- It keeps your line endings (Windows `\r\n` stays `\r\n`) and writes the file in one atomic step.
- The reason you type cannot break out of the comment (newlines and comment terminators are neutralised).
- **Undo** removes exactly the line it added, and only if that line is still there untouched. One level of undo is kept.
- Findings from the full ASL scanner can be ignored too, as long as you have not edited the file since that scan ran.

Ignore comments are normal source changes, so they show up in `git diff` and can be reviewed. Always give a reason.

## Block bad commits

```bash
asl-live . --install-hook
```

Installs a git `pre-commit` hook that scans **only the staged files** (fast) and blocks the commit when a `high` or worse finding is in them. Bypass once with `git commit --no-verify`. Choose another threshold with `--fail-on medium`. The hook uses the extra rule pack only, to stay fast.

## One-shot gate for CI or scripts

```bash
asl-live . --once --fail-on high                    # exit 1 if any high+ finding
asl-live . --once --fail-on none --min-score 80     # exit 1 if the score is below 80
asl-live . --once --format json > out.json
```

## Adopt it on an existing app (baseline)

```bash
asl-live . --write-baseline asl-baseline.json       # accept today's findings
asl-live . --baseline asl-baseline.json             # live: only NEW findings
asl-live . --once --baseline asl-baseline.json      # gate: only NEW findings fail
```

Commit `asl-baseline.json`. A finding is identified by rule, file and line text (not line number), so moving code around does not make it "new". Editing the flagged line does, which is the point. Baselined findings do not count towards the score.

## Options

| Option | Meaning |
|---|---|
| `--open` | open the dashboard in your browser |
| `--port N`, `--host H` | dashboard address (default 8765 on 127.0.0.1) |
| `--editor CMD` | command for *Open in editor*, with `{file}` and `{line}` (`auto`, `none`) |
| `--owasp-map FILE` | JSON `{"RULE_ID": "M1".."M10"}` to set or fix the OWASP category of any rule ([OWASP.md](OWASP.md)) |
| `--rules FILE` | use another rule pack JSON instead of the built-in EXT001 to EXT023 |
| `--interval S` | seconds between file checks (default 1.0) |
| `--no-asl` | skip the background full scan |
| `--asl-dir DIR` | folder containing the `asl/` package, if it is not installed |
| `--no-history` | do not remember the score trend |
| `--once`, `--staged` | one-shot mode; `--staged` = only git-staged files |
| `--fail-on SEV` | `critical`, `high`, `medium`, `low`, `info` or `none` (default `high`) |
| `--min-score N` | with `--once`: fail if the score is below N |
| `--baseline`, `--write-baseline` | see above |
| `--install-hook`, `--force` | install or overwrite the pre-commit hook |

Exit codes: `0` clean, `1` findings at or above `--fail-on` or score below `--min-score`, `2` usage error.

## Security of the dashboard

The page can edit files and start your editor, so it is locked down:

- It listens on **127.0.0.1 only** and rejects requests whose `Host` header is not local (this blocks DNS-rebinding attacks).
- Every action (`open`, `ignore`, `undo`) needs a **random per-run token** that only the page itself receives, a JSON content type, and a local `Origin`. A web page on another site cannot use it.
- Actions only touch files **inside the project folder**; `..` and absolute paths are rejected.
- The only program it can start is the editor command **you** configured, with the file and line as separate arguments (no shell). On Windows it refuses file names with characters that are unsafe for `.cmd` launchers.
- The page has a strict Content-Security-Policy and builds all content with `textContent`, so code from scanned files cannot inject script.
- Exports contain code snippets from your project. Treat them like source code.

Use `--host 0.0.0.0` only on a network you trust. Anyone who can reach the port can read your findings.

## Limits

Rule-pack checks are single-line regular expressions, so they can miss code split across lines. Change detection uses file timestamps once per second, not OS file events, which keeps it dependency-free and portable.
