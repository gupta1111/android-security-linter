# Installing ASL

ASL needs **Python 3.9 or newer** and nothing else. Pick whichever way suits you.

| I want to... | Do this |
|---|---|
| Try it without installing anything | `git clone` the repo, then `python3 -m asl scan <path>` and `python3 tools/asl_live.py <path>` |
| Install the commands from GitHub | `pip install git+https://github.com/gupta1111/android-security-linter.git` |
| Install from a local clone | `pip install .` (or `pip install -e .` if you will edit the code) |
| Keep it isolated from my other Python tools | `pipx install git+https://github.com/gupta1111/android-security-linter.git` |

On Windows use `python` (or `py`) instead of `python3`.

## Commands after installing

| Command | What it does |
|---|---|
| `asl` | the scanner: `asl scan`, `asl apk`, `asl watch`, `asl device`, `asl init`, ... |
| `asl-live` | the live dashboard, pre-commit hook and CI gate ([LIVE.md](LIVE.md)) |
| `asl-demo` | a 40-second scripted demo, no project needed ([DEMO.md](DEMO.md)) |
| `asl-report-md` | turns a SARIF report into a Markdown findings table |

Without installing, the same things work as `python3 -m asl.live_dashboard`, `python3 -m asl.live_demo` and `python3 -m asl.sarif_markdown`, or as the scripts in `tools/`.

## If a command is "not recognized"

`pip` puts commands in a *Scripts* folder that is not always on your PATH, especially on Windows. Either:

- use the module form, which always works: `python -m asl.live_dashboard C:\path\to\app --open`, or
- install with `pipx` (it fixes the PATH for you: `pipx ensurepath`), or
- add the folder that `pip` printed ("WARNING: The script asl-live.exe is installed in ...") to your PATH, then open a new terminal.

## Upgrade and uninstall

```bash
pip install --upgrade --force-reinstall git+https://github.com/gupta1111/android-security-linter.git
pip uninstall <package-name>          # the name is in pyproject.toml
```

---

## For the maintainer: one-time setup

The new commands (`asl-live`, `asl-demo`, `asl-report-md`) are code inside the `asl/` package, so `pip` ships them automatically. They only need to be *registered* as commands in `pyproject.toml`. A helper does this safely:

```bash
python3 tools/enable_pip_commands.py --check    # preview, writes nothing
python3 tools/enable_pip_commands.py            # edits pyproject.toml, keeps pyproject.toml.bak
```

It adds three lines next to your existing `asl` command, supports `[project.scripts]` and Poetry, keeps your line endings, and does nothing if they are already there. Then test it in a fresh virtual environment:

```bash
python3 -m venv /tmp/asl-test && /tmp/asl-test/bin/pip install .
/tmp/asl-test/bin/asl-live --help
```

(Windows: `python -m venv %TEMP%\asl-test` and `%TEMP%\asl-test\Scripts\pip install .`)

Check that the file you edited still lists the whole `asl` package (for example `packages = ["asl"]` or automatic discovery). If your `pyproject.toml` lists individual modules by name instead, add the new ones: `live_dashboard`, `live_page`, `live_demo`, `sarif_markdown`, `extra_pack`. The built-in rule pack is a Python file on purpose, so no package-data settings are needed.

### Publishing to PyPI (optional)

So people can run `pip install <package-name>`:

1. Make sure `name`, `version`, `description`, `readme`, `license` and `requires-python = ">=3.9"` are set in `pyproject.toml`, and that the name is free on https://pypi.org.
2. Create a PyPI account, then add a **trusted publisher** (PyPI > your project > Publishing): owner `gupta1111`, repository `android-security-linter`, workflow `publish.yml`, environment `pypi`. Trusted publishing means no password or token is stored anywhere.
3. In GitHub: **Settings > Secrets and variables > Actions > Variables**, add `PUBLISH_TO_PYPI` = `true`.
4. Raise the `version` in `pyproject.toml`, commit, then on GitHub create a **Release**. `.github/workflows/publish.yml` builds the package and uploads it.

Until step 3 is done the workflow skips itself, so it never shows a red cross.

To test the build locally first: `pip install build && python -m build`.
