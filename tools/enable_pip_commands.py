#!/usr/bin/env python3
"""One-time maintainer helper: add the new console commands to pyproject.toml.

    python3 tools/enable_pip_commands.py            # edits ./pyproject.toml (keeps pyproject.toml.bak)
    python3 tools/enable_pip_commands.py --check    # only report what it would do

Adds, next to your existing `asl` command:
    asl-live        the real-time dashboard        (asl.live_dashboard:main)
    asl-demo        scripted demo for recordings   (asl.live_demo:main)
    asl-report-md   SARIF -> Markdown              (asl.sarif_markdown:main)

Works with `[project.scripts]` (PEP 621) and `[tool.poetry.scripts]`. It never rewrites the rest of
the file and does nothing if the commands are already there. Standard library only.
"""
import argparse
import re
import shutil
import sys
from pathlib import Path

COMMANDS = [("asl-live", "asl.live_dashboard:main"),
            ("asl-demo", "asl.live_demo:main"),
            ("asl-report-md", "asl.sarif_markdown:main")]
HEADERS = ["[project.scripts]", "[tool.poetry.scripts]"]


def patch(text):
    """Return (new_text, message). new_text is None if nothing should change."""
    nl = "\r\n" if "\r\n" in text else "\n"
    present = [n for n, _ in COMMANDS if re.search(rf'^\s*"?{re.escape(n)}"?\s*=', text, re.M)]
    todo = [(n, t) for n, t in COMMANDS if n not in present]
    if not todo:
        return None, "Already set up: all commands are in pyproject.toml."
    lines = text.splitlines(keepends=True)
    new_lines = [f'{n} = "{t}"{nl}' for n, t in todo]
    for i, line in enumerate(lines):
        if line.strip() in HEADERS:
            lines[i + 1:i + 1] = new_lines
            return "".join(lines), f"Added {', '.join(n for n, _ in todo)} to {line.strip()}."
    if re.search(r"^\[project\]\s*$", text, re.M):
        tail = "" if text.endswith(("\n", "\r\n")) else nl
        return text + tail + nl + "[project.scripts]" + nl + "".join(new_lines), \
            "Created [project.scripts] and added " + ", ".join(n for n, _ in todo) + "."
    if re.search(r"^\[tool\.poetry\]\s*$", text, re.M):
        tail = "" if text.endswith(("\n", "\r\n")) else nl
        return text + tail + nl + "[tool.poetry.scripts]" + nl + "".join(new_lines), \
            "Created [tool.poetry.scripts] and added " + ", ".join(n for n, _ in todo) + "."
    return None, ("Could not find [project] or [tool.poetry] in this file. Add these lines to your scripts table by hand:\n"
                  + "\n".join(f'  {n} = "{t}"' for n, t in todo))


def main(argv=None):
    ap = argparse.ArgumentParser(description="Add asl-live, asl-demo and asl-report-md commands to pyproject.toml")
    ap.add_argument("--file", default="pyproject.toml")
    ap.add_argument("--check", action="store_true", help="show what would change, write nothing")
    a = ap.parse_args(argv)
    path = Path(a.file)
    if not path.is_file():
        print(f"Cannot find {path}. Run this from the repository root.", file=sys.stderr)
        return 2
    with open(path, encoding="utf-8", newline="") as fh:      # newline="" keeps Windows line endings visible
        text = fh.read()
    new, msg = patch(text)
    print(msg)
    if new is None:
        return 0 if msg.startswith("Already") else 2
    if a.check:
        return 0
    shutil.copyfile(path, str(path) + ".bak")
    with open(path, "w", encoding="utf-8", newline="") as fh:
        fh.write(new)
    print(f"Saved. A backup is in {path}.bak. Now run: pip install .")
    return 0


if __name__ == "__main__":
    sys.exit(main())
