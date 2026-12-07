#!/usr/bin/env python3
"""Thin wrapper so `python3 tools/asl_report_md.py` works from a git checkout.
The code lives in asl/sarif_markdown.py (also installed by `pip install`)."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from asl.sarif_markdown import *  # noqa: E402,F401,F403  (re-export render, main, ...)
from asl.sarif_markdown import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())
