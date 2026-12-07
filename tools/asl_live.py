#!/usr/bin/env python3
"""Thin wrapper so `python3 tools/asl_live.py` works from a git checkout.
The code lives in asl/live_dashboard.py (also installed by `pip install`)."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from asl.live_dashboard import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())
