#!/usr/bin/env python3
"""Regenerate the README GIF and screenshot automatically (developer tool, optional).

    pip install playwright pillow
    python -m playwright install chromium
    python3 tools/record_demo_gif.py                  # writes docs/images/live-demo.gif and live-dashboard.png

It runs the scripted demo (asl.live_demo), opens the dashboard in a headless browser, takes a
screenshot at each step and stitches them into a small GIF. No screen recorder needed.
Prefer recording by hand? See docs/DEMO.md.
"""
import argparse
import io
import re
import subprocess
import sys
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def main(argv=None):
    ap = argparse.ArgumentParser(description="Record the ASL Live demo GIF with a headless browser.")
    ap.add_argument("--gif", default=str(ROOT / "docs" / "images" / "live-demo.gif"))
    ap.add_argument("--screenshot", default=str(ROOT / "docs" / "images" / "live-dashboard.png"),
                    help="still image taken while a finding is expanded")
    ap.add_argument("--speed", type=float, default=1.5, help="demo speed (default 1.5)")
    ap.add_argument("--width", type=int, default=900, help="GIF width in pixels (default 900)")
    a = ap.parse_args(argv)
    try:
        from playwright.sync_api import sync_playwright
        from PIL import Image
    except ImportError:
        print("This tool needs Playwright and Pillow:\n  pip install playwright pillow\n"
              "  python -m playwright install chromium", file=sys.stderr)
        return 2

    lines, url = [], [None]
    proc = subprocess.Popen([sys.executable, "-u", "-m", "asl.live_demo", "--no-browser", "--port", "0",
                             "--speed", str(a.speed), "--start-delay", "1"],
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, cwd=ROOT)

    def reader():
        for line in proc.stdout:
            lines.append(line.rstrip())
            m = re.search(r"Dashboard: (\S+)", line)
            if m:
                url[0] = m.group(1)

    threading.Thread(target=reader, daemon=True).start()

    def wait_for(tag, timeout=90):
        end = time.time() + timeout
        while time.time() < end:
            if any(tag in l for l in lines):
                return
            time.sleep(0.1)
        raise SystemExit(f"timed out waiting for '{tag}' from the demo")

    wait_for("Dashboard: ")
    frames = []
    try:
        with sync_playwright() as pw:
            browser = pw.chromium.launch()
            page = browser.new_page(viewport={"width": 1100, "height": 620})
            snap = lambda: frames.append(Image.open(io.BytesIO(page.screenshot())).convert("RGB"))
            page.goto(url[0])
            page.wait_for_selector("tr.row")
            time.sleep(0.6)
            snap()                                           # 1 starting point
            wait_for("STEP 1"); time.sleep(2.2); snap()      # 2 new bugs appear
            wait_for("STEP 2"); page.click("tr.row >> nth=0"); time.sleep(0.5); snap()   # 3 details + buttons
            page.click("tr.row >> nth=0")
            wait_for("STEP 3"); time.sleep(2.0); snap()      # 4 one finding ignored
            wait_for("STEP 4"); time.sleep(4.6); snap()      # 5 fixing
            wait_for("STEP 5"); time.sleep(2.0); snap()      # 6 cleaning up
            wait_for("DONE."); time.sleep(1.0); snap()       # 7 done, score high
            browser.close()
    finally:
        proc.terminate()
        proc.wait(10)

    Path(a.screenshot).parent.mkdir(parents=True, exist_ok=True)
    frames[2].save(a.screenshot, optimize=True)
    small = [f.resize((a.width, int(a.width * f.height / f.width)), Image.LANCZOS)
              .quantize(colors=96, method=Image.Quantize.MEDIANCUT) for f in frames]
    small[0].save(a.gif, save_all=True, append_images=small[1:], loop=0, optimize=True,
                  duration=[2200, 2600, 3000, 2600, 2400, 2400, 3200])
    print(f"Wrote {a.gif} ({Path(a.gif).stat().st_size // 1024} KB) and {a.screenshot}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
