# Demo and recording guide

A good GIF is the best marketing for a tool like this. There are two ways to make one.

## Try the demo yourself (40 seconds)

```bash
asl-demo                        # after `pip install .`
python3 tools/asl_demo.py       # from a git checkout, no install
```

It creates a throw-away Android "attendance app" with deliberate, **fake** security bugs in a temporary folder, opens the dashboard, and then edits the code for you:

| Step | What happens | What to look at |
|---|---|---|
| start | the app starts with 7 findings | score 68, grade C |
| 1 | a hasty login screen adds 3 new bugs | NEW alerts, score drops |
| 2 | (narration) click a finding | the how-to-fix text and the buttons |
| 3 | one finding is ignored (adds an `asl-ignore` comment) | an IGNORED entry |
| 4 | the login bugs are fixed | FIXED entries |
| 5 | the older problems are cleaned up | score climbs to 100, grade A |

Press **Ctrl+C** to close it. The temporary project is deleted. Options: `--speed 2` (faster), `--no-browser`, `--start-delay 10` (more time to start your recorder), `--keep` (keep the folder).

## Record it by hand (any OS)

1. Make the browser window about **1100 x 650 px** and set the zoom to 100 %. Close other tabs and the bookmarks bar.
2. Start your recorder and select just the browser window.
   - **Windows:** [ScreenToGif](https://www.screentogif.com) (free) records straight to a GIF and has an editor. Alternatively, press Win + G for the Xbox Game Bar and convert the video afterwards.
   - **macOS:** [Kap](https://getkap.co) (free), or Shift + Command + 5 and convert the video.
   - **Linux:** [Peek](https://github.com/phw/peek).
3. Run `asl-demo --start-delay 8` and begin recording during the countdown.
4. Stop when you see `DONE`.
5. Trim the start and end. Set **10 to 15 frames per second**, resize to **900 px wide**, and reduce to **128 colours** or fewer. The finished GIF should be **under 1 MB** so GitHub shows it quickly.
6. Save it as `docs/images/live-demo.gif` and commit.

For a video (YouTube, LinkedIn), record at 1080p and read the step names out loud as they print in the terminal.

## Or let a script record it

Developers can regenerate the README GIF and screenshot automatically with a headless browser, no screen recorder needed:

```bash
pip install playwright pillow
python -m playwright install chromium
python3 tools/record_demo_gif.py
```

It runs the same demo, takes a screenshot at every step, and writes `docs/images/live-demo.gif` and `docs/images/live-dashboard.png`. Run it again whenever the dashboard changes.

## Tips for a convincing demo

- Show **your own app** too. A real finding from a real project beats any sample. Blur or avoid anything private.
- Keep it under 30 seconds. People watch the first 5.
- Point out the three "wow" moments: the NEW alert a second after you save, the score dropping and rising, and the one-click Ignore with Undo.
