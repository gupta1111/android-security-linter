"""A scripted demo of ASL Live, made for screen recording (README GIF, talks, videos).

    python3 -m asl.live_demo            (or: asl-demo, tools/asl_demo.py)

It creates a throw-away Android "attendance app" with deliberate, fake security bugs, opens the
live dashboard, then edits the code for you on a timer: it adds new bugs (NEW alerts), ignores a
false alarm, and fixes everything (FIXED alerts, the score climbs). You just press record.
Everything happens in a temporary folder that is deleted when you press Ctrl+C.
"""
import argparse
import os
import shutil
import sys
import tempfile
import threading
import time
import webbrowser
from pathlib import Path

from asl.live_dashboard import Engine, load_rules, make_server

PKG = "app/src/main/java/com/example/attendance"

START_FILES = {
    "app/src/main/AndroidManifest.xml": (
        '<manifest xmlns:android="http://schemas.android.com/apk/res/android">\n'
        '  <uses-permission android:name="android.permission.SYSTEM_ALERT_WINDOW"/>\n'
        '  <application android:testOnly="true" android:label="Attendance"/>\n'
        '</manifest>\n'),
    f"{PKG}/CryptoUtil.java": (
        "package com.example.attendance;\n"
        "class CryptoUtil {\n"
        "  byte[] seal(byte[] record) throws Exception {\n"
        '    javax.crypto.Cipher c = javax.crypto.Cipher.getInstance("AES");\n'
        "    return c.doFinal(record);\n"
        "  }\n"
        "}\n"),
    f"{PKG}/NetClient.java": (
        "package com.example.attendance;\n"
        "class NetClient {\n"
        "  void setup() throws Exception {\n"
        '    javax.net.ssl.SSLContext ctx = javax.net.ssl.SSLContext.getInstance("TLSv1");\n'
        "    Object v = org.apache.http.conn.ssl.SSLSocketFactory.ALLOW_ALL_HOSTNAME_VERIFIER;\n"
        "  }\n"
        "}\n"),
    "app/build.gradle": (
        'repositories { maven { url "http://repo.example.com/maven" } }\n'
        'dependencies { implementation("com.squareup.okhttp3:okhttp:4.+") }\n'),
}

LOGIN_BAD = (
    "package com.example.attendance\n"
    "class LoginActivity {\n"
    '  val auth = "Basic dXNlcjpwYXNzd29yZA=="\n'
    '  fun ping(host: String) { Runtime.getRuntime().exec("ping " + host) }\n'
    '  fun copy() { clipboard.setPrimaryClip(ClipData.newPlainText("pw", password)) }\n'
    "}\n")

LOGIN_HALF = LOGIN_BAD.replace(
    '  fun ping(host: String) { Runtime.getRuntime().exec("ping " + host) }\n',
    '  fun ping(host: String) { Dns.resolve(host) }\n')

LOGIN_GOOD = (
    "package com.example.attendance\n"
    "class LoginActivity {\n"
    "  val auth = tokenStore.get()\n"
    "  fun ping(host: String) { Dns.resolve(host) }\n"
    "}\n")

CRYPTO_GOOD = START_FILES[f"{PKG}/CryptoUtil.java"].replace('getInstance("AES")', 'getInstance("AES/GCM/NoPadding")')
NET_GOOD = (
    "package com.example.attendance;\n"
    "class NetClient {\n"
    "  void setup() throws Exception {\n"
    '    javax.net.ssl.SSLContext ctx = javax.net.ssl.SSLContext.getInstance("TLSv1.3");\n'
    "  }\n"
    "}\n")
GRADLE_GOOD = (
    'repositories { maven { url "https://repo.example.com/maven" } }\n'
    'dependencies { implementation("com.squareup.okhttp3:okhttp:4.12.0") }\n')
MANIFEST_GOOD = (
    '<manifest xmlns:android="http://schemas.android.com/apk/res/android">\n'
    '  <application android:label="Attendance"/>\n'
    '</manifest>\n')


def build_project(dest):
    """Write the starting project into `dest` and return its path."""
    dest = Path(dest)
    for rel, text in START_FILES.items():
        p = dest / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
    return dest


def _write(root, rel, text):
    p = Path(root) / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text)
    # make sure the change is noticed even on file systems with coarse timestamps
    t = time.time() + 0.01 * _write.n
    _write.n += 1
    os.utime(p, (t, t))


_write.n = 1


def run_script(engine, root, say=print, sleep=time.sleep, speed=1.0, poll=None):
    """Play the demo. `sleep` and `poll` are injectable so tests can run it instantly."""
    poll = poll or engine.poll
    wait = lambda s: sleep(s / max(speed, 0.01))
    login = f"{PKG}/LoginActivity.kt"

    poll()
    say("The dashboard shows the app's existing problems and its security score.")
    wait(5)

    say("STEP 1  You write a login screen in a hurry (3 new bugs)...")
    _write(root, login, LOGIN_BAD)
    poll()
    wait(5)

    say("STEP 2  Click a finding to see why it matters and how to fix it.")
    wait(5)

    say("STEP 3  One finding is a false alarm. Ignore it (adds an asl-ignore comment).")
    target = next((f for f in engine.all_findings() if f["id"] == "EXT011"), None)
    if target:
        engine.ignore_finding(target["fp"], "demo: test string, not a real password")
    wait(5)

    say("STEP 4  Fix the real problems in the login screen...")
    _write(root, login, LOGIN_HALF)
    poll()
    wait(3)
    _write(root, login, LOGIN_GOOD)
    poll()
    wait(4)

    say("STEP 5  Clean up the older problems. Watch the score climb.")
    for rel, text in ((f"{PKG}/CryptoUtil.java", CRYPTO_GOOD), (f"{PKG}/NetClient.java", NET_GOOD),
                      ("app/build.gradle", GRADLE_GOOD), ("app/src/main/AndroidManifest.xml", MANIFEST_GOOD)):
        _write(root, rel, text)
        poll()
        wait(2.5)
    say("DONE.  Stop recording. (Press Ctrl+C here to close the demo.)")


def main(argv=None):
    ap = argparse.ArgumentParser(prog="asl-demo", description="Scripted ASL Live demo for screen recording.")
    ap.add_argument("--port", type=int, default=8765)
    ap.add_argument("--speed", type=float, default=1.0, help="2 = twice as fast (default 1)")
    ap.add_argument("--no-browser", action="store_true", help="do not open the browser automatically")
    ap.add_argument("--start-delay", type=float, default=6.0,
                    help="seconds to wait before the script starts, so you can begin recording (default 6)")
    ap.add_argument("--keep", action="store_true", help="keep the temporary project folder")
    a = ap.parse_args(argv)

    root = Path(tempfile.mkdtemp(prefix="attendance-demo-"))
    build_project(root)
    eng = Engine(root, load_rules(), interval=0.4, console=True, editor=None, history_path=None)
    try:
        server = make_server(eng, "127.0.0.1", a.port)
    except OSError:
        server = make_server(eng, "127.0.0.1", 0)
        print(f"Port {a.port} is busy, using {server.server_address[1]} instead.")
    url = f"http://127.0.0.1:{server.server_address[1]}"
    threading.Thread(target=eng.run_forever, daemon=True).start()
    threading.Thread(target=server.serve_forever, daemon=True).start()
    say = lambda m: print(f"\n>>> {m}", flush=True)
    print(f"ASL Live demo project: {root}\nDashboard: {url}", flush=True)
    if not a.no_browser:
        webbrowser.open(url)
    try:
        print(f"Start your screen recorder now. The script begins in {a.start_delay:.0f} seconds...", flush=True)
        time.sleep(a.start_delay)
        run_script(eng, root, say=say, speed=a.speed)
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        print("\nstopped")
    finally:
        eng.stop.set()
        if not a.keep:
            shutil.rmtree(root, ignore_errors=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
