"""Work with apps on a connected phone or emulator through adb.

* list / scan / scan-all: pull the APK of any installed app and run the APK scanner on it
* monitor: watch the live device log of a running app and alert when it leaks secrets

Only use this on devices and apps you own or are authorised to test.
"""
from __future__ import annotations

import json
import os
import queue
import re
import shutil
import subprocess
import tempfile
import threading
import time
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Callable, Iterable, List, Optional, Sequence, Tuple

from .apk_scan import scan_apk
from .logwatch import scan_log_line
from .models import Severity
from .reporters import to_html
from .rules import RULES
from .scanner import ScanResult


class AdbError(RuntimeError):
    """adb is missing, no device is connected, or a command failed."""


def find_adb() -> str:
    """adb from PATH, or from the usual Android SDK locations (Android Studio installs it there)."""
    found = shutil.which("adb")
    if found:
        return found
    exe = "adb.exe" if os.name == "nt" else "adb"
    roots = [os.environ.get("ANDROID_SDK_ROOT"), os.environ.get("ANDROID_HOME")]
    if os.environ.get("LOCALAPPDATA"):
        roots.append(os.path.join(os.environ["LOCALAPPDATA"], "Android", "Sdk"))
    home = str(Path.home())
    roots += [os.path.join(home, "Android", "Sdk"), os.path.join(home, "Library", "Android", "sdk")]
    for root in roots:
        if root:
            candidate = os.path.join(root, "platform-tools", exe)
            if os.path.isfile(candidate):
                return candidate
    return "adb"


_NO_ADB = ("adb was not found. It comes with Android Studio (platform-tools). Add it to PATH, or pass its "
           "full path with --adb, for example: --adb C:\\Users\\YOU\\AppData\\Local\\Android\\Sdk\\platform-tools\\adb.exe")


class Adb:
    def __init__(self, cmd: Optional[Sequence[str]] = None, serial: Optional[str] = None) -> None:
        self.serial = serial
        self.base: List[str] = list(cmd) if cmd else [find_adb()]
        if serial:
            self.base += ["-s", serial]

    # ------------------------------------------------------------- plumbing
    def run(self, *args: str, timeout: float = 120) -> str:
        try:
            p = subprocess.run(self.base + list(args), capture_output=True, text=True,
                               encoding="utf-8", errors="replace", timeout=timeout)
        except FileNotFoundError:
            raise AdbError(_NO_ADB)
        except subprocess.TimeoutExpired:
            raise AdbError(f"adb {' '.join(args)} timed out after {timeout:g}s")
        if p.returncode != 0:
            detail = (p.stderr or p.stdout).strip()
            raise AdbError(detail or f"adb {' '.join(args)} failed (exit code {p.returncode})")
        return p.stdout

    def open_logcat(self, pid: Optional[str] = None) -> "subprocess.Popen[str]":
        cmd = self.base + ["logcat", "-v", "time"] + (["--pid", str(pid)] if pid else [])
        try:
            return subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True,
                                    encoding="utf-8", errors="replace")
        except FileNotFoundError:
            raise AdbError(_NO_ADB)

    # ---------------------------------------------------------------- queries
    def devices(self) -> List[Tuple[str, str]]:
        out = self.run("devices")
        rows = []
        for line in out.splitlines()[1:]:
            parts = line.split()
            if len(parts) >= 2 and not line.startswith("*"):
                rows.append((parts[0], parts[1]))
        return rows

    def require_device(self) -> List[Tuple[str, str]]:
        devs = self.devices()
        ready = [d for d in devs if d[1] == "device"]
        if not ready:
            if any(state == "unauthorized" for _, state in devs):
                raise AdbError("the device is 'unauthorized'. Unlock the phone and accept the USB debugging prompt.")
            raise AdbError("no device or emulator found. Start an emulator (Android Studio or Genymotion) or "
                           "connect a phone with USB debugging on, then check it appears in: adb devices")
        if len(ready) > 1 and not self.serial:
            names = ", ".join(s for s, _ in ready)
            raise AdbError(f"more than one device is connected ({names}). Choose one with --serial NAME")
        return devs

    def third_party_packages(self) -> List[str]:
        out = self.run("shell", "pm", "list", "packages", "-3")
        return sorted(l.strip()[len("package:"):] for l in out.splitlines() if l.strip().startswith("package:"))

    def apk_path(self, package: str) -> str:
        try:
            out = self.run("shell", "pm", "path", package)
        except AdbError:
            out = ""
        paths = [l.strip()[len("package:"):] for l in out.splitlines() if l.strip().startswith("package:")]
        if not paths:
            raise AdbError(f"package '{package}' is not installed on the device (see: asl device list)")
        return next((p for p in paths if p.endswith("base.apk")), paths[0])

    def pull_apk(self, package: str, dest_dir: str) -> str:
        remote = self.apk_path(package)
        local = str(Path(dest_dir) / f"{package}.apk")
        self.run("pull", remote, local, timeout=600)
        if not os.path.isfile(local):
            raise AdbError(f"could not copy the APK of {package} from the device")
        return local

    def pid_of(self, package: str) -> Optional[str]:
        try:
            out = self.run("shell", "pidof", package)
        except AdbError:
            return None
        for token in out.split():
            if token.isdigit():
                return token
        return None


# ------------------------------------------------------------------ scanning apps
def scan_installed(adb: Adb, package: str, ignore_rules: Iterable[str] = (),
                   min_severity: Severity = Severity.INFO) -> ScanResult:
    with tempfile.TemporaryDirectory() as tmp:
        apk = adb.pull_apk(package, tmp)
        result = scan_apk(apk, ignore_rules=ignore_rules, min_severity=min_severity)
    result.root = f"{package} (from device)"
    return result


@dataclass
class AppRow:
    package: str
    result: Optional[ScanResult]
    error: Optional[str] = None


def scan_all(adb: Adb, ignore_rules: Iterable[str] = (), min_severity: Severity = Severity.INFO,
             html_dir: Optional[str] = None, progress: Optional[Callable[[str], None]] = None) -> List[AppRow]:
    adb.require_device()
    rows: List[AppRow] = []
    packages = adb.third_party_packages()
    for i, package in enumerate(packages, 1):
        if progress:
            progress(f"[{i}/{len(packages)}] scanning {package} ...")
        try:
            result = scan_installed(adb, package, ignore_rules, min_severity)
        except (AdbError, ValueError, OSError) as exc:
            rows.append(AppRow(package, None, str(exc)))
            continue
        rows.append(AppRow(package, result))
        if html_dir:
            Path(html_dir).mkdir(parents=True, exist_ok=True)
            (Path(html_dir) / f"{package}.html").write_text(to_html(result), encoding="utf-8")
    if html_dir:
        summary = [{"package": r.package, "error": r.error,
                    "counts": r.result.counts() if r.result else None} for r in rows]
        (Path(html_dir) / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    return rows


def format_table(rows: List[AppRow]) -> str:
    def risk(r: AppRow):
        c = r.result.counts() if r.result else {}
        return (-c.get("critical", 0), -c.get("high", 0), -c.get("medium", 0), r.package)

    width = max([len(r.package) for r in rows] + [7])
    lines = [f"{'PACKAGE':<{width}}  CRIT  HIGH   MED   LOW  INFO", "-" * (width + 33)]
    for r in sorted(rows, key=risk):
        if r.result is None:
            lines.append(f"{r.package:<{width}}  error: {r.error}")
            continue
        c = r.result.counts()
        lines.append(f"{r.package:<{width}}  {c['critical']:>4}  {c['high']:>4}  {c['medium']:>4}  "
                     f"{c['low']:>4}  {c['info']:>4}")
    return "\n".join(lines)


# --------------------------------------------------------------- live log monitor
@dataclass
class LogAlert:
    rule_id: str
    line: str
    time: str


def format_alert(alert: LogAlert) -> str:
    rule = RULES[alert.rule_id]
    return (f"[{alert.time}] [{rule.severity.label.upper()}] {rule.id} {rule.title}\n"
            f"    {alert.line}\n"
            f"    Fix: {rule.remediation}")


def monitor(adb: Adb, package: str, out: Callable[[str], None] = print, clear: bool = False,
            wait_seconds: float = 30, duration: Optional[float] = None,
            sleep: Callable[[float], None] = time.sleep,
            clock: Callable[[], float] = time.monotonic) -> List[LogAlert]:
    """Stream the app's log and report each leaked secret once. Stops on Ctrl+C or after `duration`."""
    adb.require_device()
    if clear:
        adb.run("logcat", "-c")

    pid = adb.pid_of(package)
    waited = 0.0
    if pid is None and wait_seconds > 0:
        out(f"Waiting for {package} to start... open the app on the device.")
    while pid is None and waited < wait_seconds:
        sleep(1)
        waited += 1
        pid = adb.pid_of(package)
    if pid is None:
        raise AdbError(f"{package} is not running. Open the app on the device and run this again "
                       "(pidof needs Android 8 or newer).")

    out(f"Monitoring {package} (process {pid}). Use the app now; leaks appear here. Press Ctrl+C to stop.\n"
        "Note: if the app restarts it gets a new process id, so restart this monitor too.")
    proc = adb.open_logcat(pid)
    lines: "queue.Queue[Optional[str]]" = queue.Queue()

    def reader() -> None:
        try:
            assert proc.stdout is not None
            for line in proc.stdout:
                lines.put(line)
        except (ValueError, OSError):
            pass  # the pipe was closed while we were stopping
        finally:
            lines.put(None)

    reader_thread = threading.Thread(target=reader, daemon=True)
    reader_thread.start()

    seen = set()
    alerts: List[LogAlert] = []
    started = clock()
    try:
        while True:
            if duration is not None and clock() - started >= duration:
                break
            try:
                line = lines.get(timeout=0.2)
            except queue.Empty:
                continue
            if line is None:
                break
            for hit in scan_log_line(line):
                if hit.key in seen:
                    continue
                seen.add(hit.key)
                alert = LogAlert(hit.rule_id, hit.line, datetime.now().strftime("%H:%M:%S"))
                alerts.append(alert)
                out(format_alert(alert))
    except KeyboardInterrupt:
        pass
    finally:
        # Always stop and reap `adb logcat`, otherwise it keeps running in the background.
        try:
            proc.terminate()
        except OSError:
            pass
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
        reader_thread.join(timeout=2)
        if proc.stdout is not None:
            proc.stdout.close()
    return alerts
