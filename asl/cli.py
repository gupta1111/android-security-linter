"""Command line interface:
    asl scan <folder | file.apk>        scan a project or an APK
    asl apk <file.apk>                  scan a compiled APK
    asl watch <folder>                  live mode: re-scan when files change
    asl device list|scan|scan-all|monitor   any app on a phone/emulator (adb)
    asl init / asl baseline             settings file and baseline
    asl rules                           list rules
"""
from __future__ import annotations

import argparse
import contextlib
import os
import sys
from pathlib import Path
from typing import Iterator, List, Optional, Tuple

from . import __version__
from .apk_scan import scan_apk
from .baseline import apply_baseline, load_baseline, write_baseline
from .config import CONFIG_NAME, Config, find_config, load_config, starter_config
from .device import Adb, AdbError, format_table, monitor, scan_all, scan_installed
from .models import Severity
from .reporters import to_html, to_json, to_sarif, to_text
from .rules import RULES
from .scanner import ScanResult, Scanner
from .watch import watch

FORMATS = ("text", "json", "sarif", "html")
EXTENSIONS = {"json": "json", "sarif": "sarif", "html": "html", "text": "txt"}


# ------------------------------------------------------------------ argument setup
def _add_settings_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("--config", help=f"settings file (default: {CONFIG_NAME} inside the scanned folder, if present)")
    p.add_argument("--no-config", action="store_true", help=f"ignore {CONFIG_NAME}")


def _add_report_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("--format", default="text",
                   help="comma separated: text,json,sarif,html or 'all' (default: text)")
    p.add_argument("--output-dir", default="asl-reports",
                   help="where json/sarif/html/text report files are written (default: asl-reports)")
    p.add_argument("--fail-on", default=None,
                   help="exit with code 1 if a finding is at or above this severity: "
                        "info,low,medium,high,critical or 'none' (default: high, or from the settings file)")
    p.add_argument("--min-severity", default=None,
                   help="hide findings below this severity (default: info, or from the settings file)")
    p.add_argument("--ignore", default="", help="comma separated rule ids to skip, e.g. ASL007,ASL201")
    p.add_argument("--baseline", help="baseline file: hide the findings recorded in it, show only new ones")
    _add_settings_args(p)
    p.add_argument("--no-color", action="store_true", help="disable colored terminal output")
    p.add_argument("--quiet", action="store_true", help="do not print the text report to the terminal")


def _add_adb_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("--adb", help="full path to adb (default: adb from PATH or the Android SDK folder)")
    p.add_argument("--serial", "-s", help="device name when more than one is connected (see: asl device list)")


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="asl",
        description="Android Security Linter - security checks for Android projects, APKs and apps on a device.",
    )
    p.add_argument("--version", action="version", version=f"asl {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="scan a project directory, a single file or an .apk")
    scan.add_argument("path", help="project directory, file, or .apk to scan")
    scan.add_argument("--exclude", action="append", default=[], metavar="GLOB",
                      help="glob of relative paths to skip (repeatable), e.g. 'app/src/test/*'")
    _add_report_args(scan)

    apk = sub.add_parser("apk", help="scan a compiled .apk (no source code needed)")
    apk.add_argument("path", help="path to the .apk file")
    _add_report_args(apk)

    wat = sub.add_parser("watch", help="live mode: re-scan whenever a file changes")
    wat.add_argument("path", help="project directory to watch")
    wat.add_argument("--interval", type=float, default=1.0, help="seconds between checks (default: 1)")
    wat.add_argument("--exclude", action="append", default=[], metavar="GLOB",
                     help="glob of relative paths to skip (repeatable)")
    wat.add_argument("--ignore", default="", help="comma separated rule ids to skip")
    wat.add_argument("--min-severity", default=None, help="hide findings below this severity")
    wat.add_argument("--no-color", action="store_true", help="disable colored terminal output")
    wat.add_argument("--live-report", action="store_true",
                     help="also write <output-dir>/live.html that refreshes itself in the browser")
    wat.add_argument("--output-dir", default="asl-reports", help="folder for live.html (default: asl-reports)")
    _add_settings_args(wat)

    base = sub.add_parser("baseline", help="record today's findings so later scans show only new ones")
    base.add_argument("path", help="project directory or .apk to scan")
    base.add_argument("-o", "--output", default="asl-baseline.json", help="baseline file (default: asl-baseline.json)")
    base.add_argument("--exclude", action="append", default=[], metavar="GLOB", help="glob of paths to skip")
    base.add_argument("--ignore", default="", help="comma separated rule ids to skip")
    _add_settings_args(base)

    init = sub.add_parser("init", help=f"create a starter {CONFIG_NAME} settings file")
    init.add_argument("path", nargs="?", default=".", help="folder to create it in (default: current folder)")
    init.add_argument("--force", action="store_true", help="overwrite an existing file")

    dev = sub.add_parser("device", help="any app on a connected phone or emulator (needs adb)")
    dsub = dev.add_subparsers(dest="device_command", required=True)

    d_list = dsub.add_parser("list", help="show connected devices and installed apps")
    _add_adb_args(d_list)

    d_scan = dsub.add_parser("scan", help="pull an installed app's APK from the device and scan it")
    d_scan.add_argument("package", help="package name, e.g. com.example.myapp (see: asl device list)")
    _add_adb_args(d_scan)
    _add_report_args(d_scan)

    d_all = dsub.add_parser("scan-all", help="scan every user-installed app and print a risk table")
    d_all.add_argument("--output-dir", help="also save one HTML report per app and summary.json here")
    d_all.add_argument("--ignore", default="", help="comma separated rule ids to skip")
    d_all.add_argument("--min-severity", default="info", help="hide findings below this severity")
    _add_adb_args(d_all)

    d_mon = dsub.add_parser("monitor", help="watch a running app's live log for leaked secrets and tokens")
    d_mon.add_argument("package", help="package name of the running app")
    d_mon.add_argument("--clear", action="store_true", help="clear the device log first")
    d_mon.add_argument("--wait", type=float, default=30, help="seconds to wait for the app to start (default: 30)")
    d_mon.add_argument("--duration", type=float, help="stop after this many seconds (default: until Ctrl+C)")
    _add_adb_args(d_mon)

    rules = sub.add_parser("rules", help="list all rules")
    rules.add_argument("--markdown", action="store_true", help="print the rule catalogue as Markdown")
    return p


# ------------------------------------------------------------------------- helpers
@contextlib.contextmanager
def _config_ctx(args: argparse.Namespace, target: Optional[str]) -> Iterator[Optional[Config]]:
    """Load asl.json (explicit --config, or the one in the scanned folder) for the duration of a command."""
    cfg: Optional[Config] = None
    if not getattr(args, "no_config", False):
        path = getattr(args, "config", None) or (find_config(target) if target else None)
        if path:
            cfg = load_config(path)
            cfg.register()
            print(f"Using settings from {path}", file=sys.stderr)
    try:
        yield cfg
    finally:
        if cfg is not None:
            cfg.unregister()


def _parse_formats(raw: str) -> List[str]:
    parts = [x.strip().lower() for x in raw.split(",") if x.strip()]
    if "all" in parts:
        return list(FORMATS)
    for x in parts:
        if x not in FORMATS:
            raise ValueError(f"unknown format '{x}' (choose from: {', '.join(FORMATS)}, all)")
    return parts or ["text"]


def _levels(args: argparse.Namespace, cfg: Optional[Config]) -> Tuple[Severity, Optional[Severity]]:
    min_name = getattr(args, "min_severity", None) or (cfg.min_severity if cfg and cfg.min_severity else "info")
    fail_name = getattr(args, "fail_on", None) or (cfg.fail_on if cfg and cfg.fail_on else "high")
    fail_on = None if fail_name.strip().lower() == "none" else Severity.parse(fail_name)
    return Severity.parse(min_name), fail_on


def _ignore_list(args: argparse.Namespace, cfg: Optional[Config]) -> List[str]:
    return [r for r in getattr(args, "ignore", "").split(",") if r.strip()] + (cfg.ignore_rules if cfg else [])


def _run_scan(args: argparse.Namespace, cfg: Optional[Config], min_sev: Severity, force_apk: bool) -> ScanResult:
    if force_apk or (os.path.isfile(args.path) and args.path.lower().endswith(".apk")):
        if not os.path.exists(args.path):
            raise FileNotFoundError(f"path does not exist: {args.path}")
        return scan_apk(args.path, ignore_rules=_ignore_list(args, cfg), min_severity=min_sev)
    scanner = Scanner(ignore_rules=_ignore_list(args, cfg), excludes=getattr(args, "exclude", []),
                      min_severity=min_sev, config=cfg)
    return scanner.scan(args.path)


def _write_and_exit_code(result: ScanResult, args: argparse.Namespace,
                         formats: List[str], fail_on: Optional[Severity]) -> int:
    use_color = sys.stdout.isatty() and not args.no_color
    if not args.quiet:
        print(to_text(result, color=use_color))

    written = []
    out_dir = Path(args.output_dir)
    renderers = {"json": to_json, "sarif": to_sarif, "html": to_html}
    text_report = to_text(result, color=False)
    for fmt in formats:
        if formats == ["text"]:
            break  # plain text only goes to the terminal; files are written for the other formats
        out_dir.mkdir(parents=True, exist_ok=True)
        target = out_dir / f"report.{EXTENSIONS[fmt]}"
        target.write_text(text_report if fmt == "text" else renderers[fmt](result), encoding="utf-8")
        written.append(str(target))
    if written:
        print("\nReports written: " + ", ".join(written))

    if fail_on is not None and any(f.severity >= fail_on for f in result.findings):
        return 1
    return 0


def _error(exc: Exception) -> int:
    print(f"error: {exc}", file=sys.stderr)
    return 2


# ---------------------------------------------------------------------- commands
def _cmd_rules(markdown: bool) -> int:
    ordered = sorted(RULES.values(), key=lambda r: r.id)
    if markdown:
        print("# Rule catalogue\n")
        print("| ID | Severity | Title | MASVS | CWE |")
        print("|----|----------|-------|-------|-----|")
        for r in ordered:
            print(f"| {r.id} | {r.severity.label} | {r.title} | {r.category} | {r.cwe} |")
        print("\n## Details\n")
        for r in ordered:
            print(f"### {r.id} - {r.title}\n")
            print(f"- **Severity:** {r.severity.label}")
            print(f"- **Category:** {r.category} / {r.cwe}")
            print(f"- **Why it matters:** {r.description}")
            print(f"- **Fix:** {r.remediation}\n")
    else:
        for r in ordered:
            print(f"{r.id}  {r.severity.label:<8} {r.title}")
    return 0


def _cmd_scan(args: argparse.Namespace, force_apk: bool = False) -> int:
    try:
        formats = _parse_formats(args.format)
        with _config_ctx(args, args.path) as cfg:
            min_sev, fail_on = _levels(args, cfg)
            result = _run_scan(args, cfg, min_sev, force_apk)
            if args.baseline:
                apply_baseline(result, load_baseline(args.baseline))
            return _write_and_exit_code(result, args, formats, fail_on)
    except (FileNotFoundError, ValueError, OSError) as exc:  # includes ConfigError and BaselineError
        return _error(exc)


def _cmd_baseline(args: argparse.Namespace) -> int:
    try:
        with _config_ctx(args, args.path) as cfg:
            result = _run_scan(args, cfg, Severity.INFO, force_apk=False)
            count = write_baseline(result.findings, args.output)
    except (FileNotFoundError, ValueError, OSError) as exc:
        return _error(exc)
    print(f"Baseline written to {args.output}: {count} existing finding(s) accepted.")
    print(f"From now on use:  asl scan {args.path} --baseline {args.output}   (only NEW findings are shown)")
    return 0


def _cmd_init(args: argparse.Namespace) -> int:
    target = Path(args.path) / CONFIG_NAME
    if target.exists() and not args.force:
        return _error(FileExistsError(f"{target} already exists (use --force to overwrite)"))
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(starter_config(), encoding="utf-8")
    except OSError as exc:
        return _error(exc)
    print(f"Created {target}. Edit it to change SDK limits, ignore rules, or add your own rules.")
    return 0


def _cmd_watch(args: argparse.Namespace) -> int:
    if args.interval <= 0:
        return _error(ValueError("--interval must be greater than 0"))
    live_file = Path(args.output_dir) / "live.html"
    try:
        with _config_ctx(args, args.path) as cfg:
            min_sev, _ = _levels(args, cfg)
            scanner = Scanner(ignore_rules=_ignore_list(args, cfg), excludes=args.exclude,
                              min_severity=min_sev, config=cfg)
            use_color = sys.stdout.isatty() and not args.no_color

            on_result = None
            if args.live_report:
                def on_result(res: ScanResult) -> None:  # noqa: F811
                    live_file.parent.mkdir(parents=True, exist_ok=True)
                    live_file.write_text(to_html(res, refresh_seconds=2), encoding="utf-8")

            print(f"Watching {args.path} (checking every {args.interval:g}s). Press Ctrl+C to stop.", flush=True)
            if args.live_report:
                print(f"Live report: open {live_file} in your browser; it refreshes every 2 seconds.", flush=True)
            try:
                watch(args.path, scanner, interval=args.interval, out=lambda s: print(s, flush=True),
                      on_result=on_result, color=use_color)
            except KeyboardInterrupt:
                print("\nStopped.")
    except (FileNotFoundError, ValueError, OSError) as exc:
        return _error(exc)
    return 0


def _cmd_device(args: argparse.Namespace) -> int:
    try:
        adb = Adb(cmd=[args.adb] if args.adb else None, serial=args.serial)
        sub = args.device_command

        if sub == "list":
            devices = adb.require_device()
            print("Devices: " + ", ".join(f"{s} ({st})" for s, st in devices))
            packages = adb.third_party_packages()
            print(f"\nUser-installed apps ({len(packages)}):")
            for pkg in packages:
                print(f"  {pkg}")
            return 0

        if sub == "scan":
            formats = _parse_formats(args.format)
            with _config_ctx(args, None) as cfg:
                min_sev, fail_on = _levels(args, cfg)
                adb.require_device()
                result = scan_installed(adb, args.package, _ignore_list(args, cfg), min_sev)
                if args.baseline:
                    apply_baseline(result, load_baseline(args.baseline))
                return _write_and_exit_code(result, args, formats, fail_on)

        if sub == "scan-all":
            rows = scan_all(adb, [r for r in args.ignore.split(",") if r.strip()], Severity.parse(args.min_severity),
                            html_dir=args.output_dir, progress=lambda s: print(s, file=sys.stderr, flush=True))
            if not rows:
                print("No user-installed apps found on the device.")
                return 0
            print(format_table(rows))
            if args.output_dir:
                print(f"\nPer-app HTML reports and summary.json saved in {args.output_dir}")
            return 0

        # monitor
        alerts = monitor(adb, args.package, out=lambda s: print(s, flush=True), clear=args.clear,
                         wait_seconds=args.wait, duration=args.duration)
        print(f"\nStopped. {len(alerts)} unique leak(s) seen.")
        return 1 if alerts else 0

    except AdbError as exc:
        return _error(exc)
    except (FileNotFoundError, ValueError, OSError) as exc:
        return _error(exc)


def main(argv: Optional[List[str]] = None) -> int:
    args = _build_parser().parse_args(argv)
    if args.command == "rules":
        return _cmd_rules(args.markdown)
    if args.command == "apk":
        return _cmd_scan(args, force_apk=True)
    if args.command == "watch":
        return _cmd_watch(args)
    if args.command == "baseline":
        return _cmd_baseline(args)
    if args.command == "init":
        return _cmd_init(args)
    if args.command == "device":
        return _cmd_device(args)
    return _cmd_scan(args)


if __name__ == "__main__":
    sys.exit(main())
