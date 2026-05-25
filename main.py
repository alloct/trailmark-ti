"""Trailmark - entry point.

Run ``python main.py`` (or the bundled ``Trailmark.exe``) to launch the GUI.
A small ``--scan`` mode is included so analysts can dry-run a scan from the
terminal without opening the GUI.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import List

from trailmark import __version__
from trailmark.exporter import export_csv, export_html, export_json
from trailmark.logging_setup import setup_logging
from trailmark.parser import parse_many
from trailmark.scanner import scan_directory


def _parse_args(argv: List[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="trailmark",
        description="Trailmark - forensic browser-history SQLite parser.",
    )
    parser.add_argument(
        "--version", action="version", version=f"%(prog)s {__version__}"
    )
    parser.add_argument(
        "--scan",
        type=Path,
        metavar="PATH",
        help="Run a CLI scan + parse of the given directory instead of launching the GUI.",
    )
    parser.add_argument(
        "--export",
        choices=("csv", "json", "html"),
        help="When using --scan, also dump results to disk in this format.",
    )
    parser.add_argument(
        "--output",
        type=Path,
        help="Output file for --export. Defaults to ./trailmark_export.<ext>.",
    )
    parser.add_argument(
        "--hash",
        action="store_true",
        help="Compute SHA256 of each discovered file (CLI mode only).",
    )
    parser.add_argument(
        "--debug",
        action="store_true",
        help="Enable verbose debug logging.",
    )
    return parser.parse_args(argv)


def _cli_scan(args: argparse.Namespace) -> int:
    root: Path = args.scan
    if not root.exists() or not root.is_dir():
        print(f"[!] Not a directory: {root}", file=sys.stderr)
        return 2

    print(f"[*] Scanning {root} ...")
    artifacts = list(scan_directory(root, compute_hash=args.hash))
    print(f"[+] Found {len(artifacts)} artifact(s).")
    if not artifacts:
        return 0

    print("[*] Parsing ...")

    def _on_progress(done: int, total: int, artifact) -> None:
        print(f"    [{done}/{total}] {artifact.browser:14} {artifact.path}")

    results, records = parse_many(artifacts, progress=_on_progress)
    errors = [r for r in results if r.error]
    print(f"[+] Parsed {len(records):,} record(s) from {len(results)} file(s); {len(errors)} error(s).")
    for err in errors:
        print(f"    ERROR  {err.artifact.path}: {err.error}", file=sys.stderr)

    if args.export:
        ext = args.export
        target = args.output or Path.cwd() / f"trailmark_export.{ext}"
        if ext == "csv":
            export_csv(records, target)
        elif ext == "json":
            export_json(records, target, artifacts=artifacts, parse_results=results)
        elif ext == "html":
            export_html(records, target, artifacts=artifacts, parse_results=results)
        print(f"[+] Exported {len(records):,} record(s) to {target}")
    else:
        sample = records[: min(5, len(records))]
        for record in sample:
            print(json.dumps(record.to_dict(), default=str))
    return 0


def main(argv: List[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    args = _parse_args(argv)
    log_level = 10 if args.debug else 20  # logging.DEBUG / logging.INFO
    setup_logging(level=log_level)

    if args.scan:
        return _cli_scan(args)

    # Lazy import so CLI mode works without PyQt6 installed (useful in CI).
    try:
        from trailmark.gui import run_gui
    except ImportError as exc:
        print(
            "[!] PyQt6 is required to launch the GUI. Install with 'pip install -r requirements.txt'.\n"
            f"    {exc}",
            file=sys.stderr,
        )
        return 3
    return run_gui(argv=sys.argv)


if __name__ == "__main__":
    raise SystemExit(main())
