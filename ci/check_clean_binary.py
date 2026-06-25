"""Fail the release build if the artifact leaks identifying strings.

Scans the produced ``Trailmark.exe`` byte-stream for telltale patterns that
would betray the build environment: user profile paths, virtualenv directories,
GitHub runner usernames, hostnames, etc. The script intentionally has no
project-level dependencies and is safe to run against arbitrary PE files.

Exits with code ``0`` when the binary is clean, non-zero otherwise.

Usage::

    python ci/check_clean_binary.py dist/Trailmark.exe
"""

from __future__ import annotations

import re
import sys
from pathlib import Path
from typing import List, Tuple

# Patterns that must NOT appear in the released binary. ``re.IGNORECASE`` is
# applied to all of them. The build directory ``C:\build\trailmark`` is the
# only path that we expect to see embedded - everything else is forbidden.
FORBIDDEN_PATTERNS: List[Tuple[str, bytes]] = [
    ("user-profile path", rb"[A-Z]:\\Users\\[^\\\x00]+\\"),
    ("Documents folder", rb"\\Documents\\"),
    ("Desktop folder", rb"\\Desktop\\"),
    ("AppData roaming python", rb"AppData\\Roaming\\Python"),
    ("local pip cache", rb"AppData\\Local\\pip"),
    ("dot-venv path", rb"\\\.venv\\"),
    ("dot-env path", rb"\\\.env\\"),
    ("virtualenv folder", rb"\\venv\\"),
    ("conda env path", rb"\\miniconda3\\"),
    ("anaconda env path", rb"\\anaconda3\\"),
    ("GH runner profile", rb"\\runneradmin\\"),
    ("GH runner work dir", rb"D:\\a\\_temp\\"),
    ("Azure VM hostname (fv-az)", rb"fv-az[0-9]{2,}"),
    ("editor metadata (.idea)", rb"\\.idea\\"),
    ("editor metadata (.vscode)", rb"\\.vscode\\"),
    ("editor metadata (.cursor)", rb"\\.cursor\\"),
    ("editor metadata (.fleet)", rb"\\.fleet\\"),
    ("editor metadata (.history)", rb"\\.history\\"),
    ("pyright config", rb"pyrightconfig\.json"),
    ("git author email", rb"[A-Za-z0-9._%+-]+@users\.noreply\.github\.com"),
]

# Patterns that ARE expected to appear at least once - if they aren't there,
# something is off (e.g. the spec accidentally points at the wrong source).
EXPECTED_PATTERNS: List[Tuple[str, bytes]] = [
    ("project name", rb"trailmark"),
]


def scan(path: Path) -> int:
    if not path.exists():
        print(f"[FAIL] artifact does not exist: {path}", file=sys.stderr)
        return 2

    data = path.read_bytes()
    size_mb = len(data) / (1024 * 1024)
    print(f"[*] Scanning {path} ({size_mb:.2f} MB)")

    failures = 0
    for label, pattern in FORBIDDEN_PATTERNS:
        regex = re.compile(pattern, re.IGNORECASE)
        matches = regex.findall(data)
        if matches:
            failures += 1
            unique = sorted({m.decode("utf-8", "replace") for m in matches})
            print(f"[FAIL] {label}: {len(matches)} hit(s)")
            for sample in unique[:5]:
                print(f"       sample: {sample[:200]}")

    for label, pattern in EXPECTED_PATTERNS:
        regex = re.compile(pattern, re.IGNORECASE)
        if not regex.search(data):
            failures += 1
            print(f"[FAIL] expected pattern '{label}' not found in artifact")

    if failures:
        print(f"\n[!] {path.name} failed the metadata audit ({failures} issue(s)).", file=sys.stderr)
        return 1

    print(f"[OK] {path.name} contains no identifying strings.")
    return 0


def main(argv: List[str]) -> int:
    if len(argv) != 2:
        print("Usage: check_clean_binary.py <path-to-exe>", file=sys.stderr)
        return 2
    return scan(Path(argv[1]))


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
