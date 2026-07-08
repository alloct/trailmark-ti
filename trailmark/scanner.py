"""Recursive scanner that discovers browser history artifacts.

The scanner walks a root directory (typically a triage collection or mounted
disk image) and yields :class:`HistoryArtifact` records for every file that
matches one of the known browser locations. Browser type and the owning user
are inferred from the path so they are available even when the SQLite file
cannot be opened.
"""

from __future__ import annotations

import hashlib
import os
import re
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Iterable, Iterator, List, Optional, Tuple

from .logging_setup import get_logger

_log = get_logger(__name__)


CHROMIUM_BROWSERS = {
    "Chrome",
    "Edge",
    "Brave",
    "AVAST Browser",
    "Opera",
    "Vivaldi",
}
FIREFOX_BROWSERS = {"Firefox"}
SAFARI_BROWSERS = {"Safari"}
WINDOWS_HISTORY = {"IE/Windows History"}
RDP_CACHE = {"RDP Cache"}


@dataclass
class BrowserPattern:
    """Definition of a single browser artifact pattern."""

    browser: str
    platform: str  # 'windows' or 'macos'
    pattern: str  # Glob-style pattern that the path must match
    filename: Optional[str] = None  # Required filename, None if pattern already specifies
    is_directory: bool = False  # True for things like IE/Windows History folder


WINDOWS_PATTERNS: List[BrowserPattern] = [
    BrowserPattern(
        browser="Chrome",
        platform="windows",
        pattern=r"Users[\\/][^\\/]+[\\/]AppData[\\/]Local[\\/]Google[\\/]Chrome[\\/]User Data[\\/][^\\/]+[\\/]History",
        filename="History",
    ),
    BrowserPattern(
        browser="Edge",
        platform="windows",
        pattern=r"Users[\\/][^\\/]+[\\/]AppData[\\/]Local[\\/]Microsoft[\\/]Edge[\\/]User Data[\\/][^\\/]+[\\/]History",
        filename="History",
    ),
    BrowserPattern(
        browser="Brave",
        platform="windows",
        pattern=r"Users[\\/][^\\/]+[\\/]AppData[\\/]Local[\\/]BraveSoftware[\\/]Brave-Browser[\\/]User Data[\\/][^\\/]+[\\/]History",
        filename="History",
    ),
    BrowserPattern(
        browser="AVAST Browser",
        platform="windows",
        pattern=r"Users[\\/][^\\/]+[\\/]AppData[\\/]Local[\\/]AVAST Software[\\/]Browser[\\/]User Data[\\/][^\\/]+[\\/]History",
        filename="History",
    ),
    BrowserPattern(
        browser="Opera",
        platform="windows",
        pattern=r"Users[\\/][^\\/]+[\\/]AppData[\\/]Local[\\/]Opera Software[\\/]Opera Stable[\\/]User Data[\\/][^\\/]+[\\/]History",
        filename="History",
    ),
    BrowserPattern(
        browser="Opera",
        platform="windows",
        pattern=r"Users[\\/][^\\/]+[\\/]AppData[\\/]Roaming[\\/]Opera Software[\\/]Opera Stable[\\/]History",
        filename="History",
    ),
    BrowserPattern(
        browser="Vivaldi",
        platform="windows",
        pattern=r"Users[\\/][^\\/]+[\\/]AppData[\\/]Local[\\/]Vivaldi[\\/]User Data[\\/][^\\/]+[\\/]History",
        filename="History",
    ),
    BrowserPattern(
        browser="Firefox",
        platform="windows",
        pattern=r"Users[\\/][^\\/]+[\\/]AppData[\\/]Roaming[\\/]Mozilla[\\/]Firefox[\\/]Profiles[\\/][^\\/]+[\\/]places\.sqlite",
        filename="places.sqlite",
    ),
    BrowserPattern(
        browser="IE/Windows History",
        platform="windows",
        pattern=r"Users[\\/][^\\/]+[\\/]AppData[\\/]Local[\\/]Microsoft[\\/]Windows[\\/]History",
        is_directory=True,
    ),
    BrowserPattern(
        browser="RDP Cache",
        platform="windows",
        pattern=r"Users[\\/][^\\/]+[\\/]AppData[\\/]Local[\\/]Microsoft[\\/]Terminal Server Client[\\/]Cache",
        is_directory=True,
    ),
]

MACOS_PATTERNS: List[BrowserPattern] = [
    BrowserPattern(
        browser="Safari",
        platform="macos",
        pattern=r"Users[\\/][^\\/]+[\\/]Library[\\/]Safari[\\/]History\.db",
        filename="History.db",
    ),
    BrowserPattern(
        browser="Chrome",
        platform="macos",
        pattern=r"Users[\\/][^\\/]+[\\/]Library[\\/]Application Support[\\/]Google[\\/]Chrome[\\/][^\\/]+[\\/]History",
        filename="History",
    ),
    BrowserPattern(
        browser="Edge",
        platform="macos",
        pattern=r"Users[\\/][^\\/]+[\\/]Library[\\/]Application Support[\\/]Microsoft Edge[\\/][^\\/]+[\\/]History",
        filename="History",
    ),
    BrowserPattern(
        browser="Firefox",
        platform="macos",
        pattern=r"Users[\\/][^\\/]+[\\/]Library[\\/]Application Support[\\/]Firefox[\\/]Profiles[\\/][^\\/]+[\\/]places\.sqlite",
        filename="places.sqlite",
    ),
]

ALL_PATTERNS: List[BrowserPattern] = WINDOWS_PATTERNS + MACOS_PATTERNS

# Patterns are anchored to the end of the path. Without the anchor, folder
# patterns like ``...\Windows\History`` also match every *descendant*
# (``History\History.IE5\...``, ``Cache\bin1``), yielding duplicate artifacts
# on real disk images.
_COMPILED_PATTERNS: List[Tuple[BrowserPattern, re.Pattern]] = [
    (p, re.compile(p.pattern + r"[\\/]?$", re.IGNORECASE)) for p in ALL_PATTERNS
]

# Filenames we shortcut on so we can skip the expensive regex check when the
# basename doesn't even hint at a known artifact.
_HINT_FILENAMES = {"history", "history.db", "places.sqlite"}


@dataclass
class HistoryArtifact:
    """A discovered browser history file or directory."""

    path: Path
    browser: str
    platform: str
    username: str
    profile: str
    is_directory: bool
    size_bytes: int
    mtime: Optional[datetime]
    ctime: Optional[datetime]
    sha256: Optional[str] = None
    notes: List[str] = field(default_factory=list)

    @property
    def size_mb(self) -> float:
        return round(self.size_bytes / (1024 * 1024), 3)

    @property
    def display_name(self) -> str:
        return f"{self.browser} ({self.username})"

    def to_dict(self) -> dict:
        return {
            "path": str(self.path),
            "browser": self.browser,
            "platform": self.platform,
            "username": self.username,
            "profile": self.profile,
            "is_directory": self.is_directory,
            "size_bytes": self.size_bytes,
            "size_mb": self.size_mb,
            "mtime": self.mtime.isoformat() if self.mtime else None,
            "ctime": self.ctime.isoformat() if self.ctime else None,
            "sha256": self.sha256,
            "notes": list(self.notes),
        }


def _extract_username(path: Path, platform: str) -> str:
    """Return the user the artifact belongs to.

    On Windows artifacts the username is the segment immediately before
    ``AppData``. On macOS artifacts it sits right before ``Library``.

    We deliberately do NOT fall back to a generic ``Users/<name>`` walk: when
    an analyst loads a triage file that has been staged somewhere under their
    own profile (e.g. ``C:\\Users\\analyst\\Downloads\\subject_history``) that
    fallback would mis-attribute the artifact to the analyst rather than the
    actual subject. When we cannot prove ownership from the canonical profile
    layout we surface ``unknown`` and let the analyst label it.
    """
    parts = [p for p in path.parts if p not in ("\\", "/")]
    lowered = [p.lower() for p in parts]

    # Search from the RIGHT: when a triage collection is staged under the
    # analyst's own profile (``C:\Users\analyst\...\Users\subject\AppData``)
    # the path contains two marker segments, and the one closest to the
    # artifact is the subject's.
    target_markers = ("appdata",) if platform == "windows" else ("library",)
    for marker in target_markers:
        for idx in range(len(lowered) - 1, 0, -1):
            if lowered[idx] == marker:
                return parts[idx - 1]

    return "unknown"


def _extract_profile(path: Path, pattern: BrowserPattern) -> str:
    """Return the browser profile (e.g. ``Default``) when discoverable."""
    parts = [p for p in path.parts if p not in ("\\", "/")]

    if pattern.is_directory:
        return ""

    # Compare casefolded: the path regexes match case-insensitively, so the
    # profile lookup must too (triage tools frequently lowercase paths).
    lowered = [p.casefold() for p in parts]

    if pattern.browser in CHROMIUM_BROWSERS:
        for marker in ("user data", "chrome", "microsoft edge"):
            if marker in lowered:
                idx = lowered.index(marker)
                if idx + 1 < len(parts) - 1:
                    return parts[idx + 1]
    if pattern.browser in FIREFOX_BROWSERS:
        if "profiles" in lowered:
            idx = lowered.index("profiles")
            if idx + 1 < len(parts) - 1:
                return parts[idx + 1]
    return ""


def _safe_stat(path: Path) -> Optional[os.stat_result]:
    try:
        return path.stat()
    except OSError as exc:
        _log.debug("Cannot stat %s: %s", path, exc)
        return None


def _epoch_to_dt(value: Optional[float]) -> Optional[datetime]:
    if value is None:
        return None
    try:
        return datetime.fromtimestamp(value, tz=timezone.utc)
    except (OverflowError, OSError, ValueError):
        return None


def compute_sha256(path: Path, chunk_size: int = 1024 * 1024) -> Optional[str]:
    """Return a hex SHA256 digest for ``path`` (or ``None`` on error)."""
    h = hashlib.sha256()
    try:
        with path.open("rb") as fh:
            for chunk in iter(lambda: fh.read(chunk_size), b""):
                h.update(chunk)
    except OSError as exc:
        _log.warning("Failed to hash %s: %s", path, exc)
        return None
    return h.hexdigest()


def _normalize_for_match(path: Path) -> str:
    """Return a normalized path string for regex matching."""
    return str(path).replace("\\", "/")


def _match_pattern(path: Path, is_dir: bool) -> Optional[BrowserPattern]:
    """Return the first matching :class:`BrowserPattern` for the given path."""
    normalized = _normalize_for_match(path)
    name_lower = path.name.lower()

    for pattern, compiled in _COMPILED_PATTERNS:
        if pattern.is_directory != is_dir:
            continue
        if not is_dir and pattern.filename and name_lower != pattern.filename.lower():
            continue
        if compiled.search(normalized) or compiled.search(normalized.replace("/", "\\")):
            return pattern
    return None


def _build_artifact(path: Path, pattern: BrowserPattern, compute_hash: bool) -> HistoryArtifact:
    stat = _safe_stat(path)
    size = stat.st_size if (stat and not pattern.is_directory) else 0
    mtime = _epoch_to_dt(stat.st_mtime) if stat else None
    # Prefer the true creation time where the OS exposes it (st_birthtime on
    # macOS/BSD and Python 3.12+ on Windows). st_ctime is inode-change time on
    # POSIX, which would be misleading in a forensic "Created" column.
    ctime = _epoch_to_dt(getattr(stat, "st_birthtime", None) or stat.st_ctime) if stat else None
    sha = compute_sha256(path) if (compute_hash and not pattern.is_directory) else None

    artifact = HistoryArtifact(
        path=path,
        browser=pattern.browser,
        platform=pattern.platform,
        username=_extract_username(path, pattern.platform),
        profile=_extract_profile(path, pattern),
        is_directory=pattern.is_directory,
        size_bytes=size,
        mtime=mtime,
        ctime=ctime,
        sha256=sha,
    )

    if pattern.is_directory:
        artifact.notes.append("Folder artifact - not a SQLite DB; inspect contents manually.")
    return artifact


ProgressCallback = Callable[[int, int, str], None]
"""Signature: ``(files_scanned, artifacts_found, current_path)``."""


def scan_directory(
    root: Path,
    *,
    compute_hash: bool = False,
    follow_symlinks: bool = False,
    progress: Optional[ProgressCallback] = None,
    cancel_check: Optional[Callable[[], bool]] = None,
    max_files: Optional[int] = None,
) -> Iterator[HistoryArtifact]:
    """Yield :class:`HistoryArtifact` instances for every match under ``root``.

    Parameters
    ----------
    root:
        The root directory to walk recursively.
    compute_hash:
        When ``True`` each file artifact gets a SHA256 digest (expensive).
    follow_symlinks:
        Whether ``os.walk`` should follow links. Defaults to ``False`` for
        forensic safety.
    progress:
        Optional callback fired roughly every 250 ms with progress info.
    cancel_check:
        Optional callable returning ``True`` to abort the scan.
    max_files:
        Optional safety cap on the number of files inspected.
    """
    root = Path(root)
    if not root.exists():
        raise FileNotFoundError(f"Root directory does not exist: {root}")
    if not root.is_dir():
        raise NotADirectoryError(f"Root path is not a directory: {root}")

    scanned = 0
    found = 0
    last_progress = 0.0

    _log.info("Beginning scan of %s (compute_hash=%s)", root, compute_hash)
    start = time.monotonic()

    for current_dir, dirnames, filenames in os.walk(root, followlinks=follow_symlinks):
        if cancel_check and cancel_check():
            _log.info("Scan cancelled by user")
            break

        current_path = Path(current_dir)

        # Directory artifacts (IE History, RDP cache, etc.) are matched on the
        # current folder. Once matched, prune the descent: the folder parser
        # enumerates children itself, and walking on would both waste time and
        # (before patterns were anchored) re-match subfolders as duplicates.
        dir_artifact_pattern = _match_pattern(current_path, is_dir=True)
        if dir_artifact_pattern is not None:
            found += 1
            yield _build_artifact(current_path, dir_artifact_pattern, compute_hash=False)
            dirnames[:] = []
            continue

        for filename in filenames:
            if cancel_check and cancel_check():
                break
            if max_files is not None and scanned >= max_files:
                _log.warning("Reached max_files cap of %d - stopping scan", max_files)
                return

            scanned += 1
            file_path = current_path / filename

            now = time.monotonic()
            if progress and (now - last_progress) > 0.25:
                progress(scanned, found, str(file_path))
                last_progress = now

            name_lower = filename.lower()
            if name_lower not in _HINT_FILENAMES:
                continue

            pattern = _match_pattern(file_path, is_dir=False)
            if pattern is None:
                continue

            try:
                artifact = _build_artifact(file_path, pattern, compute_hash=compute_hash)
            except Exception as exc:  # noqa: BLE001
                _log.exception("Failed to build artifact for %s: %s", file_path, exc)
                continue

            found += 1
            yield artifact

    elapsed = time.monotonic() - start
    _log.info(
        "Scan complete: scanned=%d files, artifacts=%d, elapsed=%.2fs",
        scanned,
        found,
        elapsed,
    )
    if progress:
        progress(scanned, found, "")


def inspect_file(path: Path, compute_hash: bool = True) -> Optional[HistoryArtifact]:
    """Try to classify a single file (used by the "Add file..." picker)."""
    path = Path(path)
    if not path.exists():
        _log.warning("inspect_file: missing path %s", path)
        return None

    is_dir = path.is_dir()
    pattern = _match_pattern(path, is_dir=is_dir)
    if pattern is None:
        # Allow the analyst to force-load a *.sqlite or *History file even if
        # the directory structure isn't a typical OS image. We make a best
        # effort guess based on the file extension and name.
        guessed = _guess_pattern_loose(path, is_dir=is_dir)
        if guessed is None:
            _log.info("inspect_file: %s did not match any known pattern", path)
            return None
        pattern = guessed

    return _build_artifact(path, pattern, compute_hash=compute_hash and not is_dir)


def _guess_pattern_loose(path: Path, is_dir: bool) -> Optional[BrowserPattern]:
    """Best-effort detection when the full path doesn't match known layouts."""
    if is_dir:
        return None

    name = path.name.lower()
    parents = [p.name.lower() for p in path.parents]

    if name == "places.sqlite":
        return BrowserPattern(browser="Firefox", platform="windows", pattern="", filename="places.sqlite")
    if name in {"history", "history.db"}:
        # Pick the browser based on closest meaningful parent directory.
        candidate = {
            "chrome": "Chrome",
            "edge": "Edge",
            "microsoft edge": "Edge",
            "brave-browser": "Brave",
            "vivaldi": "Vivaldi",
            "opera stable": "Opera",
            "browser": "AVAST Browser",
            "safari": "Safari",
        }
        for parent in parents:
            for hint, browser in candidate.items():
                if hint in parent:
                    platform = "macos" if "library" in parents else "windows"
                    return BrowserPattern(
                        browser=browser,
                        platform=platform,
                        pattern="",
                        filename=path.name,
                    )
        return BrowserPattern(browser="Chrome", platform="windows", pattern="", filename=path.name)
    return None


def filter_artifacts(artifacts: Iterable[HistoryArtifact], *, browsers: Optional[List[str]] = None) -> List[HistoryArtifact]:
    """Convenience filter helper used by the GUI and tests."""
    result = []
    for artifact in artifacts:
        if browsers and artifact.browser not in browsers:
            continue
        result.append(artifact)
    return result


def summarize(artifacts: Iterable[HistoryArtifact]) -> dict:
    """Return aggregate counts for a list of artifacts."""
    by_browser: dict = {}
    by_user: dict = {}
    total = 0
    for artifact in artifacts:
        total += 1
        by_browser[artifact.browser] = by_browser.get(artifact.browser, 0) + 1
        by_user[artifact.username] = by_user.get(artifact.username, 0) + 1
    return {"total": total, "by_browser": by_browser, "by_user": by_user}


__all__ = [
    "HistoryArtifact",
    "BrowserPattern",
    "scan_directory",
    "inspect_file",
    "compute_sha256",
    "filter_artifacts",
    "summarize",
    "ALL_PATTERNS",
    "WINDOWS_PATTERNS",
    "MACOS_PATTERNS",
    "CHROMIUM_BROWSERS",
    "FIREFOX_BROWSERS",
    "SAFARI_BROWSERS",
]
