"""Logging configuration for Trailmark.

Sets up a rotating file logger plus a console handler so the GUI thread,
worker threads, and any CLI utilities share a consistent log stream.
"""

from __future__ import annotations

import logging
import logging.handlers
import sys
from pathlib import Path
from typing import Optional

_LOG_FORMAT = "%(asctime)s | %(levelname)-7s | %(name)s | %(message)s"
_DATE_FORMAT = "%Y-%m-%d %H:%M:%S"

_configured = False


def get_log_path() -> Path:
    """Return the path where the rotating log file lives.

    We prefer a writable location next to the executable when frozen by
    PyInstaller, falling back to the user's home folder so the app never
    crashes because of a permission denied error.
    """
    if getattr(sys, "frozen", False):
        base = Path(sys.executable).resolve().parent
    else:
        base = Path(__file__).resolve().parent.parent

    candidate = base / "trailmark.log"
    try:
        candidate.touch(exist_ok=True)
        return candidate
    except OSError:
        fallback_dir = Path.home() / ".trailmark"
        fallback_dir.mkdir(parents=True, exist_ok=True)
        return fallback_dir / "trailmark.log"


def setup_logging(level: int = logging.INFO, log_path: Optional[Path] = None) -> Path:
    """Configure root logging once. Returns the active log file path."""
    global _configured
    target = log_path or get_log_path()

    if _configured:
        return target

    root = logging.getLogger()
    root.setLevel(level)

    for handler in list(root.handlers):
        root.removeHandler(handler)

    formatter = logging.Formatter(_LOG_FORMAT, datefmt=_DATE_FORMAT)

    file_handler = logging.handlers.RotatingFileHandler(
        target,
        maxBytes=5 * 1024 * 1024,
        backupCount=5,
        encoding="utf-8",
    )
    file_handler.setFormatter(formatter)
    file_handler.setLevel(level)
    root.addHandler(file_handler)

    console = logging.StreamHandler(stream=sys.stderr)
    console.setFormatter(formatter)
    console.setLevel(level)
    root.addHandler(console)

    logging.getLogger("PyQt6").setLevel(logging.WARNING)

    _configured = True
    root.info("Logging initialized; writing to %s", target)
    return target


def get_logger(name: str) -> logging.Logger:
    """Return a module-level logger after ensuring logging is set up."""
    if not _configured:
        setup_logging()
    return logging.getLogger(name)
