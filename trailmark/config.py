"""Persistent user configuration for Trailmark.

Stores last-opened directory, suspicious keyword list, and UI preferences in a
small JSON file under the user's profile so settings survive restarts.
"""

from __future__ import annotations

import json
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import List

from .logging_setup import get_logger

_log = get_logger(__name__)


DEFAULT_SUSPICIOUS_KEYWORDS: List[str] = [
    "pastebin",
    "ngrok",
    "temp-mail",
    "tempmail",
    "discord",
    "anonfiles",
    "mega.nz",
    "transfer.sh",
    "rentry",
    "0bin",
    "hastebin",
    "gofile",
    "filebin",
    "raw.githubusercontent",
    "duckdns",
    "no-ip",
    "dynu",
    "afraid.org",
    "serveo",
    "localtunnel",
    "playit.gg",
    "cloudflared",
    "trycloudflare",
    ".onion",
    "torproject",
    "i2p",
    "freenet",
    "protonmail",
    "tutanota",
    "guerrillamail",
    "sharklasers",
    "yopmail",
    "mailinator",
    "10minutemail",
    "anonymousemail",
    "cryptocurrency",
    "monero",
    "xmr",
    "coinhive",
    "cryptotab",
    "rdpguard",
    "anydesk",
    "teamviewer",
    "screenconnect",
    "logmein",
    "atera",
    "splashtop",
    "remotepc",
    "supremo",
    "lockbit",
    "conti",
    "blackcat",
    "alphv",
    "stealer",
    "redline",
    "raccoon",
    "vidar",
    "lumma",
    "metamask",
    "phantom.app",
    "phishing",
    "credential",
    "cobalt",
    "mimikatz",
    "rclone",
    "mega.io",
    "filezilla",
    "winscp",
    "putty.org",
    "process-hacker",
    "lolbas",
    "gtfobins",
]


def _config_dir() -> Path:
    """Return the directory where configuration is stored."""
    if sys.platform.startswith("win"):
        base = Path.home() / "AppData" / "Roaming" / "Trailmark"
    else:
        base = Path.home() / ".config" / "trailmark"
    base.mkdir(parents=True, exist_ok=True)
    return base


def _config_path() -> Path:
    return _config_dir() / "config.json"


@dataclass
class AppConfig:
    """Container for persisted settings."""

    last_directory: str = ""
    suspicious_keywords: List[str] = field(default_factory=lambda: list(DEFAULT_SUSPICIOUS_KEYWORDS))
    highlight_enabled: bool = True
    regex_search: bool = False
    case_sensitive_search: bool = False
    window_geometry: str = ""
    window_state: str = ""

    def save(self) -> None:
        """Persist this configuration to disk."""
        path = _config_path()
        try:
            with path.open("w", encoding="utf-8") as fh:
                json.dump(asdict(self), fh, indent=2, sort_keys=True)
            _log.debug("Configuration saved to %s", path)
        except OSError as exc:
            _log.warning("Unable to save configuration to %s: %s", path, exc)

    @classmethod
    def load(cls) -> "AppConfig":
        """Load configuration from disk, falling back to defaults on failure."""
        path = _config_path()
        if not path.exists():
            _log.info("No saved configuration; using defaults")
            return cls()

        try:
            with path.open("r", encoding="utf-8") as fh:
                raw = json.load(fh)
        except (OSError, json.JSONDecodeError) as exc:
            _log.warning("Corrupt configuration at %s (%s); using defaults", path, exc)
            return cls()

        defaults = cls()
        return cls(
            last_directory=str(raw.get("last_directory", defaults.last_directory)),
            suspicious_keywords=list(raw.get("suspicious_keywords", defaults.suspicious_keywords)),
            highlight_enabled=bool(raw.get("highlight_enabled", defaults.highlight_enabled)),
            regex_search=bool(raw.get("regex_search", defaults.regex_search)),
            case_sensitive_search=bool(raw.get("case_sensitive_search", defaults.case_sensitive_search)),
            window_geometry=str(raw.get("window_geometry", defaults.window_geometry)),
            window_state=str(raw.get("window_state", defaults.window_state)),
        )
