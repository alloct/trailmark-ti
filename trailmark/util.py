"""Small shared helpers used by the GUI, exporters, and CLI."""

from __future__ import annotations


def truncate(text: str, limit: int) -> str:
    """Return ``text`` shortened to ``limit`` chars with a trailing ellipsis."""
    if not text:
        return ""
    if len(text) <= limit:
        return text
    return text[: max(0, limit - 1)] + "\u2026"


def format_bytes(value) -> str:
    """Return a short human-friendly byte count (e.g. ``12.4 MB``)."""
    try:
        n = float(value)
    except (TypeError, ValueError):
        return ""
    if n <= 0:
        return ""
    units = ["B", "KB", "MB", "GB", "TB"]
    idx = 0
    while n >= 1024 and idx < len(units) - 1:
        n /= 1024
        idx += 1
    if idx == 0:
        return f"{int(n)} {units[idx]}"
    return f"{n:.2f} {units[idx]}"


def defang_url(url: str) -> str:
    """Return a defanged rendering of ``url`` safe to display or paste.

    ``https://evil.example.com/x`` becomes ``hxxps[://]evil[.]example[.]com/x``
    so the string can never be accidentally clicked or auto-linked by chat,
    ticketing, or report tooling.
    """
    if not url:
        return ""
    text = url
    for scheme, fanged in (("https", "hxxps"), ("http", "hxxp"), ("ftp", "fxp")):
        prefix = f"{scheme}://"
        if text.lower().startswith(prefix):
            text = fanged + text[len(scheme):]
            break
    head, sep, tail = text.partition("://")
    if sep:
        host, slash, rest = tail.partition("/")
        return f"{head}[://]{host.replace('.', '[.]')}{slash}{rest}"
    # No scheme: defang the leading host-looking portion.
    host, slash, rest = text.partition("/")
    return f"{host.replace('.', '[.]')}{slash}{rest}"
