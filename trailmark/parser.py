"""SQLite browser-history parsers.

Every supported browser has its own helper that returns a list of
:class:`HistoryRecord` objects. All SQLite databases are first copied to a
temporary location and opened **read-only** so an active browser process can
never lock the source artifact and the source files remain untouched.
"""

from __future__ import annotations

import re
import shutil
import sqlite3
import tempfile
import uuid
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Iterator, List, Optional, Tuple

from .logging_setup import get_logger
from .scanner import (
    CHROMIUM_BROWSERS,
    FIREFOX_BROWSERS,
    SAFARI_BROWSERS,
    HistoryArtifact,
)

_log = get_logger(__name__)


# Epoch deltas used to convert browser-native timestamps to UTC.
_WEBKIT_EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)
_UNIX_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
_COCOA_EPOCH = datetime(2001, 1, 1, tzinfo=timezone.utc)


EVENT_HISTORY = "history"
EVENT_DOWNLOAD = "download"
EVENT_FILE = "file"


@dataclass
class HistoryRecord:
    """A single visited URL or download parsed from a browser database."""

    username: str
    browser: str
    url: str
    title: str
    visit_count: int
    last_visit: Optional[datetime]
    source_file: str
    profile: str = ""
    visit_type: str = ""
    typed_count: int = 0
    event_type: str = EVENT_HISTORY
    download_target: str = ""
    download_mime_type: str = ""
    download_total_bytes: int = 0
    download_received_bytes: int = 0
    download_state: str = ""
    download_referrer: str = ""
    extra: dict = field(default_factory=dict)

    @property
    def is_download(self) -> bool:
        return self.event_type == EVENT_DOWNLOAD

    def to_dict(self) -> dict:
        return {
            "username": self.username,
            "browser": self.browser,
            "url": self.url,
            "title": self.title,
            "visit_count": self.visit_count,
            "last_visit_utc": self.last_visit.isoformat() if self.last_visit else "",
            "source_file": self.source_file,
            "profile": self.profile,
            "visit_type": self.visit_type,
            "typed_count": self.typed_count,
            "event_type": self.event_type,
            "download_target": self.download_target,
            "download_mime_type": self.download_mime_type,
            "download_total_bytes": self.download_total_bytes,
            "download_received_bytes": self.download_received_bytes,
            "download_state": self.download_state,
            "download_referrer": self.download_referrer,
            "extra": dict(self.extra),
        }


@dataclass
class ParseResult:
    """Outcome of parsing a single :class:`HistoryArtifact`."""

    artifact: HistoryArtifact
    records: List[HistoryRecord] = field(default_factory=list)
    error: Optional[str] = None
    note: Optional[str] = None

    @property
    def ok(self) -> bool:
        return self.error is None

    @property
    def record_count(self) -> int:
        return len(self.records)


# ---------------------------------------------------------------------------
# Timestamp helpers
# ---------------------------------------------------------------------------

def webkit_to_datetime(value: Optional[int]) -> Optional[datetime]:
    """Convert a Chromium WebKit timestamp (microseconds since 1601) to UTC."""
    if not value:
        return None
    try:
        return _WEBKIT_EPOCH + timedelta(microseconds=int(value))
    except (OverflowError, ValueError):
        return None


def firefox_to_datetime(value: Optional[int]) -> Optional[datetime]:
    """Convert a Firefox PRTime (microseconds since Unix epoch) to UTC."""
    if not value:
        return None
    try:
        return _UNIX_EPOCH + timedelta(microseconds=int(value))
    except (OverflowError, ValueError):
        return None


def safari_to_datetime(value: Optional[float]) -> Optional[datetime]:
    """Convert a Safari Cocoa timestamp (seconds since 2001-01-01) to UTC."""
    if value in (None, 0):
        return None
    try:
        return _COCOA_EPOCH + timedelta(seconds=float(value))
    except (OverflowError, ValueError):
        return None


# ---------------------------------------------------------------------------
# Safe-copy / read-only connection helpers
# ---------------------------------------------------------------------------

@contextmanager
def _copy_to_temp(source: Path) -> Iterator[Path]:
    """Copy ``source`` (plus its WAL/SHM sidecars) to a temporary directory.

    Yields the path to the copied SQLite database. The temporary directory is
    cleaned up automatically.
    """
    temp_root = Path(tempfile.gettempdir()) / f"trailmark_{uuid.uuid4().hex[:8]}"
    temp_root.mkdir(parents=True, exist_ok=True)
    try:
        target = temp_root / source.name
        shutil.copy2(source, target)
        for suffix in ("-wal", "-shm", "-journal"):
            sidecar = source.with_name(source.name + suffix)
            if sidecar.exists():
                try:
                    shutil.copy2(sidecar, temp_root / sidecar.name)
                except OSError as exc:
                    _log.debug("Could not copy sidecar %s: %s", sidecar, exc)
        yield target
    finally:
        try:
            shutil.rmtree(temp_root, ignore_errors=True)
        except OSError:
            pass


def _open_recovered(db_path: Path) -> sqlite3.Connection:
    """Open the *temporary copy* at ``db_path``, replaying any hot WAL first.

    The original evidence file is never opened - only the disposable copy in
    the temp directory. We deliberately do NOT use ``immutable=1`` here: that
    flag tells SQLite to ignore ``-wal`` / ``-shm`` sidecars entirely, which
    silently drops any visits that had not yet been checkpointed into the main
    database (typically the most recent - and most interesting - activity).

    Instead the copy is opened writable just long enough to checkpoint the WAL
    into the copy, then the connection is switched to ``query_only`` so parser
    bugs can never mutate what we read.
    """
    conn = sqlite3.connect(str(db_path), timeout=5)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    except sqlite3.DatabaseError as exc:
        # Not a WAL database / no sidecar present - nothing to recover.
        _log.debug("WAL checkpoint skipped for %s: %s", db_path, exc)
    conn.execute("PRAGMA query_only = ON")
    return conn


def _table_exists(conn: sqlite3.Connection, name: str) -> bool:
    cur = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name=? LIMIT 1",
        (name,),
    )
    return cur.fetchone() is not None


# ---------------------------------------------------------------------------
# Chromium-family parser
# ---------------------------------------------------------------------------

_CHROMIUM_VISIT_TYPES = {
    0: "LINK",
    1: "TYPED",
    2: "AUTO_BOOKMARK",
    3: "AUTO_SUBFRAME",
    4: "MANUAL_SUBFRAME",
    5: "GENERATED",
    6: "AUTO_TOPLEVEL",
    7: "FORM_SUBMIT",
    8: "RELOAD",
    9: "KEYWORD",
    10: "KEYWORD_GENERATED",
}


# Chromium download state codes (chrome/browser/download/download_history.cc).
_CHROMIUM_DOWNLOAD_STATE = {
    0: "IN_PROGRESS",
    1: "COMPLETE",
    2: "CANCELLED",
    3: "INTERRUPTED",
    4: "INTERRUPTED",
}

# Chromium download danger types.
_CHROMIUM_DOWNLOAD_DANGER = {
    0: "NOT_DANGEROUS",
    1: "DANGEROUS_FILE",
    2: "DANGEROUS_URL",
    3: "DANGEROUS_CONTENT",
    4: "MAYBE_DANGEROUS_CONTENT",
    5: "UNCOMMON_CONTENT",
    6: "USER_VALIDATED",
    7: "DANGEROUS_HOST",
    8: "POTENTIALLY_UNWANTED",
    9: "ALLOWLISTED_BY_POLICY",
    10: "ASYNC_SCANNING",
    11: "BLOCKED_PASSWORD_PROTECTED",
    12: "BLOCKED_TOO_LARGE",
    13: "SENSITIVE_CONTENT_WARNING",
    14: "SENSITIVE_CONTENT_BLOCK",
    15: "DEEP_SCANNED_SAFE",
    16: "DEEP_SCANNED_OPENED_DANGEROUS",
    17: "PROMPT_FOR_SCANNING",
    18: "BLOCKED_UNSUPPORTED_FILETYPE",
    19: "DANGEROUS_ACCOUNT_COMPROMISE",
}


# Transition qualifier bits (components/history/core/browser/history_types.h).
_CHROMIUM_QUALIFIER_CLIENT_REDIRECT = 0x40000000
_CHROMIUM_QUALIFIER_SERVER_REDIRECT = 0x80000000


def parse_chromium(artifact: HistoryArtifact) -> ParseResult:
    """Parse a Chromium-family ``History`` database.

    Emits one :class:`HistoryRecord` **per visit** (from the ``visits`` table
    joined to ``urls``) so repeated visits, ordering, and redirect chains are
    preserved. Falls back to one record per URL when the ``visits`` table is
    missing. Search queries (``keyword_search_terms``) and downloads
    (``downloads`` / ``downloads_url_chains``) are emitted as additional
    records in the same merged view.
    """
    result = ParseResult(artifact=artifact)
    with _copy_to_temp(artifact.path) as tmp_db:
        try:
            conn = _open_recovered(tmp_db)
        except sqlite3.Error as exc:
            result.error = f"SQLite open failed: {exc}"
            return result

        try:
            if not _table_exists(conn, "urls"):
                result.error = "No 'urls' table found - file may not be a Chromium History DB."
                return result

            try:
                if _table_exists(conn, "visits"):
                    result.records.extend(_parse_chromium_visits(conn, artifact))
                else:
                    result.records.extend(_parse_chromium_urls_fallback(conn, artifact))
                    result.note = "No 'visits' table - only per-URL summary rows available."
            except sqlite3.Error as exc:
                result.error = f"Query failed: {exc}"
                return result

            if _table_exists(conn, "keyword_search_terms"):
                try:
                    result.records.extend(_parse_chromium_search_terms(conn, artifact))
                except sqlite3.DatabaseError as exc:
                    _log.debug("Could not read keyword_search_terms for %s: %s", artifact.path, exc)

            if _table_exists(conn, "downloads"):
                try:
                    result.records.extend(_parse_chromium_downloads(conn, artifact))
                except sqlite3.DatabaseError as exc:
                    _log.debug("Could not read downloads table for %s: %s", artifact.path, exc)
        except sqlite3.DatabaseError as exc:
            result.error = f"Database error: {exc}"
        finally:
            try:
                conn.close()
            except Exception:  # noqa: BLE001
                pass

    return result


def _parse_chromium_visits(
    conn: sqlite3.Connection,
    artifact: HistoryArtifact,
) -> List[HistoryRecord]:
    """One record per row of ``visits`` joined to ``urls``."""
    visit_cols = _column_set(conn, "visits")
    select = [
        "v.id AS visit_id",
        "v.visit_time AS visit_time",
        "v.transition AS transition",
        "u.url AS url",
        "u.title AS title",
        "u.visit_count AS visit_count",
        "u.typed_count AS typed_count",
    ]
    if "from_visit" in visit_cols:
        select.append("v.from_visit AS from_visit")
    if "visit_duration" in visit_cols:
        select.append("v.visit_duration AS visit_duration")

    cur = conn.execute(
        f"SELECT {', '.join(select)} FROM visits v "
        "JOIN urls u ON u.id = v.url "
        "ORDER BY v.visit_time DESC"
    )

    records: List[HistoryRecord] = []
    for row in cur.fetchall():
        keys = row.keys()
        transition = row["transition"]
        vt_label = ""
        extra: dict = {"visit_id": row["visit_id"]}
        if transition is not None:
            core = int(transition) & 0xFF
            vt_label = _CHROMIUM_VISIT_TYPES.get(core, f"OTHER({core})")
            if int(transition) & _CHROMIUM_QUALIFIER_SERVER_REDIRECT:
                extra["redirect"] = "server"
            elif int(transition) & _CHROMIUM_QUALIFIER_CLIENT_REDIRECT:
                extra["redirect"] = "client"
        if "from_visit" in keys and row["from_visit"]:
            extra["from_visit"] = row["from_visit"]
        if "visit_duration" in keys and row["visit_duration"]:
            extra["visit_duration_s"] = round(int(row["visit_duration"]) / 1_000_000, 2)

        records.append(
            HistoryRecord(
                username=artifact.username,
                browser=artifact.browser,
                url=row["url"] or "",
                title=(row["title"] or "").strip(),
                visit_count=int(row["visit_count"] or 0),
                last_visit=webkit_to_datetime(row["visit_time"]),
                source_file=str(artifact.path),
                profile=artifact.profile,
                visit_type=vt_label,
                typed_count=int(row["typed_count"] or 0),
                event_type=EVENT_HISTORY,
                extra=extra,
            )
        )
    return records


def _parse_chromium_urls_fallback(
    conn: sqlite3.Connection,
    artifact: HistoryArtifact,
) -> List[HistoryRecord]:
    """One record per ``urls`` row when the ``visits`` table is absent."""
    cur = conn.execute(
        """
        SELECT u.url         AS url,
               u.title       AS title,
               u.visit_count AS visit_count,
               u.typed_count AS typed_count,
               u.last_visit_time AS last_visit_time
        FROM urls u
        ORDER BY u.last_visit_time DESC
        """
    )
    return [
        HistoryRecord(
            username=artifact.username,
            browser=artifact.browser,
            url=row["url"] or "",
            title=(row["title"] or "").strip(),
            visit_count=int(row["visit_count"] or 0),
            last_visit=webkit_to_datetime(row["last_visit_time"]),
            source_file=str(artifact.path),
            profile=artifact.profile,
            typed_count=int(row["typed_count"] or 0),
            event_type=EVENT_HISTORY,
        )
        for row in cur.fetchall()
    ]


def _parse_chromium_search_terms(
    conn: sqlite3.Connection,
    artifact: HistoryArtifact,
) -> List[HistoryRecord]:
    """One ``SEARCH`` record per ``keyword_search_terms`` row.

    These are the queries the user typed into a search engine's keyword box -
    extremely high-signal during intrusions (staging tool names, exfil
    services, "how to disable defender", ...).
    """
    cur = conn.execute(
        """
        SELECT k.term            AS term,
               u.url             AS url,
               u.last_visit_time AS last_visit_time
        FROM keyword_search_terms k
        JOIN urls u ON u.id = k.url_id
        ORDER BY u.last_visit_time DESC
        """
    )
    records: List[HistoryRecord] = []
    for row in cur.fetchall():
        term = (row["term"] or "").strip()
        if not term:
            continue
        records.append(
            HistoryRecord(
                username=artifact.username,
                browser=artifact.browser,
                url=row["url"] or "",
                title=f'Search: "{term}"',
                visit_count=0,
                last_visit=webkit_to_datetime(row["last_visit_time"]),
                source_file=str(artifact.path),
                profile=artifact.profile,
                visit_type="SEARCH",
                event_type=EVENT_HISTORY,
                extra={"search_term": term},
            )
        )
    return records


def _parse_chromium_downloads(
    conn: sqlite3.Connection,
    artifact: HistoryArtifact,
) -> List[HistoryRecord]:
    """Return ``DOWNLOAD`` records for every row in the Chromium ``downloads`` table.

    The download's original source URL is taken from
    ``downloads_url_chains`` when available (it preserves any redirect chain),
    otherwise from ``downloads.tab_url`` / ``referrer``.
    """
    has_chains = _table_exists(conn, "downloads_url_chains")
    available_columns = _column_set(conn, "downloads")
    select_cols = []
    optional_columns = (
        "id", "guid", "current_path", "target_path", "start_time", "end_time",
        "received_bytes", "total_bytes", "state", "danger_type",
        "interrupt_reason", "opened", "referrer", "tab_url", "tab_referrer_url",
        "site_url", "mime_type", "original_mime_type", "last_modified",
        "etag", "by_ext_id", "by_ext_name", "hash",
    )
    for col in optional_columns:
        if col in available_columns:
            select_cols.append(col)
    if not select_cols:
        return []

    query = f"SELECT {', '.join(select_cols)} FROM downloads ORDER BY start_time DESC"
    cur = conn.execute(query)

    chain_map: dict = {}
    if has_chains:
        try:
            ccur = conn.execute(
                "SELECT id, chain_index, url FROM downloads_url_chains "
                "ORDER BY id, chain_index"
            )
            for crow in ccur.fetchall():
                chain_map.setdefault(crow["id"], []).append(crow["url"])
        except sqlite3.DatabaseError as exc:
            _log.debug("downloads_url_chains read failed: %s", exc)

    records: List[HistoryRecord] = []
    for row in cur.fetchall():
        row_keys = row.keys()

        def _get(name, default=""):
            return row[name] if name in row_keys else default

        chain = chain_map.get(_get("id"), [])
        source_url = chain[0] if chain else (_get("tab_url") or _get("referrer") or _get("site_url") or "")
        target_path = _get("target_path") or _get("current_path") or ""
        filename = ""
        if target_path:
            filename = target_path.replace("\\", "/").rsplit("/", 1)[-1]

        state_code = _get("state", None)
        state_label = (
            _CHROMIUM_DOWNLOAD_STATE.get(int(state_code), f"STATE({state_code})")
            if state_code is not None
            else ""
        )
        danger_code = _get("danger_type", None)
        danger_label = (
            _CHROMIUM_DOWNLOAD_DANGER.get(int(danger_code), f"DANGER({danger_code})")
            if danger_code is not None
            else ""
        )
        start_time = webkit_to_datetime(_get("start_time", None))
        end_time = webkit_to_datetime(_get("end_time", None))

        extra = {}
        for key in ("guid", "interrupt_reason", "opened", "original_mime_type",
                    "last_modified", "etag", "by_ext_id", "by_ext_name", "hash",
                    "tab_referrer_url", "site_url"):
            value = _get(key, "")
            if value:
                extra[key] = value
        if chain and len(chain) > 1:
            extra["redirect_chain"] = chain
        if danger_label:
            extra["danger_type"] = danger_label
        if end_time:
            extra["end_time_utc"] = end_time.isoformat()

        record = HistoryRecord(
            username=artifact.username,
            browser=artifact.browser,
            url=source_url or "",
            title=filename or target_path,
            visit_count=0,
            last_visit=start_time or end_time,
            source_file=str(artifact.path),
            profile=artifact.profile,
            visit_type="DOWNLOAD",
            typed_count=0,
            event_type=EVENT_DOWNLOAD,
            download_target=target_path,
            download_mime_type=str(_get("mime_type", "") or ""),
            download_total_bytes=int(_get("total_bytes", 0) or 0),
            download_received_bytes=int(_get("received_bytes", 0) or 0),
            download_state=state_label,
            download_referrer=str(_get("referrer", "") or ""),
            extra=extra,
        )
        records.append(record)
    return records


def _column_set(conn: sqlite3.Connection, table: str) -> set:
    """Return the set of column names defined on ``table``."""
    # Identifier, not a value - it cannot be bound as a parameter. All call
    # sites pass internal constants, but validate anyway so a future caller
    # can never turn this into SQL injection.
    if not re.fullmatch(r"\w+", table):
        return set()
    try:
        cur = conn.execute(f'PRAGMA table_info("{table}")')
        return {row["name"] for row in cur.fetchall()}
    except sqlite3.DatabaseError:
        return set()


# ---------------------------------------------------------------------------
# Firefox parser
# ---------------------------------------------------------------------------

_FIREFOX_VISIT_TYPES = {
    1: "LINK",
    2: "TYPED",
    3: "BOOKMARK",
    4: "EMBED",
    5: "REDIRECT_PERMANENT",
    6: "REDIRECT_TEMPORARY",
    7: "DOWNLOAD",
    8: "FRAMED_LINK",
    9: "RELOAD",
}


def parse_firefox(artifact: HistoryArtifact) -> ParseResult:
    """Parse a Firefox ``places.sqlite`` database (incl. download annotations).

    Emits one record **per visit** (``moz_historyvisits`` joined to
    ``moz_places``) so repeated visits and ``from_visit`` chains survive.
    Falls back to per-place summary rows when the visits table is missing.
    """
    result = ParseResult(artifact=artifact)
    with _copy_to_temp(artifact.path) as tmp_db:
        try:
            conn = _open_recovered(tmp_db)
        except sqlite3.Error as exc:
            result.error = f"SQLite open failed: {exc}"
            return result

        try:
            if not _table_exists(conn, "moz_places"):
                result.error = "No 'moz_places' table found - not a Firefox places DB."
                return result

            download_meta = _collect_firefox_download_metadata(conn)

            try:
                if _table_exists(conn, "moz_historyvisits"):
                    result.records.extend(_parse_firefox_visits(conn, artifact, download_meta))
                else:
                    result.records.extend(_parse_firefox_places_fallback(conn, artifact, download_meta))
                    result.note = "No 'moz_historyvisits' table - only per-URL summary rows available."
            except sqlite3.Error as exc:
                result.error = f"Query failed: {exc}"
                return result
        except sqlite3.DatabaseError as exc:
            result.error = f"Database error: {exc}"
        finally:
            try:
                conn.close()
            except Exception:  # noqa: BLE001
                pass

    return result


def _firefox_download_fields(meta: dict, title: str) -> Tuple[str, str, int, str]:
    """Return ``(target, state, total_bytes, title)`` from annotation metadata."""
    target = meta.get("destinationFileURI", "") or meta.get("destinationFileName", "")
    state = str(meta.get("state", "") or "")
    total = int(meta.get("fileSize", 0) or 0)
    if target and not title:
        title = target.replace("\\", "/").rsplit("/", 1)[-1]
    return target, state, total, title


def _parse_firefox_visits(
    conn: sqlite3.Connection,
    artifact: HistoryArtifact,
    download_meta: dict,
) -> List[HistoryRecord]:
    cur = conn.execute(
        """
        SELECT h.id          AS visit_id,
               h.visit_date  AS visit_date,
               h.visit_type  AS visit_type,
               h.from_visit  AS from_visit,
               p.id          AS place_id,
               p.url         AS url,
               p.title       AS title,
               p.visit_count AS visit_count,
               p.typed       AS typed
        FROM moz_historyvisits h
        JOIN moz_places p ON p.id = h.place_id
        WHERE p.url IS NOT NULL
        ORDER BY h.visit_date DESC
        """
    )

    # Download annotations are keyed per-place. Attach them to the DOWNLOAD
    # visit when there is one, otherwise to the first (latest) visit we see.
    meta_pending = dict(download_meta)

    records: List[HistoryRecord] = []
    for row in cur.fetchall():
        visit_type_code = row["visit_type"]
        vt_label = _FIREFOX_VISIT_TYPES.get(visit_type_code, "") if visit_type_code is not None else ""
        title = (row["title"] or "").strip()

        extra: dict = {"visit_id": row["visit_id"]}
        if row["from_visit"]:
            extra["from_visit"] = row["from_visit"]

        meta = None
        if visit_type_code == 7:
            meta = download_meta.get(row["place_id"])
            meta_pending.pop(row["place_id"], None)
        elif row["place_id"] in meta_pending:
            meta = meta_pending.pop(row["place_id"])

        download_target = ""
        download_state = ""
        download_total = 0
        is_download = meta is not None or visit_type_code == 7
        if meta:
            download_target, download_state, download_total, title = _firefox_download_fields(meta, title)
            extra.update(meta)

        records.append(
            HistoryRecord(
                username=artifact.username,
                browser=artifact.browser,
                url=row["url"] or "",
                title=title,
                visit_count=int(row["visit_count"] or 0),
                last_visit=firefox_to_datetime(row["visit_date"]),
                source_file=str(artifact.path),
                profile=artifact.profile,
                visit_type="DOWNLOAD" if is_download else vt_label,
                typed_count=int(row["typed"] or 0),
                event_type=EVENT_DOWNLOAD if is_download else EVENT_HISTORY,
                download_target=download_target,
                download_total_bytes=download_total,
                download_state=download_state,
                extra=extra,
            )
        )
    return records


def _parse_firefox_places_fallback(
    conn: sqlite3.Connection,
    artifact: HistoryArtifact,
    download_meta: dict,
) -> List[HistoryRecord]:
    cur = conn.execute(
        """
        SELECT p.id           AS place_id,
               p.url          AS url,
               p.title        AS title,
               p.visit_count  AS visit_count,
               p.last_visit_date AS last_visit_date,
               p.typed        AS typed
        FROM moz_places p
        WHERE p.url IS NOT NULL
        ORDER BY p.last_visit_date DESC
        """
    )
    records: List[HistoryRecord] = []
    for row in cur.fetchall():
        meta = download_meta.get(row["place_id"])
        is_download = meta is not None
        title = (row["title"] or "").strip()

        download_target = ""
        download_state = ""
        download_total = 0
        if meta:
            download_target, download_state, download_total, title = _firefox_download_fields(meta, title)

        records.append(
            HistoryRecord(
                username=artifact.username,
                browser=artifact.browser,
                url=row["url"] or "",
                title=title,
                visit_count=int(row["visit_count"] or 0),
                last_visit=firefox_to_datetime(row["last_visit_date"]),
                source_file=str(artifact.path),
                profile=artifact.profile,
                visit_type="DOWNLOAD" if is_download else "",
                typed_count=int(row["typed"] or 0),
                event_type=EVENT_DOWNLOAD if is_download else EVENT_HISTORY,
                download_target=download_target,
                download_total_bytes=download_total,
                download_state=download_state,
                extra=dict(meta or {}),
            )
        )
    return records


def _collect_firefox_download_metadata(conn: sqlite3.Connection) -> dict:
    """Return ``{place_id: {key: value, ...}}`` for Firefox download annotations.

    Firefox 26+ writes ``downloads/destinationFileURI`` and
    ``downloads/metaData`` (a JSON blob with state, fileSize, etc.) into
    ``moz_annos`` keyed by ``moz_anno_attributes.name``. We tolerate missing
    tables silently because not every profile has any downloads at all.
    """
    if not (_table_exists(conn, "moz_annos") and _table_exists(conn, "moz_anno_attributes")):
        return {}

    metadata: dict = {}
    try:
        cur = conn.execute(
            "SELECT a.place_id AS place_id, n.name AS name, a.content AS content "
            "FROM moz_annos a JOIN moz_anno_attributes n ON a.anno_attribute_id = n.id "
            "WHERE n.name LIKE 'downloads/%'"
        )
        for row in cur.fetchall():
            name = (row["name"] or "").split("/", 1)[-1]
            entry = metadata.setdefault(row["place_id"], {})
            content = row["content"]
            if name == "metaData" and isinstance(content, (str, bytes)):
                try:
                    import json as _json

                    text = content.decode("utf-8") if isinstance(content, bytes) else content
                    parsed = _json.loads(text)
                    if isinstance(parsed, dict):
                        for k, v in parsed.items():
                            entry[k] = v
                        continue
                except (ValueError, UnicodeDecodeError):
                    pass
            entry[name] = content
    except sqlite3.DatabaseError as exc:
        _log.debug("Firefox download annotation read failed: %s", exc)
    return metadata


# ---------------------------------------------------------------------------
# Safari parser (best effort - varies between macOS versions)
# ---------------------------------------------------------------------------

def parse_safari(artifact: HistoryArtifact) -> ParseResult:
    """Parse a Safari ``History.db`` database.

    Emits one record per row of ``history_visits`` (with per-visit titles,
    redirect sources, and the iCloud-sync ``origin`` flag when present),
    falling back to per-item summary rows on very old schemas.
    """
    result = ParseResult(artifact=artifact)
    with _copy_to_temp(artifact.path) as tmp_db:
        try:
            conn = _open_recovered(tmp_db)
        except sqlite3.Error as exc:
            result.error = f"SQLite open failed: {exc}"
            return result

        try:
            if not _table_exists(conn, "history_items"):
                result.error = "No 'history_items' table found - not a Safari DB."
                return result

            try:
                if _table_exists(conn, "history_visits"):
                    result.records.extend(_parse_safari_visits(conn, artifact))
                else:
                    cur = conn.execute(
                        "SELECT url, visit_count FROM history_items ORDER BY visit_count DESC"
                    )
                    for row in cur.fetchall():
                        result.records.append(
                            HistoryRecord(
                                username=artifact.username,
                                browser=artifact.browser,
                                url=row["url"] or "",
                                title="",
                                visit_count=int(row["visit_count"] or 0),
                                last_visit=None,
                                source_file=str(artifact.path),
                                profile=artifact.profile,
                            )
                        )
                    result.note = "No 'history_visits' table - timestamps unavailable."
            except sqlite3.Error as exc:
                result.error = f"Query failed: {exc}"
                return result
        except sqlite3.DatabaseError as exc:
            result.error = f"Database error: {exc}"
        finally:
            try:
                conn.close()
            except Exception:  # noqa: BLE001
                pass

    return result


def _parse_safari_visits(
    conn: sqlite3.Connection,
    artifact: HistoryArtifact,
) -> List[HistoryRecord]:
    visit_cols = _column_set(conn, "history_visits")
    select = [
        "hv.visit_time AS visit_time",
        "hv.title AS title",
        "hi.url AS url",
        "hi.visit_count AS visit_count",
    ]
    if "redirect_source" in visit_cols:
        select.append("hv.redirect_source AS redirect_source")
    if "origin" in visit_cols:
        select.append("hv.origin AS origin")

    cur = conn.execute(
        f"SELECT {', '.join(select)} FROM history_visits hv "
        "JOIN history_items hi ON hi.id = hv.history_item "
        "ORDER BY hv.visit_time DESC"
    )

    records: List[HistoryRecord] = []
    for row in cur.fetchall():
        keys = row.keys()
        extra: dict = {}
        if "redirect_source" in keys and row["redirect_source"]:
            extra["redirect_source"] = row["redirect_source"]
        # origin != 0 marks visits synced from another device via iCloud -
        # attribution matters, so surface it.
        if "origin" in keys and row["origin"]:
            extra["origin"] = "icloud_synced"

        records.append(
            HistoryRecord(
                username=artifact.username,
                browser=artifact.browser,
                url=row["url"] or "",
                title=(row["title"] or "").strip(),
                visit_count=int(row["visit_count"] or 0),
                last_visit=safari_to_datetime(row["visit_time"]),
                source_file=str(artifact.path),
                profile=artifact.profile,
                extra=extra,
            )
        )
    return records


# ---------------------------------------------------------------------------
# Folder artifact "parser" (IE/Windows History, RDP cache)
# ---------------------------------------------------------------------------

def parse_folder_artifact(artifact: HistoryArtifact) -> ParseResult:
    """Enumerate child files for folder-based artifacts.

    These aren't SQLite databases so we surface the files as informational
    rows that the analyst can dig into manually.
    """
    result = ParseResult(artifact=artifact)
    base = artifact.path
    if not base.exists() or not base.is_dir():
        result.error = "Folder artifact path is missing."
        return result

    try:
        for child in sorted(base.rglob("*")):
            if not child.is_file():
                continue
            stat = None
            mtime = None
            try:
                stat = child.stat()
                mtime = datetime.fromtimestamp(stat.st_mtime, tz=timezone.utc)
            except OSError:
                pass

            rel = child.relative_to(base)
            record = HistoryRecord(
                username=artifact.username,
                browser=artifact.browser,
                url=f"file:///{child.as_posix()}",
                title=str(rel),
                visit_count=0,
                last_visit=mtime,
                source_file=str(child),
                profile=artifact.profile,
                visit_type="FILE_ARTIFACT",
                event_type=EVENT_FILE,
                extra={"size": stat.st_size if stat else 0},
            )
            result.records.append(record)
    except OSError as exc:
        result.error = f"Failed to enumerate folder artifact: {exc}"
    if not result.records and not result.error:
        result.note = "Folder is empty."
    return result


# ---------------------------------------------------------------------------
# Top-level dispatcher
# ---------------------------------------------------------------------------

def parse_artifact(artifact: HistoryArtifact) -> ParseResult:
    """Dispatch a single :class:`HistoryArtifact` to the right parser."""
    _log.debug("Parsing %s (%s)", artifact.path, artifact.browser)
    try:
        if artifact.is_directory:
            return parse_folder_artifact(artifact)
        if artifact.browser in CHROMIUM_BROWSERS:
            return parse_chromium(artifact)
        if artifact.browser in FIREFOX_BROWSERS:
            return parse_firefox(artifact)
        if artifact.browser in SAFARI_BROWSERS:
            return parse_safari(artifact)
        return ParseResult(artifact=artifact, error=f"No parser available for browser '{artifact.browser}'.")
    except sqlite3.DatabaseError as exc:
        return ParseResult(artifact=artifact, error=f"SQLite error: {exc}")
    except Exception as exc:  # noqa: BLE001
        _log.exception("Unhandled error parsing %s", artifact.path)
        return ParseResult(artifact=artifact, error=f"Unexpected error: {exc}")


def parse_many(
    artifacts: List[HistoryArtifact],
    *,
    progress=None,
    cancel_check=None,
) -> Tuple[List[ParseResult], List[HistoryRecord]]:
    """Parse a batch of artifacts. Returns ``(results, flattened_records)``."""
    results: List[ParseResult] = []
    flat: List[HistoryRecord] = []
    total = len(artifacts)

    for index, artifact in enumerate(artifacts, start=1):
        if cancel_check and cancel_check():
            _log.info("Parse batch cancelled after %d/%d", index - 1, total)
            break

        result = parse_artifact(artifact)
        results.append(result)
        flat.extend(result.records)

        if progress:
            try:
                progress(index, total, artifact)
            except Exception:  # noqa: BLE001
                _log.exception("Progress callback failed")
    return results, flat


# Make sure to clean up any leftover temp directories from previous runs that
# crashed before their context manager finished.
def cleanup_orphaned_temp_dirs() -> None:
    """Remove leftover ``trailmark_*`` directories under the system temp."""
    temp_root = Path(tempfile.gettempdir())
    try:
        for child in temp_root.iterdir():
            if child.is_dir() and child.name.startswith("trailmark_"):
                shutil.rmtree(child, ignore_errors=True)
    except OSError:
        pass


__all__ = [
    "HistoryRecord",
    "ParseResult",
    "parse_artifact",
    "parse_chromium",
    "parse_firefox",
    "parse_safari",
    "parse_folder_artifact",
    "parse_many",
    "webkit_to_datetime",
    "firefox_to_datetime",
    "safari_to_datetime",
    "cleanup_orphaned_temp_dirs",
]
