"""PyQt6 GUI for Trailmark.

The window is split into three regions:

* Left: a table of discovered :class:`HistoryArtifact` files plus a metadata
  panel showing the currently selected one (path, owner, hashes, ...).
* Center: the merged record table (URL, title, timestamps, ...) with a
  search/filter bar and column-based sorting.
* Bottom: status bar with running totals plus a progress bar that updates as
  the scanner and parser do their thing on worker threads.

Long-running work runs in :class:`ScanWorker` and :class:`ParseWorker`
``QThread`` subclasses so the UI never freezes.
"""

from __future__ import annotations

import html as _html
import json
import re
import webbrowser
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Optional, Sequence
from urllib.parse import parse_qsl, urlsplit

from PyQt6.QtCore import (
    QAbstractTableModel,
    QDateTime,
    QModelIndex,
    QObject,
    QRegularExpression,
    QSettings,
    QSize,
    QSortFilterProxyModel,
    Qt,
    QThread,
    QTimer,
    QUrl,
    pyqtSignal,
    pyqtSlot,
)
from PyQt6.QtGui import (
    QAction,
    QBrush,
    QColor,
    QDesktopServices,
    QFont,
    QGuiApplication,
    QIcon,
    QKeySequence,
)
from PyQt6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QCheckBox,
    QComboBox,
    QDateTimeEdit,
    QDialog,
    QDialogButtonBox,
    QFileDialog,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QMainWindow,
    QMenu,
    QMessageBox,
    QPlainTextEdit,
    QProgressBar,
    QPushButton,
    QSplitter,
    QStatusBar,
    QStyle,
    QTableView,
    QTextBrowser,
    QToolBar,
    QVBoxLayout,
    QWidget,
)

from .config import AppConfig, DEFAULT_SUSPICIOUS_KEYWORDS
from .exporter import export_csv, export_html, export_json
from .logging_setup import get_logger
from .parser import (
    EVENT_DOWNLOAD,
    EVENT_FILE,
    EVENT_HISTORY,
    HistoryRecord,
    ParseResult,
    cleanup_orphaned_temp_dirs,
)
from .scanner import HistoryArtifact, compute_sha256, inspect_file, scan_directory
from .theme import PALETTE, build_stylesheet
from .util import defang_url, format_bytes as _format_bytes, truncate as _truncate

_log = get_logger(__name__)


APP_NAME = "Trailmark"
ORG_NAME = "Trailmark"


# ---------------------------------------------------------------------------
# Worker threads
# ---------------------------------------------------------------------------

class ScanWorker(QThread):
    """Background worker that runs :func:`scan_directory`."""

    artifact_found = pyqtSignal(object)  # HistoryArtifact
    progress = pyqtSignal(int, int, str)  # scanned, found, current path
    finished_ok = pyqtSignal(int)  # total artifacts
    failed = pyqtSignal(str)

    def __init__(self, root: Path, parent: Optional[QObject] = None) -> None:
        super().__init__(parent)
        self.root = Path(root)
        self._cancel = False

    def cancel(self) -> None:
        self._cancel = True

    def run(self) -> None:  # noqa: D401 - QThread API
        count = 0
        try:
            for artifact in scan_directory(
                self.root,
                compute_hash=False,
                progress=self._emit_progress,
                cancel_check=self._is_cancelled,
            ):
                if self._cancel:
                    break
                count += 1
                self.artifact_found.emit(artifact)
            self.finished_ok.emit(count)
        except Exception as exc:  # noqa: BLE001
            _log.exception("Scan worker failed")
            self.failed.emit(str(exc))

    def _emit_progress(self, scanned: int, found: int, current: str) -> None:
        self.progress.emit(scanned, found, current)

    def _is_cancelled(self) -> bool:
        return self._cancel


class ParseWorker(QThread):
    """Background worker that parses a batch of artifacts."""

    record_batch = pyqtSignal(list)  # List[HistoryRecord]
    file_done = pyqtSignal(object)  # ParseResult
    progress = pyqtSignal(int, int, str)  # done, total, description
    finished_ok = pyqtSignal(int, int)  # records, errors
    failed = pyqtSignal(str)

    BATCH_SIZE = 500

    def __init__(self, artifacts: Sequence[HistoryArtifact], parent: Optional[QObject] = None) -> None:
        super().__init__(parent)
        self.artifacts = list(artifacts)
        self._cancel = False

    def cancel(self) -> None:
        self._cancel = True

    def run(self) -> None:  # noqa: D401 - QThread API
        total = len(self.artifacts)
        record_count = 0
        error_count = 0
        try:
            from .parser import parse_artifact  # local import keeps cycles obvious

            for index, artifact in enumerate(self.artifacts, start=1):
                if self._cancel:
                    break
                self.progress.emit(index, total, str(artifact.path))
                result = parse_artifact(artifact)
                if result.error:
                    error_count += 1
                if result.records:
                    record_count += len(result.records)
                    batch: List[HistoryRecord] = []
                    for record in result.records:
                        batch.append(record)
                        if len(batch) >= self.BATCH_SIZE:
                            self.record_batch.emit(batch)
                            batch = []
                    if batch:
                        self.record_batch.emit(batch)
                self.file_done.emit(result)
            self.finished_ok.emit(record_count, error_count)
        except Exception as exc:  # noqa: BLE001
            _log.exception("Parse worker failed")
            self.failed.emit(str(exc))


class HashWorker(QThread):
    """Lazy SHA256 worker for the metadata panel."""

    completed = pyqtSignal(object, str)  # artifact, sha256

    def __init__(self, artifact: HistoryArtifact, parent: Optional[QObject] = None) -> None:
        super().__init__(parent)
        self.artifact = artifact

    def run(self) -> None:  # noqa: D401 - QThread API
        if self.artifact.is_directory:
            return
        digest = compute_sha256(self.artifact.path) or ""
        self.completed.emit(self.artifact, digest)


def _section_label(text: str) -> QLabel:
    """Small uppercase panel heading, styled centrally via the theme QSS."""
    label = QLabel(text.upper())
    label.setObjectName("sectionLabel")
    return label


# ---------------------------------------------------------------------------
# Models
# ---------------------------------------------------------------------------

class HistoryTableModel(QAbstractTableModel):
    """High-performance model backed by an in-memory list of records."""

    COLUMNS = [
        ("Username", "username"),
        ("Browser", "browser"),
        ("Profile", "profile"),
        ("Event", "event_type"),
        ("Visit Type", "visit_type"),
        ("URL", "url"),
        ("Title", "title"),
        ("Visit Count", "visit_count"),
        ("Download Target", "download_target"),
        ("Size", "download_total_bytes"),
        ("Last Visit (UTC)", "last_visit"),
        ("Source File", "source_file"),
    ]

    COL_USERNAME = 0
    COL_BROWSER = 1
    COL_PROFILE = 2
    COL_EVENT = 3
    COL_VISIT_TYPE = 4
    COL_URL = 5
    COL_TITLE = 6
    COL_VISIT_COUNT = 7
    COL_DOWNLOAD_TARGET = 8
    COL_SIZE = 9
    COL_LAST_VISIT = 10
    COL_SOURCE = 11

    def __init__(self, parent: Optional[QObject] = None) -> None:
        super().__init__(parent)
        self._records: List[HistoryRecord] = []
        self._suspicious_re: Optional[re.Pattern] = None
        self._highlight_enabled = True
        # Records are immutable once parsed, so the (regex-driven) suspicious
        # flag is cached per record. Without this every repaint / stats update
        # re-ran the keyword regex over the entire dataset.
        self._susp_cache: dict = {}

    # -- Public API ---------------------------------------------------------

    @property
    def records(self) -> List[HistoryRecord]:
        return self._records

    def set_records(self, records: Sequence[HistoryRecord]) -> None:
        self.beginResetModel()
        self._records = list(records)
        self._susp_cache.clear()
        self.endResetModel()

    def append_records(self, records: Sequence[HistoryRecord]) -> None:
        if not records:
            return
        start = len(self._records)
        self.beginInsertRows(QModelIndex(), start, start + len(records) - 1)
        self._records.extend(records)
        self.endInsertRows()

    def clear(self) -> None:
        if not self._records:
            return
        self.beginResetModel()
        self._records = []
        self._susp_cache.clear()
        self.endResetModel()

    def set_suspicious_keywords(self, keywords: Sequence[str]) -> None:
        self._susp_cache.clear()
        cleaned = [k for k in keywords if k.strip()]
        if not cleaned:
            self._suspicious_re = None
        else:
            escaped = [re.escape(k) for k in cleaned]
            try:
                self._suspicious_re = re.compile("|".join(escaped), re.IGNORECASE)
            except re.error as exc:
                _log.warning("Invalid suspicious keyword regex: %s", exc)
                self._suspicious_re = None
        if self._records:
            top_left = self.index(0, 0)
            bottom_right = self.index(len(self._records) - 1, len(self.COLUMNS) - 1)
            self.dataChanged.emit(top_left, bottom_right, [Qt.ItemDataRole.BackgroundRole])

    def set_highlight_enabled(self, enabled: bool) -> None:
        if self._highlight_enabled == enabled:
            return
        self._highlight_enabled = enabled
        if self._records:
            top_left = self.index(0, 0)
            bottom_right = self.index(len(self._records) - 1, len(self.COLUMNS) - 1)
            self.dataChanged.emit(top_left, bottom_right, [Qt.ItemDataRole.BackgroundRole])

    def is_suspicious(self, record: HistoryRecord) -> bool:
        if not self._suspicious_re:
            return False
        key = id(record)
        cached = self._susp_cache.get(key)
        if cached is None:
            haystack = f"{record.url}\n{record.title}\n{record.download_target}"
            cached = bool(self._suspicious_re.search(haystack))
            self._susp_cache[key] = cached
        return cached

    def record_at(self, row: int) -> Optional[HistoryRecord]:
        if 0 <= row < len(self._records):
            return self._records[row]
        return None

    # -- Qt model interface -------------------------------------------------

    def rowCount(self, parent: QModelIndex = QModelIndex()) -> int:  # noqa: D401
        return 0 if parent.isValid() else len(self._records)

    def columnCount(self, parent: QModelIndex = QModelIndex()) -> int:  # noqa: D401
        return 0 if parent.isValid() else len(self.COLUMNS)

    def headerData(self, section: int, orientation: Qt.Orientation, role: int = Qt.ItemDataRole.DisplayRole):  # noqa: D401
        if role != Qt.ItemDataRole.DisplayRole:
            return None
        if orientation == Qt.Orientation.Horizontal and 0 <= section < len(self.COLUMNS):
            return self.COLUMNS[section][0]
        if orientation == Qt.Orientation.Vertical:
            return section + 1
        return None

    def data(self, index: QModelIndex, role: int = Qt.ItemDataRole.DisplayRole):  # noqa: D401
        if not index.isValid():
            return None
        row, col = index.row(), index.column()
        if not (0 <= row < len(self._records)):
            return None
        record = self._records[row]

        if role in (Qt.ItemDataRole.DisplayRole, Qt.ItemDataRole.EditRole, Qt.ItemDataRole.ToolTipRole):
            return self._cell_value(record, col, for_tooltip=(role == Qt.ItemDataRole.ToolTipRole))

        if role == Qt.ItemDataRole.UserRole:
            return self._sort_value(record, col)

        if role == Qt.ItemDataRole.BackgroundRole and self._highlight_enabled and self.is_suspicious(record):
            return QBrush(QColor(PALETTE["danger_bg"]))

        if role == Qt.ItemDataRole.ForegroundRole and self._highlight_enabled and self.is_suspicious(record):
            return QBrush(QColor(PALETTE["danger_text"]))

        if role == Qt.ItemDataRole.FontRole and col in (self.COL_URL, self.COL_DOWNLOAD_TARGET):
            font = QFont()
            font.setFamily("Consolas, 'Cascadia Mono', monospace")
            return font

        if role == Qt.ItemDataRole.TextAlignmentRole and col in (self.COL_VISIT_COUNT, self.COL_SIZE):
            return Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter
        return None

    def filter_value(self, record: HistoryRecord, col: int) -> str:
        """Return the raw, untruncated value used for include/exclude matching.

        The string returned here is what gets stored in the proxy's per-column
        include / exclude sets and what shows up in the active-filter chip
        strip, so we keep it identical to the displayed cell value for the
        columns where formatting matters (event tag is uppercase, byte counts
        are stored as the raw integer string for stable equality).
        """
        attr = self.COLUMNS[col][1]
        if attr == "last_visit":
            if record.last_visit is None:
                return ""
            dt = record.last_visit
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
        if attr == "download_total_bytes":
            return str(record.download_total_bytes or "")
        if attr == "event_type":
            return (record.event_type or "").upper()
        return str(getattr(record, attr, "") or "")

    # -- Helpers ------------------------------------------------------------

    def _cell_value(self, record: HistoryRecord, col: int, *, for_tooltip: bool = False) -> str:
        attr = self.COLUMNS[col][1]
        if attr == "last_visit":
            if record.last_visit is None:
                return ""
            dt = record.last_visit
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
        if attr == "download_total_bytes":
            if not record.download_total_bytes:
                return ""
            return _format_bytes(record.download_total_bytes)
        if attr == "event_type":
            return (record.event_type or "").upper()
        value = getattr(record, attr, "")
        if attr in {"url", "title", "source_file", "download_target"} and not for_tooltip:
            return _truncate(str(value), 160)
        return str(value)

    def _sort_value(self, record: HistoryRecord, col: int):
        attr = self.COLUMNS[col][1]
        if attr == "visit_count":
            return record.visit_count
        if attr == "download_total_bytes":
            return record.download_total_bytes or 0
        if attr == "last_visit":
            if record.last_visit is None:
                return datetime.min.replace(tzinfo=timezone.utc)
            dt = record.last_visit
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt
        return str(getattr(record, attr, ""))


class RecordFilterProxy(QSortFilterProxyModel):
    """Filter records by free text / regex, by event type, and per-column include/exclude sets."""

    filters_changed = pyqtSignal()

    def __init__(self, parent: Optional[QObject] = None) -> None:
        super().__init__(parent)
        self._needle = ""
        self._use_regex = False
        self._case_sensitive = False
        self._regex: Optional[QRegularExpression] = None
        self._browser_filter = ""
        self._user_filter = ""
        self._event_filter = ""  # "" / "history" / "download" / "file"
        self._only_suspicious = False
        self._time_after: Optional[datetime] = None
        self._time_before: Optional[datetime] = None
        # Per-column include / exclude value sets keyed by source-model column.
        self._col_include: dict = {}
        self._col_exclude: dict = {}
        # (haystack, haystack_lower) per record - building these strings for
        # every row on every keystroke dominated filter latency.
        self._haystack_cache: dict = {}
        self.setSortRole(Qt.ItemDataRole.UserRole)
        self.setDynamicSortFilter(True)

    def setSourceModel(self, model) -> None:  # noqa: D401 - Qt API
        super().setSourceModel(model)
        model.modelReset.connect(self._haystack_cache.clear)

    def set_search(self, text: str, *, use_regex: bool, case_sensitive: bool) -> None:
        self._needle = text or ""
        self._use_regex = bool(use_regex)
        self._case_sensitive = bool(case_sensitive)
        self._regex = None
        if self._use_regex and self._needle:
            options = QRegularExpression.PatternOption.NoPatternOption
            if not case_sensitive:
                options |= QRegularExpression.PatternOption.CaseInsensitiveOption
            self._regex = QRegularExpression(self._needle, options)
        self.invalidateFilter()

    def set_browser_filter(self, browser: str) -> None:
        self._browser_filter = browser or ""
        self.invalidateFilter()

    def set_user_filter(self, user: str) -> None:
        self._user_filter = user or ""
        self.invalidateFilter()

    def set_event_filter(self, event: str) -> None:
        self._event_filter = (event or "").lower()
        self.invalidateFilter()
        self.filters_changed.emit()

    def set_only_suspicious(self, enabled: bool) -> None:
        self._only_suspicious = bool(enabled)
        self.invalidateFilter()

    def set_time_range(self, after: Optional[datetime], before: Optional[datetime]) -> None:
        """Restrict rows to ``after <= last_visit <= before`` (UTC, either side optional)."""
        self._time_after = after
        self._time_before = before
        self.invalidateFilter()

    # -- Per-column include / exclude --------------------------------------

    def add_column_include(self, col: int, value: str) -> None:
        self._col_include.setdefault(col, set()).add(str(value))
        self._col_exclude.get(col, set()).discard(str(value))
        self.invalidateFilter()
        self.filters_changed.emit()

    def add_column_exclude(self, col: int, value: str) -> None:
        self._col_exclude.setdefault(col, set()).add(str(value))
        self._col_include.get(col, set()).discard(str(value))
        self.invalidateFilter()
        self.filters_changed.emit()

    def remove_column_value(self, col: int, value: str, *, kind: str) -> None:
        bucket = self._col_include if kind == "include" else self._col_exclude
        values = bucket.get(col)
        if not values:
            return
        values.discard(str(value))
        if not values:
            bucket.pop(col, None)
        self.invalidateFilter()
        self.filters_changed.emit()

    def clear_column_filters(self, col: Optional[int] = None) -> None:
        if col is None:
            self._col_include.clear()
            self._col_exclude.clear()
        else:
            self._col_include.pop(col, None)
            self._col_exclude.pop(col, None)
        self.invalidateFilter()
        self.filters_changed.emit()

    def column_includes(self, col: int) -> set:
        return set(self._col_include.get(col, set()))

    def column_excludes(self, col: int) -> set:
        return set(self._col_exclude.get(col, set()))

    def active_column_filters(self) -> List[tuple]:
        """Return ``[(col, kind, value), ...]`` for every active per-column filter."""
        out: List[tuple] = []
        for col, values in self._col_include.items():
            for value in sorted(values):
                out.append((col, "include", value))
        for col, values in self._col_exclude.items():
            for value in sorted(values):
                out.append((col, "exclude", value))
        return out

    def has_any_column_filter(self) -> bool:
        return bool(self._col_include or self._col_exclude)

    # -- Acceptance ---------------------------------------------------------

    def filterAcceptsRow(self, source_row: int, source_parent: QModelIndex) -> bool:  # noqa: D401
        model = self.sourceModel()
        if not isinstance(model, HistoryTableModel):
            return True
        record = model.record_at(source_row)
        if record is None:
            return False

        if self._browser_filter and record.browser != self._browser_filter:
            return False
        if self._user_filter and record.username != self._user_filter:
            return False
        if self._event_filter and (record.event_type or "").lower() != self._event_filter:
            return False
        if self._only_suspicious and not model.is_suspicious(record):
            return False

        if self._time_after or self._time_before:
            lv = record.last_visit
            if lv is None:
                return False
            if lv.tzinfo is None:
                lv = lv.replace(tzinfo=timezone.utc)
            if self._time_after and lv < self._time_after:
                return False
            if self._time_before and lv > self._time_before:
                return False

        for col, include_set in self._col_include.items():
            if not include_set:
                continue
            value = model.filter_value(record, col)
            if value not in include_set:
                return False
        for col, exclude_set in self._col_exclude.items():
            if not exclude_set:
                continue
            value = model.filter_value(record, col)
            if value in exclude_set:
                return False

        if not self._needle:
            return True

        key = id(record)
        cached = self._haystack_cache.get(key)
        if cached is None:
            haystack = " | ".join([
                record.username,
                record.browser,
                record.url,
                record.title,
                record.download_target,
                record.visit_type,
                str(record.visit_count),
                record.last_visit.isoformat() if record.last_visit else "",
                record.source_file,
            ])
            cached = (haystack, haystack.lower())
            self._haystack_cache[key] = cached
        haystack, haystack_lower = cached

        if self._use_regex and self._regex is not None:
            if not self._regex.isValid():
                return True
            return self._regex.match(haystack).hasMatch()

        if self._case_sensitive:
            return self._needle in haystack
        return self._needle.lower() in haystack_lower


class ArtifactTableModel(QAbstractTableModel):
    """Compact table model for the artifact list panel."""

    COLUMNS = [
        ("Browser", "browser"),
        ("User", "username"),
        ("Profile", "profile"),
        ("Size (MB)", "size_mb"),
        ("Modified (UTC)", "mtime"),
        ("Records", "_records"),
        ("Status", "_status"),
    ]

    def __init__(self, parent: Optional[QObject] = None) -> None:
        super().__init__(parent)
        self._artifacts: List[HistoryArtifact] = []
        self._record_counts: dict = {}
        self._errors: dict = {}

    def set_artifacts(self, artifacts: Sequence[HistoryArtifact]) -> None:
        self.beginResetModel()
        self._artifacts = list(artifacts)
        self._record_counts = {str(a.path): 0 for a in self._artifacts}
        self._errors = {}
        self.endResetModel()

    def append(self, artifact: HistoryArtifact) -> None:
        start = len(self._artifacts)
        self.beginInsertRows(QModelIndex(), start, start)
        self._artifacts.append(artifact)
        self._record_counts.setdefault(str(artifact.path), 0)
        self.endInsertRows()

    def clear(self) -> None:
        if not self._artifacts:
            return
        self.beginResetModel()
        self._artifacts = []
        self._record_counts = {}
        self._errors = {}
        self.endResetModel()

    def update_parse_result(self, result: ParseResult) -> None:
        key = str(result.artifact.path)
        self._record_counts[key] = result.record_count
        if result.error:
            self._errors[key] = result.error
        else:
            self._errors.pop(key, None)
        for row, artifact in enumerate(self._artifacts):
            if str(artifact.path) == key:
                left = self.index(row, 0)
                right = self.index(row, len(self.COLUMNS) - 1)
                self.dataChanged.emit(left, right)
                break

    def artifact_at(self, row: int) -> Optional[HistoryArtifact]:
        if 0 <= row < len(self._artifacts):
            return self._artifacts[row]
        return None

    def all_artifacts(self) -> List[HistoryArtifact]:
        return list(self._artifacts)

    def errors(self) -> dict:
        return dict(self._errors)

    def rowCount(self, parent: QModelIndex = QModelIndex()) -> int:  # noqa: D401
        return 0 if parent.isValid() else len(self._artifacts)

    def columnCount(self, parent: QModelIndex = QModelIndex()) -> int:  # noqa: D401
        return 0 if parent.isValid() else len(self.COLUMNS)

    def headerData(self, section: int, orientation: Qt.Orientation, role: int = Qt.ItemDataRole.DisplayRole):  # noqa: D401
        if role != Qt.ItemDataRole.DisplayRole:
            return None
        if orientation == Qt.Orientation.Horizontal and 0 <= section < len(self.COLUMNS):
            return self.COLUMNS[section][0]
        if orientation == Qt.Orientation.Vertical:
            return section + 1
        return None

    def data(self, index: QModelIndex, role: int = Qt.ItemDataRole.DisplayRole):  # noqa: D401
        if not index.isValid():
            return None
        row, col = index.row(), index.column()
        if not (0 <= row < len(self._artifacts)):
            return None
        artifact = self._artifacts[row]
        key = str(artifact.path)

        if role in (Qt.ItemDataRole.DisplayRole, Qt.ItemDataRole.ToolTipRole):
            attr = self.COLUMNS[col][1]
            if attr == "_records":
                return self._record_counts.get(key, 0)
            if attr == "_status":
                if key in self._errors:
                    return "error"
                if self._record_counts.get(key, 0) > 0:
                    return "ok"
                return "pending"
            if attr == "mtime":
                if not artifact.mtime:
                    return ""
                return artifact.mtime.strftime("%Y-%m-%d %H:%M:%S")
            if attr == "size_mb":
                if artifact.is_directory:
                    return "-"
                return f"{artifact.size_mb:.3f}"
            if attr == "browser":
                return artifact.browser + ("  [dir]" if artifact.is_directory else "")
            return str(getattr(artifact, attr, ""))

        if role == Qt.ItemDataRole.ForegroundRole and key in self._errors:
            return QBrush(QColor(PALETTE["danger"]))
        if role == Qt.ItemDataRole.UserRole:
            return artifact
        return None


# ---------------------------------------------------------------------------
# Suspicious keywords dialog
# ---------------------------------------------------------------------------

class KeywordsDialog(QDialog):
    """Lets the analyst edit the suspicious keyword list."""

    def __init__(self, keywords: Sequence[str], parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self.setWindowTitle("Suspicious Keywords")
        self.resize(540, 460)

        layout = QVBoxLayout(self)
        layout.addWidget(QLabel(
            "One keyword per line. Records whose URL or title matches any "
            "keyword (case-insensitive substring) are highlighted in red."
        ))

        self.editor = QPlainTextEdit()
        self.editor.setPlainText("\n".join(keywords))
        font = QFont("Consolas, 'Cascadia Mono', monospace")
        font.setPointSize(10)
        self.editor.setFont(font)
        layout.addWidget(self.editor)

        button_row = QHBoxLayout()
        reset_btn = QPushButton("Reset to Defaults")
        reset_btn.clicked.connect(self._reset)
        button_row.addWidget(reset_btn)
        button_row.addStretch(1)

        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel
        )
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        button_row.addWidget(buttons)
        layout.addLayout(button_row)

    def _reset(self) -> None:
        self.editor.setPlainText("\n".join(DEFAULT_SUSPICIOUS_KEYWORDS))

    def keywords(self) -> List[str]:
        return [line.strip() for line in self.editor.toPlainText().splitlines() if line.strip()]


# ---------------------------------------------------------------------------
# Main window
# ---------------------------------------------------------------------------

class MainWindow(QMainWindow):
    """The application's primary window."""

    def __init__(self, config: Optional[AppConfig] = None) -> None:
        super().__init__()
        self.config = config or AppConfig.load()
        self.settings = QSettings(ORG_NAME, APP_NAME)

        self._scan_worker: Optional[ScanWorker] = None
        self._parse_worker: Optional[ParseWorker] = None
        self._hash_worker: Optional[HashWorker] = None

        self._artifact_model = ArtifactTableModel(self)
        self._record_model = HistoryTableModel(self)
        self._record_model.set_suspicious_keywords(self.config.suspicious_keywords)
        self._record_model.set_highlight_enabled(self.config.highlight_enabled)

        self._proxy = RecordFilterProxy(self)
        self._proxy.setSourceModel(self._record_model)

        self._parse_results: List[ParseResult] = []

        self.setWindowTitle(APP_NAME)
        self.resize(1480, 880)
        self.setMinimumSize(1100, 640)

        self._apply_dark_palette()
        self._build_menu()
        self._build_toolbar()
        self._build_layout()
        self._build_status_bar()
        self._restore_state()
        self._update_status()

        cleanup_orphaned_temp_dirs()

    # -- UI construction ----------------------------------------------------

    def _apply_dark_palette(self) -> None:
        self.setStyleSheet(build_stylesheet())

    def _icon(self, std: QStyle.StandardPixmap) -> QIcon:
        return self.style().standardIcon(std)

    def _build_menu(self) -> None:
        menubar = self.menuBar()

        file_menu = menubar.addMenu("&File")

        act_open = QAction(self._icon(QStyle.StandardPixmap.SP_DirOpenIcon), "Open Root &Directory...", self)
        act_open.setShortcut(QKeySequence("Ctrl+O"))
        act_open.triggered.connect(self.action_open_directory)
        file_menu.addAction(act_open)

        act_add_file = QAction(self._icon(QStyle.StandardPixmap.SP_FileIcon), "Add History &File...", self)
        act_add_file.setShortcut(QKeySequence("Ctrl+Shift+O"))
        act_add_file.triggered.connect(self.action_add_file)
        file_menu.addAction(act_add_file)

        file_menu.addSeparator()

        act_parse = QAction(self._icon(QStyle.StandardPixmap.SP_MediaPlay), "&Parse All Artifacts", self)
        act_parse.setShortcut(QKeySequence("F5"))
        act_parse.triggered.connect(self.action_parse_all)
        file_menu.addAction(act_parse)
        self._act_parse = act_parse

        act_clear = QAction("&Clear Results", self)
        act_clear.triggered.connect(self.action_clear)
        file_menu.addAction(act_clear)

        file_menu.addSeparator()

        export_menu = file_menu.addMenu("&Export")
        act_csv = QAction("Export visible to &CSV...", self)
        act_csv.triggered.connect(lambda: self.action_export("csv", filtered=True))
        export_menu.addAction(act_csv)
        act_json = QAction("Export visible to &JSON...", self)
        act_json.triggered.connect(lambda: self.action_export("json", filtered=True))
        export_menu.addAction(act_json)
        act_html = QAction("Export visible to &HTML report...", self)
        act_html.triggered.connect(lambda: self.action_export("html", filtered=True))
        export_menu.addAction(act_html)
        export_menu.addSeparator()
        act_csv_all = QAction("Export &all to CSV...", self)
        act_csv_all.triggered.connect(lambda: self.action_export("csv", filtered=False))
        export_menu.addAction(act_csv_all)
        act_json_all = QAction("Export all to JSON...", self)
        act_json_all.triggered.connect(lambda: self.action_export("json", filtered=False))
        export_menu.addAction(act_json_all)
        act_html_all = QAction("Export all to HTML report...", self)
        act_html_all.triggered.connect(lambda: self.action_export("html", filtered=False))
        export_menu.addAction(act_html_all)

        file_menu.addSeparator()

        act_quit = QAction("E&xit", self)
        act_quit.setShortcut(QKeySequence.StandardKey.Quit)
        act_quit.triggered.connect(self.close)
        file_menu.addAction(act_quit)

        view_menu = menubar.addMenu("&View")
        act_highlight = QAction("&Highlight Suspicious Rows", self, checkable=True)
        act_highlight.setChecked(self.config.highlight_enabled)
        act_highlight.toggled.connect(self._on_highlight_toggled)
        view_menu.addAction(act_highlight)
        self._act_highlight = act_highlight

        act_only_susp = QAction("Show Only &Suspicious", self, checkable=True)
        act_only_susp.toggled.connect(self._on_only_suspicious_toggled)
        view_menu.addAction(act_only_susp)
        self._act_only_susp = act_only_susp

        act_inspector = QAction("Record &Inspector", self, checkable=True)
        act_inspector.setChecked(True)
        act_inspector.setShortcut(QKeySequence("Ctrl+I"))
        act_inspector.toggled.connect(self._on_inspector_toggled)
        view_menu.addAction(act_inspector)
        self._act_inspector = act_inspector

        view_menu.addSeparator()
        act_keywords = QAction("Edit Suspicious &Keywords...", self)
        act_keywords.triggered.connect(self.action_edit_keywords)
        view_menu.addAction(act_keywords)

        tools_menu = menubar.addMenu("&Tools")
        act_hash = QAction("Recompute SHA256 for Selected Artifact", self)
        act_hash.triggered.connect(self.action_hash_selected)
        tools_menu.addAction(act_hash)

        act_open_log = QAction("Open Log Folder", self)
        act_open_log.triggered.connect(self.action_open_log_folder)
        tools_menu.addAction(act_open_log)

        help_menu = menubar.addMenu("&Help")
        act_about = QAction("&About", self)
        act_about.triggered.connect(self.action_about)
        help_menu.addAction(act_about)

    def _build_toolbar(self) -> None:
        toolbar = QToolBar("Main")
        toolbar.setMovable(False)
        toolbar.setIconSize(QSize(18, 18))
        self.addToolBar(toolbar)

        open_btn = QAction(self._icon(QStyle.StandardPixmap.SP_DirOpenIcon), "Open Directory", self)
        open_btn.triggered.connect(self.action_open_directory)
        toolbar.addAction(open_btn)

        add_btn = QAction(self._icon(QStyle.StandardPixmap.SP_FileIcon), "Add File", self)
        add_btn.triggered.connect(self.action_add_file)
        toolbar.addAction(add_btn)

        toolbar.addSeparator()

        parse_btn = QAction(self._icon(QStyle.StandardPixmap.SP_MediaPlay), "Parse", self)
        parse_btn.triggered.connect(self.action_parse_all)
        toolbar.addAction(parse_btn)

        cancel_btn = QAction(self._icon(QStyle.StandardPixmap.SP_BrowserStop), "Cancel", self)
        cancel_btn.triggered.connect(self.action_cancel)
        toolbar.addAction(cancel_btn)

        toolbar.addSeparator()

        toolbar.addWidget(QLabel(" Browser: "))
        self._browser_filter = QComboBox()
        self._browser_filter.setMinimumWidth(140)
        self._browser_filter.addItem("All", "")
        self._browser_filter.currentIndexChanged.connect(self._on_browser_filter_changed)
        toolbar.addWidget(self._browser_filter)

        toolbar.addWidget(QLabel(" User: "))
        self._user_filter = QComboBox()
        self._user_filter.setMinimumWidth(120)
        self._user_filter.addItem("All", "")
        self._user_filter.currentIndexChanged.connect(self._on_user_filter_changed)
        toolbar.addWidget(self._user_filter)

        toolbar.addWidget(QLabel(" Event: "))
        self._event_filter = QComboBox()
        self._event_filter.setMinimumWidth(120)
        self._event_filter.addItem("All", "")
        self._event_filter.addItem("History only", EVENT_HISTORY)
        self._event_filter.addItem("Downloads only", EVENT_DOWNLOAD)
        self._event_filter.addItem("File artifacts only", EVENT_FILE)
        self._event_filter.currentIndexChanged.connect(self._on_event_filter_changed)
        toolbar.addWidget(self._event_filter)

        toolbar.addSeparator()
        toolbar.addWidget(QLabel(" Search: "))
        self._search_input = QLineEdit()
        self._search_input.setMinimumWidth(280)
        self._search_input.setPlaceholderText("Filter URL / title / username... (Ctrl+F)")
        self._search_input.setClearButtonEnabled(True)
        # Debounce keystrokes: re-filtering hundreds of thousands of rows on
        # every character makes typing feel laggy on big cases.
        self._search_timer = QTimer(self)
        self._search_timer.setSingleShot(True)
        self._search_timer.setInterval(200)
        self._search_timer.timeout.connect(self._on_search_changed)
        self._search_input.textChanged.connect(lambda _t: self._search_timer.start())
        toolbar.addWidget(self._search_input)

        self._regex_check = QCheckBox("Regex")
        self._regex_check.setChecked(self.config.regex_search)
        self._regex_check.toggled.connect(self._on_search_changed)
        toolbar.addWidget(self._regex_check)

        self._case_check = QCheckBox("Aa")
        self._case_check.setToolTip("Case sensitive")
        self._case_check.setChecked(self.config.case_sensitive_search)
        self._case_check.toggled.connect(self._on_search_changed)
        toolbar.addWidget(self._case_check)

        focus_search = QAction("Focus Search", self)
        focus_search.setShortcut(QKeySequence("Ctrl+F"))
        focus_search.triggered.connect(lambda: self._search_input.setFocus())
        self.addAction(focus_search)

        # ---- Second row: time range filter --------------------------------
        self.addToolBarBreak()
        time_bar = QToolBar("Time Filter")
        time_bar.setMovable(False)
        self.addToolBar(time_bar)

        self._time_from_check = QCheckBox("From (UTC)")
        time_bar.addWidget(self._time_from_check)
        self._time_from_edit = QDateTimeEdit()
        self._time_from_edit.setDisplayFormat("yyyy-MM-dd HH:mm")
        self._time_from_edit.setCalendarPopup(True)
        self._time_from_edit.setDateTime(QDateTime.currentDateTimeUtc().addDays(-7))
        self._time_from_edit.setEnabled(False)
        time_bar.addWidget(self._time_from_edit)

        time_bar.addWidget(QLabel("  "))
        self._time_to_check = QCheckBox("To (UTC)")
        time_bar.addWidget(self._time_to_check)
        self._time_to_edit = QDateTimeEdit()
        self._time_to_edit.setDisplayFormat("yyyy-MM-dd HH:mm")
        self._time_to_edit.setCalendarPopup(True)
        self._time_to_edit.setDateTime(QDateTime.currentDateTimeUtc())
        self._time_to_edit.setEnabled(False)
        time_bar.addWidget(self._time_to_edit)

        time_bar.addSeparator()
        for label, hours in (("Last 24h", 24), ("Last 7d", 24 * 7), ("Last 30d", 24 * 30)):
            act = QAction(label, self)
            act.triggered.connect(lambda _checked=False, h=hours: self._apply_time_preset(h))
            time_bar.addAction(act)
        clear_act = QAction("Clear Time Filter", self)
        clear_act.triggered.connect(self._clear_time_filter)
        time_bar.addAction(clear_act)

        for widget in (self._time_from_check, self._time_to_check):
            widget.toggled.connect(self._on_time_filter_changed)
        for widget in (self._time_from_edit, self._time_to_edit):
            widget.dateTimeChanged.connect(self._on_time_filter_changed)

    def _build_layout(self) -> None:
        central = QWidget()
        outer = QVBoxLayout(central)
        outer.setContentsMargins(8, 4, 8, 4)
        outer.setSpacing(6)

        horizontal = QSplitter(Qt.Orientation.Horizontal)

        # ---- Left column: artifacts + metadata --------------------------
        left = QSplitter(Qt.Orientation.Vertical)

        artifacts_panel = QWidget()
        ap_layout = QVBoxLayout(artifacts_panel)
        ap_layout.setContentsMargins(0, 0, 0, 0)
        ap_layout.addWidget(_section_label("Discovered Artifacts"))

        self._artifact_table = QTableView()
        self._artifact_table.setModel(self._artifact_model)
        self._artifact_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self._artifact_table.setSelectionMode(QAbstractItemView.SelectionMode.ExtendedSelection)
        self._artifact_table.setAlternatingRowColors(True)
        self._artifact_table.setShowGrid(False)
        self._artifact_table.verticalHeader().setDefaultSectionSize(26)
        self._artifact_table.verticalHeader().setVisible(False)
        self._artifact_table.setSortingEnabled(True)
        hh = self._artifact_table.horizontalHeader()
        hh.setStretchLastSection(True)
        hh.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        self._artifact_table.selectionModel().selectionChanged.connect(self._on_artifact_selection_changed)
        self._artifact_table.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self._artifact_table.customContextMenuRequested.connect(self._on_artifact_context_menu)
        ap_layout.addWidget(self._artifact_table)

        metadata_panel = QWidget()
        mp_layout = QVBoxLayout(metadata_panel)
        mp_layout.setContentsMargins(0, 0, 0, 0)
        mp_layout.addWidget(_section_label("Artifact Metadata"))

        self._metadata_view = QPlainTextEdit()
        self._metadata_view.setReadOnly(True)
        self._metadata_view.setPlaceholderText("Select an artifact to view metadata...")
        font = QFont("Consolas, 'Cascadia Mono', monospace")
        font.setPointSize(10)
        self._metadata_view.setFont(font)
        mp_layout.addWidget(self._metadata_view)

        left.addWidget(artifacts_panel)
        left.addWidget(metadata_panel)
        left.setStretchFactor(0, 3)
        left.setStretchFactor(1, 2)

        # ---- Right column: record table + errors ------------------------
        right = QSplitter(Qt.Orientation.Vertical)

        records_panel = QWidget()
        rp_layout = QVBoxLayout(records_panel)
        rp_layout.setContentsMargins(0, 0, 0, 0)
        rp_layout.setSpacing(4)
        rp_layout.addWidget(_section_label("Records"))

        self._filter_strip = QWidget()
        self._filter_strip_layout = QHBoxLayout(self._filter_strip)
        self._filter_strip_layout.setContentsMargins(2, 2, 2, 2)
        self._filter_strip_layout.setSpacing(6)
        self._filter_strip.setVisible(False)
        rp_layout.addWidget(self._filter_strip)

        self._record_table = QTableView()
        self._record_table.setModel(self._proxy)
        self._record_table.setSortingEnabled(True)
        self._record_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self._record_table.setSelectionMode(QAbstractItemView.SelectionMode.ExtendedSelection)
        self._record_table.setAlternatingRowColors(True)
        self._record_table.setShowGrid(False)
        self._record_table.verticalHeader().setDefaultSectionSize(24)
        self._record_table.verticalHeader().setVisible(False)
        rh = self._record_table.horizontalHeader()
        rh.setStretchLastSection(True)
        rh.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        rh.setSortIndicator(HistoryTableModel.COL_LAST_VISIT, Qt.SortOrder.DescendingOrder)
        rh.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        rh.customContextMenuRequested.connect(self._on_header_context_menu)
        self._record_table.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self._record_table.customContextMenuRequested.connect(self._on_record_context_menu)
        self._record_table.doubleClicked.connect(self._on_record_double_clicked)
        self._proxy.filters_changed.connect(self._refresh_filter_strip)
        rp_layout.addWidget(self._record_table)

        self._configure_record_columns()
        self._record_table.selectionModel().currentRowChanged.connect(
            self._on_record_selection_changed
        )

        # Quick stats row underneath records: counts plus clickable filter
        # chips so the most important numbers are also one-click pivots.
        stats_row = QHBoxLayout()
        stats_row.setContentsMargins(2, 0, 2, 0)
        stats_row.setSpacing(10)
        self._stats_label = QLabel("")
        self._stats_label.setObjectName("statsLabel")
        stats_row.addWidget(self._stats_label)

        self._chip_downloads = QPushButton("Downloads: 0")
        self._chip_downloads.setObjectName("chipAccent")
        self._chip_downloads.setCheckable(True)
        self._chip_downloads.setCursor(Qt.CursorShape.PointingHandCursor)
        self._chip_downloads.setToolTip("Toggle: show download events only")
        self._chip_downloads.toggled.connect(self._on_downloads_chip_toggled)
        stats_row.addWidget(self._chip_downloads)

        self._chip_suspicious = QPushButton("Suspicious: 0")
        self._chip_suspicious.setObjectName("chipDanger")
        self._chip_suspicious.setCheckable(True)
        self._chip_suspicious.setCursor(Qt.CursorShape.PointingHandCursor)
        self._chip_suspicious.setToolTip("Toggle: show suspicious records only")
        self._chip_suspicious.toggled.connect(self._on_suspicious_chip_toggled)
        stats_row.addWidget(self._chip_suspicious)

        stats_row.addStretch(1)
        rp_layout.addLayout(stats_row)

        # ---- Record inspector -------------------------------------------
        self._inspector_panel = QWidget()
        ip_layout = QVBoxLayout(self._inspector_panel)
        ip_layout.setContentsMargins(0, 0, 0, 0)
        ip_layout.addWidget(_section_label("Record Inspector"))
        self._inspector = QTextBrowser()
        self._inspector.setOpenLinks(False)
        self._inspector.setOpenExternalLinks(False)
        self._inspector.setPlaceholderText("Select a record to inspect it (Ctrl+I toggles this panel)...")
        ip_layout.addWidget(self._inspector)

        # ---- Errors panel (hidden until something goes wrong) ------------
        self._errors_panel = QWidget()
        ep_layout = QVBoxLayout(self._errors_panel)
        ep_layout.setContentsMargins(0, 0, 0, 0)
        ep_layout.addWidget(_section_label("Parse Errors / Notes"))
        self._errors_list = QListWidget()
        ep_layout.addWidget(self._errors_list)
        self._errors_panel.setVisible(False)

        right.addWidget(records_panel)
        right.addWidget(self._inspector_panel)
        right.addWidget(self._errors_panel)
        right.setStretchFactor(0, 6)
        right.setStretchFactor(1, 2)
        right.setStretchFactor(2, 1)

        horizontal.addWidget(left)
        horizontal.addWidget(right)
        horizontal.setStretchFactor(0, 1)
        horizontal.setStretchFactor(1, 3)
        horizontal.setSizes([420, 1060])

        outer.addWidget(horizontal)
        self.setCentralWidget(central)

    def _build_status_bar(self) -> None:
        bar = QStatusBar()
        self.setStatusBar(bar)
        self._status_main = QLabel("Ready")
        self._status_main.setStyleSheet("color: #d8dee9;")
        bar.addWidget(self._status_main, 1)

        self._progress = QProgressBar()
        self._progress.setMaximumWidth(260)
        self._progress.setRange(0, 100)
        self._progress.setValue(0)
        self._progress.setTextVisible(False)  # slim modern bar; counts live in the status text
        self._progress.setVisible(False)
        bar.addPermanentWidget(self._progress)

    # -- State persistence --------------------------------------------------

    def _restore_state(self) -> None:
        geom = self.settings.value("geometry")
        if geom is not None:
            self.restoreGeometry(geom)
        state = self.settings.value("windowState")
        if state is not None:
            self.restoreState(state)

    def closeEvent(self, event) -> None:  # noqa: D401 - Qt API
        self.settings.setValue("geometry", self.saveGeometry())
        self.settings.setValue("windowState", self.saveState())
        self.config.regex_search = self._regex_check.isChecked()
        self.config.case_sensitive_search = self._case_check.isChecked()
        self.config.highlight_enabled = self._act_highlight.isChecked()
        self.config.save()
        self._cancel_active_workers()
        super().closeEvent(event)

    def _cancel_active_workers(self) -> None:
        for worker_attr in ("_scan_worker", "_parse_worker", "_hash_worker"):
            worker = getattr(self, worker_attr, None)
            if isinstance(worker, QThread) and worker.isRunning():
                try:
                    if hasattr(worker, "cancel"):
                        worker.cancel()
                    worker.requestInterruption()
                    worker.wait(3000)
                except RuntimeError:
                    pass

    # -- Actions ------------------------------------------------------------

    def action_open_directory(self) -> None:
        if self._scan_worker and self._scan_worker.isRunning():
            QMessageBox.information(self, APP_NAME, "A scan is already in progress.")
            return

        start_dir = self.config.last_directory or str(Path.home())
        directory = QFileDialog.getExistingDirectory(self, "Select root directory", start_dir)
        if not directory:
            return

        self.start_scan(Path(directory))

    def action_add_file(self) -> None:
        start_dir = self.config.last_directory or str(Path.home())
        files, _ = QFileDialog.getOpenFileNames(
            self,
            "Select history file(s)",
            start_dir,
            "Browser history (History places.sqlite History.db);;All files (*.*)",
        )
        if not files:
            return
        added = 0
        for raw in files:
            artifact = inspect_file(Path(raw), compute_hash=False)
            if artifact:
                self._artifact_model.append(artifact)
                added += 1
            else:
                QMessageBox.warning(
                    self,
                    APP_NAME,
                    f"Could not identify {Path(raw).name} as a known browser history artifact.",
                )
        if added:
            self.config.last_directory = str(Path(files[0]).parent)
            self._refresh_filters()
            self._update_status(f"Added {added} file(s) manually")

    def action_parse_all(self) -> None:
        if self._parse_worker and self._parse_worker.isRunning():
            QMessageBox.information(self, APP_NAME, "Parsing is already in progress.")
            return
        artifacts = self._artifact_model.all_artifacts()
        if not artifacts:
            QMessageBox.information(self, APP_NAME, "No artifacts to parse. Open a directory first.")
            return
        self._record_model.clear()
        self._parse_results = []
        self._errors_list.clear()
        self._errors_panel.setVisible(False)

        self._parse_worker = ParseWorker(artifacts, self)
        self._parse_worker.progress.connect(self._on_parse_progress)
        self._parse_worker.record_batch.connect(self._on_record_batch)
        self._parse_worker.file_done.connect(self._on_file_done)
        self._parse_worker.finished_ok.connect(self._on_parse_finished)
        self._parse_worker.failed.connect(self._on_worker_failed)
        self._progress.setRange(0, len(artifacts))
        self._progress.setValue(0)
        self._progress.setVisible(True)
        self._set_busy("Parsing artifacts...")
        self._parse_worker.start()

    def action_cancel(self) -> None:
        if self._scan_worker and self._scan_worker.isRunning():
            self._scan_worker.cancel()
            self._update_status("Cancelling scan...")
        if self._parse_worker and self._parse_worker.isRunning():
            self._parse_worker.cancel()
            self._update_status("Cancelling parse...")

    def action_clear(self) -> None:
        self._artifact_model.clear()
        self._record_model.clear()
        self._parse_results = []
        self._errors_list.clear()
        self._errors_panel.setVisible(False)
        self._metadata_view.clear()
        self._inspector.clear()
        self._refresh_filters()
        self._update_status("Cleared all results")

    def action_export(self, fmt: str, *, filtered: bool) -> None:
        records = self._records_for_export(filtered=filtered)
        if not records:
            QMessageBox.information(self, APP_NAME, "No records to export.")
            return

        suggested = {
            "csv": ("CSV (*.csv)", "history.csv"),
            "json": ("JSON (*.json)", "history.json"),
            "html": ("HTML (*.html)", "history_report.html"),
        }
        filter_str, default_name = suggested[fmt]
        start_dir = self.config.last_directory or str(Path.home())
        target, _ = QFileDialog.getSaveFileName(
            self, f"Export to {fmt.upper()}", str(Path(start_dir) / default_name), filter_str
        )
        if not target:
            return
        target_path = Path(target)
        try:
            if fmt == "csv":
                export_csv(records, target_path)
            elif fmt == "json":
                export_json(
                    records,
                    target_path,
                    artifacts=self._artifact_model.all_artifacts(),
                    parse_results=self._parse_results,
                    metadata={
                        "source_root": self.config.last_directory,
                        "filtered_view": filtered,
                    },
                )
            elif fmt == "html":
                export_html(
                    records,
                    target_path,
                    artifacts=self._artifact_model.all_artifacts(),
                    parse_results=self._parse_results,
                    suspicious_keywords=self.config.suspicious_keywords,
                )
            QMessageBox.information(
                self,
                APP_NAME,
                f"Exported {len(records):,} record(s) to:\n{target_path}",
            )
        except Exception as exc:  # noqa: BLE001
            _log.exception("Export failed")
            QMessageBox.critical(self, APP_NAME, f"Export failed: {exc}")

    def action_edit_keywords(self) -> None:
        dialog = KeywordsDialog(self.config.suspicious_keywords, self)
        if dialog.exec() == QDialog.DialogCode.Accepted:
            self.config.suspicious_keywords = dialog.keywords()
            self.config.save()
            self._record_model.set_suspicious_keywords(self.config.suspicious_keywords)
            self._update_status("Suspicious keyword list updated")

    def action_hash_selected(self) -> None:
        artifact = self._current_artifact()
        if artifact is None:
            return
        if artifact.is_directory:
            QMessageBox.information(self, APP_NAME, "Directory artifacts have no single file hash.")
            return
        if self._hash_worker and self._hash_worker.isRunning():
            # Never replace a running QThread: dropping the last reference to
            # a live thread crashes with "QThread destroyed while running".
            self._update_status("A hash is already being computed - please wait...")
            return
        self._hash_worker = HashWorker(artifact, self)
        self._hash_worker.completed.connect(self._on_hash_complete)
        self._update_status(f"Hashing {artifact.path.name}...")
        self._hash_worker.start()

    def action_open_log_folder(self) -> None:
        from .logging_setup import get_log_path

        log_path = get_log_path()
        QDesktopServices.openUrl(QUrl.fromLocalFile(str(log_path.parent)))

    def action_about(self) -> None:
        from . import __version__

        QMessageBox.about(
            self,
            f"About {APP_NAME}",
            (
                f"<h3>{APP_NAME}</h3>"
                f"<p>Version {__version__}</p>"
                "<p>Forensic browser-history viewer for MDR analysts. Parses "
                "Chromium, Firefox and Safari SQLite databases (one record "
                "per visit, plus downloads and search terms) as well as "
                "IE/Windows history and RDP cache folder artifacts.</p>"
                "<p>Source databases are never opened in place: each is "
                "copied to a temporary location, any write-ahead log is "
                "recovered into the copy, and the copy is then read in "
                "query-only mode. Evidence files are never modified.</p>"
                "<p>URLs are displayed and exported defanged; opening one in "
                "a browser always requires explicit confirmation.</p>"
            ),
        )

    # -- Scan workflow ------------------------------------------------------

    def start_scan(self, root: Path) -> None:
        self.config.last_directory = str(root)
        self.config.save()
        self._artifact_model.clear()
        self._record_model.clear()
        self._parse_results = []
        self._errors_list.clear()
        self._errors_panel.setVisible(False)
        self._inspector.clear()

        self._scan_worker = ScanWorker(root, self)
        self._scan_worker.artifact_found.connect(self._on_artifact_found)
        self._scan_worker.progress.connect(self._on_scan_progress)
        self._scan_worker.finished_ok.connect(self._on_scan_finished)
        self._scan_worker.failed.connect(self._on_worker_failed)
        self._progress.setRange(0, 0)  # indeterminate during scan
        self._progress.setVisible(True)
        self._set_busy(f"Scanning {root}...")
        self._scan_worker.start()

    @pyqtSlot(object)
    def _on_artifact_found(self, artifact: HistoryArtifact) -> None:
        self._artifact_model.append(artifact)
        self._refresh_filters()

    @pyqtSlot(int, int, str)
    def _on_scan_progress(self, scanned: int, found: int, current: str) -> None:
        rel = _truncate(current, 100)
        self._status_main.setText(f"Scanning... {scanned:,} files inspected, {found} artifact(s) found  |  {rel}")

    @pyqtSlot(int)
    def _on_scan_finished(self, total: int) -> None:
        self._progress.setVisible(False)
        self._progress.setRange(0, 100)
        self._set_idle(f"Scan complete: {total} artifact(s) discovered")
        if total:
            self.action_parse_all()

    # -- Parse workflow -----------------------------------------------------

    @pyqtSlot(int, int, str)
    def _on_parse_progress(self, done: int, total: int, description: str) -> None:
        self._progress.setRange(0, max(total, 1))
        self._progress.setValue(done)
        rel = _truncate(description, 100)
        self._status_main.setText(f"Parsing {done}/{total}: {rel}")

    @pyqtSlot(list)
    def _on_record_batch(self, batch: list) -> None:
        self._record_model.append_records(batch)
        self._update_stats_label()

    @pyqtSlot(object)
    def _on_file_done(self, result: ParseResult) -> None:
        self._parse_results.append(result)
        self._artifact_model.update_parse_result(result)
        if result.error:
            item = QListWidgetItem(f"[error] {result.artifact.browser} | {result.artifact.path}\n        {result.error}")
            item.setForeground(QBrush(QColor(PALETTE["danger"])))
            self._errors_list.addItem(item)
            self._errors_panel.setVisible(True)
        elif result.note:
            item = QListWidgetItem(f"[note]  {result.artifact.browser} | {result.artifact.path}\n        {result.note}")
            item.setForeground(QBrush(QColor(PALETTE["warn"])))
            self._errors_list.addItem(item)
            self._errors_panel.setVisible(True)

    @pyqtSlot(int, int)
    def _on_parse_finished(self, records: int, errors: int) -> None:
        self._progress.setVisible(False)
        self._set_idle(f"Parse complete: {records:,} record(s) across {len(self._artifact_model.all_artifacts())} artifact(s), {errors} error(s)")
        self._refresh_filters()

    @pyqtSlot(str)
    def _on_worker_failed(self, message: str) -> None:
        self._progress.setVisible(False)
        self._set_idle("Worker failed")
        QMessageBox.critical(self, APP_NAME, f"Background task failed:\n\n{message}")

    # -- Selection / metadata -----------------------------------------------

    def _on_artifact_selection_changed(self, *_args) -> None:
        artifact = self._current_artifact()
        if artifact is None:
            self._metadata_view.clear()
            return
        self._show_metadata(artifact)

    def _current_artifact(self) -> Optional[HistoryArtifact]:
        idx = self._artifact_table.currentIndex()
        if not idx.isValid():
            return None
        return self._artifact_model.artifact_at(idx.row())

    def _show_metadata(self, artifact: HistoryArtifact) -> None:
        lines = [
            f"Path        : {artifact.path}",
            f"Browser     : {artifact.browser}",
            f"Platform    : {artifact.platform}",
            f"Username    : {artifact.username}",
            f"Profile     : {artifact.profile or '-'}",
            f"Type        : {'Directory' if artifact.is_directory else 'SQLite database'}",
            f"Size        : {artifact.size_mb:.3f} MB ({artifact.size_bytes:,} bytes)" if not artifact.is_directory else "Size        : -",
            f"Modified UTC: {artifact.mtime.isoformat() if artifact.mtime else '-'}",
            f"Created UTC : {artifact.ctime.isoformat() if artifact.ctime else '-'}",
            f"SHA256      : {artifact.sha256 or '(not computed yet - use Tools > Recompute SHA256)'}",
        ]
        if artifact.notes:
            lines.append("")
            lines.append("Notes:")
            for note in artifact.notes:
                lines.append(f"  - {note}")
        self._metadata_view.setPlainText("\n".join(lines))

    def _on_record_selection_changed(self, current: QModelIndex, _previous: QModelIndex) -> None:
        if not current.isValid():
            self._inspector.clear()
            return
        source_idx = self._proxy.mapToSource(current)
        record = self._record_model.record_at(source_idx.row())
        self._update_inspector(record)

    def _update_inspector(self, record: Optional[HistoryRecord]) -> None:
        """Render the full, untruncated record in the inspector panel.

        URLs are shown defanged; the raw value is available via the context
        menu's copy actions, never as a clickable link.
        """
        if record is None:
            self._inspector.clear()
            return

        def esc(value) -> str:
            return _html.escape(str(value)) if value not in (None, "") else "<i>-</i>"

        ts = ""
        if record.last_visit:
            dt = record.last_visit
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            ts = dt.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

        rows = [
            ("Browser", esc(record.browser)),
            ("User", esc(record.username)),
            ("Profile", esc(record.profile)),
            ("Event", esc((record.event_type or "").upper())),
            ("Visit type", esc(record.visit_type)),
            ("Time", esc(ts)),
            ("Visit count", esc(record.visit_count)),
            ("Typed count", esc(record.typed_count)),
            ("URL (defanged)", f"<code>{esc(defang_url(record.url))}</code>"),
            ("Title", esc(record.title)),
        ]

        try:
            split = urlsplit(record.url)
            if split.hostname:
                rows.append(("Host", esc(split.hostname)))
            params = parse_qsl(split.query, keep_blank_values=True)
            if params:
                param_html = "<br>".join(
                    f"<code>{_html.escape(k)}</code> = {_html.escape(v)}" for k, v in params[:25]
                )
                if len(params) > 25:
                    param_html += f"<br><i>... {len(params) - 25} more</i>"
                rows.append(("Query params", param_html))
        except ValueError:
            pass

        if record.is_download:
            rows.extend([
                ("Download target", f"<code>{esc(record.download_target)}</code>"),
                ("MIME type", esc(record.download_mime_type)),
                ("Size", esc(_format_bytes(record.download_total_bytes))),
                ("Received", esc(_format_bytes(record.download_received_bytes))),
                ("State", esc(record.download_state)),
                ("Referrer (defanged)", f"<code>{esc(defang_url(record.download_referrer))}</code>"),
            ])

        rows.append(("Source file", f"<code>{esc(record.source_file)}</code>"))

        if record.extra:
            extra_json = _html.escape(json.dumps(record.extra, indent=2, default=str))
            rows.append(("Extra", f"<pre style='margin:0'>{extra_json}</pre>"))

        muted = PALETTE["muted"]
        body = "".join(
            "<tr>"
            f"<td style='color:{muted}; padding:2px 12px 2px 2px; vertical-align:top; white-space:nowrap'>{label}</td>"
            f"<td style='padding:2px; word-break:break-all'>{value}</td>"
            "</tr>"
            for label, value in rows
        )
        self._inspector.setHtml(
            f"<table style='font-size:12px; font-family:Consolas, \"Cascadia Mono\", monospace'>{body}</table>"
        )

    @pyqtSlot(object, str)
    def _on_hash_complete(self, artifact: HistoryArtifact, digest: str) -> None:
        artifact.sha256 = digest
        current = self._current_artifact()
        if current is artifact:
            self._show_metadata(artifact)
        self._set_idle(f"SHA256: {digest[:16]}... (full hash in metadata panel)")

    # -- Context menus ------------------------------------------------------

    def _on_artifact_context_menu(self, pos) -> None:
        artifact = self._current_artifact()
        if artifact is None:
            return
        menu = QMenu(self)
        menu.addAction("Show in Explorer", lambda: self._open_in_explorer(artifact.path))
        menu.addAction("Copy Path", lambda: QGuiApplication.clipboard().setText(str(artifact.path)))
        menu.addAction("Recompute SHA256", self.action_hash_selected)
        menu.exec(self._artifact_table.viewport().mapToGlobal(pos))

    def _on_record_context_menu(self, pos) -> None:
        idx = self._record_table.indexAt(pos)
        if not idx.isValid():
            return
        records = self._selected_records()
        if not records:
            return

        source_col = idx.column()
        source_row_idx = self._proxy.mapToSource(idx)
        cell_record = self._record_model.record_at(source_row_idx.row())
        cell_value = (
            self._record_model.filter_value(cell_record, source_col)
            if cell_record is not None
            else ""
        )
        col_label = HistoryTableModel.COLUMNS[source_col][0]

        menu = QMenu(self)

        if cell_value:
            preview = _truncate(cell_value, 60)
            filter_in = menu.addAction(f"Filter {col_label} = \"{preview}\"")
            filter_in.triggered.connect(lambda: self._proxy.add_column_include(source_col, cell_value))
            filter_out = menu.addAction(f"Exclude {col_label} = \"{preview}\"")
            filter_out.triggered.connect(lambda: self._proxy.add_column_exclude(source_col, cell_value))
        else:
            empty_in = menu.addAction(f"Filter to rows where {col_label} is empty")
            empty_in.triggered.connect(lambda: self._proxy.add_column_include(source_col, ""))
            empty_out = menu.addAction(f"Exclude rows where {col_label} is empty")
            empty_out.triggered.connect(lambda: self._proxy.add_column_exclude(source_col, ""))

        if (self._proxy.column_includes(source_col)
                or self._proxy.column_excludes(source_col)):
            clear_col = menu.addAction(f"Clear filters on {col_label}")
            clear_col.triggered.connect(lambda: self._proxy.clear_column_filters(source_col))
        if self._proxy.has_any_column_filter():
            clear_all = menu.addAction("Clear all column filters")
            clear_all.triggered.connect(lambda: self._proxy.clear_column_filters(None))

        menu.addSeparator()
        menu.addAction("Copy Cell", lambda: QGuiApplication.clipboard().setText(cell_value))
        menu.addAction("Copy URL", lambda: self._copy_field(records, "url"))
        menu.addAction(
            "Copy URL (defanged)",
            lambda: QGuiApplication.clipboard().setText(
                "\n".join(defang_url(r.url) for r in records if r.url)
            ),
        )
        menu.addAction("Copy Title", lambda: self._copy_field(records, "title"))
        if any(r.is_download for r in records):
            menu.addAction("Copy Download Target", lambda: self._copy_field(records, "download_target"))
        menu.addAction("Copy Row", lambda: self._copy_rows(records))
        menu.addAction("Copy Row as JSON", lambda: self._copy_rows_json(records))
        menu.addSeparator()
        menu.addAction("Open URL in Browser (confirm)...", lambda: self._open_urls(records))
        menu.addAction("Open Source File Location", lambda: self._open_in_explorer(Path(records[0].source_file)))
        if any(r.is_download and r.download_target for r in records):
            menu.addAction(
                "Open Download Location",
                lambda: self._open_download_targets(records),
            )
        menu.exec(self._record_table.viewport().mapToGlobal(pos))

    def _on_header_context_menu(self, pos) -> None:
        header = self._record_table.horizontalHeader()
        section = header.logicalIndexAt(pos)
        if section < 0 or section >= len(HistoryTableModel.COLUMNS):
            return
        col_label = HistoryTableModel.COLUMNS[section][0]
        includes = self._proxy.column_includes(section)
        excludes = self._proxy.column_excludes(section)

        menu = QMenu(self)
        if includes or excludes:
            menu.addAction(
                f"Clear filters on {col_label}",
                lambda: self._proxy.clear_column_filters(section),
            )
        if self._proxy.has_any_column_filter():
            menu.addAction(
                "Clear all column filters",
                lambda: self._proxy.clear_column_filters(None),
            )

        sort_asc = menu.addAction(f"Sort {col_label} ascending")
        sort_asc.triggered.connect(lambda: self._record_table.sortByColumn(section, Qt.SortOrder.AscendingOrder))
        sort_desc = menu.addAction(f"Sort {col_label} descending")
        sort_desc.triggered.connect(lambda: self._record_table.sortByColumn(section, Qt.SortOrder.DescendingOrder))

        menu.exec(header.mapToGlobal(pos))

    def _on_record_double_clicked(self, idx) -> None:
        # Deliberately does NOT open the URL: double-clicking evidence used to
        # launch it in the analyst's own browser - one slip detonates a C2 /
        # phishing link on the analyst workstation. Double-click now focuses
        # the inspector; opening a URL is an explicit, confirmed menu action.
        if not self._act_inspector.isChecked():
            self._act_inspector.setChecked(True)
        records = self._selected_records()
        if records:
            self._update_inspector(records[0])

    # -- Helpers ------------------------------------------------------------

    def _selected_records(self) -> List[HistoryRecord]:
        sel_model = self._record_table.selectionModel()
        if sel_model is None:
            return []
        rows = sorted({i.row() for i in sel_model.selectedRows()})
        result = []
        for row in rows:
            source_idx = self._proxy.mapToSource(self._proxy.index(row, 0))
            record = self._record_model.record_at(source_idx.row())
            if record:
                result.append(record)
        return result

    def _records_for_export(self, *, filtered: bool) -> List[HistoryRecord]:
        if not filtered:
            return list(self._record_model.records)
        result = []
        for row in range(self._proxy.rowCount()):
            source_idx = self._proxy.mapToSource(self._proxy.index(row, 0))
            record = self._record_model.record_at(source_idx.row())
            if record:
                result.append(record)
        return result

    def _copy_field(self, records: Sequence[HistoryRecord], attr: str) -> None:
        text = "\n".join(str(getattr(r, attr, "")) for r in records)
        QGuiApplication.clipboard().setText(text)

    def _copy_rows(self, records: Sequence[HistoryRecord]) -> None:
        lines = []
        for record in records:
            ts = record.last_visit.isoformat() if record.last_visit else ""
            lines.append(
                f"{record.username}\t{record.browser}\t{record.url}\t{record.title}\t"
                f"{record.visit_count}\t{ts}\t{record.source_file}"
            )
        QGuiApplication.clipboard().setText("\n".join(lines))

    def _copy_rows_json(self, records: Sequence[HistoryRecord]) -> None:
        import json as _json

        payload = [r.to_dict() for r in records]
        QGuiApplication.clipboard().setText(_json.dumps(payload, indent=2, default=str))

    def _open_urls(self, records: Sequence[HistoryRecord]) -> None:
        """Open evidence URLs in the default browser - after explicit confirmation.

        Only http/https schemes are allowed, and the analyst is warned that
        this contacts the remote server (touches attacker infrastructure,
        may detonate a payload, and can tip off the adversary).
        """
        urls = []
        for record in records:
            if record.url and record.url.lower().startswith(("http://", "https://")):
                urls.append(record.url)
            elif record.url:
                _log.debug("Refusing to open non-http(s) URL: %s", record.url)
        if not urls:
            QMessageBox.information(self, APP_NAME, "No http/https URL selected to open.")
            return

        sample = "\n".join(_truncate(u, 100) for u in urls[:5])
        if len(urls) > 5:
            sample += f"\n... and {len(urls) - 5} more"
        answer = QMessageBox.warning(
            self,
            APP_NAME,
            (
                f"Open {len(urls)} URL(s) from evidence in your default browser?\n\n"
                f"{sample}\n\n"
                "This contacts the remote server from THIS machine. It may "
                "trigger malware, burn the investigation, or tip off an "
                "attacker. Prefer 'Copy URL (defanged)' for reports."
            ),
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.Cancel,
            QMessageBox.StandardButton.Cancel,
        )
        if answer != QMessageBox.StandardButton.Yes:
            return
        for url in urls:
            webbrowser.open(url, new=2)

    def _open_in_explorer(self, path: Path) -> None:
        try:
            if path.is_dir():
                QDesktopServices.openUrl(QUrl.fromLocalFile(str(path)))
            else:
                QDesktopServices.openUrl(QUrl.fromLocalFile(str(path.parent)))
        except Exception as exc:  # noqa: BLE001
            QMessageBox.warning(self, APP_NAME, f"Failed to open location: {exc}")

    def _open_download_targets(self, records: Sequence[HistoryRecord]) -> None:
        """Open the folder containing each selected download (best-effort).

        Many triaged downloads will not be present on the analyst's machine -
        we just open the parent directory when it exists and otherwise show a
        short message so the analyst can browse the path manually.
        """
        missing: List[str] = []
        for record in records:
            if not (record.is_download and record.download_target):
                continue
            target = record.download_target
            try:
                target_path = Path(target.replace("file:///", "").replace("file://", ""))
            except Exception:  # noqa: BLE001
                missing.append(target)
                continue
            if target_path.exists():
                self._open_in_explorer(target_path)
            else:
                missing.append(target)
        if missing:
            sample = "\n".join(missing[:5])
            QMessageBox.information(
                self,
                APP_NAME,
                "The following download targets are not present on this system "
                f"(showing up to 5 of {len(missing)}):\n\n{sample}",
            )

    def _configure_record_columns(self) -> None:
        """Apply sensible default widths so the wider record table stays readable."""
        widths = {
            HistoryTableModel.COL_USERNAME: 110,
            HistoryTableModel.COL_BROWSER: 90,
            HistoryTableModel.COL_PROFILE: 90,
            HistoryTableModel.COL_EVENT: 90,
            HistoryTableModel.COL_VISIT_TYPE: 110,
            HistoryTableModel.COL_URL: 360,
            HistoryTableModel.COL_TITLE: 240,
            HistoryTableModel.COL_VISIT_COUNT: 70,
            HistoryTableModel.COL_DOWNLOAD_TARGET: 260,
            HistoryTableModel.COL_SIZE: 90,
            HistoryTableModel.COL_LAST_VISIT: 150,
            HistoryTableModel.COL_SOURCE: 320,
        }
        for col, width in widths.items():
            self._record_table.setColumnWidth(col, width)

    def _refresh_filters(self) -> None:
        browsers = sorted({a.browser for a in self._artifact_model.all_artifacts()})
        users = sorted({a.username for a in self._artifact_model.all_artifacts()})
        self._refresh_combo(self._browser_filter, browsers)
        self._refresh_combo(self._user_filter, users)
        self._update_stats_label()

    def _refresh_filter_strip(self) -> None:
        """Rebuild the active-filter chip strip above the records table."""
        layout = self._filter_strip_layout
        while layout.count():
            item = layout.takeAt(0)
            widget = item.widget()
            if widget is not None:
                widget.setParent(None)
                widget.deleteLater()

        filters = self._proxy.active_column_filters()
        if not filters:
            self._filter_strip.setVisible(False)
            return

        prefix = QLabel("Active filters:")
        prefix.setObjectName("statsLabel")
        layout.addWidget(prefix)

        for col, kind, value in filters:
            col_label = HistoryTableModel.COLUMNS[col][0]
            preview = _truncate(value, 60) if value else "(empty)"
            op = "=" if kind == "include" else "\u2260"
            chip = QPushButton(f"{col_label} {op} \"{preview}\"  \u2715")
            chip.setObjectName("chipInclude" if kind == "include" else "chipExclude")
            chip.setCursor(Qt.CursorShape.PointingHandCursor)
            chip.setToolTip(f"{col_label} {op} {value!r}\nClick to remove this filter.")
            chip.clicked.connect(
                lambda _checked=False, c=col, v=value, k=kind: self._proxy.remove_column_value(c, v, kind=k)
            )
            layout.addWidget(chip)

        clear_btn = QPushButton("Clear all")
        clear_btn.setObjectName("chipNeutral")
        clear_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        clear_btn.clicked.connect(lambda: self._proxy.clear_column_filters(None))
        layout.addWidget(clear_btn)

        layout.addStretch(1)
        self._filter_strip.setVisible(True)
        self._update_stats_label()

    @staticmethod
    def _refresh_combo(combo: QComboBox, values: Sequence[str]) -> None:
        current = combo.currentData()
        combo.blockSignals(True)
        combo.clear()
        combo.addItem("All", "")
        for value in values:
            combo.addItem(value, value)
        if current:
            idx = combo.findData(current)
            if idx >= 0:
                combo.setCurrentIndex(idx)
        combo.blockSignals(False)

    def _on_browser_filter_changed(self) -> None:
        self._proxy.set_browser_filter(self._browser_filter.currentData() or "")
        self._update_stats_label()

    def _on_user_filter_changed(self) -> None:
        self._proxy.set_user_filter(self._user_filter.currentData() or "")
        self._update_stats_label()

    def _on_event_filter_changed(self) -> None:
        event = self._event_filter.currentData() or ""
        self._proxy.set_event_filter(event)
        self._chip_downloads.blockSignals(True)
        self._chip_downloads.setChecked(event == EVENT_DOWNLOAD)
        self._chip_downloads.blockSignals(False)
        self._update_stats_label()

    def _on_downloads_chip_toggled(self, checked: bool) -> None:
        target = EVENT_DOWNLOAD if checked else ""
        idx = self._event_filter.findData(target)
        if idx >= 0:
            self._event_filter.setCurrentIndex(idx)  # handler updates proxy + chip

    def _on_only_suspicious_toggled(self, enabled: bool) -> None:
        self._proxy.set_only_suspicious(enabled)
        self._chip_suspicious.blockSignals(True)
        self._chip_suspicious.setChecked(enabled)
        self._chip_suspicious.blockSignals(False)
        self._update_stats_label()

    def _on_suspicious_chip_toggled(self, checked: bool) -> None:
        self._act_only_susp.setChecked(checked)  # action handler does the rest

    def _on_inspector_toggled(self, visible: bool) -> None:
        self._inspector_panel.setVisible(visible)

    # -- Time range filter ----------------------------------------------------

    def _on_time_filter_changed(self, *_args) -> None:
        self._time_from_edit.setEnabled(self._time_from_check.isChecked())
        self._time_to_edit.setEnabled(self._time_to_check.isChecked())

        after = before = None
        if self._time_from_check.isChecked():
            after = self._time_from_edit.dateTime().toPyDateTime().replace(tzinfo=timezone.utc)
        if self._time_to_check.isChecked():
            before = self._time_to_edit.dateTime().toPyDateTime().replace(tzinfo=timezone.utc)
        self._proxy.set_time_range(after, before)
        self._update_stats_label()

    def _apply_time_preset(self, hours: int) -> None:
        now = QDateTime.currentDateTimeUtc()
        self._time_from_edit.setDateTime(now.addSecs(-hours * 3600))
        self._time_to_edit.setDateTime(now)
        self._time_from_check.setChecked(True)
        self._time_to_check.setChecked(True)
        self._on_time_filter_changed()

    def _clear_time_filter(self) -> None:
        self._time_from_check.setChecked(False)
        self._time_to_check.setChecked(False)
        self._on_time_filter_changed()

    def _on_search_changed(self) -> None:
        self._proxy.set_search(
            self._search_input.text(),
            use_regex=self._regex_check.isChecked(),
            case_sensitive=self._case_check.isChecked(),
        )
        self._update_stats_label()

    def _on_highlight_toggled(self, enabled: bool) -> None:
        self._record_model.set_highlight_enabled(enabled)
        self.config.highlight_enabled = enabled

    def _update_stats_label(self) -> None:
        visible = self._proxy.rowCount()
        total = self._record_model.rowCount()
        suspicious = sum(1 for r in self._record_model.records if self._record_model.is_suspicious(r))
        downloads = sum(1 for r in self._record_model.records if r.is_download)
        self._stats_label.setText(f"Visible: {visible:,} / {total:,} record(s)")
        self._chip_downloads.setText(f"Downloads: {downloads:,}")
        self._chip_suspicious.setText(f"Suspicious: {suspicious:,}")
        self._update_status()

    def _update_status(self, message: Optional[str] = None) -> None:
        if message:
            self._status_main.setText(message)
            return
        files = len(self._artifact_model.all_artifacts())
        records = self._record_model.rowCount()
        errors = sum(1 for pr in self._parse_results if pr.error)
        self._status_main.setText(
            f"{files} file(s) found  |  {records:,} record(s) loaded  |  {errors} error(s)"
        )

    def _set_busy(self, message: str) -> None:
        # Note: no processEvents() here - the heavy lifting happens on worker
        # threads, and manually pumping the event loop invites re-entrancy
        # bugs (user actions firing mid-update).
        self._status_main.setText(message)

    def _set_idle(self, message: str) -> None:
        self._status_main.setText(message)


# ---------------------------------------------------------------------------
# Application bootstrap helper
# ---------------------------------------------------------------------------

def build_application(argv: Optional[Sequence[str]] = None) -> QApplication:
    """Return a configured :class:`QApplication` instance."""
    argv = list(argv) if argv is not None else []
    app = QApplication.instance()
    if app is None:
        app = QApplication(argv)
    app.setApplicationName(APP_NAME)
    app.setOrganizationName(ORG_NAME)
    app.setStyle("Fusion")

    # Prefer the Win11 variable font; falls back to classic Segoe UI / the
    # platform default elsewhere.
    font = app.font()
    font.setFamilies(["Segoe UI Variable Text", "Segoe UI", "Inter", "sans-serif"])
    app.setFont(font)

    icon_path = Path(__file__).resolve().parent.parent / "assets" / "icon.png"
    if icon_path.exists():
        app.setWindowIcon(QIcon(str(icon_path)))
    return app


def run_gui(argv: Optional[Sequence[str]] = None) -> int:
    """Convenience entry-point that creates the app and main window."""
    app = build_application(argv)
    config = AppConfig.load()
    window = MainWindow(config)
    window.show()
    return app.exec()


__all__ = ["MainWindow", "build_application", "run_gui", "APP_NAME", "ORG_NAME"]
