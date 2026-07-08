"""Exporters for Trailmark results.

Supports three formats:
* CSV (UTF-8 BOM for Excel double-click compatibility)
* JSON (structured analyst-friendly payload)
* HTML report (self-contained, printable)
"""

from __future__ import annotations

import csv
import html
import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable, List, Optional, Sequence

from .logging_setup import get_logger
from .parser import HistoryRecord, ParseResult
from .scanner import HistoryArtifact
from .theme import PALETTE
from .util import defang_url, format_bytes, truncate as _truncate

_log = get_logger(__name__)


CSV_COLUMNS = [
    "username",
    "browser",
    "profile",
    "event_type",
    "url",
    "title",
    "visit_count",
    "typed_count",
    "visit_type",
    "download_target",
    "download_mime_type",
    "download_total_bytes",
    "download_received_bytes",
    "download_state",
    "download_referrer",
    "last_visit_utc",
    "source_file",
]


def _format_datetime(value: Optional[datetime]) -> str:
    if not value:
        return ""
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def export_csv(records: Iterable[HistoryRecord], destination: Path) -> Path:
    """Write the records to a UTF-8 BOM CSV file. Returns the path."""
    destination = Path(destination)
    destination.parent.mkdir(parents=True, exist_ok=True)
    rows_written = 0
    with destination.open("w", encoding="utf-8-sig", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=CSV_COLUMNS, extrasaction="ignore")
        writer.writeheader()
        for record in records:
            row = {
                "username": record.username,
                "browser": record.browser,
                "profile": record.profile,
                "event_type": record.event_type,
                "url": record.url,
                "title": record.title,
                "visit_count": record.visit_count,
                "typed_count": record.typed_count,
                "visit_type": record.visit_type,
                "download_target": record.download_target,
                "download_mime_type": record.download_mime_type,
                "download_total_bytes": record.download_total_bytes,
                "download_received_bytes": record.download_received_bytes,
                "download_state": record.download_state,
                "download_referrer": record.download_referrer,
                "last_visit_utc": _format_datetime(record.last_visit),
                "source_file": record.source_file,
            }
            writer.writerow(row)
            rows_written += 1
    _log.info("Wrote %d rows to %s", rows_written, destination)
    return destination


def export_json(
    records: Iterable[HistoryRecord],
    destination: Path,
    *,
    artifacts: Optional[Sequence[HistoryArtifact]] = None,
    parse_results: Optional[Sequence[ParseResult]] = None,
    metadata: Optional[dict] = None,
) -> Path:
    """Write a structured JSON dump to ``destination``."""
    destination = Path(destination)
    destination.parent.mkdir(parents=True, exist_ok=True)

    records_list = list(records)
    payload = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "tool": "Trailmark",
        "metadata": metadata or {},
        "record_count": len(records_list),
        "records": [r.to_dict() for r in records_list],
    }

    if artifacts is not None:
        payload["artifacts"] = [a.to_dict() for a in artifacts]
    if parse_results is not None:
        payload["parse_summary"] = [
            {
                "path": str(pr.artifact.path),
                "browser": pr.artifact.browser,
                "username": pr.artifact.username,
                "record_count": pr.record_count,
                "ok": pr.ok,
                "error": pr.error,
                "note": pr.note,
            }
            for pr in parse_results
        ]

    with destination.open("w", encoding="utf-8") as fh:
        json.dump(payload, fh, indent=2, default=str)
    _log.info("Wrote JSON export to %s (%d records)", destination, len(records_list))
    return destination


_HTML_TEMPLATE = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Trailmark - Browser History Report</title>
<style>
:root {{
  --bg: {c_bg};
  --panel: {c_panel};
  --panel-2: {c_panel2};
  --border: {c_border};
  --text: {c_text};
  --muted: {c_muted};
  --accent: {c_accent};
  --danger: {c_danger};
  --warn: {c_warn};
}}
* {{ box-sizing: border-box; }}
body {{
  margin: 0;
  padding: 24px;
  font-family: 'Segoe UI', Tahoma, Arial, sans-serif;
  background: var(--bg);
  color: var(--text);
  font-size: 13px;
}}
h1 {{ margin: 0 0 4px 0; font-size: 22px; color: #fff; }}
h2 {{ margin: 24px 0 12px 0; font-size: 16px; color: #fff; border-bottom: 1px solid var(--border); padding-bottom: 6px; }}
.meta {{ color: var(--muted); margin-bottom: 16px; }}
.summary {{
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(220px, 1fr));
  gap: 12px;
  margin: 16px 0 24px 0;
}}
.card {{
  background: var(--panel);
  border: 1px solid var(--border);
  border-radius: 6px;
  padding: 12px 14px;
}}
.card .label {{ font-size: 11px; color: var(--muted); text-transform: uppercase; letter-spacing: .05em; }}
.card .value {{ font-size: 20px; font-weight: 600; color: #fff; margin-top: 4px; }}
table {{
  width: 100%;
  border-collapse: collapse;
  background: var(--panel);
  border: 1px solid var(--border);
  border-radius: 6px;
  overflow: hidden;
  font-size: 12px;
}}
th, td {{
  text-align: left;
  padding: 8px 10px;
  border-bottom: 1px solid var(--border);
  vertical-align: top;
  word-break: break-word;
}}
th {{ background: var(--panel-2); color: #fff; font-weight: 600; position: sticky; top: 0; }}
tr:hover td {{ background: var(--panel-2); }}
tr.suspicious td {{ background: rgba(255, 107, 107, 0.10); }}
tr.suspicious td:first-child {{ border-left: 3px solid var(--danger); }}
.controls {{
  display: flex;
  gap: 12px;
  margin-bottom: 12px;
  flex-wrap: wrap;
  align-items: center;
}}
input[type=search] {{
  background: var(--panel-2);
  color: var(--text);
  border: 1px solid var(--border);
  border-radius: 4px;
  padding: 6px 10px;
  min-width: 260px;
  font-size: 13px;
}}
.tag {{
  display: inline-block;
  padding: 1px 8px;
  border-radius: 99px;
  font-size: 10px;
  font-weight: 600;
  letter-spacing: 0.04em;
  text-transform: uppercase;
  background: var(--panel-2);
  border: 1px solid var(--border);
}}
.tag-suspicious {{ background: rgba(255, 107, 107, 0.18); border-color: var(--danger); color: var(--danger); }}
.tag-download {{ background: rgba(82, 148, 226, 0.16); border-color: var(--accent); color: var(--accent); }}
a {{ color: var(--accent); text-decoration: none; }}
a:hover {{ text-decoration: underline; }}
.url {{ font-family: Consolas, 'Cascadia Mono', monospace; color: var(--accent); }}
.errors {{ color: var(--warn); }}
.footer {{ margin-top: 32px; color: var(--muted); font-size: 11px; }}
@media print {{
  body {{ background: #fff; color: #000; padding: 0; }}
  .controls {{ display: none; }}
  table, th, td {{ border-color: #ccc; }}
  th {{ background: #eee; color: #000; }}
  tr.suspicious td {{ background: #fff3f3; }}
}}
</style>
</head>
<body>
<h1>Browser History Report</h1>
<div class="meta">Generated {generated} &middot; {record_count} records &middot; {artifact_count} artifacts &middot; {error_count} parse error(s)</div>

<div class="summary">
{summary_cards}
</div>

{artifact_section}

<h2>Records</h2>
<div class="controls">
  <input type="search" id="filter" placeholder="Filter rows... (typing matches any column)">
  <label class="meta">
    <input type="checkbox" id="downloads-only"> Downloads only
  </label>
  <span class="meta" id="row-count"></span>
</div>
<table id="records">
<thead>
<tr>
<th>#</th><th>Username</th><th>Browser</th><th>Event</th><th>URL</th><th>Title</th>
<th>Visit Count</th><th>Download Target</th><th>Size</th>
<th>Last Visit (UTC)</th><th>Source File</th>
</tr>
</thead>
<tbody>
{records_rows}
</tbody>
</table>

<div class="footer">Trailmark &middot; report exported {generated}</div>

<script>
(function() {{
  const input = document.getElementById('filter');
  const downloadsOnly = document.getElementById('downloads-only');
  const rows = Array.from(document.querySelectorAll('#records tbody tr'));
  const counter = document.getElementById('row-count');
  function update() {{
    const term = input.value.toLowerCase();
    const onlyDl = downloadsOnly && downloadsOnly.checked;
    let visible = 0;
    rows.forEach(row => {{
      const txt = row.textContent.toLowerCase();
      const isDl = row.dataset.event === 'download';
      const match = (!term || txt.indexOf(term) !== -1) && (!onlyDl || isDl);
      row.style.display = match ? '' : 'none';
      if (match) visible++;
    }});
    counter.textContent = visible + ' / ' + rows.length + ' rows';
  }}
  input.addEventListener('input', update);
  if (downloadsOnly) downloadsOnly.addEventListener('change', update);
  update();
}})();
</script>
</body>
</html>
"""


def _build_summary_cards(records: Sequence[HistoryRecord], artifacts: Sequence[HistoryArtifact]) -> str:
    by_browser = Counter(r.browser for r in records)
    by_user = Counter(r.username for r in records)
    download_count = sum(1 for r in records if r.event_type == "download")
    download_bytes = sum(int(r.download_total_bytes or 0) for r in records if r.event_type == "download")

    cards: List[str] = []
    cards.append(_card("Total Records", f"{len(records):,}"))
    cards.append(_card("Artifacts", f"{len(artifacts):,}"))
    cards.append(_card("Unique Users", f"{len(by_user):,}"))
    cards.append(_card("Unique Browsers", f"{len(by_browser):,}"))
    cards.append(_card("Downloads", f"{download_count:,}"))
    if download_bytes:
        cards.append(_card("Download Bytes", _format_size(download_bytes)))

    for browser, count in by_browser.most_common(4):
        cards.append(_card(html.escape(browser), f"{count:,}"))
    return "\n".join(cards)


_format_size = format_bytes


def _card(label: str, value: str) -> str:
    return (
        '<div class="card">'
        f'<div class="label">{label}</div>'
        f'<div class="value">{value}</div>'
        '</div>'
    )


def _build_artifact_section(
    artifacts: Sequence[HistoryArtifact],
    parse_results: Optional[Sequence[ParseResult]],
) -> str:
    if not artifacts and not parse_results:
        return ""
    rows: List[str] = []
    error_map = {}
    if parse_results:
        for pr in parse_results:
            error_map[str(pr.artifact.path)] = (pr.record_count, pr.error)

    for artifact in artifacts:
        count, error = error_map.get(str(artifact.path), (None, None))
        size = f"{artifact.size_mb:.3f}" if not artifact.is_directory else "-"
        mtime = _format_datetime(artifact.mtime)
        ctime = _format_datetime(artifact.ctime)
        status = (
            '<span class="tag tag-suspicious">error</span>'
            if error
            else '<span class="tag">ok</span>'
        )
        rows.append(
            "<tr>"
            f"<td>{status}</td>"
            f"<td>{html.escape(artifact.username)}</td>"
            f"<td>{html.escape(artifact.browser)}</td>"
            f"<td>{html.escape(str(artifact.path))}</td>"
            f"<td>{size}</td>"
            f"<td>{mtime}</td>"
            f"<td>{ctime}</td>"
            f"<td>{html.escape(artifact.sha256 or '-')}</td>"
            f"<td>{count if count is not None else '-'}</td>"
            f"<td class='errors'>{html.escape(error or '')}</td>"
            "</tr>"
        )
    table = (
        "<h2>Artifacts</h2><table>"
        "<thead><tr><th>Status</th><th>User</th><th>Browser</th><th>Path</th>"
        "<th>Size (MB)</th><th>Modified</th><th>Created</th><th>SHA256</th>"
        "<th>Records</th><th>Error</th></tr></thead><tbody>"
        + "\n".join(rows)
        + "</tbody></table>"
    )
    return table


def _row_is_suspicious(record: HistoryRecord, keywords: Sequence[str]) -> bool:
    if not keywords:
        return False
    haystack = f"{record.url}\n{record.title}".lower()
    return any(k.lower() in haystack for k in keywords)


def export_html(
    records: Iterable[HistoryRecord],
    destination: Path,
    *,
    artifacts: Optional[Sequence[HistoryArtifact]] = None,
    parse_results: Optional[Sequence[ParseResult]] = None,
    suspicious_keywords: Optional[Sequence[str]] = None,
    title: str = "Browser History Report",  # noqa: ARG001 - reserved for future use
) -> Path:
    """Write a self-contained HTML report to ``destination``."""
    destination = Path(destination)
    destination.parent.mkdir(parents=True, exist_ok=True)

    records_list = list(records)
    artifacts_list = list(artifacts) if artifacts else []
    parse_results_list = list(parse_results) if parse_results else []
    keywords = list(suspicious_keywords or [])

    rows_html: List[str] = []
    for index, record in enumerate(records_list, start=1):
        suspicious = _row_is_suspicious(record, keywords)
        classes = []
        if suspicious:
            classes.append("suspicious")
        if record.event_type == "download":
            classes.append("download")
        cls = f' class="{" ".join(classes)}"' if classes else ""
        # URLs are rendered *defanged and non-clickable*. Evidence URLs are
        # hostile by definition: a live <a href> in a report that gets opened
        # on an analyst (or customer) workstation is a drive-by waiting to
        # happen, and javascript:/data: schemes would survive html.escape.
        defanged = defang_url(record.url)
        url_link = (
            f'<span class="url" title="{html.escape(defanged, quote=True)}">'
            f"{html.escape(_truncate(defanged, 120))}</span>"
            if record.url
            else ""
        )
        event_label = (record.event_type or "").upper() or "-"
        event_tag = (
            f'<span class="tag tag-download">{html.escape(event_label)}</span>'
            if record.event_type == "download"
            else f'<span class="tag">{html.escape(event_label)}</span>'
        )
        target = html.escape(_truncate(record.download_target or "", 120))
        if record.download_state:
            target = (
                f"{target}<br><span class='meta'>state: "
                f"{html.escape(record.download_state)}"
                + (
                    f"  &middot;  mime: {html.escape(record.download_mime_type)}"
                    if record.download_mime_type
                    else ""
                )
                + "</span>"
            )
        size = _format_size(record.download_total_bytes) if record.download_total_bytes else ""
        rows_html.append(
            f"<tr{cls} data-event=\"{html.escape(record.event_type or '')}\">"
            f"<td>{index}</td>"
            f"<td>{html.escape(record.username)}</td>"
            f"<td>{html.escape(record.browser)}</td>"
            f"<td>{event_tag}</td>"
            f"<td>{url_link}</td>"
            f"<td>{html.escape(_truncate(record.title, 120))}</td>"
            f"<td>{record.visit_count}</td>"
            f"<td>{target}</td>"
            f"<td>{html.escape(size)}</td>"
            f"<td>{_format_datetime(record.last_visit)}</td>"
            f"<td>{html.escape(record.source_file)}</td>"
            "</tr>"
        )

    error_count = sum(1 for pr in parse_results_list if pr.error)

    html_doc = _HTML_TEMPLATE.format(
        generated=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        record_count=f"{len(records_list):,}",
        artifact_count=f"{len(artifacts_list):,}",
        error_count=error_count,
        summary_cards=_build_summary_cards(records_list, artifacts_list),
        artifact_section=_build_artifact_section(artifacts_list, parse_results_list),
        records_rows="\n".join(rows_html) if rows_html else '<tr><td colspan="11">No records.</td></tr>',
        # Shared design tokens - the report matches the app theme.
        c_bg=PALETTE["bg"],
        c_panel=PALETTE["surface"],
        c_panel2=PALETTE["raised"],
        c_border=PALETTE["border"],
        c_text=PALETTE["text"],
        c_muted=PALETTE["muted"],
        c_accent=PALETTE["accent"],
        c_danger=PALETTE["danger"],
        c_warn=PALETTE["warn"],
    )

    destination.write_text(html_doc, encoding="utf-8")
    _log.info("Wrote HTML report to %s (%d records)", destination, len(records_list))
    return destination


__all__ = ["export_csv", "export_json", "export_html", "CSV_COLUMNS"]
