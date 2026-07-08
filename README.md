# Trailmark

> Forensic browser-history viewer.

Trailmark walks a triage collection or mounted disk image, automatically
locates every known browser history artifact (Chrome, Edge, Brave, Opera,
Vivaldi, AVAST Browser, Firefox, Safari, IE/Windows History, RDP Cache),
parses each SQLite database from an **evidence-safe temporary copy** (with
write-ahead-log recovery, so the newest activity is never missed), and merges
**one record per visit** into a single sortable, searchable, dark-themed view
with suspicious-keyword highlighting, a time-range filter, a record
inspector, and CSV / JSON / HTML report export.

---

## Highlights

- **Multi-browser** support: Chromium-based (Chrome, Edge, Brave, Opera,
  Vivaldi, AVAST), Firefox, Safari, plus IE/Windows History and RDP Cache
  folder artifacts.
- **Evidence-safe parsing with WAL recovery** - SQLite files (and their
  WAL/SHM sidecars) are copied to a per-scan temp directory. The *copy* is
  opened just long enough to checkpoint any hot write-ahead log (visits not
  yet merged into the main database - typically the most recent activity),
  then switched to `query_only` mode. The original evidence file is never
  opened at all.
- **One record per visit** - Chromium `visits`, Firefox `moz_historyvisits`,
  and Safari `history_visits` rows are emitted individually, preserving
  repeat visits, ordering, transition types, redirect qualifiers, and
  `from_visit` chains (in the record's `extra` payload). Chromium
  `keyword_search_terms` rows surface typed search queries as `SEARCH`
  records.
- **History + Download events in one view** - the Chromium `downloads` /
  `downloads_url_chains` tables and the Firefox `moz_annos`
  download-annotation rows are parsed alongside visits, with the source URL,
  destination path, MIME type, size, and state captured on every record. An
  **Event** filter (`All / History only / Downloads only / File artifacts
  only`) and dedicated **Download Target** + **Size** columns make it easy
  to pivot between the two.
- **Per-column quick filters** - right-click any cell to *Filter to* or
  *Exclude* that value. Active filters appear as removable chips above the
  records table. Header right-click clears or sorts the column.
- **Conservative user attribution** - the user that owns an artifact is read
  from its canonical profile layout (`...\Users\<name>\AppData\...` on
  Windows, `/Users/<name>/Library/...` on macOS). If that layout is absent
  (e.g. an analyst stages a triaged `History` file inside their own
  Downloads folder), the username is reported as `unknown` rather than
  silently being attributed to the analyst running the tool.
- **Forensic metadata panel** with file size (MB), `mtime`, `ctime`, and an
  on-demand SHA256 for chain of custody.
- **Suspicious keyword highlighting** with a curated default list
  (`pastebin`, `ngrok`, `anydesk`, `lockbit`, `mimikatz`, `redline`, ...) -
  matched against URL, title, and download target so suspicious filenames
  light up too.
- **Search & filter bar** with optional regex and case-sensitive modes plus
  per-browser, per-user, and per-event filters. Search is debounced and
  backed by per-record caches so filtering stays smooth on six-figure record
  counts.
- **Time-range filter** with From/To (UTC) bounds and Last 24h / 7d / 30d
  presets - answer "what happened in the incident window" in two clicks.
- **Record inspector** (`Ctrl+I`) - full untruncated record detail beside the
  table: defanged URL, host, decoded query parameters, download fields, and
  the parser's `extra` payload (redirect chains, visit durations, iCloud sync
  flags, ...).
- **Safe URL handling** - URLs are *defanged* everywhere they are displayed
  or exported for reporting (`hxxps[://]evil[.]example`). Nothing opens in a
  browser on double-click; *Open URL in Browser* is an explicit context-menu
  action behind a confirmation prompt, restricted to http/https.
- **Clickable stat chips** - the Downloads and Suspicious totals under the
  record table are one-click filters.
- **Background worker threads** so the UI never freezes on large collections.
- **Export** filtered or full result sets to CSV (UTF-8 BOM for Excel
  compatibility), JSON, or a self-contained dark-themed HTML report -
  download fields and an in-report *Downloads only* toggle included.
- **CLI mode** for headless triage and CI pipelines (`main.py --scan ...`).

---

## Download options

Two ways to run Trailmark 

### Option 1: Pre-built Windows binary

Grab the latest `Trailmark.exe` from the
[Releases page](https://github.com/alloct/trailmark-ti/releases/latest) and
double-click it. No Python install required.

Each release also ships a `Trailmark.exe.sha256` file. Verify the download:

```powershell
(Get-FileHash -Algorithm SHA256 .\Trailmark.exe).Hash.ToLower()
# compare against the value in Trailmark.exe.sha256 / the release notes
```

### Option 2: Run from source (Python)

Requirements:

- Python **3.10+** (3.12 recommended)
- Pip
- For the GUI: a desktop session that can host Qt (Windows, macOS, or a
  Linux X11/Wayland session - on a headless box use the CLI mode below)

```bash
git clone https://github.com/alloct/trailmark-ti.git
cd trailmark-ti

# create + activate a virtual environment
python -m venv .venv
# Windows PowerShell:
.\.venv\Scripts\Activate.ps1
# macOS / Linux:
source .venv/bin/activate

pip install -r requirements.txt
python main.py
```

---

## CLI mode

Useful for batch triage, headless boxes, and unattended hunts. Works the
same whether you launched it from source or from the bundled executable
(swap `python main.py` for `Trailmark.exe`).

```bash
python main.py --scan "D:/Triage/C/Users" --export csv  --output triage.csv
python main.py --scan "D:/Triage"          --export html --output report.html --hash
python main.py --scan "D:/Triage" --debug   # also prints a JSON sample of the first 5 rows
```

| Flag       | Purpose                                                              |
| ---------- | -------------------------------------------------------------------- |
| `--scan`   | Root directory to walk for browser artifacts. Required for CLI mode. |
| `--export` | `csv`, `json`, or `html`. Omit to just print a 5-row JSON sample.    |
| `--output` | Explicit output path. Defaults to `./trailmark_export.<ext>`.        |
| `--hash`   | Compute SHA256 of every discovered file (slower; useful for CoC).    |
| `--debug`  | Verbose logging.                                                     |

---

## Browser path patterns covered

### Windows

| Browser              | Path                                                                                            |
| -------------------- | ----------------------------------------------------------------------------------------------- |
| Chrome               | `C:\Users\*\AppData\Local\Google\Chrome\User Data\*\History`                                    |
| Edge                 | `C:\Users\*\AppData\Local\Microsoft\Edge\User Data\*\History`                                   |
| Brave                | `C:\Users\*\AppData\Local\BraveSoftware\Brave-Browser\User Data\*\History`                      |
| AVAST Browser        | `C:\Users\*\AppData\Local\AVAST Software\Browser\User Data\*\History`                           |
| Opera                | `C:\Users\*\AppData\Local\Opera Software\Opera Stable\User Data\*\History` (and legacy Roaming) |
| Vivaldi              | `C:\Users\*\AppData\Local\Vivaldi\User Data\*\History`                                          |
| Firefox              | `C:\Users\*\AppData\Roaming\Mozilla\Firefox\Profiles\*\places.sqlite`                           |
| IE / Windows History | `C:\Users\*\AppData\Local\Microsoft\Windows\History`                                            |
| RDP Cache            | `C:\Users\*\AppData\Local\Microsoft\Terminal Server Client\Cache\*`                             |

### macOS (mounted collections)

| Browser | Path                                                                    |
| ------- | ----------------------------------------------------------------------- |
| Safari  | `/Users/*/Library/Safari/History.db`                                    |
| Chrome  | `/Users/*/Library/Application Support/Google/Chrome/*/History`          |
| Edge    | `/Users/*/Library/Application Support/Microsoft Edge/*/History`         |
| Firefox | `/Users/*/Library/Application Support/Firefox/Profiles/*/places.sqlite` |

---

## Timestamp handling

| Source          | Epoch                              | Helper                |
| --------------- | ---------------------------------- | --------------------- |
| Chromium WebKit | microseconds since 1601-01-01 UTC  | `webkit_to_datetime`  |
| Firefox PRTime  | microseconds since 1970-01-01 UTC  | `firefox_to_datetime` |
| Safari Cocoa    | seconds since 2001-01-01 UTC       | `safari_to_datetime`  |

All displayed timestamps are normalised to UTC.

---

## Logging

Modules log through a shared rotating handler (5 MB x 5 backups). The log
file lives next to the executable when frozen, or at
`%USERPROFILE%\.trailmark\trailmark.log` on systems where the install
directory is read-only. Open the folder via **Tools -> Open Log Folder**.

## Persistent settings

The last opened directory, suspicious keyword list, window geometry, search
flags, and other preferences are stored at
`%APPDATA%\Trailmark\config.json` on Windows, or
`~/.config/trailmark/config.json` on Linux/macOS.

---

## Forensic Handling

- Source files are never opened in place - they are copied (along with
  their `-wal` / `-shm` / `-journal` sidecars) into a per-scan UUID-suffixed
  temp directory.
- The temporary copy is opened writable just long enough to checkpoint any
  hot write-ahead log into it (`PRAGMA wal_checkpoint`), then the connection
  is switched to `PRAGMA query_only = ON` for all reads. This recovers
  not-yet-checkpointed visits that `immutable=1` would silently discard,
  while still guaranteeing the *original* artifact is never touched.
- HTML reports contain no live hyperlinks: every URL is rendered defanged.
- Orphaned temp directories from a previous crash are wiped at startup.
- The SHA256 surfaced in the metadata panel, JSON export, and HTML report
  is computed on demand to support chain-of-custody documentation.
