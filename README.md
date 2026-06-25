# Trailmark

> Forensic browser-history viewer for MDR analysts.

Trailmark walks a triage collection or mounted disk image, automatically
locates every known browser history artifact (Chrome, Edge, Brave, Opera,
Vivaldi, AVAST Browser, Firefox, Safari, IE/Windows History, RDP Cache),
parses each SQLite database **read-only**, and merges the records into a
single sortable, searchable, dark-themed view with suspicious-keyword
highlighting and CSV / JSON / HTML report export.

It exists so that responders never have to open a user's `History` file in
DB Browser by hand again.

---

## Highlights

- **Multi-browser** support: Chromium-based (Chrome, Edge, Brave, Opera,
  Vivaldi, AVAST), Firefox, Safari, plus IE/Windows History and RDP Cache
  folder artifacts.
- **Read-only, evidence-safe** parsing - SQLite files (and their WAL/SHM
  sidecars) are copied to a per-scan temp directory and opened with
  `mode=ro&immutable=1`.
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
  per-browser, per-user, and per-event filters.
- **Background worker threads** so the UI never freezes on large collections.
- **Export** filtered or full result sets to CSV (UTF-8 BOM for Excel
  compatibility), JSON, or a self-contained dark-themed HTML report -
  download fields and an in-report *Downloads only* toggle included.
- **CLI mode** for headless triage and CI pipelines (`main.py --scan ...`).

---

## Download options

Two ways to run Trailmark - pick whichever fits your workflow.

### Option 1: Pre-built Windows binary (recommended for analysts)

Grab the latest `Trailmark.exe` from the
[Releases page](https://github.com/alloct/trailmark/releases/latest) and
double-click it. No Python install required.

Each release also ships a `Trailmark.exe.sha256` file. Verify the download:

```powershell
(Get-FileHash -Algorithm SHA256 .\Trailmark.exe).Hash.ToLower()
# compare against the value in Trailmark.exe.sha256 / the release notes
```

### Option 2: Run from source (Python)

Cross-platform, useful when you want to read or modify the code, run the
CLI on Linux/macOS, or pull bleeding-edge changes from `main`.

Requirements:

- Python **3.10+** (3.12 recommended)
- Pip
- For the GUI: a desktop session that can host Qt (Windows, macOS, or a
  Linux X11/Wayland session - on a headless box use the CLI mode below)

```bash
git clone https://github.com/alloct/trailmark.git
cd trailmark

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

## Forensic safety

- Source files are **never opened in place** - they are copied (along with
  their `-wal` / `-shm` / `-journal` sidecars) into a per-scan UUID-suffixed
  temp directory.
- SQLite is opened with `mode=ro&immutable=1`. Even an accidental write
  cannot mutate the copy, let alone the original.
- Orphaned temp directories from a previous crash are wiped at startup.
- The SHA256 surfaced in the metadata panel, JSON export, and HTML report
  is computed on demand to support chain-of-custody documentation.
