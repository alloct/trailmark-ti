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
  only`) and a dedicated **Download Target** + **Size** column make it easy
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
- **Single-file `Trailmark.exe`** built by GitHub Actions on an ephemeral
  runner - no Python install required on the analyst's workstation, and **no
  build environment identity is embedded in the binary**.

---

## Project layout

```
Trailmark/
+- main.py                       # GUI + --scan CLI entry point
+- build.spec                    # PyInstaller single-file recipe (zero metadata)
+- requirements.txt
+- README.md
+- .gitignore
+- .github/
|  +- workflows/
|     +- release.yml             # Tag-triggered clean cloud release pipeline
+- ci/
|  +- check_clean_binary.py      # Post-build identifier leak audit
+- trailmark/
   +- __init__.py
   +- config.py                  # Persistent settings + default keyword list
   +- logging_setup.py           # Rotating log handler
   +- scanner.py                 # Recursive artifact discovery
   +- parser.py                  # SQLite parsers (Chromium / Firefox / Safari / folder)
   +- exporter.py                # CSV / JSON / HTML exporters
   +- gui.py                     # PyQt6 dark-themed multi-panel main window
```

---

## Quick start (development)

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python main.py
```

### CLI mode

Useful for batch triage or unattended hunts:

```powershell
python main.py --scan "D:\Triage\C\Users" --export csv  --output triage.csv
python main.py --scan "D:\Triage"          --export html --output report.html --hash
python main.py --scan "D:\Triage" --debug   # also prints JSON sample of the first 5 rows
```

---

## Building locally (optional)

> The official release binary is produced in CI - see below. Local builds
> are useful for development only.

```powershell
pip install -r requirements.txt
pyinstaller --clean --noconfirm build.spec
# -> dist\Trailmark.exe
```

If you want an icon, drop `assets\app.ico` before building and the spec
picks it up automatically.

---

## Release pipeline (`.github/workflows/release.yml`)

Trailmark releases are produced **only** by GitHub-hosted, ephemeral
Windows runners - never by a developer workstation. The pipeline is
designed to ship binaries with zero embedded identity.

### Trigger

Push a semver tag, the workflow does the rest:

```bash
git tag -a v1.0.0 -m "Trailmark 1.0.0"
git push origin v1.0.0
```

You can also run it manually from the *Actions* tab via `workflow_dispatch`
for a smoke build that does not publish a release.

### What the pipeline guarantees

| Concern                                                | How it's enforced                                                                                                                                              |
| ------------------------------------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| No author / company / product / copyright PE strings   | `build.spec` does **not** pass a `version=` argument to `EXE()`, so PyInstaller omits the entire `VS_VERSION_INFO` resource.                                  |
| No embedded user-profile path                          | Source is `robocopy`'d into `C:\build\trailmark` before PyInstaller runs. Any encoded path in the artifact therefore starts with `C:\build\` only.            |
| No virtualenv / pip cache leakage                      | `pip install --no-cache-dir`, `PYTHONDONTWRITEBYTECODE=1`, runner is ephemeral.                                                                                |
| No IDE metadata (`.vscode`, `.idea`, `.cursor`, ...)   | Excluded by `.gitignore` and re-excluded by `robocopy /XD` at stage time.                                                                                      |
| No host / runner identity                              | Workflow asserts the OS username is one of `runneradmin / Administrator / SYSTEM` and aborts otherwise.                                                        |
| Reproducible build time                                | `SOURCE_DATE_EPOCH=1704067200` (2024-01-01 UTC) + pinned `PYTHONHASHSEED=0` + pinned `PYTHONUTF8=1` + pinned Python `3.12.7`. PyInstaller honors these.        |
| No debug symbols                                       | `strip=True` and `debug=False` in the spec; no `--debug` flag passed.                                                                                          |
| No UPX packing (which trips EDR)                       | `upx=False` in the spec.                                                                                                                                        |
| Per-release SHA256 published                           | The workflow computes the hash, writes `Trailmark.exe.sha256`, prints it to the workflow log, and pins it into the GitHub Release notes.                       |
| Automated post-build audit                             | `ci/check_clean_binary.py` greps the produced binary for `C:\Users\`, `.venv`, `.idea`, `runneradmin`, `fv-az*` hostnames, `@users.noreply.github.com`, etc. Build fails if any pattern matches. |

### Output

Each successful release publishes two assets on the GitHub Release page:

- `Trailmark.exe`
- `Trailmark.exe.sha256`

Verify after download:

```powershell
(Get-FileHash -Algorithm SHA256 .\Trailmark.exe).Hash.ToLower()
# compare to the value printed in the release notes
```

### Verifying a downloaded binary has zero metadata

```powershell
$exe = '.\Trailmark.exe'
$vi  = (Get-Item $exe).VersionInfo
$vi  | Format-List CompanyName, FileDescription, FileVersion,
                    InternalName, LegalCopyright, OriginalFilename,
                    ProductName, ProductVersion
# All of the above should be blank.
```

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
`%APPDATA%\Trailmark\config.json`.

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
