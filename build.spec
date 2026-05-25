# -*- mode: python ; coding: utf-8 -*-
# ruff: noqa
"""PyInstaller spec for Trailmark.

This spec is intentionally minimal and metadata-sanitized:

* No ``version`` argument is passed to ``EXE()`` so the produced PE has **no
  VERSION_INFO resource** at all (no Author, Company, Product, Copyright or
  Description strings).
* ``strip=False`` because the GNU ``strip`` utility was designed for ELF
  binaries; running it against Windows PE files (notably the bundled
  ``pythonXY.dll``) corrupts the DLL and causes the bootloader to fail at
  startup with ``LoadLibrary: Invalid access to memory location``. PyInstaller
  documents ``strip`` as Unix-only.
* ``upx=False`` keeps the binary unpacked - UPX-compressed executables are
  routinely flagged as malware by EDR / AV.
* ``console=False`` produces a windowed GUI binary (no leaking console
  window).
* Builds are reproducible when invoked with ``SOURCE_DATE_EPOCH=<unix>`` and
  ``PYTHONHASHSEED=0`` (the GitHub Actions workflow sets both).
* The spec is run inside a neutral build directory (``C:\\build\\trailmark``)
  so no ``C:\\Users\\<analyst>`` path ever ends up encoded in the binary.

Build manually with::

    pyinstaller --clean --noconfirm build.spec
"""

from pathlib import Path

from PyInstaller.utils.hooks import collect_submodules

block_cipher = None

project_root = Path(SPECPATH).resolve()  # noqa: F821 - injected by PyInstaller
# The source-of-truth icon is ``assets/icon.png``. The release workflow
# converts it to a multi-resolution ``assets/app.ico`` before PyInstaller is
# invoked (PyInstaller on Windows accepts only ``.ico``). For local builds
# without that conversion, this falls back to no icon.
icon_candidate = project_root / "assets" / "app.ico"
icon_path = str(icon_candidate) if icon_candidate.exists() else None

hidden_imports = list(collect_submodules("trailmark"))
hidden_imports += [
    "sqlite3",
    "logging.handlers",
]

excludes = [
    "tkinter",
    "PyQt5",
    "PySide2",
    "PySide6",
    "matplotlib",
    "numpy",
    "pandas",
    "IPython",
    "notebook",
    "tornado",
    "scipy",
    "pytest",
    "setuptools._distutils",
    "test",
    "unittest",
    "pydoc_data",
    "lib2to3",
]


a = Analysis(  # noqa: F821
    ["main.py"],
    pathex=[str(project_root)],
    binaries=[],
    datas=[],
    hiddenimports=hidden_imports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=excludes,
    win_no_prefer_redirects=False,
    win_private_assemblies=False,
    cipher=block_cipher,
    noarchive=False,
)

pyz = PYZ(a.pure, a.zipped_data, cipher=block_cipher)  # noqa: F821

exe = EXE(  # noqa: F821
    pyz,
    a.scripts,
    a.binaries,
    a.zipfiles,
    a.datas,
    [],
    name="Trailmark",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon=icon_path,
    # NOTE: ``version=`` is intentionally omitted so no VERSION_INFO resource
    # is written into the PE header. Do not add it back without auditing the
    # release pipeline's metadata-leak posture.
)
