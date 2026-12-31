# -*- mode: python ; coding: utf-8 -*-

from pathlib import Path

from PyInstaller.utils.hooks import collect_all, collect_data_files, collect_submodules

project_root = Path(SPECPATH).parent

datas = [
    (str(project_root / "chimera" / "templates"), "chimera/templates"),
    (str(project_root / "chimera" / "static"), "chimera/static"),
    (str(project_root / "chimera" / "desktop" / "ui"), "chimera/desktop/ui"),
    (str(project_root / "chimera" / "migrations"), "chimera/migrations"),
    (str(project_root / "VERSION"), "."),
    (str(project_root / "build" / "build-metadata.json"), "."),
]
binaries = []
hiddenimports = [
    "PIL.IcoImagePlugin",
    "pystray",
    "pystray._win32",
    "sqlalchemy.dialects.sqlite",
    "sqlalchemy.dialects.sqlite.pysqlite",
    "psycopg",
    "psycopg_binary",
    "zoneinfo",
]

hiddenimports += collect_submodules("chimera")
hiddenimports += collect_submodules("alembic")

for package_name in ("webview", "clr_loader", "pythonnet", "psycopg_binary"):
    pkg_datas, pkg_binaries, pkg_hidden = collect_all(package_name)
    datas += pkg_datas
    binaries += pkg_binaries
    hiddenimports += pkg_hidden

datas += collect_data_files("tzdata")

trusted_policy = project_root / "build" / "trusted_update.json"
if trusted_policy.is_file():
    datas.append((str(trusted_policy), "."))

a = Analysis(
    [str(project_root / "desktop" / "chimera_desktop.py")],
    pathex=[str(project_root)],
    binaries=binaries,
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=["pytest", "mypy", "ruff", "faker"],
    noarchive=False,
    optimize=0,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name="Chimera",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon=str(project_root / "chimera" / "static" / "favicon.ico"),
    version=str(project_root / "build" / "windows-version.txt"),
)
