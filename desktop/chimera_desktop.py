"""Точка входа PyInstaller для сборки Windows Desktop-клиента Chimera."""

from __future__ import annotations

from chimera.desktop.window import run_desktop_client

if __name__ == "__main__":
    raise SystemExit(run_desktop_client())
