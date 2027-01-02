"""Среда выполнения Windows-клиента: ресурсы сборки, WebView2 и единственный экземпляр."""

from __future__ import annotations

import errno
import hashlib
import json
import os
import sys
import threading
from collections.abc import Callable
from contextlib import suppress
from pathlib import Path
from typing import Any

from chimera.core.metadata import app_version
from chimera.core.migrations import MIGRATIONS_DIR

APP_MUTEX_NAME = "ChimeraDesktopClient"
ACTIVATION_EVENT_NAME = "ChimeraDesktopClientActivate"
WEBVIEW2_CLIENT_GUID = "{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}"
WEBVIEW2_DOWNLOAD_URL = "https://developer.microsoft.com/microsoft-edge/webview2/"
BUILD_METADATA_FILENAME = "build-metadata.json"

_ERROR_ALREADY_EXISTS = 183
_WAIT_OBJECT_0 = 0
_EVENT_MODIFY_STATE = 0x0002
_SYNCHRONIZE = 0x00100000
_SW_RESTORE = 9
_MB_ICONERROR = 0x00000010
_MB_ICONINFORMATION = 0x00000040

_WEBVIEW2_REG_PATHS: tuple[tuple[str, str], ...] = (
    ("HKLM", rf"SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\{WEBVIEW2_CLIENT_GUID}"),
    ("HKLM", rf"SOFTWARE\Microsoft\EdgeUpdate\Clients\{WEBVIEW2_CLIENT_GUID}"),
    ("HKCU", rf"Software\Microsoft\EdgeUpdate\Clients\{WEBVIEW2_CLIENT_GUID}"),
)

_REQUIRED_UI_FILES: tuple[str, ...] = (
    "setup.html",
    "setup.css",
    "setup.js",
    "startup.html",
    "startup.js",
    "system.css",
    "connection_error.html",
    "connection_error.js",
)

_REQUIRED_MIGRATIONS: tuple[str, ...] = (
    "env.py",
    "script.py.mako",
    "versions/20261025_0001_initial_schema.py",
    "versions/20270101_0002_oidc_identities.py",
    "versions/20270102_0003_flexible_permissions.py",
    "versions/20270102_0004_academic_dictionaries.py",
    "versions/20270102_0005_study_groups.py",
)

_REQUIRED_STATIC_FILES: tuple[str, ...] = (
    "favicon.ico",
    "images/chimera-head.png",
    "js/desktop-nav-guard.js",
    "js/desktop-updater.js",
)

RegistryReader = Callable[[str, str, str], str | None]


def bundle_root() -> Path:
    """Возвращает корень распакованных ресурсов PyInstaller или исходников проекта."""
    frozen_root = getattr(sys, "_MEIPASS", None)
    if frozen_root:
        return Path(frozen_root).resolve()
    return Path(__file__).resolve().parents[2]


def read_build_metadata() -> dict[str, object]:
    """Читает build-metadata.json из сборки либо формирует минимальные сведения из исходников."""
    metadata_path = bundle_root() / BUILD_METADATA_FILENAME
    payload: dict[str, object] = {}
    if metadata_path.is_file():
        with suppress(OSError, ValueError):
            parsed = json.loads(metadata_path.read_text(encoding="utf-8-sig"))
            if isinstance(parsed, dict):
                payload = parsed
    return {
        "version": str(payload.get("version") or app_version()),
        "migration_head": str(payload.get("migration_head") or ""),
        "commit": str(payload.get("commit") or ""),
        "frozen": bool(getattr(sys, "frozen", False)),
    }


def verify_bundled_resources() -> dict[str, object]:
    """Проверяет наличие шаблонов, статики, desktop UI и миграций Alembic."""
    package_dir = Path(__file__).resolve().parents[1]
    templates_dir = package_dir / "templates"
    static_dir = package_dir / "static"
    ui_dir = package_dir / "desktop" / "ui"
    migrations_dir = MIGRATIONS_DIR

    missing: list[str] = []
    if not (templates_dir / "base.html").is_file():
        missing.append("templates/base.html")
    for rel in _REQUIRED_STATIC_FILES:
        if not (static_dir / rel).is_file():
            missing.append(f"static/{rel}")
    for rel in _REQUIRED_UI_FILES:
        if not (ui_dir / rel).is_file():
            missing.append(f"desktop/ui/{rel}")
    for rel in _REQUIRED_MIGRATIONS:
        if not (migrations_dir / rel).is_file():
            missing.append(f"migrations/{rel}")

    return {
        "ok": not missing,
        "frozen": bool(getattr(sys, "frozen", False)),
        "missing": missing,
    }


def _read_windows_registry_value(hive_name: str, subkey: str, value_name: str) -> str | None:
    if sys.platform != "win32":
        return None
    import winreg

    hive = winreg.HKEY_LOCAL_MACHINE if hive_name == "HKLM" else winreg.HKEY_CURRENT_USER
    try:
        with winreg.OpenKey(hive, subkey) as key:
            value, _reg_type = winreg.QueryValueEx(key, value_name)
    except OSError:
        return None
    return str(value) if value is not None else None


def detect_webview2_version(registry_reader: RegistryReader | None = None) -> str | None:
    """Возвращает версию установленного Microsoft Edge WebView2 Runtime или None."""
    reader = registry_reader or _read_windows_registry_value
    for hive_name, subkey in _WEBVIEW2_REG_PATHS:
        raw = reader(hive_name, subkey, "pv")
        if raw is None:
            continue
        cleaned = raw.strip()
        if cleaned and cleaned != "0.0.0.0":  # noqa: S104
            return cleaned
    return None


def is_webview2_available(registry_reader: RegistryReader | None = None) -> bool:
    """Проверяет доступность WebView2 Runtime в системе."""
    return detect_webview2_version(registry_reader=registry_reader) is not None


def show_native_error(title: str, message: str) -> None:
    """Показывает системный диалог ошибки в Windows GUI либо выводит в stderr."""
    if sys.platform == "win32":
        import ctypes

        with suppress(OSError, AttributeError):
            user32 = ctypes.WinDLL("user32", use_last_error=True)
            user32.MessageBoxW(None, message, title, _MB_ICONERROR)
            return
    print(f"{title}: {message}", file=sys.stderr)


def show_native_info(title: str, message: str) -> None:
    """Показывает системное информационное сообщение в Windows GUI либо stdout."""
    if sys.platform == "win32":
        import ctypes

        with suppress(OSError, AttributeError):
            user32 = ctypes.WinDLL("user32", use_last_error=True)
            user32.MessageBoxW(None, message, title, _MB_ICONINFORMATION)
            return
    print(f"{title}: {message}")


def instance_names(config_dir: Path, *, custom_config_dir: bool) -> tuple[str, str]:
    """Имена мьютекса и события активации; для стандартного профиля совпадают с Inno Setup."""
    if not custom_config_dir:
        return APP_MUTEX_NAME, ACTIVATION_EVENT_NAME
    digest = hashlib.sha256(str(config_dir.resolve()).casefold().encode("utf-8")).hexdigest()[:16]
    return f"{APP_MUTEX_NAME}-{digest}", f"{ACTIVATION_EVENT_NAME}-{digest}"


def _windows_kernel32() -> Any:
    if sys.platform != "win32":
        raise RuntimeError("Win32 kernel32 is only available on Windows")
    import ctypes
    from ctypes import wintypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateMutexW.argtypes = (wintypes.LPVOID, wintypes.BOOL, wintypes.LPCWSTR)
    kernel32.CreateMutexW.restype = wintypes.HANDLE
    kernel32.CreateEventW.argtypes = (
        wintypes.LPVOID,
        wintypes.BOOL,
        wintypes.BOOL,
        wintypes.LPCWSTR,
    )
    kernel32.CreateEventW.restype = wintypes.HANDLE
    kernel32.OpenEventW.argtypes = (wintypes.DWORD, wintypes.BOOL, wintypes.LPCWSTR)
    kernel32.OpenEventW.restype = wintypes.HANDLE
    kernel32.SetEvent.argtypes = (wintypes.HANDLE,)
    kernel32.SetEvent.restype = wintypes.BOOL
    kernel32.WaitForSingleObject.argtypes = (wintypes.HANDLE, wintypes.DWORD)
    kernel32.WaitForSingleObject.restype = wintypes.DWORD
    kernel32.CloseHandle.argtypes = (wintypes.HANDLE,)
    kernel32.CloseHandle.restype = wintypes.BOOL
    return kernel32


def activate_own_window() -> bool:
    """Восстанавливает и выводит на передний план главное окно текущего процесса."""
    if sys.platform != "win32":
        return False
    import ctypes
    from ctypes import wintypes

    user32 = ctypes.WinDLL("user32", use_last_error=True)
    current_pid = os.getpid()
    found: list[int] = []

    enum_proc_type = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)

    def collect(hwnd: int, _lparam: int) -> bool:
        if not user32.IsWindowVisible(hwnd):
            return True
        owner_pid = wintypes.DWORD()
        user32.GetWindowThreadProcessId(hwnd, ctypes.byref(owner_pid))
        if owner_pid.value == current_pid and user32.GetWindowTextLengthW(hwnd) > 0:
            found.append(hwnd)
        return True

    callback = enum_proc_type(collect)
    user32.EnumWindows(callback, 0)
    if not found:
        return False
    hwnd = found[0]
    with suppress(OSError):
        user32.ShowWindow(hwnd, _SW_RESTORE)
        user32.SetForegroundWindow(hwnd)
    return True


class SingleInstanceGuard:
    """Предотвращает параллельный запуск двух копий клиента на одном профиле."""

    def __init__(
        self,
        config_dir: Path,
        *,
        custom_config_dir: bool = False,
        on_activate: Callable[[], object] | None = None,
    ) -> None:
        self._config_dir = config_dir
        self._mutex_name, self._event_name = instance_names(
            config_dir, custom_config_dir=custom_config_dir
        )
        self._on_activate = on_activate
        self._acquired = False
        self._released = False
        self._mutex_handle: Any = None
        self._event_handle: Any = None
        self._listener_stop = threading.Event()
        self._listener_thread: threading.Thread | None = None
        self._lock_stream: Any = None

    @property
    def mutex_name(self) -> str:
        return self._mutex_name

    @property
    def event_name(self) -> str:
        return self._event_name

    @property
    def acquired(self) -> bool:
        return self._acquired

    def acquire(self) -> bool:
        if self._acquired:
            return True
        if sys.platform == "win32":
            return self._acquire_windows()
        return self._acquire_posix()

    def _acquire_windows(self) -> bool:
        if sys.platform != "win32":
            return False
        import ctypes

        kernel32 = _windows_kernel32()
        handle = kernel32.CreateMutexW(None, False, self._mutex_name)
        if not handle:
            return False
        last_error = ctypes.get_last_error()
        if last_error == _ERROR_ALREADY_EXISTS:
            kernel32.CloseHandle(handle)
            return False
        self._mutex_handle = handle
        self._acquired = True
        self._start_windows_listener(kernel32)
        return True

    def _start_windows_listener(self, kernel32: Any) -> None:
        event_handle = kernel32.CreateEventW(None, False, False, self._event_name)
        if not event_handle:
            return
        self._event_handle = event_handle
        self._listener_stop.clear()

        def listen() -> None:
            while not self._listener_stop.is_set():
                result = kernel32.WaitForSingleObject(event_handle, 500)
                if self._listener_stop.is_set():
                    break
                if result == _WAIT_OBJECT_0:
                    callback = self._on_activate or activate_own_window
                    with suppress(Exception):
                        callback()

        thread = threading.Thread(
            target=listen,
            name="chimera-instance-listener",
            daemon=True,
        )
        self._listener_thread = thread
        thread.start()

    def _acquire_posix(self) -> bool:
        if sys.platform == "win32":
            return False
        import fcntl

        try:
            self._config_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
            lock_path = self._config_dir / ".desktop-instance.lock"
            fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
        except OSError:
            return False
        stream = os.fdopen(fd, "rb+")
        try:
            fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            stream.close()
            if exc.errno in {errno.EACCES, errno.EAGAIN, errno.EDEADLK}:
                return False
            return False
        self._lock_stream = stream
        self._acquired = True
        return True

    def signal_existing(self) -> bool:
        """Просит уже запущенный экземпляр вывести окно на передний план."""
        if sys.platform != "win32":
            return False
        kernel32 = _windows_kernel32()
        handle = kernel32.OpenEventW(_EVENT_MODIFY_STATE | _SYNCHRONIZE, False, self._event_name)
        if not handle:
            return False
        try:
            return bool(kernel32.SetEvent(handle))
        finally:
            kernel32.CloseHandle(handle)

    def release(self) -> None:
        if self._released:
            return
        self._released = True
        self._acquired = False
        self._listener_stop.set()
        if sys.platform == "win32":
            if self._event_handle:
                with suppress(Exception):
                    kernel32 = _windows_kernel32()
                    kernel32.SetEvent(self._event_handle)
            if self._listener_thread is not None:
                self._listener_thread.join(timeout=2.0)
                self._listener_thread = None
            if self._event_handle:
                with suppress(Exception):
                    _windows_kernel32().CloseHandle(self._event_handle)
                self._event_handle = None
            if self._mutex_handle:
                with suppress(Exception):
                    _windows_kernel32().CloseHandle(self._mutex_handle)
                self._mutex_handle = None
        if self._lock_stream is not None:
            with suppress(OSError):
                self._lock_stream.close()
            self._lock_stream = None
