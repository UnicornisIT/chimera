"""Установка проверенного обновления Windows-клиента и безопасный перезапуск.

Модуль отвечает за:
- межпроцессную блокировку, исключающую параллельный запуск установщиков
  или старой версии приложения во время обновления;
- ручное подтверждение установки пользователем;
- повторную проверку размера, SHA-256, защиты от отката и подписи издателя
  непосредственно перед запуском установщика (TOCTOU);
- подготовку и запуск отдельного PowerShell-процесса, ожидающего завершения
  клиента и освобождения EXE, запускающего Inno Setup, обрабатывающего отмену
  UAC и перезапускающего приложение с ``PYINSTALLER_RESET_ENVIRONMENT=1``;
- чтение результата установки при следующем запуске без раскрытия путей и
  трассировок.

Каталог пользовательских данных ``%LOCALAPPDATA%\\Chimera`` (SQLite, ключи,
вложения, резервные копии, ``client-config.json`` и профиль WebView2) никогда
не удаляется и не изменяется этим модулем.
"""

from __future__ import annotations

import base64
import errno
import hashlib
import json
import os
import subprocess
import sys
from collections.abc import Callable, Sequence
from contextlib import suppress
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import TYPE_CHECKING, Any

from chimera.desktop.config import ClientConfigError, _check_not_bundle_dir, _reject_links
from chimera.desktop.update_trust import (
    ManifestValidationError,
    TrustMode,
    TrustPolicy,
    TrustVerdict,
    UpdateTrustError,
    evaluate_update_trust,
    expected_installer_name,
)

if TYPE_CHECKING:
    from chimera.desktop.updater import AuthenticodeInspector, UpdateCandidate

CHIMERA_APP_ID = "{D6E9C3B4-7A2F-4E81-9B5E-3C1A8F4D2E60}"
UNINSTALL_REGISTRY_KEY = (
    rf"Software\Microsoft\Windows\CurrentVersion\Uninstall\{CHIMERA_APP_ID}_is1"
)
INSTALL_MUTEX_NAME = "ChimeraDesktopInstaller"
INSTALL_RESULT_FILENAME = "install-result.json"
INSTALLER_LOG_FILENAME = "installer.log"
INSTALL_RESULT_SCHEMA_VERSION = 1
MAX_INSTALL_RESULT_BYTES = 16 * 1024

WIN32_ERROR_CANCELLED = 1223
INNO_CANCELLED_EXIT_CODES: frozenset[int] = frozenset({2, 5})
DEFAULT_PROCESS_WAIT_TIMEOUT_SECONDS = 120
DEFAULT_FILE_UNLOCK_TIMEOUT_SECONDS = 15
_ERROR_ALREADY_EXISTS = 183
_MB_YESNO = 0x00000004
_MB_ICONQUESTION = 0x00000020
_MB_DEFBUTTON2 = 0x00000100
_IDYES = 6
_VALID_SCOPES = frozenset({"/CURRENTUSER", "/ALLUSERS"})

RegistryReader = Callable[[str, str, str], str | None]
ProcessSpawner = Callable[[list[str], dict[str, str]], object]


class InstallOutcome(StrEnum):
    """Итоговый статус выполнения установщика после перезапуска."""

    SUCCEEDED = "succeeded"
    UAC_CANCELLED = "uac_cancelled"
    TIMEOUT = "timeout"
    BLOCKED = "blocked"
    FAILED = "failed"


@dataclass(frozen=True, slots=True)
class InstallResult:
    """Санитизированный результат установки для отображения пользователю."""

    ok: bool
    status: InstallOutcome
    exit_code: int
    target_version: str
    previous_version: str
    current_version: str
    title: str
    message: str
    is_error: bool


def install_mutex_name(config_dir: Path, *, custom_config_dir: bool) -> str:
    """Имя межпроцессного мьютекса установщика для данного профиля клиента."""
    if not custom_config_dir:
        return INSTALL_MUTEX_NAME
    digest = hashlib.sha256(str(config_dir.resolve()).casefold().encode("utf-8")).hexdigest()[:16]
    return f"{INSTALL_MUTEX_NAME}-{digest}"


def _windows_kernel32() -> Any:
    if sys.platform != "win32":
        raise RuntimeError("Win32 kernel32 is only available on Windows")
    import ctypes
    from ctypes import wintypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateMutexW.argtypes = (wintypes.LPVOID, wintypes.BOOL, wintypes.LPCWSTR)
    kernel32.CreateMutexW.restype = wintypes.HANDLE
    kernel32.ReleaseMutex.argtypes = (wintypes.HANDLE,)
    kernel32.ReleaseMutex.restype = wintypes.BOOL
    kernel32.CloseHandle.argtypes = (wintypes.HANDLE,)
    kernel32.CloseHandle.restype = wintypes.BOOL
    return kernel32


class InstallGuard:
    """Блокирует конкурентный запуск двух апдейтеров или старой версии при установке."""

    def __init__(self, config_dir: Path, *, custom_config_dir: bool = False) -> None:
        self._config_dir = config_dir
        self._mutex_name = install_mutex_name(config_dir, custom_config_dir=custom_config_dir)
        self._acquired = False
        self._mutex_handle: Any = None
        self._lock_stream: Any = None

    @property
    def mutex_name(self) -> str:
        return self._mutex_name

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
        handle = kernel32.CreateMutexW(None, True, self._mutex_name)
        if not handle:
            return False
        if ctypes.get_last_error() == _ERROR_ALREADY_EXISTS:
            kernel32.CloseHandle(handle)
            return False
        self._mutex_handle = handle
        self._acquired = True
        return True

    def _acquire_posix(self) -> bool:
        if sys.platform == "win32":
            return False
        import fcntl

        try:
            _reject_links(self._config_dir)
            _check_not_bundle_dir(self._config_dir)
            updates_dir = self._config_dir / "updates"
            _reject_links(updates_dir)
            updates_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
            lock_path = updates_dir / ".install.lock"
            _reject_links(lock_path)
            fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
        except (ClientConfigError, OSError):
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

    def release(self) -> None:
        if not self._acquired:
            return
        self._acquired = False
        if sys.platform == "win32" and self._mutex_handle:
            with suppress(Exception):
                kernel32 = _windows_kernel32()
                kernel32.ReleaseMutex(self._mutex_handle)
                kernel32.CloseHandle(self._mutex_handle)
            self._mutex_handle = None
        if self._lock_stream is not None:
            with suppress(OSError):
                self._lock_stream.close()
            self._lock_stream = None


def is_install_in_progress(config_dir: Path, *, custom_config_dir: bool = False) -> bool:
    """Проверяет без удержания блокировки, выполняется ли сейчас установка обновления."""
    guard = InstallGuard(config_dir, custom_config_dir=custom_config_dir)
    if guard.acquire():
        guard.release()
        return False
    return True


def _read_uninstall_location(hive_name: str, subkey: str, value_name: str) -> str | None:
    if sys.platform != "win32":
        return None
    import winreg

    hive = winreg.HKEY_LOCAL_MACHINE if hive_name == "HKLM" else winreg.HKEY_CURRENT_USER
    views = (
        getattr(winreg, "KEY_WOW64_64KEY", 0),
        getattr(winreg, "KEY_WOW64_32KEY", 0),
    )
    for view in views:
        try:
            with winreg.OpenKey(hive, subkey, 0, winreg.KEY_READ | view) as key:
                value, _reg_type = winreg.QueryValueEx(key, value_name)
                if value is not None:
                    return str(value)
        except OSError:
            continue
    return None


def detect_install_scope(
    executable_path: Path,
    *,
    registry_reader: RegistryReader | None = None,
) -> str:
    """Сохраняет текущий режим установки (per-user / all-users) при обновлении."""
    if registry_reader is None and sys.platform != "win32":
        return "/CURRENTUSER"
    reader = registry_reader or _read_uninstall_location
    try:
        expected_dir = executable_path.resolve().parent
    except OSError:
        return "/CURRENTUSER"
    for hive_name, switch in (("HKLM", "/ALLUSERS"), ("HKCU", "/CURRENTUSER")):
        raw = reader(hive_name, UNINSTALL_REGISTRY_KEY, "InstallLocation")
        if not raw:
            continue
        try:
            if Path(raw.strip()).resolve() == expected_dir:
                return switch
        except OSError:
            continue
    return "/CURRENTUSER"


def confirm_native_install(version: str) -> bool:
    """Показывает нативный диалог подтверждения (кнопка «Нет» выбрана по умолчанию)."""
    if sys.platform != "win32":
        return False
    import ctypes

    message = (
        f"Установить версию {version} и перезапустить приложение?\n\n"
        "Сохраните незавершённую работу. База данных, ключи и настройки сохранятся."
    )
    with suppress(OSError, AttributeError):
        user32 = ctypes.WinDLL("user32", use_last_error=True)
        flags = _MB_YESNO | _MB_ICONQUESTION | _MB_DEFBUTTON2
        return int(user32.MessageBoxW(None, message, "Обновление Chimera", flags)) == _IDYES
    return False


def verify_staged_installer_for_install(
    *,
    installer_path: Path,
    candidate: UpdateCandidate,
    current_version: str,
    config_dir: Path,
    policy: TrustPolicy,
    authenticode_inspector: AuthenticodeInspector | None = None,
) -> TrustVerdict:
    """Повторно проверяет файл обновления в staging прямо перед запуском (TOCTOU)."""
    from chimera.desktop.updater import inspect_authenticode_signature

    try:
        _reject_links(config_dir)
        _check_not_bundle_dir(config_dir)
        updates_dir = config_dir / "updates"
        _reject_links(updates_dir)
        staging_dir = updates_dir / "staging"
        _reject_links(staging_dir)
        _check_not_bundle_dir(staging_dir)
        _reject_links(installer_path)
        resolved_staging = staging_dir.resolve()
        resolved_installer = installer_path.resolve()
    except ClientConfigError as exc:
        raise ManifestValidationError(str(exc)) from None
    except OSError:
        raise ManifestValidationError(
            "Не удалось безопасно проверить путь к установщику."
        ) from None

    expected_name = candidate.release.installer.name
    if resolved_installer.parent != resolved_staging or resolved_installer.name != expected_name:
        raise ManifestValidationError("Файл установщика находится вне защищённого каталога.")

    auth_evidence = None
    if authenticode_inspector is not None:
        auth_evidence = authenticode_inspector(resolved_installer)
    elif policy.require_mode in {
        TrustMode.AUTHENTICODE,
        TrustMode.AUTHENTICODE_OR_DETACHED,
        TrustMode.BOTH,
    }:
        auth_evidence = inspect_authenticode_signature(resolved_installer)

    return evaluate_update_trust(
        current_version=current_version,
        policy=policy,
        release=candidate.release,
        manifest_bytes=candidate.manifest_bytes,
        signature_bytes=candidate.signature_bytes,
        authenticode=auth_evidence,
        artifact_path=resolved_installer,
    )


def _ps_literal(value: str | Path) -> str:
    return "'" + str(value).replace("'", "''") + "'"


def _inno_arguments(scope_switch: str, install_dir: Path, log_path: Path) -> str:
    dir_str = str(install_dir)
    log_str = str(log_path)
    for raw in (dir_str, log_str):
        if any(ch in raw for ch in ('"', "\r", "\n")):
            raise ValueError("Путь установки содержит недопустимые символы.")
    return (
        f"/VERYSILENT /SUPPRESSMSGBOXES /NORESTART {scope_switch} "
        f'/CLOSEAPPLICATIONS /NORESTARTAPPLICATIONS /DIR="{dir_str}" /LOG="{log_str}"'
    )


def build_handoff_powershell_script(
    *,
    installer_path: Path,
    executable_path: Path,
    log_path: Path,
    result_path: Path,
    target_version: str,
    previous_version: str,
    scope_switch: str,
    mutex_name: str,
    wait_pid: int,
    parent_pid: int | None = None,
    relaunch_args: Sequence[str] = ("--skip-update",),
    process_wait_timeout: int = DEFAULT_PROCESS_WAIT_TIMEOUT_SECONDS,
    file_unlock_timeout: int = DEFAULT_FILE_UNLOCK_TIMEOUT_SECONDS,
) -> str:
    """Формирует скрипт PowerShell 5.1 для безопасной установки и перезапуска."""
    if scope_switch not in _VALID_SCOPES:
        raise ValueError("Недопустимый режим установки.")
    if wait_pid <= 0:
        raise ValueError("Некорректный идентификатор процесса приложения.")
    if parent_pid is not None and parent_pid <= 0:
        raise ValueError("Некорректный идентификатор родительского процесса.")
    if process_wait_timeout <= 0 or file_unlock_timeout <= 0:
        raise ValueError("Таймаут ожидания должен быть положительным.")

    inno_args = _inno_arguments(scope_switch, executable_path.parent, log_path)
    relaunch_cmdline = subprocess.list2cmdline(list(relaunch_args)) if relaunch_args else ""
    result_tmp = result_path.with_name(f".{result_path.name}.tmp")
    cancelled_codes = ", ".join(str(code) for code in sorted(INNO_CANCELLED_EXIT_CODES))

    parent_wait_lines = ""
    if parent_pid is not None:
        parent_wait_lines = (
            f"    if ($canProceed) {{\n"
            f"        $pp = Get-Process -Id {parent_pid} -ErrorAction SilentlyContinue\n"
            f"        $ppPath = $null\n"
            f"        if ($pp) {{ try {{ $ppPath = $pp.Path }} catch {{}} }}\n"
            f"        if ($pp -and $ppPath -and ($ppPath -ieq $exePath)) {{\n"
            f"            Wait-Process -Id {parent_pid} -Timeout {process_wait_timeout} "
            f"-ErrorAction SilentlyContinue\n"
            f"            if (Get-Process -Id {parent_pid} -ErrorAction SilentlyContinue) {{\n"
            f"                $result.status = 'timeout'\n"
            f"                $result.message = 'Parent process did not exit'\n"
            f"                $canProceed = $false\n"
            f"            }}\n"
            f"        }}\n"
            f"    }}\n"
        )

    relaunch_args_line = (
        f"        $rpsi.Arguments = {_ps_literal(relaunch_cmdline)}\n" if relaunch_cmdline else ""
    )

    return (
        "$ErrorActionPreference = 'Stop'\n"
        f"$mutexName = {_ps_literal(mutex_name)}\n"
        "$created = $false\n"
        "$mutex = New-Object System.Threading.Mutex($false, $mutexName, [ref]$created)\n"
        "$hasLock = $false\n"
        "try {\n"
        "    $hasLock = $mutex.WaitOne(0, $false)\n"
        "} catch [System.Threading.AbandonedMutexException] {\n"
        "    $hasLock = $true\n"
        "}\n"
        "if (-not $hasLock) {\n"
        "    $mutex.Dispose()\n"
        "    exit 0\n"
        "}\n"
        "$result = @{\n"
        f"    schema_version = {INSTALL_RESULT_SCHEMA_VERSION}\n"
        "    ok = $false\n"
        "    status = 'failed'\n"
        "    exit_code = -1\n"
        f"    target_version = {_ps_literal(target_version)}\n"
        f"    previous_version = {_ps_literal(previous_version)}\n"
        "}\n"
        f"$exePath = {_ps_literal(executable_path)}\n"
        "$canProceed = $true\n"
        "try {\n"
        f"    if (Get-Process -Id {wait_pid} -ErrorAction SilentlyContinue) {{\n"
        f"        Wait-Process -Id {wait_pid} -Timeout {process_wait_timeout} "
        "-ErrorAction SilentlyContinue\n"
        f"        if (Get-Process -Id {wait_pid} -ErrorAction SilentlyContinue) {{\n"
        "            $result.status = 'timeout'\n"
        "            $result.message = 'Process did not exit'\n"
        "            $canProceed = $false\n"
        "        }\n"
        "    }\n"
        f"{parent_wait_lines}"
        "    if ($canProceed) {\n"
        f"        $deadline = (Get-Date).AddSeconds({file_unlock_timeout})\n"
        "        while ((Test-Path -LiteralPath $exePath) -and ((Get-Date) -lt $deadline)) {\n"
        "            try {\n"
        "                $fs = [System.IO.File]::Open("
        "$exePath, [System.IO.FileMode]::Open, "
        "[System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::None)\n"
        "                $fs.Dispose()\n"
        "                break\n"
        "            } catch {\n"
        "                Start-Sleep -Milliseconds 250\n"
        "            }\n"
        "        }\n"
        "        if (Test-Path -LiteralPath $exePath) {\n"
        "            try {\n"
        "                $fs = [System.IO.File]::Open("
        "$exePath, [System.IO.FileMode]::Open, "
        "[System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::None)\n"
        "                $fs.Dispose()\n"
        "            } catch {\n"
        "                $result.status = 'timeout'\n"
        "                $result.message = 'Executable is still locked'\n"
        "                $canProceed = $false\n"
        "            }\n"
        "        }\n"
        "    }\n"
        "    if ($canProceed) {\n"
        "        try {\n"
        "            $psi = New-Object System.Diagnostics.ProcessStartInfo\n"
        f"            $psi.FileName = {_ps_literal(installer_path)}\n"
        f"            $psi.Arguments = {_ps_literal(inno_args)}\n"
        "            $psi.UseShellExecute = $true\n"
        "            $psi.WindowStyle = [System.Diagnostics.ProcessWindowStyle]::Hidden\n"
        "            $proc = [System.Diagnostics.Process]::Start($psi)\n"
        "            if ($null -eq $proc) {\n"
        "                $result.status = 'failed'\n"
        "            } else {\n"
        "                $proc.WaitForExit()\n"
        "                $code = [int]$proc.ExitCode\n"
        "                $result.exit_code = $code\n"
        "                if ($code -eq 0) {\n"
        "                    $result.ok = $true\n"
        "                    $result.status = 'succeeded'\n"
        f"                }} elseif (@({cancelled_codes}) -contains $code) {{\n"
        "                    $result.status = 'uac_cancelled'\n"
        "                } else {\n"
        "                    $result.status = 'failed'\n"
        "                }\n"
        "            }\n"
        "        } catch {\n"
        "            $ex = $_.Exception\n"
        "            while ($ex -and -not ($ex -is [System.ComponentModel.Win32Exception])) {\n"
        "                $ex = $ex.InnerException\n"
        "            }\n"
        "            if ($ex -is [System.ComponentModel.Win32Exception]) {\n"
        "                $result.exit_code = [int]$ex.NativeErrorCode\n"
        f"                if ($ex.NativeErrorCode -eq {WIN32_ERROR_CANCELLED}) {{\n"
        "                    $result.status = 'uac_cancelled'\n"
        "                } else {\n"
        "                    $result.status = 'blocked'\n"
        "                }\n"
        "            } else {\n"
        "                $result.status = 'failed'\n"
        "            }\n"
        "        }\n"
        "    }\n"
        "} finally {\n"
        "    try {\n"
        "        $json = $result | ConvertTo-Json -Compress\n"
        f"        Set-Content -LiteralPath {_ps_literal(result_tmp)} -Value $json -Encoding UTF8\n"
        f"        Move-Item -LiteralPath {_ps_literal(result_tmp)} "
        f"-Destination {_ps_literal(result_path)} -Force\n"
        "    } catch {}\n"
        "    if ($hasLock) { try { $mutex.ReleaseMutex() } catch {} }\n"
        "    $mutex.Dispose()\n"
        "    if (Test-Path -LiteralPath $exePath) {\n"
        "        $rpsi = New-Object System.Diagnostics.ProcessStartInfo\n"
        "        $rpsi.FileName = $exePath\n"
        f"{relaunch_args_line}"
        "        $rpsi.UseShellExecute = $false\n"
        "        $rpsi.CreateNoWindow = $true\n"
        "        $rpsi.EnvironmentVariables['PYINSTALLER_RESET_ENVIRONMENT'] = '1'\n"
        "        [void][System.Diagnostics.Process]::Start($rpsi)\n"
        "    }\n"
        "}\n"
    )


def _powershell_executable() -> str:
    system_root = Path(os.environ.get("SYSTEMROOT") or r"C:\Windows")
    path = system_root / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe"
    if not path.is_file():
        raise UpdateTrustError("Системный компонент Windows PowerShell не найден.")
    return str(path)


def launch_installer_after_exit(
    installer_path: Path,
    *,
    config_dir: Path,
    target_version: str,
    previous_version: str,
    executable_path: Path | None = None,
    relaunch_args: Sequence[str] = ("--skip-update",),
    custom_config_dir: bool = False,
    process_spawner: ProcessSpawner | None = None,
    registry_reader: RegistryReader | None = None,
) -> None:
    """Запускает скрытый PowerShell-процесс установки и перезапуска."""
    if process_spawner is None and sys.platform != "win32":
        raise UpdateTrustError("Автоматическая установка доступна только в Windows.")

    try:
        _reject_links(config_dir)
        _check_not_bundle_dir(config_dir)
        updates_dir = config_dir / "updates"
        logs_dir = config_dir / "logs"
        _reject_links(updates_dir)
        _reject_links(logs_dir)
        updates_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        logs_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        result_path = updates_dir / INSTALL_RESULT_FILENAME
        log_path = logs_dir / INSTALLER_LOG_FILENAME
        _reject_links(result_path)
        _reject_links(log_path)
        _reject_links(installer_path)
    except ClientConfigError as exc:
        raise ManifestValidationError(str(exc)) from None
    except OSError:
        raise UpdateTrustError("Не удалось подготовить запуск установщика обновления.") from None

    exe = (executable_path or Path(sys.executable)).resolve()
    scope_switch = detect_install_scope(exe, registry_reader=registry_reader)
    mutex_name = install_mutex_name(config_dir, custom_config_dir=custom_config_dir)
    parent_pid = os.getppid() if getattr(sys, "frozen", False) else None
    script = build_handoff_powershell_script(
        installer_path=installer_path.resolve(),
        executable_path=exe,
        log_path=log_path.resolve(),
        result_path=result_path.resolve(),
        target_version=target_version,
        previous_version=previous_version,
        scope_switch=scope_switch,
        mutex_name=mutex_name,
        wait_pid=os.getpid(),
        parent_pid=parent_pid,
        relaunch_args=relaunch_args,
    )
    encoded = base64.b64encode(script.encode("utf-16le")).decode("ascii")
    powershell = "powershell.exe" if process_spawner is not None else _powershell_executable()
    command = [
        powershell,
        "-NoLogo",
        "-NoProfile",
        "-NonInteractive",
        "-EncodedCommand",
        encoded,
    ]
    # Перезапущенный EXE должен распаковаться как новый процесс PyInstaller.
    restart_env = dict(os.environ)
    restart_env["PYINSTALLER_RESET_ENVIRONMENT"] = "1"
    if process_spawner is not None:
        process_spawner(command, restart_env)
        return
    try:
        subprocess.Popen(  # noqa: S603
            command,
            close_fds=True,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            env=restart_env,
        )
    except OSError:
        raise UpdateTrustError(
            "Не удалось запустить установщик обновления. Попробуйте позже."
        ) from None


def _cleanup_installed_artifact(config_dir: Path, target_version: str) -> None:
    if not target_version:
        return
    try:
        installer_name = expected_installer_name(target_version)
        artifact = config_dir / "updates" / "staging" / installer_name
        _reject_links(artifact)
        if artifact.is_file():
            artifact.unlink(missing_ok=True)
    except (UpdateTrustError, ClientConfigError, OSError):
        return


def consume_install_result(
    config_dir: Path,
    *,
    current_version: str,
) -> InstallResult | None:
    """Читает и удаляет ``install-result.json`` после перезапуска приложения."""
    try:
        _reject_links(config_dir)
        _check_not_bundle_dir(config_dir)
        result_path = config_dir / "updates" / INSTALL_RESULT_FILENAME
        _reject_links(result_path)
        if not result_path.is_file():
            return None
        raw = result_path.read_bytes()
    except (ClientConfigError, OSError):
        return None
    finally:
        with suppress(OSError):
            candidate = config_dir / "updates" / INSTALL_RESULT_FILENAME
            if candidate.is_file() and not candidate.is_symlink():
                candidate.unlink(missing_ok=True)

    try:
        if not raw or len(raw) > MAX_INSTALL_RESULT_BYTES:
            raise ValueError("invalid size")
        payload = json.loads(raw.decode("utf-8-sig"))
        if not isinstance(payload, dict):
            raise ValueError("not an object")
    except (UnicodeDecodeError, ValueError, RecursionError):
        return InstallResult(
            ok=False,
            status=InstallOutcome.FAILED,
            exit_code=-1,
            target_version="",
            previous_version="",
            current_version=current_version,
            title="Обновление Chimera",
            message=(
                "Не удалось прочитать результат предыдущей установки. "
                f"Приложение продолжает работу с версией {current_version}; "
                "данные и настройки сохранены."
            ),
            is_error=True,
        )

    raw_status = str(payload.get("status") or "failed")
    target_version = str(payload.get("target_version") or "").strip()[:64]
    previous_version = str(payload.get("previous_version") or "").strip()[:64]
    raw_exit_code = payload.get("exit_code")
    exit_code = (
        int(raw_exit_code)
        if isinstance(raw_exit_code, int) and not isinstance(raw_exit_code, bool)
        else -1
    )
    ok_flag = payload.get("ok") is True

    if (
        ok_flag
        and raw_status == InstallOutcome.SUCCEEDED.value
        and target_version == current_version
    ):
        _cleanup_installed_artifact(config_dir, target_version)
        return InstallResult(
            ok=True,
            status=InstallOutcome.SUCCEEDED,
            exit_code=0,
            target_version=target_version,
            previous_version=previous_version,
            current_version=current_version,
            title="Обновление Chimera",
            message=(
                f"Приложение обновлено до версии {current_version}. "
                "Ваши данные и настройки сохранены."
            ),
            is_error=False,
        )

    if raw_status == InstallOutcome.UAC_CANCELLED.value:
        return InstallResult(
            ok=False,
            status=InstallOutcome.UAC_CANCELLED,
            exit_code=exit_code,
            target_version=target_version,
            previous_version=previous_version,
            current_version=current_version,
            title="Обновление Chimera",
            message=(
                "Установка обновления отменена пользователем или запросом прав Windows (UAC). "
                f"Приложение продолжает работу с версией {current_version}; "
                "данные и настройки сохранены."
            ),
            is_error=False,
        )

    if raw_status == InstallOutcome.TIMEOUT.value:
        return InstallResult(
            ok=False,
            status=InstallOutcome.TIMEOUT,
            exit_code=exit_code,
            target_version=target_version,
            previous_version=previous_version,
            current_version=current_version,
            title="Обновление Chimera",
            message=(
                "Не удалось дождаться освобождения файлов для установки обновления. "
                f"Приложение открыто с версией {current_version}; "
                "данные и настройки сохранены."
            ),
            is_error=True,
        )

    status = (
        InstallOutcome.BLOCKED
        if raw_status == InstallOutcome.BLOCKED.value
        else InstallOutcome.FAILED
    )
    version_hint = f" {target_version}" if target_version else ""
    return InstallResult(
        ok=False,
        status=status,
        exit_code=exit_code,
        target_version=target_version,
        previous_version=previous_version,
        current_version=current_version,
        title="Обновление Chimera",
        message=(
            f"Установка обновления{version_hint} не завершена. "
            f"Приложение работает с версией {current_version}; "
            "данные и настройки сохранены. "
            "Подробности доступны администратору в журнале установки."
        ),
        is_error=True,
    )
