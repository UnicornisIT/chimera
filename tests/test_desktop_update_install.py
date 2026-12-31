"""Синтетические и контрактные тесты установки обновлений и перезапуска (Этап 13)."""

from __future__ import annotations

import base64
import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from chimera.desktop import (
    INSTALL_MUTEX_NAME,
    INSTALL_RESULT_FILENAME,
    MANIFEST_FILENAME,
    SIGNATURE_FILENAME,
    TRUSTED_GITHUB_REPOSITORY,
    UNINSTALL_REGISTRY_KEY,
    DesktopUpdateManager,
    InstallGuard,
    InstallOutcome,
    ManifestValidationError,
    PinnedEd25519Key,
    TrustMode,
    TrustPolicy,
    UpdateChannel,
    build_handoff_powershell_script,
    consume_install_result,
    default_unconfigured_trust_policy,
    detect_install_scope,
    install_mutex_name,
    is_install_in_progress,
    launch_installer_after_exit,
    parse_release_manifest,
    serialize_release_manifest,
    sign_manifest_bytes,
    validate_github_release,
    verify_staged_installer_for_install,
)
from chimera.desktop.launcher import DesktopController, ModeChooserApi
from chimera.desktop.updater import UpdateCandidate
from chimera.desktop.window import run_desktop_client

ROOT = Path(__file__).resolve().parents[1]
SYNTHETIC_INSTALLER = b"MZ-stage13-synthetic-installer-" * 2048
SYNTHETIC_SHA256 = hashlib.sha256(SYNTHETIC_INSTALLER).hexdigest()


class _BytesResponse:
    def __init__(self, data: bytes) -> None:
        self._stream = io.BytesIO(data)

    def __enter__(self) -> _BytesResponse:
        return self

    def __exit__(self, *_args: object) -> None:
        return None

    def read(self, size: int = -1) -> bytes:
        return self._stream.read(size)


def _signed_release(
    version: str = "0.2.0",
    *,
    channel: str = "stable",
    installer_bytes: bytes = SYNTHETIC_INSTALLER,
) -> tuple[dict[str, Any], bytes, bytes, TrustPolicy, dict[str, bytes]]:
    private_key = Ed25519PrivateKey.generate()
    pinned = PinnedEd25519Key(
        key_id="release-2026-01",
        public_key_bytes=private_key.public_key().public_bytes_raw(),
    )
    policy = TrustPolicy(
        require_mode=TrustMode.DETACHED_ED25519,
        manifest_ed25519_public_keys=(pinned,),
    )
    tag = f"v{version}"
    name = f"Chimera-Setup-{version}.exe"
    sha = hashlib.sha256(installer_bytes).hexdigest()
    base = f"https://github.com/{TRUSTED_GITHUB_REPOSITORY}/releases/download/{tag}"
    manifest = parse_release_manifest(
        {
            "schema_version": 1,
            "product": "Chimera",
            "repository": TRUSTED_GITHUB_REPOSITORY,
            "channel": channel,
            "version": version,
            "tag": tag,
            "published_at": "2026-12-31T12:00:00Z",
            "installer": {
                "name": name,
                "url": f"{base}/{name}",
                "size": len(installer_bytes),
                "sha256": sha,
                "architecture": "x64",
                "format": "inno-setup",
            },
            "migration_head": "0001",
        }
    )
    manifest_bytes = serialize_release_manifest(manifest)
    signature_bytes = sign_manifest_bytes(
        manifest_bytes,
        private_key=private_key,
        key_id="release-2026-01",
    )
    item: dict[str, Any] = {
        "id": 700,
        "tag_name": tag,
        "draft": False,
        "prerelease": channel == "preview",
        "published_at": "2026-12-31T12:00:00Z",
        "html_url": f"https://github.com/{TRUSTED_GITHUB_REPOSITORY}/releases/tag/{tag}",
        "body": "Обновление безопасности",
        "assets": [
            {
                "id": 701,
                "name": name,
                "size": len(installer_bytes),
                "digest": f"sha256:{sha}",
                "browser_download_url": f"{base}/{name}",
            },
            {
                "id": 702,
                "name": MANIFEST_FILENAME,
                "size": len(manifest_bytes),
                "browser_download_url": f"{base}/{MANIFEST_FILENAME}",
            },
            {
                "id": 703,
                "name": SIGNATURE_FILENAME,
                "size": len(signature_bytes),
                "browser_download_url": f"{base}/{SIGNATURE_FILENAME}",
            },
        ],
    }
    api_url = (
        f"https://api.github.com/repos/{TRUSTED_GITHUB_REPOSITORY}/releases?per_page=100&page=1"
    )
    routes = {
        api_url: json.dumps([item]).encode("utf-8"),
        f"{base}/{MANIFEST_FILENAME}": manifest_bytes,
        f"{base}/{SIGNATURE_FILENAME}": signature_bytes,
        f"{base}/{name}": installer_bytes,
    }
    return item, manifest_bytes, signature_bytes, policy, routes


def _wait_settled(manager: DesktopUpdateManager, channel: str = "stable") -> dict[str, object]:
    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline:
        status = manager.get_status(channel)
        if status["state"] not in {"checking", "downloading"}:
            return status
        time.sleep(0.02)
    raise AssertionError(f"Updater timed out: {manager.get_status(channel)}")


# --- Межпроцессная блокировка ---


def test_install_guard_prevents_concurrent_updaters(tmp_path: Path) -> None:
    default_name = install_mutex_name(tmp_path, custom_config_dir=False)
    assert default_name == INSTALL_MUTEX_NAME
    custom_a = install_mutex_name(tmp_path / "a", custom_config_dir=True)
    custom_b = install_mutex_name(tmp_path / "b", custom_config_dir=True)
    assert custom_a.startswith(f"{INSTALL_MUTEX_NAME}-")
    assert custom_a != custom_b

    cfg = tmp_path / "profile"
    assert is_install_in_progress(cfg, custom_config_dir=True) is False
    first = InstallGuard(cfg, custom_config_dir=True)
    second = InstallGuard(cfg, custom_config_dir=True)
    assert first.acquire() is True
    try:
        assert second.acquire() is False
        assert is_install_in_progress(cfg, custom_config_dir=True) is True
    finally:
        second.release()
        first.release()
    assert is_install_in_progress(cfg, custom_config_dir=True) is False


def test_run_desktop_client_postpones_launch_when_install_in_progress(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    messages: list[tuple[str, str]] = []
    monkeypatch.setattr("chimera.desktop.window.is_install_in_progress", lambda *_a, **_k: True)
    monkeypatch.setattr(
        "chimera.desktop.window.show_native_info",
        lambda title, msg: messages.append((title, msg)),
    )
    code = run_desktop_client(["--config-dir", str(tmp_path / "cfg")])
    assert code == 0
    assert len(messages) == 1
    assert "установка обновления" in messages[0][1].lower()


# --- Подтверждение, TOCTOU, конкуренция и отказ запуска ---


def test_install_flow_cancel_confirm_success_and_concurrency(tmp_path: Path) -> None:
    _, _, _, policy, routes = _signed_release("0.2.0")
    cfg = tmp_path / "cfg"
    launched: list[tuple[Path, str, str]] = []
    closed = {"count": 0}
    confirm_answers = iter([False, True])

    manager = DesktopUpdateManager(
        config_dir=cfg,
        current_version="0.1.0",
        trust_policy=policy,
        http_open=lambda req, _t: _BytesResponse(routes[req.full_url]),
        install_allowed=True,
        confirm_install=lambda _ver: next(confirm_answers),
        install_launcher=lambda path, target, prev: launched.append((path, target, prev)),
        on_request_close=lambda: closed.__setitem__("count", closed["count"] + 1),
        custom_config_dir=True,
    )
    # Без скачанного файла install() ничего не делает.
    assert manager.install("stable")["state"] == "idle"
    assert not launched

    manager.check("stable")
    assert _wait_settled(manager, "stable")["state"] == "available"
    manager.download("stable")
    done = _wait_settled(manager, "stable")
    assert done["state"] == "downloaded"
    assert done["install_supported"] is True

    # Отмена пользователем оставляет файл готовым к повторной попытке.
    cancelled = manager.install("stable")
    assert cancelled["state"] == "downloaded"
    assert cancelled["ready_for_install"] is True
    assert not launched
    staged = cfg / "updates" / "staging" / "Chimera-Setup-0.2.0.exe"
    assert staged.is_file()

    # Подтверждение запускает handoff и планирует штатное закрытие.
    installing = manager.install("stable")
    assert installing["state"] == "installing"
    assert len(launched) == 1
    assert launched[0] == (staged, "0.2.0", "0.1.0")

    # Пока stable устанавливается, preview не может запускать check/download/install.
    assert manager.check("preview")["state"] == "idle"
    assert manager.download("preview")["state"] == "idle"
    assert manager.install("preview")["state"] == "idle"

    # Таймер штатного закрытия срабатывает.
    deadline = time.monotonic() + 2.0
    while closed["count"] == 0 and time.monotonic() < deadline:
        time.sleep(0.02)
    assert closed["count"] == 1


def test_install_blocks_tampered_file_and_unsigned_mode(tmp_path: Path) -> None:
    _, _, _, policy, routes = _signed_release("0.2.0")
    cfg = tmp_path / "cfg"
    launched: list[Path] = []
    closed = {"count": 0}
    manager = DesktopUpdateManager(
        config_dir=cfg,
        current_version="0.1.0",
        trust_policy=policy,
        http_open=lambda req, _t: _BytesResponse(routes[req.full_url]),
        install_allowed=True,
        confirm_install=lambda _ver: True,
        install_launcher=lambda path, _t, _p: launched.append(path),
        on_request_close=lambda: closed.__setitem__("count", closed["count"] + 1),
        custom_config_dir=True,
    )
    manager.check("stable")
    assert _wait_settled(manager, "stable")["state"] == "available"
    manager.download("stable")
    assert _wait_settled(manager, "stable")["state"] == "downloaded"

    # Подмена байта после загрузки (TOCTOU).
    staged = cfg / "updates" / "staging" / "Chimera-Setup-0.2.0.exe"
    staged.write_bytes(b"X" + SYNTHETIC_INSTALLER[1:])
    result = manager.install("stable")
    assert result["state"] == "error"
    assert result["ready_for_install"] is False
    assert not staged.exists()
    assert not launched
    assert closed["count"] == 0


def test_verify_staged_installer_rejects_outside_staging_path(tmp_path: Path) -> None:
    item, manifest_bytes, sig_bytes, policy, _ = _signed_release("0.2.0")
    release = validate_github_release(item, channel=UpdateChannel.STABLE)
    candidate = UpdateCandidate(
        channel=UpdateChannel.STABLE,
        release=release,
        manifest_bytes=manifest_bytes,
        signature_bytes=sig_bytes,
    )
    outside = tmp_path / "outside" / "Chimera-Setup-0.2.0.exe"
    outside.parent.mkdir(parents=True)
    outside.write_bytes(SYNTHETIC_INSTALLER)
    with pytest.raises(ManifestValidationError):
        verify_staged_installer_for_install(
            installer_path=outside,
            candidate=candidate,
            current_version="0.1.0",
            config_dir=tmp_path / "cfg",
            policy=policy,
        )
    # Ненастроенная политика также не допускается.
    staging = tmp_path / "cfg" / "updates" / "staging"
    staging.mkdir(parents=True)
    in_staging = staging / "Chimera-Setup-0.2.0.exe"
    in_staging.write_bytes(SYNTHETIC_INSTALLER)
    with pytest.raises(Exception, match="SHA-256"):
        verify_staged_installer_for_install(
            installer_path=in_staging,
            candidate=candidate,
            current_version="0.1.0",
            config_dir=tmp_path / "cfg",
            policy=default_unconfigured_trust_policy(),
        )


def test_install_refuses_when_disallowed_or_launcher_fails(tmp_path: Path) -> None:
    _, _, _, policy, routes = _signed_release("0.2.0")
    cfg = tmp_path / "cfg"
    closed = {"count": 0}
    disallowed = DesktopUpdateManager(
        config_dir=cfg,
        current_version="0.1.0",
        trust_policy=policy,
        http_open=lambda req, _t: _BytesResponse(routes[req.full_url]),
        install_allowed=False,
        confirm_install=lambda _ver: True,
        on_request_close=lambda: closed.__setitem__("count", closed["count"] + 1),
        custom_config_dir=True,
    )
    disallowed.check("stable")
    assert _wait_settled(disallowed, "stable")["state"] == "available"
    disallowed.download("stable")
    assert _wait_settled(disallowed, "stable")["state"] == "downloaded"
    status = disallowed.install("stable")
    assert status["state"] == "downloaded"
    assert "Windows-версии" in str(status["error"])
    assert closed["count"] == 0

    def failing_launcher(_path: Path, _target: str, _prev: str) -> None:
        raise OSError("blocked by policy")

    failing = DesktopUpdateManager(
        config_dir=tmp_path / "cfg2",
        current_version="0.1.0",
        trust_policy=policy,
        http_open=lambda req, _t: _BytesResponse(routes[req.full_url]),
        install_allowed=True,
        confirm_install=lambda _ver: True,
        install_launcher=failing_launcher,
        on_request_close=lambda: closed.__setitem__("count", closed["count"] + 1),
        custom_config_dir=True,
    )
    failing.check("stable")
    assert _wait_settled(failing, "stable")["state"] == "available"
    failing.download("stable")
    assert _wait_settled(failing, "stable")["state"] == "downloaded"
    err = failing.install("stable")
    assert err["state"] == "error"
    assert closed["count"] == 0


# --- PowerShell handoff-скрипт и scope установки ---


def test_detect_install_scope_matches_chimera_app_id(tmp_path: Path) -> None:
    install_dir = tmp_path / "Programs" / "Chimera"
    exe = install_dir / "Chimera.exe"
    install_dir.mkdir(parents=True)
    exe.write_bytes(b"MZ")

    assert "{D6E9C3B4-7A2F-4E81-9B5E-3C1A8F4D2E60}_is1" in UNINSTALL_REGISTRY_KEY

    def hklm_match(hive: str, _key: str, _val: str) -> str | None:
        return str(install_dir) if hive == "HKLM" else None

    def hkcu_match(hive: str, _key: str, _val: str) -> str | None:
        return str(install_dir) if hive == "HKCU" else None

    assert detect_install_scope(exe, registry_reader=hklm_match) == "/ALLUSERS"
    assert detect_install_scope(exe, registry_reader=hkcu_match) == "/CURRENTUSER"
    assert detect_install_scope(exe, registry_reader=lambda *_a: None) == "/CURRENTUSER"


def test_handoff_script_and_launcher_contract(tmp_path: Path) -> None:
    installer = tmp_path / "O'Brien Тест" / "Chimera-Setup-0.2.0.exe"
    exe = tmp_path / "Programs" / "Chimera" / "Chimera.exe"
    log_path = tmp_path / "cfg" / "logs" / "installer.log"
    result_path = tmp_path / "cfg" / "updates" / INSTALL_RESULT_FILENAME
    script = build_handoff_powershell_script(
        installer_path=installer,
        executable_path=exe,
        log_path=log_path,
        result_path=result_path,
        target_version="0.2.0",
        previous_version="0.1.0",
        scope_switch="/CURRENTUSER",
        mutex_name="ChimeraDesktopInstaller-test",
        wait_pid=1234,
        parent_pid=4321,
        relaunch_args=("--skip-update",),
    )
    for token in (
        "System.Threading.Mutex",
        "WaitOne(0, $false)",
        "ReleaseMutex()",
        "Wait-Process -Id 1234",
        "Wait-Process -Id 4321",
        "ProcessStartInfo",
        "UseShellExecute = $true",
        "Win32Exception",
        "/VERYSILENT",
        "/SUPPRESSMSGBOXES",
        "/NORESTART",
        "/CURRENTUSER",
        "/CLOSEAPPLICATIONS",
        "/NORESTARTAPPLICATIONS",
        "1223",
        "uac_cancelled",
        "timeout",
        "O''Brien Тест",
        "--skip-update",
        "PYINSTALLER_RESET_ENVIRONMENT",
    ):
        assert token in script
    # Скрипт не должен удалять пользовательские данные.
    assert "Remove-Item" not in script
    assert "chimera.db" not in script.lower()

    captured: list[tuple[list[str], dict[str, str]]] = []
    old_env_flag = os.environ.get("PYINSTALLER_RESET_ENVIRONMENT")
    installer.parent.mkdir(parents=True)
    installer.write_bytes(b"MZ")
    launch_installer_after_exit(
        installer,
        config_dir=tmp_path / "cfg",
        target_version="0.2.0",
        previous_version="0.1.0",
        executable_path=exe,
        custom_config_dir=True,
        process_spawner=lambda cmd, env: captured.append((cmd, env)),
    )
    assert os.environ.get("PYINSTALLER_RESET_ENVIRONMENT") == old_env_flag
    assert len(captured) == 1
    cmd, env = captured[0]
    assert "-EncodedCommand" in cmd
    assert env["PYINSTALLER_RESET_ENVIRONMENT"] == "1"
    decoded = base64.b64decode(cmd[-1]).decode("utf-16le")
    assert "Chimera-Setup-0.2.0.exe" in decoded


def _run_encoded_powershell(
    script: str, *, timeout: float = 20.0
) -> subprocess.CompletedProcess[str]:
    system_root = Path(os.environ.get("SYSTEMROOT") or r"C:\Windows")
    powershell = system_root / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe"
    encoded = base64.b64encode(script.encode("utf-16le")).decode("ascii")
    return subprocess.run(  # noqa: S603
        [
            str(powershell),
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-EncodedCommand",
            encoded,
        ],
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def _dead_pid() -> int:
    proc = subprocess.Popen(
        [sys.executable, "-c", "pass"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    proc.wait(timeout=10)
    return int(proc.pid)


@pytest.mark.skipif(sys.platform != "win32", reason="Windows PowerShell 5.1 only")
def test_handoff_script_parses_cleanly_in_windows_powershell(tmp_path: Path) -> None:
    special = tmp_path / "O'Brien Тест Space"
    installer = special / "Chimera-Setup-0.2.0.exe"
    exe = special / "App Dir" / "Chimera.exe"
    log_path = special / "logs" / "installer.log"
    result_path = special / "updates" / INSTALL_RESULT_FILENAME
    cfg_dir = special / "cfg dir"

    for parent_pid in (None, 54321):
        script = build_handoff_powershell_script(
            installer_path=installer,
            executable_path=exe,
            log_path=log_path,
            result_path=result_path,
            target_version="0.2.0",
            previous_version="0.1.0",
            scope_switch="/ALLUSERS" if parent_pid else "/CURRENTUSER",
            mutex_name="ChimeraDesktopInstaller-parse-test",
            wait_pid=12345,
            parent_pid=parent_pid,
            relaunch_args=("--skip-update", "--config-dir", str(cfg_dir)),
        )
        encoded = base64.b64encode(script.encode("utf-8")).decode("ascii")
        checker = (
            f"$src = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{encoded}')); "
            "$tokens = $null; $errs = $null; "
            "[void][System.Management.Automation.Language.Parser]::ParseInput("
            "$src, [ref]$tokens, [ref]$errs); "
            "Write-Output ('PARSE_ERRORS=' + $errs.Count); "
            "foreach ($e in $errs) { Write-Output ($e.Extent.Text + ' => ' + $e.Message) }"
        )
        completed = _run_encoded_powershell(checker)
        assert completed.returncode == 0, completed.stderr or completed.stdout
        assert "PARSE_ERRORS=0" in completed.stdout, completed.stdout


def _wait_for_file(path: Path, timeout: float = 5.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if path.is_file() and path.stat().st_size > 0:
            return
        time.sleep(0.05)
    raise AssertionError(f"Timed out waiting for {path}")


def _make_stub_exe(target_dir: Path) -> Path:
    target_dir.mkdir(parents=True, exist_ok=True)
    target_exe = target_dir / "Chimera.exe"
    shutil.copy2(Path(sys.executable), target_exe)
    venv_cfg = Path(sys.executable).resolve().parents[1] / "pyvenv.cfg"
    if venv_cfg.is_file():
        shutil.copy2(venv_cfg, target_dir.parent / "pyvenv.cfg")
    return target_exe


def _open_exclusive_windows(path: Path) -> int:
    import ctypes
    from ctypes import wintypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateFileW.argtypes = (
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.LPVOID,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.HANDLE,
    )
    kernel32.CreateFileW.restype = wintypes.HANDLE
    generic_read_write = 0x80000000 | 0x40000000
    open_existing = 3
    file_attribute_normal = 0x80
    invalid_handle = ctypes.c_void_p(-1).value
    handle = kernel32.CreateFileW(
        str(path),
        generic_read_write,
        0,
        None,
        open_existing,
        file_attribute_normal,
        None,
    )
    assert handle and handle != invalid_handle
    return int(handle)


def _close_handle_windows(handle: int) -> None:
    import ctypes
    from ctypes import wintypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CloseHandle.argtypes = (wintypes.HANDLE,)
    kernel32.CloseHandle.restype = wintypes.BOOL
    kernel32.CloseHandle(handle)


@pytest.mark.skipif(sys.platform != "win32", reason="Windows PowerShell 5.1 only")
def test_handoff_script_live_execution_in_windows_powershell(tmp_path: Path) -> None:
    dead_pid = _dead_pid()
    base_dir = tmp_path / "O'Brien Тест Space"
    app_dir = base_dir / "App Dir"
    cfg_dir = base_dir / "cfg dir"
    updates_dir = cfg_dir / "updates"
    logs_dir = cfg_dir / "logs"
    updates_dir.mkdir(parents=True, exist_ok=True)
    logs_dir.mkdir(parents=True, exist_ok=True)

    target_exe = _make_stub_exe(app_dir)
    log_path = logs_dir / "installer.log"
    result_path = updates_dir / INSTALL_RESULT_FILENAME

    relaunch_probe = base_dir / "relaunch_probe.py"
    relaunch_marker = base_dir / "relaunch.json"
    relaunch_probe.write_text(
        "import json, os, sys\n"
        "from pathlib import Path\n"
        "Path(sys.argv[1]).write_text("
        "json.dumps({'argv': sys.argv[2:], "
        "'reset': os.environ.get('PYINSTALLER_RESET_ENVIRONMENT')},"
        " ensure_ascii=False), encoding='utf-8')\n",
        encoding="utf-8",
    )

    stubs_dir = tmp_path / "stubs"
    stubs_dir.mkdir(parents=True, exist_ok=True)
    installer_probe = stubs_dir / "installer_probe.py"
    installer_marker = stubs_dir / "installer.json"
    installer_probe.write_text(
        "import json, sys\n"
        "from pathlib import Path\n"
        "code = int(sys.argv[1])\n"
        "Path(sys.argv[2]).write_text("
        "json.dumps({'argv': sys.argv[3:]}, ensure_ascii=False), encoding='utf-8')\n"
        "sys.exit(code)\n",
        encoding="utf-8",
    )

    def make_stub_installer(name: str, exit_code: int) -> Path:
        stub = stubs_dir / name
        stub.write_text(
            f'@echo off\r\nchcp 65001 >nul\r\n"{sys.executable}" "{installer_probe}" {exit_code} '
            f'"{installer_marker}" %*\r\nexit /b %ERRORLEVEL%\r\n',
            encoding="utf-8",
        )
        return stub

    sentinels = {
        cfg_dir / "chimera.db": b"sqlite-sentinel",
        cfg_dir / "secret_key": b"secret-sentinel",
        cfg_dir / "data_encryption.key": b"enc-sentinel",
        cfg_dir / "client-config.json": b'{"version":1,"mode":"local","server_url":null}',
    }
    for path, content in sentinels.items():
        path.write_bytes(content)

    def reset_markers() -> None:
        for p in (relaunch_marker, installer_marker, result_path):
            p.unlink(missing_ok=True)

    relaunch_args = (
        str(relaunch_probe),
        str(relaunch_marker),
        "--skip-update",
        "--config-dir",
        str(cfg_dir),
    )

    # 1. Success (exit 0) + relaunch with PYINSTALLER_RESET_ENVIRONMENT=1.
    reset_markers()
    stub_ok = make_stub_installer("stub_ok.cmd", 0)
    mutex_name = install_mutex_name(cfg_dir, custom_config_dir=True)
    completed = _run_encoded_powershell(
        build_handoff_powershell_script(
            installer_path=stub_ok,
            executable_path=target_exe,
            log_path=log_path,
            result_path=result_path,
            target_version="0.2.0",
            previous_version="0.1.0",
            scope_switch="/CURRENTUSER",
            mutex_name=mutex_name,
            wait_pid=dead_pid,
            relaunch_args=relaunch_args,
            file_unlock_timeout=3,
        )
    )
    assert completed.returncode == 0, completed.stderr or completed.stdout
    _wait_for_file(relaunch_marker)
    inst_payload = json.loads(installer_marker.read_text(encoding="utf-8"))
    joined = " ".join(inst_payload["argv"])
    assert "/VERYSILENT" in joined
    assert "/CURRENTUSER" in joined
    assert f"/DIR={app_dir}" in joined
    assert f"/LOG={log_path}" in joined
    rel_payload = json.loads(relaunch_marker.read_text(encoding="utf-8"))
    assert rel_payload["reset"] == "1"
    assert rel_payload["argv"] == ["--skip-update", "--config-dir", str(cfg_dir)]
    res_ok = consume_install_result(cfg_dir, current_version="0.2.0")
    assert res_ok is not None and res_ok.ok is True and res_ok.status is InstallOutcome.SUCCEEDED
    assert is_install_in_progress(cfg_dir, custom_config_dir=True) is False

    # 2. UAC cancelled (exit 2) preserves profile sentinels.
    reset_markers()
    stub_cancel = make_stub_installer("stub_cancel.cmd", 2)
    completed = _run_encoded_powershell(
        build_handoff_powershell_script(
            installer_path=stub_cancel,
            executable_path=target_exe,
            log_path=log_path,
            result_path=result_path,
            target_version="0.2.0",
            previous_version="0.1.0",
            scope_switch="/CURRENTUSER",
            mutex_name=mutex_name,
            wait_pid=dead_pid,
            relaunch_args=relaunch_args,
            file_unlock_timeout=3,
        )
    )
    assert completed.returncode == 0, completed.stderr or completed.stdout
    _wait_for_file(relaunch_marker)
    res_cancel = consume_install_result(cfg_dir, current_version="0.1.0")
    assert res_cancel is not None and res_cancel.status is InstallOutcome.UAC_CANCELLED
    assert res_cancel.exit_code == 2 and res_cancel.is_error is False
    for path, content in sentinels.items():
        assert path.read_bytes() == content

    # 3. Installer failure (exit 1).
    reset_markers()
    stub_fail = make_stub_installer("stub_fail.cmd", 1)
    completed = _run_encoded_powershell(
        build_handoff_powershell_script(
            installer_path=stub_fail,
            executable_path=target_exe,
            log_path=log_path,
            result_path=result_path,
            target_version="0.2.0",
            previous_version="0.1.0",
            scope_switch="/CURRENTUSER",
            mutex_name=mutex_name,
            wait_pid=dead_pid,
            relaunch_args=relaunch_args,
            file_unlock_timeout=3,
        )
    )
    assert completed.returncode == 0, completed.stderr or completed.stdout
    _wait_for_file(relaunch_marker)
    res_fail = consume_install_result(cfg_dir, current_version="0.1.0")
    assert res_fail is not None and res_fail.status is InstallOutcome.FAILED
    assert res_fail.exit_code == 1 and res_fail.is_error is True

    # 4. Missing/blocked installer triggers wrapped Win32Exception(2) -> status='blocked'.
    reset_markers()
    missing_installer = base_dir / "does-not-exist.exe"
    completed = _run_encoded_powershell(
        build_handoff_powershell_script(
            installer_path=missing_installer,
            executable_path=target_exe,
            log_path=log_path,
            result_path=result_path,
            target_version="0.2.0",
            previous_version="0.1.0",
            scope_switch="/CURRENTUSER",
            mutex_name=mutex_name,
            wait_pid=dead_pid,
            relaunch_args=relaunch_args,
            file_unlock_timeout=3,
        )
    )
    assert completed.returncode == 0, completed.stderr or completed.stdout
    _wait_for_file(relaunch_marker)
    res_blocked = consume_install_result(cfg_dir, current_version="0.1.0")
    assert res_blocked is not None and res_blocked.status is InstallOutcome.BLOCKED
    assert res_blocked.exit_code == 2 and res_blocked.is_error is True

    # 5. Concurrent InstallGuard mutex held in Python prevents script from running installer.
    reset_markers()
    guard = InstallGuard(cfg_dir, custom_config_dir=True)
    assert guard.acquire() is True
    try:
        completed = _run_encoded_powershell(
            build_handoff_powershell_script(
                installer_path=stub_ok,
                executable_path=target_exe,
                log_path=log_path,
                result_path=result_path,
                target_version="0.2.0",
                previous_version="0.1.0",
                scope_switch="/CURRENTUSER",
                mutex_name=mutex_name,
                wait_pid=dead_pid,
                relaunch_args=relaunch_args,
                file_unlock_timeout=3,
            )
        )
        assert completed.returncode == 0, completed.stderr or completed.stdout
        assert not installer_marker.exists()
        assert not result_path.exists()
        assert not relaunch_marker.exists()
    finally:
        guard.release()

    # 6. Locked target EXE triggers status='timeout' without running installer.
    reset_markers()
    locked_exe = base_dir / "locked" / "Chimera.exe"
    locked_exe.parent.mkdir(parents=True, exist_ok=True)
    locked_exe.write_bytes(b"MZ-locked")
    handle = _open_exclusive_windows(locked_exe)
    try:
        _run_encoded_powershell(
            build_handoff_powershell_script(
                installer_path=stub_ok,
                executable_path=locked_exe,
                log_path=log_path,
                result_path=result_path,
                target_version="0.2.0",
                previous_version="0.1.0",
                scope_switch="/CURRENTUSER",
                mutex_name=mutex_name,
                wait_pid=dead_pid,
                relaunch_args=relaunch_args,
                file_unlock_timeout=1,
            )
        )
    finally:
        _close_handle_windows(handle)
    assert not installer_marker.exists()
    res_timeout = consume_install_result(cfg_dir, current_version="0.1.0")
    assert res_timeout is not None and res_timeout.status is InstallOutcome.TIMEOUT
    assert res_timeout.is_error is True


# --- Чтение install-result.json и сохранность данных ---


def test_consume_install_result_outcomes_and_preserves_profile(tmp_path: Path) -> None:
    cfg = tmp_path / "cfg"
    updates = cfg / "updates"
    staging = updates / "staging"
    staging.mkdir(parents=True)
    # Сторожевые файлы профиля пользователя.
    sentinels = {
        cfg / "chimera.db": b"sqlite-data",
        cfg / "secret_key": b"secret-bytes",
        cfg / "data_encryption.key": b"enc-bytes",
        cfg
        / "client-config.json": b'{"version":1,"mode":"local","server_url":null,"remember":true}',
    }
    for path, content in sentinels.items():
        path.write_bytes(content)
    staged_exe = staging / "Chimera-Setup-0.2.0.exe"
    staged_exe.write_bytes(b"MZ-installed")
    result_path = updates / INSTALL_RESULT_FILENAME

    # 1. Успешное обновление до 0.2.0: удаляется только временный установщик.
    result_path.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "ok": True,
                "status": "succeeded",
                "exit_code": 0,
                "target_version": "0.2.0",
                "previous_version": "0.1.0",
            }
        ),
        encoding="utf-8",
    )
    res_ok = consume_install_result(cfg, current_version="0.2.0")
    assert res_ok is not None
    assert res_ok.ok is True and res_ok.status is InstallOutcome.SUCCEEDED
    assert res_ok.is_error is False
    assert not result_path.exists()
    assert not staged_exe.exists()
    for path, content in sentinels.items():
        assert path.read_bytes() == content

    # 2. Отмена UAC: старая версия 0.1.0 продолжает работать без ошибки.
    result_path.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "ok": False,
                "status": "uac_cancelled",
                "exit_code": 1223,
                "target_version": "0.2.0",
                "previous_version": "0.1.0",
            }
        ),
        encoding="utf-8",
    )
    res_uac = consume_install_result(cfg, current_version="0.1.0")
    assert res_uac is not None
    assert res_uac.status is InstallOutcome.UAC_CANCELLED
    assert res_uac.is_error is False
    assert "UAC" in res_uac.message

    # 3. Таймаут освобождения файлов и повреждённый JSON.
    result_path.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "ok": False,
                "status": "timeout",
                "exit_code": -1,
                "target_version": "0.2.0",
                "previous_version": "0.1.0",
            }
        ),
        encoding="utf-8",
    )
    res_timeout = consume_install_result(cfg, current_version="0.1.0")
    assert res_timeout is not None
    assert res_timeout.status is InstallOutcome.TIMEOUT and res_timeout.is_error is True

    result_path.write_text("{broken", encoding="utf-8")
    res_corrupt = consume_install_result(cfg, current_version="0.1.0")
    assert res_corrupt is not None and res_corrupt.is_error is True
    assert not result_path.exists()
    assert consume_install_result(cfg, current_version="0.1.0") is None


def test_inno_setup_and_ui_install_button_contract(tmp_path: Path) -> None:
    iss = (ROOT / "desktop" / "Chimera.iss").read_text(encoding="utf-8")
    assert "AppMutex=ChimeraDesktopClient" in iss
    assert "skipifsilent" in iss
    assert "[UninstallDelete]" not in iss

    about = (ROOT / "chimera" / "templates" / "about.html").read_text(encoding="utf-8")
    assert about.count("data-install-update") == 2
    assert "Перезапустить и установить" in about

    ctrl = DesktopController(config_dir=tmp_path / "cfg", data_dir=tmp_path / "data")
    api = ModeChooserApi(ctrl)
    assert api.install_update("stable")["state"] == "disabled"


def test_desktop_updater_js_install_transition_in_node() -> None:
    node = shutil.which("node")
    if node is None:
        pytest.skip("Node.js не установлен")
    script_path = ROOT / "chimera" / "static" / "js" / "desktop-updater.js"
    harness = r"""
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const source = fs.readFileSync(process.argv[1], 'utf8');

function createEl(tag) {
  const listeners = new Map();
  const children = [];
  const attrs = new Map();
  return {
    tagName: tag.toUpperCase(),
    className: '',
    hidden: false,
    disabled: false,
    value: 0,
    max: 100,
    textContent: '',
    dataset: {},
    children,
    onclick: null,
    parentNode: null,
    setAttribute(k, v) { attrs.set(k, String(v)); },
    getAttribute(k) { return attrs.get(k) ?? null; },
    addEventListener(type, fn) { listeners.set(type, fn); },
    appendChild(child) { child.parentNode = this; children.push(child); return child; },
    append(...nodes) { nodes.forEach((n) => this.appendChild(n)); },
    remove() {
      if (this.parentNode) {
        const idx = this.parentNode.children.indexOf(this);
        if (idx >= 0) this.parentNode.children.splice(idx, 1);
      }
    },
    click() {
      if (typeof this.onclick === 'function') this.onclick();
      if (listeners.has('click')) listeners.get('click')();
    },
    querySelector(sel) { return this.querySelectorAll(sel)[0] || null; },
    querySelectorAll(sel) {
      const out = [];
      const matches = (el) => {
        if (!el || !el.tagName) return false;
        if (sel.startsWith('.')) return el.className.split(/\s+/).includes(sel.slice(1));
        const m = /^\[([a-z-]+)(?:="([^"]*)")?\]$/.exec(sel);
        if (m) {
          const [, name, val] = m;
          const dsKey = name.startsWith('data-')
            ? name.slice(5).replace(/-([a-z])/g, (_, c) => c.toUpperCase())
            : null;
          if (dsKey && dsKey in el.dataset) {
            return val === undefined ? true : el.dataset[dsKey] === val;
          }
        }
        return false;
      };
      const walk = (node) => {
        for (const ch of node.children) {
          if (matches(ch)) out.push(ch);
          walk(ch);
        }
      };
      walk(this);
      return out;
    },
  };
}

const body = createEl('body');
const root = createEl('section'); root.dataset.desktopUpdates = '';
const desktop = createEl('div'); desktop.dataset.desktopOnly = ''; desktop.hidden = true;
const browser = createEl('div'); browser.dataset.browserOnly = '';
for (const ch of ['stable', 'preview']) {
  const card = createEl('section'); card.dataset.updateCard = ch;
  const badge = createEl('span'); badge.dataset.updateBadge = '';
  const current = createEl('strong'); current.dataset.updateCurrent = '';
  const checked = createEl('span'); checked.dataset.updateLastChecked = '';
  const status = createEl('p'); status.dataset.updateStatus = '';
  const notes = createEl('div'); notes.dataset.updateNotes = '';
  const progress = createEl('progress'); progress.dataset.updateProgress = '';
  const checkBtn = createEl('button'); checkBtn.dataset.checkUpdate = '';
  const dlBtn = createEl('button'); dlBtn.dataset.downloadUpdate = '';
  const installBtn = createEl('button'); installBtn.dataset.installUpdate = '';
  const dismissBtn = createEl('button'); dismissBtn.dataset.dismissUpdate = '';
  card.append(
    badge, current, checked, status, notes, progress, checkBtn, dlBtn, installBtn, dismissBtn
  );
  desktop.appendChild(card);
}
root.append(desktop, browser); body.appendChild(root);

const calls = [];
const state = {
  stable: {
    state: 'downloaded', channel: 'stable', current_version: '0.1.0', version: '0.2.0',
    summary: '', notes: '', last_checked_at: '', downloaded: 100, total: 100, percent: 100,
    error: '', dismissed: false, ready_for_install: true, install_supported: true,
  },
  preview: {
    state: 'current', channel: 'preview', current_version: '0.1.0', version: '',
    summary: '', notes: '', last_checked_at: '', downloaded: 0, total: 0, percent: 0,
    error: '', dismissed: false, ready_for_install: false, install_supported: true,
  },
};
const ctx = vm.createContext({
  window: {
    addEventListener() {},
    pywebview: {
      api: {
        async get_update_channels() { return structuredClone(state); },
        async install_update(ch) {
          calls.push(ch);
          state[ch].state = 'installing';
          return structuredClone(state[ch]);
        },
      },
    },
  },
  document: {
    readyState: 'complete',
    body,
    createElement: createEl,
    createTextNode(t) { return { nodeType: 3, textContent: String(t), children: [] }; },
    addEventListener() {},
    querySelector(sel) { return body.querySelector(sel); },
    querySelectorAll(sel) { return body.querySelectorAll(sel); },
  },
  setTimeout() { return 1; },
  clearTimeout() {},
  Date, Number, String, Set,
});
vm.runInContext(source, ctx);

(async () => {
  await new Promise((r) => setImmediate(r));
  const stable = body.querySelector('[data-update-card="stable"]');
  const preview = body.querySelector('[data-update-card="preview"]');
  const installBtn = stable.querySelector('[data-install-update]');
  assert.equal(installBtn.hidden, false);
  assert.equal(installBtn.disabled, false);
  assert.equal(installBtn.textContent, 'Перезапустить и установить');
  state.stable.error = 'Установка обновления уже выполняется в другом процессе.';
  installBtn.click();
  await new Promise((r) => setImmediate(r));
  await new Promise((r) => setImmediate(r));
  assert.deepEqual(calls, ['stable']);
  assert.equal(installBtn.disabled, true);
  assert.equal(installBtn.textContent, 'Установка…');
  assert.equal(preview.querySelector('[data-check-update]').disabled, true);
  state.stable.state = 'downloaded';
  // Trigger another poll via mock timer bypass by clicking preview check
  ctx.window.pywebview.api.check_for_update = async () => structuredClone(state.preview);
  preview.querySelector('[data-check-update]').disabled = false;
  preview.querySelector('[data-check-update]').click();
  await new Promise((r) => setImmediate(r));
  await new Promise((r) => setImmediate(r));
  assert.equal(
    stable.querySelector('[data-update-status]').textContent,
    'Установка обновления уже выполняется в другом процессе.'
  );
  console.log('JS_INSTALL_ACCEPTANCE_PASS');
})().catch((err) => { console.error(err); process.exit(1); });
"""
    completed = subprocess.run(  # noqa: S603
        [node, "-e", harness, str(script_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert completed.returncode == 0, completed.stderr or completed.stdout
    assert "JS_INSTALL_ACCEPTANCE_PASS" in completed.stdout
