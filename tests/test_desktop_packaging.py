"""Тесты упаковки Windows Desktop EXE, установщика и защит среды выполнения (Этап 10)."""

from __future__ import annotations

import json
import logging
import os
import subprocess
import sys
from pathlib import Path

import pytest

from chimera.core import config as core_config
from chimera.core import metadata as core_metadata
from chimera.core.config import ConfigError
from chimera.desktop import (
    APP_MUTEX_NAME,
    WEBVIEW2_DOWNLOAD_URL,
    ClientConfigError,
    SingleInstanceGuard,
    close_desktop_logging,
    configure_desktop_logging,
    detect_webview2_version,
    instance_names,
    is_webview2_available,
    sanitize_diagnostic_text,
    verify_bundled_resources,
)
from chimera.desktop import config as desktop_config
from chimera.desktop.chooser_web import create_chooser_app
from chimera.desktop.diagnostics import LOGGER_NAME
from chimera.desktop.launcher import DesktopController
from chimera.desktop.window import _run_webview, run_desktop_client
from desktop import release_tools

ROOT = Path(__file__).resolve().parents[1]


def test_detect_webview2_version_checks_hklm_and_hkcu() -> None:
    def missing(_hive: str, _subkey: str, _name: str) -> str | None:
        return None

    assert detect_webview2_version(registry_reader=missing) is None
    assert is_webview2_available(registry_reader=missing) is False

    def zero_only(_hive: str, _subkey: str, _name: str) -> str | None:
        return "0.0.0.0"  # noqa: S104

    assert detect_webview2_version(registry_reader=zero_only) is None

    def hkcu_only(hive: str, _subkey: str, _name: str) -> str | None:
        return "132.0.2957.115" if hive == "HKCU" else None

    assert detect_webview2_version(registry_reader=hkcu_only) == "132.0.2957.115"
    assert is_webview2_available(registry_reader=hkcu_only) is True


def test_run_webview_reports_missing_webview2_on_windows(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    errors: list[tuple[str, str]] = []
    monkeypatch.setattr("chimera.desktop.window.sys.platform", "win32")
    monkeypatch.setattr("chimera.desktop.window.is_webview2_available", lambda: False)
    monkeypatch.setattr(
        "chimera.desktop.window.show_native_error",
        lambda title, msg: errors.append((title, msg)),
    )

    code = _run_webview(tmp_path / "cfg", tmp_path / "data", force_chooser=False)
    assert code == 3
    assert len(errors) == 1
    assert "WebView2" in errors[0][1]
    assert WEBVIEW2_DOWNLOAD_URL in errors[0][1]


def test_instance_names_and_single_instance_guard(tmp_path: Path) -> None:
    default_mutex, default_event = instance_names(tmp_path, custom_config_dir=False)
    assert default_mutex == APP_MUTEX_NAME
    assert default_event == "ChimeraDesktopClientActivate"

    scoped_mutex_a, scoped_event_a = instance_names(tmp_path / "a", custom_config_dir=True)
    scoped_mutex_b, _ = instance_names(tmp_path / "b", custom_config_dir=True)
    assert scoped_mutex_a.startswith(f"{APP_MUTEX_NAME}-")
    assert scoped_event_a.startswith("ChimeraDesktopClientActivate-")
    assert scoped_mutex_a != scoped_mutex_b

    cfg_dir = tmp_path / "profile"
    first = SingleInstanceGuard(cfg_dir, custom_config_dir=True)
    second = SingleInstanceGuard(cfg_dir, custom_config_dir=True)
    assert first.acquire() is True
    try:
        assert second.acquire() is False
    finally:
        second.release()
        first.release()

    third = SingleInstanceGuard(cfg_dir, custom_config_dir=True)
    assert third.acquire() is True
    third.release()


def test_sanitize_diagnostic_text_redacts_secrets_and_pii() -> None:
    sample = (
        "https://alice:hunter2@chimera.example.ru/login?token=abc123#frag "
        "Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig "
        "secret_key=supersecret password:myPassword "
        "gAAAAABnTestFernetToken1234567890abcdef "
        "mail=ivan.petrov@example.org snils=123-456-789 01 passport=4501 123456 "
        r"path=C:\Users\Ivan\AppData\Local\Chimera\chimera.db "
        "unix=/home/ivan/.local/share/Chimera"
    )
    cleaned = sanitize_diagnostic_text(sample)
    for forbidden in (
        "alice:hunter2",
        "abc123",
        "frag",
        "eyJhbGciOiJIUzI1NiJ9",
        "supersecret",
        "myPassword",
        "gAAAAABnTestFernetToken",
        "ivan.petrov@example.org",
        "123-456-789 01",
        "4501 123456",
        r"C:\Users\Ivan",
        "/home/ivan",
    ):
        assert forbidden not in cleaned
    assert "<USER_PROFILE>" in cleaned
    assert "***@***" in cleaned


def test_desktop_logging_strips_tracebacks_and_rejects_bundle_dir(tmp_path: Path) -> None:
    log_path = configure_desktop_logging(tmp_path / "cfg")
    assert log_path is not None
    logger = logging.getLogger(LOGGER_NAME)
    try:
        raise RuntimeError("boom secret_key=verysecret 123-456-789 01")
    except RuntimeError:
        logger.exception("Failure for user@example.org")
    close_desktop_logging()

    content = log_path.read_text(encoding="utf-8")
    assert "Traceback" not in content
    assert "verysecret" not in content
    assert "123-456-789 01" not in content
    assert "user@example.org" not in content
    assert "Failure for ***@***" in content

    # Каталог сборки отклоняется.
    assert configure_desktop_logging(ROOT / "dist") is None


def test_desktop_logging_rejects_symlink_or_junction(tmp_path: Path) -> None:
    link = tmp_path / "log-link"
    target = tmp_path / "target"
    target.mkdir()
    try:
        link.symlink_to(target, target_is_directory=True)
    except OSError:
        if os.name != "nt":
            raise
        result = subprocess.run(  # noqa: S603
            [
                str(Path(os.environ["SYSTEMROOT"]) / "System32/cmd.exe"),
                "/d",
                "/c",
                "mklink",
                "/J",
                str(link),
                str(target),
            ],
            capture_output=True,
            check=False,
        )
        if result.returncode:
            pytest.skip("Windows не разрешила создание ссылки или junction на тестовом томе")
    assert configure_desktop_logging(link) is None


def test_frozen_install_dir_rejected_and_version_read_from_meipass(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake_bundle = tmp_path / "meipass"
    fake_bundle.mkdir()
    (fake_bundle / "VERSION").write_text("9.8.7\n", encoding="utf-8")
    fake_install = tmp_path / "Program Files" / "Chimera"
    fake_install.mkdir(parents=True)
    fake_exe = fake_install / "Chimera.exe"

    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "_MEIPASS", str(fake_bundle), raising=False)
    monkeypatch.setattr(sys, "executable", str(fake_exe))

    core_metadata.app_version.cache_clear()
    try:
        assert core_metadata.app_version() == "9.8.7"
    finally:
        core_metadata.app_version.cache_clear()

    with pytest.raises(ConfigError, match="установщика"):
        core_config._check_desktop_location(fake_install / "data", name="CHIMERA_DATA_DIR")

    with pytest.raises(ClientConfigError, match="каталоге программы"):
        desktop_config._check_not_bundle_dir(fake_install / "client-config.json")


def test_chooser_serves_setup_html_alias(tmp_path: Path) -> None:
    controller = DesktopController(config_dir=tmp_path / "cfg", data_dir=tmp_path / "data")
    app = create_chooser_app(controller, authority="127.0.0.1:59300")
    client = app.test_client()
    resp = client.get("/setup.html", base_url="http://127.0.0.1:59300")
    assert resp.status_code == 200
    assert "script-src 'self'" in resp.headers["Content-Security-Policy"]
    assert "Работать на этом компьютере" in resp.get_data(as_text=True)


def test_verify_bundled_resources_and_cli_smoke_modes(tmp_path: Path) -> None:
    resources = verify_bundled_resources()
    assert resources["ok"] is True
    assert resources["missing"] == []

    build_info_file = tmp_path / "build-info.json"
    code = run_desktop_client(["--build-info-file", str(build_info_file)])
    assert code == 0
    build_info = json.loads(build_info_file.read_text(encoding="utf-8"))
    assert build_info["version"] == release_tools.read_version()
    assert build_info["resources"]["ok"] is True

    smoke_dir = tmp_path / "smoke"
    result_file = tmp_path / "smoke-result.json"
    smoke_code = run_desktop_client(
        ["--smoke-test-dir", str(smoke_dir), "--smoke-result-file", str(result_file)]
    )
    assert smoke_code == 0
    smoke_result = json.loads(result_file.read_text(encoding="utf-8"))
    assert smoke_result["ok"] is True
    checks = smoke_result["checks"]
    assert checks["bundle_dir_rejected"] is True
    assert checks["first_run_http_status"] == 200
    assert checks["backend_stopped_port_closed"] is True
    assert checks["reopen_http_status"] == 200
    assert checks["future_revision_rejected"] is True
    assert checks["future_db_unchanged"] is True
    assert checks["diagnostics_redacted"] is True


def test_inno_setup_script_and_release_tools(tmp_path: Path) -> None:
    iss = (ROOT / "desktop" / "Chimera.iss").read_text(encoding="utf-8")
    assert "AppMutex=ChimeraDesktopClient" in iss
    assert "ArchitecturesAllowed=x64compatible" in iss
    assert "ArchitecturesInstallIn64BitMode=x64compatible" in iss
    assert "PrivilegesRequired=lowest" in iss
    assert "Russian.isl" in iss
    assert "Manticore" not in iss
    assert "[UninstallDelete]" not in iss
    install_delete_section = iss.split("[InstallDelete]", 1)[1].split("[", 1)[0]
    assert (
        "LOCALAPPDATA" not in install_delete_section.upper()
        or ";" in (install_delete_section.split("LOCALAPPDATA", 1)[0].splitlines()[-1])
    )
    assert "chimera.db" not in install_delete_section.lower()

    meta_path = tmp_path / "build-metadata.json"
    payload = release_tools.generate_build_metadata(
        "0.1.0", head="0001", commit="a" * 40, output_path=meta_path
    )
    assert payload == {"version": "0.1.0", "migration_head": "0001", "commit": "a" * 40}
    assert json.loads(meta_path.read_text(encoding="utf-8")) == payload

    fake_root = tmp_path / "repo"
    (fake_root / "dist" / "installer").mkdir(parents=True)
    exe_file = fake_root / "dist" / "Chimera.exe"
    installer_file = fake_root / "dist" / "installer" / "Chimera-Setup-0.1.0.exe"
    exe_file.write_bytes(b"MZ-fake-exe")
    installer_file.write_bytes(b"MZ-fake-installer")
    checksums = release_tools.generate_checksums("0.1.0", root=fake_root)
    text = checksums.read_text(encoding="ascii")
    assert "Chimera.exe" in text
    assert "Chimera-Setup-0.1.0.exe" in text
