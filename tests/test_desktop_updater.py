"""Синтетические тесты автопроверки, уведомлений и безопасной загрузки обновлений (Этап 12)."""

from __future__ import annotations

import hashlib
import io
import json
import os
import ssl
import subprocess
import threading
import time
import urllib.error
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from flask.testing import FlaskClient

from chimera.core.permissions import Role
from chimera.desktop import (
    MANIFEST_FILENAME,
    SIGNATURE_FILENAME,
    STARTUP_CHECK_DELAY_SECONDS,
    TRUSTED_GITHUB_REPOSITORY,
    UPDATE_STATUS_FILENAME,
    WINTRUST_SUCCESS,
    WINTRUST_UNTRUSTED_ROOT,
    AuthenticodeEvidence,
    DesktopUpdateManager,
    ManifestValidationError,
    PinnedEd25519Key,
    PublisherTrustError,
    PublisherTrustStatus,
    ReleaseMetadataError,
    TrustMode,
    TrustPolicy,
    TrustPolicyError,
    UpdateChannel,
    UpdateHttpError,
    UpdateOfflineError,
    UpdateTrustError,
    check_for_channel_update,
    cleanup_stale_downloads,
    create_secure_ssl_context,
    default_unconfigured_trust_policy,
    download_and_verify_update,
    extract_release_notes,
    fetch_github_releases,
    load_bundled_trust_policy,
    parse_release_manifest,
    serialize_release_manifest,
    sign_manifest_bytes,
    validate_github_release,
)
from chimera.desktop.launcher import DesktopController, ModeChooserApi
from chimera.desktop.update_trust import MAX_API_RESPONSE_BYTES
from chimera.desktop.updater import (
    _ApiRedirectHandler,
    _AssetRedirectHandler,
)
from chimera.desktop.window import _run_webview
from tests.conftest import World, csrf, login

SYNTHETIC_INSTALLER = b"MZ-stage12-synthetic-installer-" * 5000
SYNTHETIC_SHA256 = hashlib.sha256(SYNTHETIC_INSTALLER).hexdigest()
SYNTHETIC_SIZE = len(SYNTHETIC_INSTALLER)
CERT_FP = "a" * 64


class _FakeResponse:
    def __init__(self, data: bytes, *, chunk_error: BaseException | None = None) -> None:
        self._stream = io.BytesIO(data)
        self._chunk_error = chunk_error
        self._reads = 0

    def __enter__(self) -> _FakeResponse:
        return self

    def __exit__(self, *_args: object) -> None:
        return None

    def read(self, size: int = -1) -> bytes:
        self._reads += 1
        if self._chunk_error is not None and self._reads >= 2:
            raise self._chunk_error
        return self._stream.read(size)


def _signed_bundle(
    version: str = "0.2.0",
    *,
    channel: str = "stable",
    installer_bytes: bytes = SYNTHETIC_INSTALLER,
    body: str = "## Изменения\n- Улучшена стабильность.\n- Исправлены ошибки.",
) -> tuple[dict[str, Any], bytes, bytes, TrustPolicy]:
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
    release_item: dict[str, Any] = {
        "id": 200,
        "tag_name": tag,
        "draft": False,
        "prerelease": channel == "preview",
        "published_at": "2026-12-31T12:00:00Z",
        "html_url": f"https://github.com/{TRUSTED_GITHUB_REPOSITORY}/releases/tag/{tag}",
        "body": body,
        "assets": [
            {
                "id": 201,
                "name": name,
                "size": len(installer_bytes),
                "digest": f"sha256:{sha}",
                "browser_download_url": f"{base}/{name}",
            },
            {
                "id": 202,
                "name": MANIFEST_FILENAME,
                "size": len(manifest_bytes),
                "browser_download_url": f"{base}/{MANIFEST_FILENAME}",
            },
            {
                "id": 203,
                "name": SIGNATURE_FILENAME,
                "size": len(signature_bytes),
                "browser_download_url": f"{base}/{SIGNATURE_FILENAME}",
            },
        ],
    }
    return release_item, manifest_bytes, signature_bytes, policy


def _router(mapping: dict[str, Any]) -> Any:
    def opener(request: Any, _timeout: float) -> Any:
        url = request.full_url
        if url not in mapping:
            raise AssertionError(f"Unexpected URL requested: {url}")
        target = mapping[url]
        if isinstance(target, BaseException):
            raise target
        if isinstance(target, _FakeResponse):
            return target
        if callable(target):
            return target(request)
        return _FakeResponse(target)

    return opener


def _wait_until_settled(
    manager: DesktopUpdateManager,
    channel: str,
    *,
    timeout: float = 5.0,
) -> dict[str, object]:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        status = manager.get_status(channel)
        if status["state"] not in {"checking", "downloading"}:
            return status
        time.sleep(0.02)
    raise AssertionError(f"Updater did not settle in {timeout}s: {manager.get_status(channel)}")


# --- Политика, заметки, TLS и редиректы ---


def test_load_bundled_trust_policy_defaults_fail_closed(tmp_path: Path) -> None:
    empty = load_bundled_trust_policy(tmp_path)
    assert empty.require_mode is TrustMode.UNCONFIGURED
    assert empty.can_trust_updates is False

    policy_dir = tmp_path / "desktop"
    policy_dir.mkdir()
    (policy_dir / "trusted_update.json").write_text(
        json.dumps({"allow_unsigned_updates": True}),
        encoding="utf-8",
    )
    with pytest.raises(TrustPolicyError):
        load_bundled_trust_policy(tmp_path)


def test_extract_release_notes_sanitizes_and_summarizes() -> None:
    notes, summary = extract_release_notes(
        "# Выпуск 0.2.0\n\x00- Добавлен [раздел](https://example.test)\n- Исправлен вход\n"
    )
    assert "\x00" not in notes
    assert "Выпуск 0.2.0" in summary
    assert "https://example.test" not in summary
    assert extract_release_notes(None) == ("", "")


def test_tls_and_redirect_handlers_reject_downgrade_and_foreign_hosts() -> None:
    ctx = create_secure_ssl_context()
    assert ctx.verify_mode == ssl.CERT_REQUIRED
    assert ctx.check_hostname is True
    assert ctx.minimum_version >= ssl.TLSVersion.TLSv1_2

    bad_ctx = ssl.create_default_context()
    bad_ctx.check_hostname = False
    with pytest.raises(TrustPolicyError):
        fetch_github_releases(
            current_version="0.1.0",
            ssl_context=bad_ctx,
            http_open=_router({}),
        )

    api_handler = _ApiRedirectHandler()
    with pytest.raises(ReleaseMetadataError):
        api_handler.redirect_request(
            SimpleNamespace(),
            None,
            302,
            "Found",
            {},
            "https://evil.test/releases",  # type: ignore[arg-type]
        )

    asset_handler = _AssetRedirectHandler(
        default_unconfigured_trust_policy().allowed_download_hosts
    )
    with pytest.raises(ReleaseMetadataError):
        asset_handler.redirect_request(
            SimpleNamespace(),
            None,
            302,
            "Found",
            {},
            "http://objects.githubusercontent.com/a.exe",  # type: ignore[arg-type]
        )
    with pytest.raises(ReleaseMetadataError):
        asset_handler.redirect_request(
            SimpleNamespace(),
            None,
            302,
            "Found",
            {},
            "https://evil.test/a.exe",  # type: ignore[arg-type]
        )


# --- Проверка GitHub Releases API: ошибки сети, HTTP, JSON, пагинация ---


@pytest.mark.parametrize("code", [403, 404, 429, 500])
def test_fetch_github_releases_maps_http_errors(code: int) -> None:
    api_url = (
        f"https://api.github.com/repos/{TRUSTED_GITHUB_REPOSITORY}/releases?per_page=100&page=1"
    )
    err = urllib.error.HTTPError(api_url, code, "err", {}, None)  # type: ignore[arg-type]
    with pytest.raises(UpdateHttpError):
        fetch_github_releases(current_version="0.1.0", http_open=_router({api_url: err}))


def test_fetch_github_releases_offline_corrupt_and_oversized() -> None:
    api_url = (
        f"https://api.github.com/repos/{TRUSTED_GITHUB_REPOSITORY}/releases?per_page=100&page=1"
    )
    with pytest.raises(UpdateOfflineError):
        fetch_github_releases(
            current_version="0.1.0",
            http_open=_router({api_url: urllib.error.URLError("DNS error")}),
        )
    with pytest.raises(UpdateOfflineError):
        fetch_github_releases(
            current_version="0.1.0",
            http_open=_router({api_url: TimeoutError("timed out")}),
        )
    with pytest.raises(ReleaseMetadataError):
        fetch_github_releases(current_version="0.1.0", http_open=_router({api_url: b"{broken"}))
    with pytest.raises(ReleaseMetadataError):
        fetch_github_releases(current_version="0.1.0", http_open=_router({api_url: b"{}"}))
    with pytest.raises(ReleaseMetadataError):
        fetch_github_releases(
            current_version="0.1.0",
            http_open=_router({api_url: b" " * (MAX_API_RESPONSE_BYTES + 1)}),
        )


def test_fetch_github_releases_pagination_and_limit() -> None:
    item, _, _, _ = _signed_bundle("0.2.0")
    page1_url = (
        f"https://api.github.com/repos/{TRUSTED_GITHUB_REPOSITORY}/releases?per_page=100&page=1"
    )
    page2_url = (
        f"https://api.github.com/repos/{TRUSTED_GITHUB_REPOSITORY}/releases?per_page=100&page=2"
    )
    result = fetch_github_releases(
        current_version="0.1.0",
        http_open=_router(
            {
                page1_url: json.dumps([item] * 100).encode("utf-8"),
                page2_url: json.dumps([item]).encode("utf-8"),
            }
        ),
    )
    assert len(result) == 101

    full_pages = {
        (
            f"https://api.github.com/repos/{TRUSTED_GITHUB_REPOSITORY}"
            f"/releases?per_page=100&page={p}"
        ): json.dumps([item] * 100).encode("utf-8")
        for p in range(1, 11)
    }
    with pytest.raises(ReleaseMetadataError):
        fetch_github_releases(current_version="0.1.0", http_open=_router(full_pages))


# --- Каналы, отсутствие обновления, offline, snooze, коалесцинг ---


def test_manager_check_available_current_offline_and_snooze(tmp_path: Path) -> None:
    now = datetime(2026, 12, 31, 12, 0, tzinfo=UTC)
    item, manifest_bytes, sig_bytes, policy = _signed_bundle("0.2.0")
    api_url = (
        f"https://api.github.com/repos/{TRUSTED_GITHUB_REPOSITORY}/releases?per_page=100&page=1"
    )
    base = f"https://github.com/{TRUSTED_GITHUB_REPOSITORY}/releases/download/v0.2.0"
    routes = {
        api_url: json.dumps([item]).encode("utf-8"),
        f"{base}/{MANIFEST_FILENAME}": manifest_bytes,
        f"{base}/{SIGNATURE_FILENAME}": sig_bytes,
    }
    cfg_dir = tmp_path / "cfg"
    manager = DesktopUpdateManager(
        config_dir=cfg_dir,
        current_version="0.1.0",
        trust_policy=policy,
        http_open=_router(routes),
        clock=lambda: now,
    )
    manager.check("stable")
    status = _wait_until_settled(manager, "stable")
    assert status["state"] == "available"
    assert status["version"] == "0.2.0"
    assert status["dismissed"] is False
    assert status["last_checked_at"] == "2026-12-31T12:00:00Z"
    assert status["ready_for_install"] is False
    assert status["install_supported"] is False
    assert "download_url" not in status

    # Отложить уведомление: сохраняется отдельно от client-config.json.
    dismissed = manager.dismiss_notice("stable")
    assert dismissed["dismissed"] is True
    assert not (cfg_dir / "client-config.json").exists()
    assert (cfg_dir / "updates" / UPDATE_STATUS_FILENAME).is_file()

    # Перезагрузка менеджера сохраняет отложенное уведомление на 24 часа.
    reloaded = DesktopUpdateManager(
        config_dir=cfg_dir,
        current_version="0.1.0",
        trust_policy=policy,
        http_open=_router(routes),
        clock=lambda: now + timedelta(hours=1),
    )
    assert reloaded.get_status("stable")["last_checked_at"] == "2026-12-31T12:00:00Z"
    reloaded.check("stable")
    assert _wait_until_settled(reloaded, "stable")["dismissed"] is True

    # Через 25 часов уведомление снова активно.
    later = DesktopUpdateManager(
        config_dir=cfg_dir,
        current_version="0.1.0",
        trust_policy=policy,
        http_open=_router(routes),
        clock=lambda: now + timedelta(hours=25),
    )
    later.check("stable")
    assert _wait_until_settled(later, "stable")["dismissed"] is False

    # Равная версия -> current (без отката).
    same_mgr = DesktopUpdateManager(
        config_dir=cfg_dir,
        current_version="0.2.0",
        trust_policy=policy,
        http_open=_router(routes),
        clock=lambda: now,
    )
    same_mgr.check("stable")
    assert _wait_until_settled(same_mgr, "stable")["state"] == "current"

    # Офлайн не является фатальной ошибкой приложения.
    offline_mgr = DesktopUpdateManager(
        config_dir=cfg_dir,
        current_version="0.1.0",
        trust_policy=policy,
        http_open=_router({api_url: TimeoutError("offline")}),
        clock=lambda: now,
    )
    offline_mgr.check("stable")
    offline_status = _wait_until_settled(offline_mgr, "stable")
    assert offline_status["state"] == "offline"
    assert offline_status["ready_for_install"] is False

    # Неизвестный канал отклоняется.
    for bad_channel in ("nightly", "../stable", "beta"):
        with pytest.raises(ValueError, match="Неизвестный канал"):
            manager.check(bad_channel)


def test_corrupt_update_status_file_is_ignored_safely(tmp_path: Path) -> None:
    updates = tmp_path / "cfg" / "updates"
    updates.mkdir(parents=True)
    (updates / UPDATE_STATUS_FILENAME).write_text("{bad json", encoding="utf-8")
    manager = DesktopUpdateManager(
        config_dir=tmp_path / "cfg",
        current_version="0.1.0",
        trust_policy=default_unconfigured_trust_policy(),
    )
    assert manager.get_status("stable")["last_checked_at"] == ""


def test_parallel_check_coalesces_and_download_requires_available(tmp_path: Path) -> None:
    entered = threading.Event()
    release_gate = threading.Event()
    call_count = 0

    def slow_open(_req: Any, _timeout: float) -> _FakeResponse:
        nonlocal call_count
        call_count += 1
        entered.set()
        release_gate.wait(timeout=3.0)
        return _FakeResponse(b"[]")

    manager = DesktopUpdateManager(
        config_dir=tmp_path / "cfg",
        current_version="0.1.0",
        trust_policy=default_unconfigured_trust_policy(),
        http_open=slow_open,
    )
    # До проверки скачивание игнорируется (нет автоскачивания).
    assert manager.download("stable")["state"] == "idle"
    manager.check("stable")
    assert entered.wait(timeout=2.0)
    assert manager.check("stable")["state"] == "checking"
    assert call_count == 1
    release_gate.set()
    assert _wait_until_settled(manager, "stable")["state"] == "current"


# --- Потоковая безопасная загрузка и проверка издателя ---


def test_download_verified_ed25519_with_progress_and_no_path_leak(tmp_path: Path) -> None:
    item, manifest_bytes, sig_bytes, policy = _signed_bundle("0.2.0")
    api_url = (
        f"https://api.github.com/repos/{TRUSTED_GITHUB_REPOSITORY}/releases?per_page=100&page=1"
    )
    base = f"https://github.com/{TRUSTED_GITHUB_REPOSITORY}/releases/download/v0.2.0"
    routes = {
        api_url: json.dumps([item]).encode("utf-8"),
        f"{base}/{MANIFEST_FILENAME}": manifest_bytes,
        f"{base}/{SIGNATURE_FILENAME}": sig_bytes,
        f"{base}/Chimera-Setup-0.2.0.exe": SYNTHETIC_INSTALLER,
    }
    cfg_dir = tmp_path / "cfg"
    manager = DesktopUpdateManager(
        config_dir=cfg_dir,
        current_version="0.1.0",
        trust_policy=policy,
        http_open=_router(routes),
    )
    manager.check("stable")
    assert _wait_until_settled(manager, "stable")["state"] == "available"
    manager.download("stable")
    done = _wait_until_settled(manager, "stable")
    assert done["state"] == "downloaded"
    assert done["percent"] == 100
    assert done["downloaded"] == SYNTHETIC_SIZE
    assert done["ready_for_install"] is True
    assert done["publisher_status"] == PublisherTrustStatus.TRUSTED_DETACHED_ED25519.value
    assert done["install_supported"] is False
    assert str(cfg_dir) not in json.dumps(done)

    staged = cfg_dir / "updates" / "staging" / "Chimera-Setup-0.2.0.exe"
    assert staged.is_file()
    assert staged.read_bytes() == SYNTHETIC_INSTALLER


def test_download_authenticode_verified_and_untrusted_rejected(tmp_path: Path) -> None:
    item, manifest_bytes, sig_bytes, _ = _signed_bundle("0.2.0")
    policy = TrustPolicy(
        require_mode=TrustMode.AUTHENTICODE,
        authenticode_cert_sha256=(CERT_FP,),
    )
    api_url = (
        f"https://api.github.com/repos/{TRUSTED_GITHUB_REPOSITORY}/releases?per_page=100&page=1"
    )
    base = f"https://github.com/{TRUSTED_GITHUB_REPOSITORY}/releases/download/v0.2.0"
    routes = {
        api_url: json.dumps([item]).encode("utf-8"),
        f"{base}/{MANIFEST_FILENAME}": manifest_bytes,
        f"{base}/{SIGNATURE_FILENAME}": sig_bytes,
        f"{base}/Chimera-Setup-0.2.0.exe": SYNTHETIC_INSTALLER,
    }
    candidate = check_for_channel_update(
        current_version="0.1.0",
        channel=UpdateChannel.STABLE,
        policy=policy,
        http_open=_router(routes),
    )
    assert candidate is not None
    # При переданном валидном sig_bytes вместе с Authenticode ожидается совпадение политики:
    # передаём candidate без sig_bytes для проверки чистого Authenticode-пути.
    from dataclasses import replace

    auth_only_candidate = replace(candidate, signature_bytes=None)
    path, verdict = download_and_verify_update(
        auth_only_candidate,
        current_version="0.1.0",
        config_dir=tmp_path / "ok",
        policy=policy,
        http_open=_router(routes),
        authenticode_inspector=lambda _p: AuthenticodeEvidence(True, CERT_FP, WINTRUST_SUCCESS),
    )
    assert path.is_file()
    assert verdict.status is PublisherTrustStatus.TRUSTED_AUTHENTICODE

    with pytest.raises(PublisherTrustError):
        download_and_verify_update(
            auth_only_candidate,
            current_version="0.1.0",
            config_dir=tmp_path / "bad",
            policy=policy,
            http_open=_router(routes),
            authenticode_inspector=lambda _p: AuthenticodeEvidence(
                True, CERT_FP, WINTRUST_UNTRUSTED_ROOT
            ),
        )
    assert list((tmp_path / "bad" / "updates" / "staging").iterdir()) == []


def test_download_rejects_unsigned_corrupt_oversized_aborted_and_low_space(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    item, manifest_bytes, sig_bytes, policy = _signed_bundle("0.2.0")
    api_url = (
        f"https://api.github.com/repos/{TRUSTED_GITHUB_REPOSITORY}/releases?per_page=100&page=1"
    )
    base = f"https://github.com/{TRUSTED_GITHUB_REPOSITORY}/releases/download/v0.2.0"
    meta_routes = {
        api_url: json.dumps([item]).encode("utf-8"),
        f"{base}/{MANIFEST_FILENAME}": manifest_bytes,
        f"{base}/{SIGNATURE_FILENAME}": sig_bytes,
    }
    candidate = check_for_channel_update(
        current_version="0.1.0",
        channel=UpdateChannel.STABLE,
        policy=policy,
        http_open=_router(meta_routes),
    )
    assert candidate is not None
    exe_url = f"{base}/Chimera-Setup-0.2.0.exe"

    # 1. Неподписанная политика (UNCONFIGURED) отклоняется даже при верном SHA-256.
    cfg_unsigned = tmp_path / "unsigned"
    with pytest.raises(PublisherTrustError):
        download_and_verify_update(
            candidate,
            current_version="0.1.0",
            config_dir=cfg_unsigned,
            policy=default_unconfigured_trust_policy(),
            http_open=_router({exe_url: SYNTHETIC_INSTALLER}),
        )
    assert list((cfg_unsigned / "updates" / "staging").iterdir()) == []

    # 2. Несовпадающий SHA-256, обрыв, превышение размера.
    bad_bodies = [
        b"X" * SYNTHETIC_SIZE,
        SYNTHETIC_INSTALLER[:100],
        SYNTHETIC_INSTALLER + b"EXTRA",
    ]
    for idx, body in enumerate(bad_bodies):
        cfg = tmp_path / f"bad-{idx}"
        with pytest.raises(ManifestValidationError):
            download_and_verify_update(
                candidate,
                current_version="0.1.0",
                config_dir=cfg,
                policy=policy,
                http_open=_router({exe_url: body}),
            )
        assert list((cfg / "updates" / "staging").iterdir()) == []

    # 3. Обрыв сети в середине загрузки.
    cfg_abort = tmp_path / "abort"
    with pytest.raises(UpdateOfflineError):
        download_and_verify_update(
            candidate,
            current_version="0.1.0",
            config_dir=cfg_abort,
            policy=policy,
            http_open=_router(
                {exe_url: _FakeResponse(SYNTHETIC_INSTALLER, chunk_error=TimeoutError("reset"))}
            ),
        )
    assert list((cfg_abort / "updates" / "staging").iterdir()) == []

    # 4. Нехватка свободного места.
    cfg_space = tmp_path / "space"
    monkeypatch.setattr(
        "chimera.desktop.updater.shutil.disk_usage",
        lambda _path: SimpleNamespace(free=1024),
    )
    with pytest.raises(UpdateTrustError, match="свободного места"):
        download_and_verify_update(
            candidate,
            current_version="0.1.0",
            config_dir=cfg_space,
            policy=policy,
            http_open=_router({exe_url: SYNTHETIC_INSTALLER}),
        )


def test_cleanup_stale_downloads_preserves_profile_files(tmp_path: Path) -> None:
    cfg = tmp_path / "cfg"
    staging = cfg / "updates" / "staging"
    staging.mkdir(parents=True)
    old_part = staging / ".Chimera-Setup-0.2.0.part"
    old_part.write_bytes(b"partial")
    fresh_exe = staging / "Chimera-Setup-0.2.0.exe"
    fresh_exe.write_bytes(b"fresh")
    old_ts = time.time() - 48 * 3600
    os.utime(old_part, (old_ts, old_ts))

    db_file = cfg / "chimera.db"
    db_file.write_bytes(b"db-sentinel")
    removed = cleanup_stale_downloads(cfg, max_age_seconds=24 * 3600)
    assert removed == 1
    assert not old_part.exists()
    assert fresh_exe.exists()
    assert db_file.read_bytes() == b"db-sentinel"


def test_staging_rejects_symlink_or_junction(tmp_path: Path) -> None:
    cfg = tmp_path / "cfg"
    updates = cfg / "updates"
    updates.mkdir(parents=True)
    target = tmp_path / "outside"
    target.mkdir()
    link = updates / "staging"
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

    item, manifest_bytes, sig_bytes, policy = _signed_bundle("0.2.0")
    release = validate_github_release(item, channel=UpdateChannel.STABLE)
    from chimera.desktop.updater import UpdateCandidate

    candidate = UpdateCandidate(
        channel=UpdateChannel.STABLE,
        release=release,
        manifest_bytes=manifest_bytes,
        signature_bytes=sig_bytes,
    )
    with pytest.raises(ManifestValidationError):
        download_and_verify_update(
            candidate,
            current_version="0.1.0",
            config_dir=cfg,
            policy=policy,
            http_open=_router({release.installer.url: SYNTHETIC_INSTALLER}),
        )


# --- Отложенный неблокирующий запуск и --skip-update ---


def test_window_startup_schedules_delayed_update_check_and_respects_skip(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    timers: list[Any] = []

    class _FakeTimer:
        def __init__(self, interval: float, fn: Any) -> None:
            self.interval = interval
            self.fn = fn
            self.daemon = False
            self.started = False
            self.cancelled = False
            timers.append(self)

        def start(self) -> None:
            self.started = True

        def cancel(self) -> None:
            self.cancelled = True

    class _FakeEvents:
        def __init__(self) -> None:
            self.closing = self
            self.loaded = self

        def __iadd__(self, _handler: Any) -> _FakeEvents:
            return self

    class _FakeWindow:
        def __init__(self) -> None:
            self.events = _FakeEvents()
            self.urls: list[str] = []

        def load_url(self, url: str) -> None:
            self.urls.append(url)

        def get_current_url(self) -> str:
            return self.urls[-1] if self.urls else ""

        def evaluate_js(self, _script: str) -> None:
            return None

        def destroy(self) -> None:
            return None

    fake_window = _FakeWindow()

    class _FakeWebView:
        @staticmethod
        def create_window(*_args: Any, **_kwargs: Any) -> _FakeWindow:
            return fake_window

        @staticmethod
        def start(bootstrap: Any, gui: str | None = None) -> None:
            bootstrap()

    monkeypatch.setattr("chimera.desktop.window.sys.platform", "linux")
    monkeypatch.setitem(__import__("sys").modules, "webview", _FakeWebView)
    monkeypatch.setattr("chimera.desktop.window.threading.Timer", _FakeTimer)

    code = _run_webview(tmp_path / "cfg1", tmp_path / "data1", force_chooser=True)
    assert code == 0
    assert len(timers) == 1
    assert timers[0].interval == STARTUP_CHECK_DELAY_SECONDS
    assert timers[0].started is True
    assert timers[0].cancelled is True

    timers.clear()
    code_skip = _run_webview(
        tmp_path / "cfg2",
        tmp_path / "data2",
        force_chooser=True,
        skip_update=True,
    )
    assert code_skip == 0
    assert timers == []


# --- «О приложении» и безопасность моста ---


def test_about_page_for_anonymous_and_all_roles(client: FlaskClient, world: World) -> None:
    anon = client.get("/about")
    assert anon.status_code == 302
    assert "/login" in anon.headers["Location"]

    for role in Role:
        login(client, world.college.users[role].username)
        response = client.get("/about")
        assert response.status_code == 200
        html = response.get_data(as_text=True)
        assert "О приложении" in html
        assert 'data-update-card="stable"' in html
        assert 'data-update-card="preview"' in html
        assert "desktop-updater.js" in html
        assert "script-src 'self'" in response.headers["Content-Security-Policy"]
        assert "unsafe-inline" not in response.headers["Content-Security-Policy"]
        assert "Скачать обновление" in html
        assert "Напомнить позже" in html
        logout = client.post("/logout", data={"csrf_token": csrf(client, "/about")})
        assert logout.status_code == 302


def test_mode_chooser_api_update_bridge_disabled_without_manager(tmp_path: Path) -> None:
    ctrl = DesktopController(config_dir=tmp_path / "cfg", data_dir=tmp_path / "data")
    api = ModeChooserApi(ctrl)
    assert api.get_update_status()["state"] == "disabled"
    assert api.get_update_channels()["stable"]["install_supported"] is False
    assert api.check_for_update("stable")["state"] == "disabled"
    assert api.download_update("stable")["state"] == "disabled"
    assert api.dismiss_update_notice("stable")["state"] == "disabled"
