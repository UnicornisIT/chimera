"""Неблокирующая проверка обновлений Windows-клиента и безопасная загрузка.

Модуль реализует проверку релизов закреплённого репозитория
``UnicornisIT/chimera`` (каналы ``stable`` и ``preview``), сохранение времени
последней проверки и отложенных уведомлений отдельно от ``client-config.json``,
а также потоковую загрузку установщика в защищённый временный каталог с
обязательной проверкой размера, SHA-256 и подлинности издателя по ADR-0001.

Запуск установщика на данном этапе намеренно не выполняется.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import os
import re
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from collections.abc import Callable, Mapping
from contextlib import suppress
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from chimera.desktop.config import ClientConfigError, _check_not_bundle_dir, _reject_links
from chimera.desktop.runtime import bundle_root
from chimera.desktop.update_install import (
    confirm_native_install,
    is_install_in_progress,
    launch_installer_after_exit,
    verify_staged_installer_for_install,
)
from chimera.desktop.update_trust import (
    MAX_API_RESPONSE_BYTES,
    MAX_MANIFEST_BYTES,
    MAX_SIGNATURE_BYTES,
    TRUSTED_API_HOST,
    TRUSTED_GITHUB_REPOSITORY,
    AuthenticodeEvidence,
    GitHubReleaseMetadata,
    ManifestValidationError,
    PublisherTrustError,
    ReleaseMetadataError,
    RollbackError,
    TrustMode,
    TrustPolicy,
    TrustPolicyError,
    TrustVerdict,
    UpdateChannel,
    UpdateTrustError,
    check_rollback_protection,
    cross_validate_release_and_manifest,
    default_channel_for_version,
    default_unconfigured_trust_policy,
    evaluate_update_trust,
    is_newer_version,
    parse_release_manifest,
    parse_trust_policy,
    select_release_candidate,
    validate_download_redirect_url,
    validate_release_asset_url,
    validate_tls_context,
)

DEFAULT_CHECK_TIMEOUT_SECONDS = 8.0
DEFAULT_DOWNLOAD_TIMEOUT_SECONDS = 30.0
STARTUP_CHECK_DELAY_SECONDS = 4.0
MAX_GITHUB_RELEASE_PAGES = 10
MAX_RELEASE_NOTES_CHARS = 4000
MAX_SUMMARY_CHARS = 240
DOWNLOAD_CHUNK_BYTES = 64 * 1024
MIN_FREE_SPACE_HEADROOM_BYTES = 64 * 1024 * 1024
SNOOZE_DURATION = timedelta(hours=24)
STALE_DOWNLOAD_MAX_AGE_SECONDS = 24 * 60 * 60

TRUST_POLICY_REL_PATHS: tuple[Path, ...] = (
    Path("desktop") / "trusted_update.json",
    Path("trusted_update.json"),
)
UPDATE_STATUS_FILENAME = "update-status.json"
UPDATE_STATUS_SCHEMA_VERSION = 1
_UPDATES_DIR_NAME = "updates"
_STAGING_DIR_NAME = "staging"
_WINTRUST_NO_SIGNATURE = 0x800B0100
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_MARKDOWN_PREFIX_RE = re.compile(r"^\s*(?:#{1,6}\s+|[-*+]\s+|\d+[.)]\s+|>\s*)")
_MARKDOWN_LINK_RE = re.compile(r"\[([^\]]+)\]\([^)]+\)")

HttpOpenCallable = Callable[[urllib.request.Request, float], Any]
AuthenticodeInspector = Callable[[Path], AuthenticodeEvidence]
ProgressCallback = Callable[[int, int], None]
InstallConfirmCallback = Callable[[str], bool]
InstallLauncherCallback = Callable[[Path, str, str], None]

log = logging.getLogger("chimera.desktop")


class UpdateOfflineError(UpdateTrustError):
    """Нет сети или превышен таймаут обращения к источнику обновлений."""


class UpdateHttpError(UpdateTrustError):
    """Источник обновлений вернул HTTP-ошибку (403, 404, 429, 5xx и т. п.)."""


def load_bundled_trust_policy(root: Path | None = None) -> TrustPolicy:
    """Читает встроенную политику доверия из каталога сборки.

    Если файл политики отсутствует, возвращается fail-closed режим
    ``TrustMode.UNCONFIGURED``. Пользовательские каталоги, переменные окружения
    и ``client-config.json`` никогда не используются как источник политики.
    """
    base = (root if root is not None else bundle_root()).resolve()
    for rel in TRUST_POLICY_REL_PATHS:
        candidate = base / rel
        if not candidate.is_file():
            continue
        try:
            raw = candidate.read_bytes()
        except OSError:
            raise TrustPolicyError("Не удалось прочитать встроенную политику доверия.") from None
        return parse_trust_policy(raw)
    return default_unconfigured_trust_policy()


def create_secure_ssl_context() -> ssl.SSLContext:
    """Создаёт строгий TLS 1.2+ контекст с обязательной проверкой сертификата и хоста."""
    context = ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.verify_mode = ssl.CERT_REQUIRED
    context.check_hostname = True
    validate_tls_context(context)
    return context


class _ApiRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> urllib.request.Request | None:
        parsed = urlsplit(newurl)
        if (
            parsed.scheme.lower() != "https"
            or (parsed.hostname or "").lower() != TRUSTED_API_HOST
            or parsed.port not in (None, 443)
            or parsed.username is not None
            or parsed.password is not None
        ):
            raise ReleaseMetadataError(
                "Источник обновлений попытался перенаправить запрос на недоверенный адрес."
            )
        return super().redirect_request(req, fp, code, msg, headers, newurl)


class _AssetRedirectHandler(urllib.request.HTTPRedirectHandler):
    def __init__(self, allowed_hosts: tuple[str, ...]) -> None:
        super().__init__()
        self._allowed_hosts = allowed_hosts

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> urllib.request.Request | None:
        validate_download_redirect_url(newurl, allowed_hosts=self._allowed_hosts)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _open_secure(
    request: urllib.request.Request,
    *,
    timeout: float,
    redirect_handler: urllib.request.HTTPRedirectHandler,
    ssl_context: ssl.SSLContext | None,
    http_open: HttpOpenCallable | None,
) -> Any:
    context = create_secure_ssl_context() if ssl_context is None else ssl_context
    validate_tls_context(context)
    if http_open is not None:
        return http_open(request, timeout)
    opener = urllib.request.build_opener(
        redirect_handler,
        urllib.request.HTTPSHandler(context=context),
    )
    return opener.open(request, timeout=timeout)


def _http_error_message(code: int) -> str:
    messages = {
        403: "Доступ к сведениям о релизах временно ограничен. Повторите проверку позже.",
        404: "Опубликованные релизы Chimera пока не найдены.",
        429: "Превышен лимит запросов к серверу обновлений. Повторите проверку позже.",
    }
    return messages.get(
        code,
        f"Сервер обновлений временно недоступен (код HTTP {code}).",
    )


def _read_bounded(response: Any, max_bytes: int, error_cls: type[UpdateTrustError]) -> bytes:
    raw = response.read(max_bytes + 1)
    if not isinstance(raw, (bytes, bytearray)):
        raise error_cls("Получен некорректный ответ от сервера обновлений.")
    if len(raw) > max_bytes:
        raise error_cls("Ответ сервера обновлений превышает допустимый размер.")
    return bytes(raw)


def _handle_transport_error(exc: BaseException, *, context_label: str) -> UpdateTrustError:
    if isinstance(exc, UpdateTrustError):
        return exc
    if isinstance(exc, urllib.error.HTTPError):
        return UpdateHttpError(_http_error_message(int(exc.code)))
    if isinstance(exc, ssl.SSLError):
        return TrustPolicyError(
            "Не удалось подтвердить защищённое TLS-соединение с сервером обновлений."
        )
    if isinstance(exc, urllib.error.URLError):
        reason = getattr(exc, "reason", None)
        if isinstance(reason, ssl.SSLError):
            return TrustPolicyError(
                "Не удалось подтвердить защищённое TLS-соединение с сервером обновлений."
            )
        return UpdateOfflineError(
            f"Нет подключения к серверу обновлений ({context_label}). "
            "Приложение продолжит работу в обычном режиме."
        )
    if isinstance(exc, (TimeoutError, OSError)):
        return UpdateOfflineError(
            f"Не удалось получить ответ от сервера обновлений ({context_label}). "
            "Приложение продолжит работу в обычном режиме."
        )
    return ReleaseMetadataError("Не удалось обработать ответ сервера обновлений.")


def fetch_github_releases(
    *,
    current_version: str,
    timeout: float = DEFAULT_CHECK_TIMEOUT_SECONDS,
    ssl_context: ssl.SSLContext | None = None,
    http_open: HttpOpenCallable | None = None,
) -> list[dict[str, Any]]:
    """Загружает страницы опубликованных релизов закреплённого репозитория GitHub."""
    items: list[dict[str, Any]] = []
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": f"Chimera-Desktop/{current_version}",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    for page in range(1, MAX_GITHUB_RELEASE_PAGES + 1):
        api_url = (
            f"https://{TRUSTED_API_HOST}/repos/{TRUSTED_GITHUB_REPOSITORY}"
            f"/releases?per_page=100&page={page}"
        )
        request = urllib.request.Request(api_url, headers=headers, method="GET")
        try:
            with _open_secure(
                request,
                timeout=timeout,
                redirect_handler=_ApiRedirectHandler(),
                ssl_context=ssl_context,
                http_open=http_open,
            ) as response:
                raw_payload = _read_bounded(
                    response,
                    MAX_API_RESPONSE_BYTES,
                    ReleaseMetadataError,
                )
        except Exception as exc:
            raise _handle_transport_error(exc, context_label="проверка версий") from None

        try:
            parsed = json.loads(raw_payload.decode("utf-8"))
        except (UnicodeDecodeError, ValueError, RecursionError):
            raise ReleaseMetadataError(
                "Получены повреждённые сведения о релизах. Повторите проверку позже."
            ) from None

        if not isinstance(parsed, list) or any(not isinstance(entry, dict) for entry in parsed):
            raise ReleaseMetadataError("Сервер обновлений вернул некорректный список релизов.")

        items.extend(parsed)
        if len(parsed) < 100:
            return items

    raise ReleaseMetadataError("Количество релизов превышает предел проверки. Повторите позже.")


def fetch_trusted_asset_bytes(
    url: str,
    *,
    expected_tag: str,
    expected_name: str,
    max_bytes: int,
    policy: TrustPolicy,
    current_version: str,
    timeout: float = DEFAULT_CHECK_TIMEOUT_SECONDS,
    ssl_context: ssl.SSLContext | None = None,
    http_open: HttpOpenCallable | None = None,
) -> bytes:
    """Скачивает небольшой файл релиза (манифест или подпись) с проверкой URL и TLS."""
    validated_url = validate_release_asset_url(
        url,
        tag=expected_tag,
        asset_name=expected_name,
        repository=TRUSTED_GITHUB_REPOSITORY,
    )
    request = urllib.request.Request(  # noqa: S310
        validated_url,
        headers={"User-Agent": f"Chimera-Desktop/{current_version}"},
        method="GET",
    )
    try:
        with _open_secure(
            request,
            timeout=timeout,
            redirect_handler=_AssetRedirectHandler(policy.allowed_download_hosts),
            ssl_context=ssl_context,
            http_open=http_open,
        ) as response:
            data = _read_bounded(response, max_bytes, ManifestValidationError)
    except Exception as exc:
        raise _handle_transport_error(exc, context_label="загрузка метаданных") from None

    if not data:
        raise ManifestValidationError("Получен пустой файл метаданных обновления.")
    return data


def extract_release_notes(raw_body: object) -> tuple[str, str]:
    """Возвращает очищенные заметки о релизе и краткое описание для уведомления."""
    if not isinstance(raw_body, str):
        return "", ""
    cleaned = _CONTROL_CHARS_RE.sub("", raw_body).replace("\r\n", "\n").replace("\r", "\n")
    notes = cleaned.strip()[:MAX_RELEASE_NOTES_CHARS]
    if not notes:
        return "", ""

    summary_lines: list[str] = []
    for line in notes.split("\n"):
        stripped = _MARKDOWN_PREFIX_RE.sub("", line).strip()
        if not stripped or set(stripped) <= {"-", "*", "_", "="}:
            continue
        plain = _MARKDOWN_LINK_RE.sub(r"\1", stripped)
        plain = plain.replace("**", "").replace("__", "").replace("`", "")
        summary_lines.append(plain)
        if len(" ".join(summary_lines)) >= MAX_SUMMARY_CHARS:
            break
    summary = " ".join(summary_lines).strip()
    if len(summary) > MAX_SUMMARY_CHARS:
        summary = summary[: MAX_SUMMARY_CHARS - 1].rstrip() + "…"
    return notes, summary


@dataclass(frozen=True, slots=True)
class UpdateCandidate:
    """Найденная более новая версия (установщик ещё не скачан)."""

    channel: UpdateChannel
    release: GitHubReleaseMetadata
    notes: str = ""
    summary: str = ""
    manifest_bytes: bytes | None = None
    signature_bytes: bytes | None = None


def check_for_channel_update(
    *,
    current_version: str,
    channel: UpdateChannel,
    policy: TrustPolicy,
    allow_stable_graduation: bool = False,
    timeout: float = DEFAULT_CHECK_TIMEOUT_SECONDS,
    ssl_context: ssl.SSLContext | None = None,
    http_open: HttpOpenCallable | None = None,
) -> UpdateCandidate | None:
    """Проверяет наличие более новой версии в указанном канале без загрузки EXE."""
    releases = fetch_github_releases(
        current_version=current_version,
        timeout=timeout,
        ssl_context=ssl_context,
        http_open=http_open,
    )
    selected = select_release_candidate(
        releases,
        channel=channel,
        allow_stable_graduation=allow_stable_graduation,
        max_installer_size=policy.max_installer_size,
    )
    if selected is None:
        return None
    if not is_newer_version(selected.version, current_version):
        return None
    if policy.min_version is not None:
        check_rollback_protection(
            selected.version,
            current_version,
            min_version=policy.min_version,
        )

    raw_body: object = ""
    for item in releases:
        if item.get("id") == selected.release_id:
            raw_body = item.get("body", "")
            break
    notes, summary = extract_release_notes(raw_body)

    manifest_bytes: bytes | None = None
    signature_bytes: bytes | None = None
    if selected.manifest_asset is not None:
        manifest_bytes = fetch_trusted_asset_bytes(
            selected.manifest_asset.url,
            expected_tag=selected.tag_name,
            expected_name=selected.manifest_asset.name,
            max_bytes=MAX_MANIFEST_BYTES,
            policy=policy,
            current_version=current_version,
            timeout=timeout,
            ssl_context=ssl_context,
            http_open=http_open,
        )
        manifest = parse_release_manifest(
            manifest_bytes,
            max_installer_size=policy.max_installer_size,
        )
        cross_validate_release_and_manifest(selected, manifest)

    if selected.signature_asset is not None:
        signature_bytes = fetch_trusted_asset_bytes(
            selected.signature_asset.url,
            expected_tag=selected.tag_name,
            expected_name=selected.signature_asset.name,
            max_bytes=MAX_SIGNATURE_BYTES,
            policy=policy,
            current_version=current_version,
            timeout=timeout,
            ssl_context=ssl_context,
            http_open=http_open,
        )

    return UpdateCandidate(
        channel=selected.channel,
        release=selected,
        notes=notes,
        summary=summary,
        manifest_bytes=manifest_bytes,
        signature_bytes=signature_bytes,
    )


def _updates_dir(config_dir: Path) -> Path:
    try:
        _reject_links(config_dir)
        _check_not_bundle_dir(config_dir)
        target = config_dir / _UPDATES_DIR_NAME
        _reject_links(target)
        _check_not_bundle_dir(target)
        return target
    except ClientConfigError as exc:
        raise ManifestValidationError(str(exc)) from None


def prepare_update_staging_dir(config_dir: Path) -> Path:
    """Создаёт защищённый временный каталог загрузок вне каталога программы."""
    updates_root = _updates_dir(config_dir)
    try:
        staging = updates_root / _STAGING_DIR_NAME
        _reject_links(staging)
        _check_not_bundle_dir(staging)
        updates_root.mkdir(mode=0o700, parents=True, exist_ok=True)
        staging.mkdir(mode=0o700, parents=True, exist_ok=True)
        with suppress(OSError):
            staging.chmod(0o700)
        return staging
    except ClientConfigError as exc:
        raise ManifestValidationError(str(exc)) from None
    except OSError:
        raise ManifestValidationError(
            "Не удалось подготовить временный каталог для загрузки обновления."
        ) from None


def cleanup_stale_downloads(
    config_dir: Path,
    *,
    max_age_seconds: float = STALE_DOWNLOAD_MAX_AGE_SECONDS,
) -> int:
    """Удаляет устаревшие временные файлы обновлений только в каталоге staging."""
    try:
        updates_root = _updates_dir(config_dir)
        staging = updates_root / _STAGING_DIR_NAME
        _reject_links(staging)
        if not staging.is_dir():
            return 0
    except (ManifestValidationError, ClientConfigError, OSError):
        return 0

    cutoff = time.time() - max(0.0, max_age_seconds)
    removed = 0
    for entry in staging.iterdir():
        try:
            _reject_links(entry)
            if not entry.is_file():
                continue
            if not (entry.name.endswith(".part") or entry.name.startswith("Chimera-Setup-")):
                continue
            if entry.stat().st_mtime <= cutoff:
                entry.unlink(missing_ok=True)
                removed += 1
        except (ManifestValidationError, ClientConfigError, OSError):
            continue
    return removed


def _win_verify_trust(installer_path: Path) -> int:
    if sys.platform != "win32":
        raise OSError("WinVerifyTrust is only available on Windows")
    import ctypes
    from ctypes import wintypes

    class _Guid(ctypes.Structure):
        _fields_ = [
            ("data1", wintypes.DWORD),
            ("data2", wintypes.WORD),
            ("data3", wintypes.WORD),
            ("data4", ctypes.c_ubyte * 8),
        ]

    class _WinTrustFileInfo(ctypes.Structure):
        _fields_ = [
            ("cb_struct", wintypes.DWORD),
            ("file_path", wintypes.LPCWSTR),
            ("file_handle", wintypes.HANDLE),
            ("known_subject", ctypes.POINTER(_Guid)),
        ]

    class _WinTrustData(ctypes.Structure):
        _fields_ = [
            ("cb_struct", wintypes.DWORD),
            ("policy_callback_data", wintypes.LPVOID),
            ("sip_client_data", wintypes.LPVOID),
            ("ui_choice", wintypes.DWORD),
            ("revocation_checks", wintypes.DWORD),
            ("union_choice", wintypes.DWORD),
            ("file_info", ctypes.POINTER(_WinTrustFileInfo)),
            ("state_action", wintypes.DWORD),
            ("state_data", wintypes.HANDLE),
            ("url_reference", wintypes.LPCWSTR),
            ("provider_flags", wintypes.DWORD),
            ("ui_context", wintypes.DWORD),
        ]

    action = _Guid(
        0x00AAC56B,
        0xCD44,
        0x11D0,
        (ctypes.c_ubyte * 8)(0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE),
    )
    file_info = _WinTrustFileInfo(
        ctypes.sizeof(_WinTrustFileInfo),
        str(installer_path.resolve()),
        None,
        None,
    )
    trust_data = _WinTrustData(
        ctypes.sizeof(_WinTrustData),
        None,
        None,
        2,  # WTD_UI_NONE
        0,
        1,  # WTD_CHOICE_FILE
        ctypes.pointer(file_info),
        0,
        None,
        None,
        0,
        0,
    )
    verify = ctypes.WinDLL("wintrust", use_last_error=True).WinVerifyTrust
    verify.argtypes = (wintypes.HWND, ctypes.POINTER(_Guid), ctypes.POINTER(_WinTrustData))
    verify.restype = ctypes.c_long
    result = verify(None, ctypes.byref(action), ctypes.byref(trust_data))
    return int(ctypes.c_uint32(result).value)


def inspect_authenticode_signature(installer_path: Path) -> AuthenticodeEvidence:
    """Читает цифровую подпись Authenticode без запуска проверяемого файла."""
    if sys.platform != "win32":
        return AuthenticodeEvidence(
            signed=False,
            signer_cert_sha256=None,
            win_verify_trust_status=_WINTRUST_NO_SIGNATURE,
        )
    system_root = Path(os.environ.get("SYSTEMROOT") or r"C:\Windows")
    powershell = system_root / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe"
    if not powershell.is_file():
        return AuthenticodeEvidence(
            signed=False,
            signer_cert_sha256=None,
            win_verify_trust_status=_WINTRUST_NO_SIGNATURE,
        )
    literal_path = "'" + str(installer_path.resolve()).replace("'", "''") + "'"
    script = (
        "$sig = Get-AuthenticodeSignature -LiteralPath "
        f"{literal_path}; "
        "if ($null -eq $sig.SignerCertificate) { exit 2 }; "
        "$sha = [System.Security.Cryptography.SHA256]::Create(); "
        "try { $hash = [BitConverter]::ToString("
        "$sha.ComputeHash($sig.SignerCertificate.RawData)).Replace('-', '').ToLowerInvariant() } "
        "finally { $sha.Dispose() }; "
        "$ts = ($null -ne $sig.TimeStamperCertificate); "
        'Write-Output "$hash|$ts"'
    )
    encoded = base64.b64encode(script.encode("utf-16le")).decode("ascii")
    try:
        completed = subprocess.run(  # noqa: S603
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
            timeout=30,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return AuthenticodeEvidence(
            signed=False,
            signer_cert_sha256=None,
            win_verify_trust_status=_WINTRUST_NO_SIGNATURE,
        )
    if completed.returncode != 0:
        return AuthenticodeEvidence(
            signed=False,
            signer_cert_sha256=None,
            win_verify_trust_status=_WINTRUST_NO_SIGNATURE,
        )
    lines = (completed.stdout or "").strip().splitlines()
    last = lines[-1].strip() if lines else ""
    parts = last.split("|", 1)
    fingerprint = parts[0].strip().lower() if parts else ""
    timestamped = len(parts) == 2 and parts[1].strip().lower() == "true"
    try:
        trust_status = _win_verify_trust(installer_path)
    except OSError:
        trust_status = _WINTRUST_NO_SIGNATURE
    return AuthenticodeEvidence(
        signed=bool(fingerprint),
        signer_cert_sha256=fingerprint or None,
        win_verify_trust_status=trust_status,
        timestamped=timestamped,
    )


def _needs_authenticode(policy: TrustPolicy) -> bool:
    return policy.require_mode in {
        TrustMode.AUTHENTICODE,
        TrustMode.AUTHENTICODE_OR_DETACHED,
        TrustMode.BOTH,
    }


def download_and_verify_update(
    candidate: UpdateCandidate,
    *,
    current_version: str,
    config_dir: Path,
    policy: TrustPolicy,
    progress_callback: ProgressCallback | None = None,
    cancel_event: threading.Event | None = None,
    timeout: float = DEFAULT_DOWNLOAD_TIMEOUT_SECONDS,
    min_free_headroom: int = MIN_FREE_SPACE_HEADROOM_BYTES,
    ssl_context: ssl.SSLContext | None = None,
    http_open: HttpOpenCallable | None = None,
    authenticode_inspector: AuthenticodeInspector | None = None,
) -> tuple[Path, TrustVerdict]:
    """Потоково скачивает установщик во временный каталог и проверяет доверие.

    При любой ошибке (обрыв, неверный размер/SHA-256, отсутствие подписи или
    недоверенный издатель) временный файл немедленно удаляется.
    """
    installer = candidate.release.installer
    if installer.sha256 is None:
        raise ReleaseMetadataError("В метаданных релиза отсутствует SHA-256 установщика.")
    validated_url = validate_release_asset_url(
        installer.url,
        tag=candidate.release.tag_name,
        asset_name=installer.name,
        repository=TRUSTED_GITHUB_REPOSITORY,
    )
    check_rollback_protection(
        candidate.release.version,
        current_version,
        min_version=policy.min_version,
    )
    if installer.size <= 0 or installer.size > policy.max_installer_size:
        raise ManifestValidationError("Размер установщика превышает допустимый предел.")

    staging_dir = prepare_update_staging_dir(config_dir)
    required_space = installer.size * 3 + max(0, min_free_headroom)
    if shutil.disk_usage(staging_dir).free < required_space:
        raise UpdateTrustError("Недостаточно свободного места на диске для загрузки обновления.")

    fd, temp_name = tempfile.mkstemp(
        prefix=f".{installer.name}.",
        suffix=".part",
        dir=staging_dir,
    )
    temp_path = Path(temp_name)
    with suppress(OSError):
        temp_path.chmod(0o600)

    digest = hashlib.sha256()
    downloaded = 0
    try:
        request = urllib.request.Request(  # noqa: S310
            validated_url,
            headers={"User-Agent": f"Chimera-Desktop/{current_version}"},
            method="GET",
        )
        with (
            os.fdopen(fd, "wb") as output,
            _open_secure(
                request,
                timeout=timeout,
                redirect_handler=_AssetRedirectHandler(policy.allowed_download_hosts),
                ssl_context=ssl_context,
                http_open=http_open,
            ) as response,
        ):
            fd = -1
            while True:
                if cancel_event is not None and cancel_event.is_set():
                    raise UpdateTrustError("Загрузка обновления отменена.")
                chunk = response.read(DOWNLOAD_CHUNK_BYTES)
                if not chunk:
                    break
                downloaded += len(chunk)
                if downloaded > installer.size or downloaded > policy.max_installer_size:
                    raise ManifestValidationError(
                        "Размер загружаемого файла превышает опубликованный."
                    )
                output.write(chunk)
                digest.update(chunk)
                if progress_callback is not None:
                    progress_callback(downloaded, installer.size)
            output.flush()
            os.fsync(output.fileno())

        if downloaded != installer.size or not hmac.compare_digest(
            digest.hexdigest(),
            installer.sha256,
        ):
            raise ManifestValidationError("Проверка целостности загруженного файла не пройдена.")

        auth_evidence: AuthenticodeEvidence | None = None
        if authenticode_inspector is not None:
            auth_evidence = authenticode_inspector(temp_path)
        elif _needs_authenticode(policy):
            auth_evidence = inspect_authenticode_signature(temp_path)

        verdict = evaluate_update_trust(
            current_version=current_version,
            policy=policy,
            release=candidate.release,
            manifest_bytes=candidate.manifest_bytes,
            signature_bytes=candidate.signature_bytes,
            authenticode=auth_evidence,
            artifact_path=temp_path,
        )

        final_path = staging_dir / installer.name
        _reject_links(final_path)
        os.replace(temp_path, final_path)
        with suppress(OSError):
            final_path.chmod(0o600)
        return final_path, verdict
    except Exception as exc:
        if fd >= 0:
            with suppress(OSError):
                os.close(fd)
        with suppress(OSError):
            temp_path.unlink(missing_ok=True)
        if isinstance(exc, (UpdateTrustError, ClientConfigError)):
            raise
        raise _handle_transport_error(exc, context_label="загрузка файла") from None


def _utc_now() -> datetime:
    return datetime.now(UTC)


def _format_iso(value: datetime | None) -> str:
    if value is None:
        return ""
    return value.astimezone(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _parse_iso(value: object) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    cleaned = value.strip()
    iso_value = cleaned[:-1] + "+00:00" if cleaned.endswith(("Z", "z")) else cleaned
    try:
        parsed = datetime.fromisoformat(iso_value)
    except ValueError:
        return None
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        return None
    return parsed.astimezone(UTC)


@dataclass(slots=True)
class _PersistedChannelMeta:
    last_checked_at: str = ""
    snoozed_version: str = ""
    snoozed_until: str = ""


def _status_file_path(config_dir: Path) -> Path:
    return _updates_dir(config_dir) / UPDATE_STATUS_FILENAME


def _load_persisted_meta(config_dir: Path) -> dict[UpdateChannel, _PersistedChannelMeta]:
    result = {
        UpdateChannel.STABLE: _PersistedChannelMeta(),
        UpdateChannel.PREVIEW: _PersistedChannelMeta(),
    }
    try:
        path = _status_file_path(config_dir)
        _reject_links(path)
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, UpdateTrustError, ClientConfigError):
        return result
    if not isinstance(raw, dict) or raw.get("schema_version") != UPDATE_STATUS_SCHEMA_VERSION:
        return result
    channels = raw.get("channels")
    if not isinstance(channels, dict):
        return result
    for channel in (UpdateChannel.STABLE, UpdateChannel.PREVIEW):
        entry = channels.get(channel.value)
        if not isinstance(entry, dict):
            continue
        last_checked = entry.get("last_checked_at")
        snoozed_version = entry.get("snoozed_version")
        snoozed_until = entry.get("snoozed_until")
        result[channel] = _PersistedChannelMeta(
            last_checked_at=last_checked if isinstance(last_checked, str) else "",
            snoozed_version=snoozed_version if isinstance(snoozed_version, str) else "",
            snoozed_until=snoozed_until if isinstance(snoozed_until, str) else "",
        )
    return result


def _save_persisted_meta(
    config_dir: Path,
    meta: Mapping[UpdateChannel, _PersistedChannelMeta],
) -> None:
    try:
        updates_root = _updates_dir(config_dir)
        updates_root.mkdir(mode=0o700, parents=True, exist_ok=True)
        path = updates_root / UPDATE_STATUS_FILENAME
        _reject_links(path)
        payload = {
            "schema_version": UPDATE_STATUS_SCHEMA_VERSION,
            "channels": {
                channel.value: {
                    "last_checked_at": item.last_checked_at,
                    "snoozed_version": item.snoozed_version,
                    "snoozed_until": item.snoozed_until,
                }
                for channel, item in meta.items()
            },
        }
        serialized = json.dumps(payload, ensure_ascii=False, indent=2) + "\n"
        fd, temp_name = tempfile.mkstemp(
            prefix=".update-status-",
            suffix=".tmp",
            dir=updates_root,
        )
        temp_path = Path(temp_name)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as stream:
                stream.write(serialized)
                stream.flush()
                os.fsync(stream.fileno())
            with suppress(OSError):
                temp_path.chmod(0o600)
            _reject_links(path)
            os.replace(temp_path, path)
        except OSError:
            with suppress(OSError):
                temp_path.unlink(missing_ok=True)
    except (OSError, UpdateTrustError, ClientConfigError):
        log.warning("Could not persist update check status metadata")


def _safe_error_message(exc: BaseException) -> str:
    if isinstance(exc, UpdateTrustError):
        message = str(exc).strip()
        if message and "\n" not in message:
            return message
    return "Не удалось выполнить операцию обновления. Повторите попытку позже."


def disabled_update_status(channel: str = "stable", current_version: str = "") -> dict[str, object]:
    """Безопасное состояние, когда модуль обновлений недоступен (например, в браузере)."""
    return {
        "state": "disabled",
        "channel": channel,
        "current_version": current_version,
        "version": "",
        "tag": "",
        "summary": "",
        "notes": "",
        "published_at": "",
        "downloaded": 0,
        "total": 0,
        "percent": 0,
        "error": "",
        "last_checked_at": "",
        "dismissed": False,
        "ready_for_install": False,
        "publisher_status": "",
        "install_supported": False,
    }


class ChannelUpdater:
    """Потокобезопасная машина состояний одного канала обновлений."""

    def __init__(
        self,
        *,
        channel: UpdateChannel,
        current_version: str,
        config_dir: Path,
        trust_policy: TrustPolicy,
        persisted: _PersistedChannelMeta,
        on_persist: Callable[[], None],
        http_open: HttpOpenCallable | None = None,
        ssl_context: ssl.SSLContext | None = None,
        authenticode_inspector: AuthenticodeInspector | None = None,
        install_allowed: bool = False,
        confirm_install: InstallConfirmCallback | None = None,
        install_launcher: InstallLauncherCallback | None = None,
        on_request_close: Callable[[], None] | None = None,
        custom_config_dir: bool = False,
        clock: Callable[[], datetime] = _utc_now,
    ) -> None:
        self._lock = threading.RLock()
        self._channel = channel
        self._current_version = current_version
        self._config_dir = config_dir
        self._policy = trust_policy
        self._persisted = persisted
        self._on_persist = on_persist
        self._http_open = http_open
        self._ssl_context = ssl_context
        self._authenticode_inspector = authenticode_inspector
        self._install_allowed = install_allowed
        self._confirm_install = confirm_install or confirm_native_install
        self._install_launcher = install_launcher or self._default_install_launcher
        self._on_request_close = on_request_close
        self._custom_config_dir = custom_config_dir
        self._clock = clock
        self._cancel_event = threading.Event()
        self._candidate: UpdateCandidate | None = None
        self._downloaded_path: Path | None = None
        self._state: dict[str, object] = {
            "state": "idle",
            "channel": channel.value,
            "current_version": current_version,
            "version": "",
            "tag": "",
            "summary": "",
            "notes": "",
            "published_at": "",
            "downloaded": 0,
            "total": 0,
            "percent": 0,
            "error": "",
            "last_checked_at": persisted.last_checked_at,
            "dismissed": False,
            "ready_for_install": False,
            "publisher_status": "",
            "install_supported": bool(install_allowed),
        }

    def _default_install_launcher(
        self,
        installer_path: Path,
        target_version: str,
        previous_version: str,
    ) -> None:
        launch_installer_after_exit(
            installer_path,
            config_dir=self._config_dir,
            target_version=target_version,
            previous_version=previous_version,
            custom_config_dir=self._custom_config_dir,
        )

    def _is_snoozed(self, version: str) -> bool:
        if not version or self._persisted.snoozed_version != version:
            return False
        until = _parse_iso(self._persisted.snoozed_until)
        if until is None:
            return False
        return self._clock() < until

    def status(self) -> dict[str, object]:
        with self._lock:
            snapshot = dict(self._state)
            version = str(snapshot.get("version") or "")
            if snapshot.get("state") == "available" and version:
                snapshot["dismissed"] = self._is_snoozed(version)
            return snapshot

    def _set(self, **values: object) -> None:
        with self._lock:
            self._state.update(values)

    def check(
        self, *, background: bool = False, allow_stable_graduation: bool = False
    ) -> dict[str, object]:
        with self._lock:
            if self._state["state"] in {"checking", "downloading", "installing"}:
                return self.status()
            self._cancel_event.clear()
            self._set(
                state="checking",
                error="",
                downloaded=0,
                total=0,
                percent=0,
                ready_for_install=False,
                publisher_status="",
            )
            thread = threading.Thread(
                target=self._run_check,
                kwargs={"allow_stable_graduation": allow_stable_graduation},
                name=f"chimera-update-check-{self._channel.value}",
                daemon=True,
            )
            thread.start()
            return self.status()

    def _run_check(self, *, allow_stable_graduation: bool = False) -> None:
        checked_at = _format_iso(self._clock())
        try:
            candidate = check_for_channel_update(
                current_version=self._current_version,
                channel=self._channel,
                policy=self._policy,
                allow_stable_graduation=allow_stable_graduation,
                ssl_context=self._ssl_context,
                http_open=self._http_open,
            )
        except UpdateOfflineError as exc:
            log.info("Update check offline (%s)", self._channel.value)
            with self._lock:
                self._persisted.last_checked_at = checked_at
                self._on_persist()
                self._set(
                    state="offline",
                    error=_safe_error_message(exc),
                    last_checked_at=checked_at,
                )
            return
        except Exception as exc:
            log.warning("Update check failed (%s, %s)", self._channel.value, type(exc).__name__)
            with self._lock:
                self._persisted.last_checked_at = checked_at
                self._on_persist()
                self._set(
                    state="error",
                    error=_safe_error_message(exc),
                    last_checked_at=checked_at,
                )
            return

        with self._lock:
            self._persisted.last_checked_at = checked_at
            self._candidate = candidate
            self._downloaded_path = None
            if candidate is None:
                self._set(
                    state="current",
                    version="",
                    tag="",
                    summary="",
                    notes="",
                    published_at="",
                    error="",
                    last_checked_at=checked_at,
                    dismissed=False,
                    ready_for_install=False,
                    publisher_status="",
                )
            else:
                ver = candidate.release.version.canonical
                if self._persisted.snoozed_version and self._persisted.snoozed_version != ver:
                    self._persisted.snoozed_version = ""
                    self._persisted.snoozed_until = ""
                dismissed = self._is_snoozed(ver)
                self._set(
                    state="available",
                    version=ver,
                    tag=candidate.release.tag_name,
                    summary=candidate.summary,
                    notes=candidate.notes,
                    published_at=_format_iso(candidate.release.published_at),
                    total=candidate.release.installer.size,
                    downloaded=0,
                    percent=0,
                    error="",
                    last_checked_at=checked_at,
                    dismissed=dismissed,
                    ready_for_install=False,
                    publisher_status="",
                )
            self._on_persist()

    def download(self) -> dict[str, object]:
        with self._lock:
            if self._state["state"] != "available" or self._candidate is None:
                return self.status()
            candidate = self._candidate
            self._cancel_event.clear()
            self._set(
                state="downloading",
                downloaded=0,
                total=candidate.release.installer.size,
                percent=0,
                error="",
                ready_for_install=False,
                publisher_status="",
            )
            thread = threading.Thread(
                target=self._run_download,
                args=(candidate,),
                name=f"chimera-update-download-{self._channel.value}",
                daemon=True,
            )
            thread.start()
            return self.status()

    def _run_download(self, candidate: UpdateCandidate) -> None:
        def on_progress(done: int, total: int) -> None:
            percent = min(100, int(done * 100 / total)) if total > 0 else 0
            self._set(downloaded=done, total=total, percent=percent)

        try:
            final_path, verdict = download_and_verify_update(
                candidate,
                current_version=self._current_version,
                config_dir=self._config_dir,
                policy=self._policy,
                progress_callback=on_progress,
                cancel_event=self._cancel_event,
                ssl_context=self._ssl_context,
                http_open=self._http_open,
                authenticode_inspector=self._authenticode_inspector,
            )
        except (
            PublisherTrustError,
            ManifestValidationError,
            RollbackError,
            UpdateTrustError,
        ) as exc:
            log.warning(
                "Update download rejected (%s, %s)", self._channel.value, type(exc).__name__
            )
            self._set(
                state="error",
                downloaded=0,
                percent=0,
                error=_safe_error_message(exc),
                ready_for_install=False,
                publisher_status="",
            )
            return
        except Exception:
            log.warning("Update download failed (%s)", self._channel.value)
            self._set(
                state="error",
                downloaded=0,
                percent=0,
                error="Не удалось скачать обновление. Проверьте сеть и свободное место.",
                ready_for_install=False,
                publisher_status="",
            )
            return

        with self._lock:
            self._downloaded_path = final_path
            self._set(
                state="downloaded",
                downloaded=verdict.installer_size,
                total=verdict.installer_size,
                percent=100,
                error="",
                ready_for_install=True,
                publisher_status=verdict.status.value,
                install_supported=bool(self._install_allowed),
            )

    def install(self) -> dict[str, object]:
        with self._lock:
            if (
                self._state["state"] != "downloaded"
                or self._downloaded_path is None
                or self._candidate is None
            ):
                return self.status()
            if not self._install_allowed:
                self._set(
                    error=(
                        "Автоматическая установка доступна только в установленной "
                        "Windows-версии Chimera."
                    ),
                )
                return self.status()
            if is_install_in_progress(
                self._config_dir,
                custom_config_dir=self._custom_config_dir,
            ):
                self._set(error="Установка обновления уже выполняется в другом процессе.")
                return self.status()
            candidate = self._candidate
            installer_path = self._downloaded_path
            target_version = candidate.release.version.canonical
            self._set(state="installing", error="")

        try:
            confirmed = self._confirm_install(target_version)
        except Exception:
            log.warning("Install confirmation dialog failed (%s)", self._channel.value)
            confirmed = False
        if not confirmed:
            self._set(state="downloaded", ready_for_install=True, error="")
            return self.status()

        try:
            verify_staged_installer_for_install(
                installer_path=installer_path,
                candidate=candidate,
                current_version=self._current_version,
                config_dir=self._config_dir,
                policy=self._policy,
                authenticode_inspector=self._authenticode_inspector,
            )
        except (UpdateTrustError, OSError) as exc:
            log.warning(
                "Pre-launch installer verification failed (%s, %s)",
                self._channel.value,
                type(exc).__name__,
            )
            with suppress(OSError):
                installer_path.unlink(missing_ok=True)
            with self._lock:
                self._downloaded_path = None
                self._set(
                    state="error",
                    downloaded=0,
                    percent=0,
                    error=_safe_error_message(exc),
                    ready_for_install=False,
                    publisher_status="",
                )
            return self.status()

        if is_install_in_progress(
            self._config_dir,
            custom_config_dir=self._custom_config_dir,
        ):
            self._set(
                state="downloaded",
                ready_for_install=True,
                error="Установка обновления уже выполняется в другом процессе.",
            )
            return self.status()

        try:
            self._install_launcher(installer_path, target_version, self._current_version)
        except Exception as exc:
            log.warning(
                "Could not start update installer handoff (%s, %s)",
                self._channel.value,
                type(exc).__name__,
            )
            self._set(
                state="error",
                error=_safe_error_message(exc),
                ready_for_install=False,
            )
            return self.status()

        log.info("Update installer handoff started (%s, %s)", self._channel.value, target_version)
        if self._on_request_close is not None:
            timer = threading.Timer(0.3, self._on_request_close)
            timer.daemon = True
            timer.start()
        return self.status()

    def dismiss_notice(self) -> dict[str, object]:
        with self._lock:
            version = str(self._state.get("version") or "")
            if self._state.get("state") == "available" and version:
                self._persisted.snoozed_version = version
                self._persisted.snoozed_until = _format_iso(self._clock() + SNOOZE_DURATION)
                self._on_persist()
                self._set(dismissed=True)
            return self.status()

    def cancel(self) -> None:
        self._cancel_event.set()


class DesktopUpdateManager:
    """Управляет каналами обновлений Windows-клиента и безопасным перезапуском."""

    def __init__(
        self,
        *,
        config_dir: Path,
        current_version: str,
        trust_policy: TrustPolicy | None = None,
        http_open: HttpOpenCallable | None = None,
        ssl_context: ssl.SSLContext | None = None,
        authenticode_inspector: AuthenticodeInspector | None = None,
        install_allowed: bool = False,
        confirm_install: InstallConfirmCallback | None = None,
        install_launcher: InstallLauncherCallback | None = None,
        on_request_close: Callable[[], None] | None = None,
        custom_config_dir: bool = False,
        clock: Callable[[], datetime] = _utc_now,
    ) -> None:
        self._config_dir = config_dir
        self._current_version = current_version
        self._policy = trust_policy if trust_policy is not None else load_bundled_trust_policy()
        self._default_channel = default_channel_for_version(current_version)
        self._meta_lock = threading.RLock()
        self._install_lock = threading.RLock()
        self._meta = _load_persisted_meta(config_dir)
        self._updaters: dict[UpdateChannel, ChannelUpdater] = {
            channel: ChannelUpdater(
                channel=channel,
                current_version=current_version,
                config_dir=config_dir,
                trust_policy=self._policy,
                persisted=self._meta[channel],
                on_persist=self._persist_meta,
                http_open=http_open,
                ssl_context=ssl_context,
                authenticode_inspector=authenticode_inspector,
                install_allowed=install_allowed,
                confirm_install=confirm_install,
                install_launcher=install_launcher,
                on_request_close=on_request_close,
                custom_config_dir=custom_config_dir,
                clock=clock,
            )
            for channel in (UpdateChannel.STABLE, UpdateChannel.PREVIEW)
        }

    def _persist_meta(self) -> None:
        with self._meta_lock:
            _save_persisted_meta(self._config_dir, self._meta)

    @property
    def default_channel(self) -> UpdateChannel:
        return self._default_channel

    def _resolve_channel(self, channel: str = "") -> UpdateChannel:
        if channel == "":
            return self._default_channel
        if not isinstance(channel, str):
            raise ValueError("Неизвестный канал обновлений.")
        try:
            return UpdateChannel(channel)
        except ValueError:
            raise ValueError("Неизвестный канал обновлений.") from None

    def get_status(self, channel: str = "") -> dict[str, object]:
        return self._updaters[self._resolve_channel(channel)].status()

    def get_channels(self) -> dict[str, dict[str, object]]:
        return {channel.value: updater.status() for channel, updater in self._updaters.items()}

    def _is_any_installing(self) -> bool:
        return any(updater.status()["state"] == "installing" for updater in self._updaters.values())

    def check(self, channel: str = "", *, background: bool = False) -> dict[str, object]:
        resolved = self._resolve_channel(channel)
        with self._install_lock:
            if self._is_any_installing():
                return self._updaters[resolved].status()
            allow_graduation = (
                background
                and resolved is UpdateChannel.PREVIEW
                and self._default_channel is UpdateChannel.PREVIEW
            )
            return self._updaters[resolved].check(
                background=background,
                allow_stable_graduation=allow_graduation,
            )

    def schedule_startup_check(self) -> dict[str, object]:
        return self.check("", background=True)

    def download(self, channel: str = "") -> dict[str, object]:
        resolved = self._resolve_channel(channel)
        with self._install_lock:
            if self._is_any_installing():
                return self._updaters[resolved].status()
            return self._updaters[resolved].download()

    def install(self, channel: str = "") -> dict[str, object]:
        resolved = self._resolve_channel(channel)
        if not self._install_lock.acquire(blocking=False):
            return self._updaters[resolved].status()
        try:
            if self._is_any_installing():
                return self._updaters[resolved].status()
            return self._updaters[resolved].install()
        finally:
            self._install_lock.release()

    def dismiss_notice(self, channel: str = "") -> dict[str, object]:
        return self._updaters[self._resolve_channel(channel)].dismiss_notice()

    def cleanup_stale_downloads(
        self,
        *,
        max_age_seconds: float = STALE_DOWNLOAD_MAX_AGE_SECONDS,
    ) -> int:
        return cleanup_stale_downloads(self._config_dir, max_age_seconds=max_age_seconds)

    def shutdown(self) -> None:
        for updater in self._updaters.values():
            updater.cancel()
