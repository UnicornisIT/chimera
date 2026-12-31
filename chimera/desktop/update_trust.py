"""Модель доверия и валидаторы обновлений Windows-клиента Chimera.

Модуль намеренно не выполняет сетевые запросы и не запускает установщики:
он отвечает за строгую проверку SemVer, каналов, URL/TLS-политики, манифеста
``desktop-update.json``, метаданных GitHub Releases, защиты от отката,
целостности файла и независимой проверки подлинности издателя.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import re
import ssl
import stat
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from typing import Any, TypeGuard
from urllib.parse import urlsplit

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

TRUSTED_PRODUCT = "Chimera"
TRUSTED_GITHUB_REPOSITORY = "UnicornisIT/chimera"
TRUSTED_GITHUB_HOST = "github.com"
TRUSTED_API_HOST = "api.github.com"
ALLOWED_DOWNLOAD_HOSTS: tuple[str, ...] = (
    "github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
)
_ALLOWED_DOWNLOAD_HOST_SET = frozenset(ALLOWED_DOWNLOAD_HOSTS)

MANIFEST_SCHEMA_VERSION = 1
SIGNATURE_SCHEMA_VERSION = 1
TRUST_POLICY_SCHEMA_VERSION = 1

MANIFEST_FILENAME = "desktop-update.json"
SIGNATURE_FILENAME = "desktop-update.json.sig"
DETACHED_SIGNATURE_DOMAIN = b"chimera-desktop-update-v1\n"

MAX_MANIFEST_BYTES = 64 * 1024
MAX_SIGNATURE_BYTES = 4 * 1024
MAX_API_RESPONSE_BYTES = 2 * 1024 * 1024
MAX_INSTALLER_SIZE = 256 * 1024 * 1024

WINTRUST_SUCCESS = 0x00000000
WINTRUST_UNTRUSTED_ROOT = 0x800B0109

SEMVER_PATTERN = re.compile(
    r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)"
    r"(?:-((?:0|[1-9]\d*|\d*[A-Za-z-][0-9A-Za-z-]*)"
    r"(?:\.(?:0|[1-9]\d*|\d*[A-Za-z-][0-9A-Za-z-]*))*))?"
    r"(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$"
)
_SHA256_LOWER_PATTERN = re.compile(r"^[0-9a-f]{64}$")
_KEY_ID_PATTERN = re.compile(r"^[0-9A-Za-z._-]{1,64}$")
_MIGRATION_HEAD_PATTERN = re.compile(r"^[0-9A-Za-z_.-]{1,64}$")
_WIN_VERSION_PATTERN = re.compile(r"^\d{1,5}\.\d{1,5}(?:\.\d{1,5}){0,2}$")
_INSTALLER_ARCH = "x64"
_INSTALLER_FORMAT = "inno-setup"
_SIGNATURE_ALGORITHM = "ed25519"
_ZERO_SHA256 = "0" * 64

_MANIFEST_ALLOWED_KEYS = frozenset(
    {
        "schema_version",
        "product",
        "repository",
        "channel",
        "version",
        "tag",
        "published_at",
        "installer",
        "migration_head",
        "min_windows_version",
        "release_notes_sha256",
    }
)
_MANIFEST_REQUIRED_KEYS = frozenset(
    {
        "schema_version",
        "product",
        "repository",
        "channel",
        "version",
        "tag",
        "published_at",
        "installer",
    }
)
_INSTALLER_ALLOWED_KEYS = frozenset({"name", "url", "size", "sha256", "architecture", "format"})
_SIGNATURE_ALLOWED_KEYS = frozenset(
    {"schema_version", "algorithm", "key_id", "manifest_sha256", "signature"}
)
_TRUST_POLICY_ALLOWED_KEYS = frozenset(
    {
        "schema_version",
        "product",
        "repository",
        "require_mode",
        "authenticode_cert_sha256",
        "manifest_ed25519_public_keys",
        "allowed_download_hosts",
        "max_installer_size",
        "min_version",
        "tls_verify",
        "allow_pinned_untrusted_root",
    }
)
_PINNED_KEY_ALLOWED_KEYS = frozenset({"key_id", "public_key"})


class UpdateChannel(StrEnum):
    """Канал публикации обновлений Windows-клиента."""

    STABLE = "stable"
    PREVIEW = "preview"


class TrustMode(StrEnum):
    """Обязательный режим проверки подлинности издателя."""

    UNCONFIGURED = "unconfigured"
    AUTHENTICODE = "authenticode"
    DETACHED_ED25519 = "detached-ed25519"
    AUTHENTICODE_OR_DETACHED = "authenticode-or-detached"
    BOTH = "both"


class PublisherTrustStatus(StrEnum):
    """Итоговый статус подтверждения подлинности издателя."""

    TRUSTED_AUTHENTICODE = "trusted-authenticode"
    TRUSTED_DETACHED_ED25519 = "trusted-detached-ed25519"
    TRUSTED_BOTH = "trusted-both"
    UNVERIFIED_PUBLISHER = "unverified-publisher"


class UpdateTrustError(ValueError):
    """Базовая ошибка проверки доверия обновления с безопасным сообщением."""


class VersionFormatError(UpdateTrustError):
    """Некорректный формат версии SemVer или тега релиза."""


class ManifestValidationError(UpdateTrustError):
    """Манифест обновления не соответствует схеме или ограничениям безопасности."""


class ReleaseMetadataError(UpdateTrustError):
    """Метаданные релиза GitHub не соответствуют правилам доверия."""


class RollbackError(UpdateTrustError):
    """Попытка установить равную, устаревшую или запрещённую политикой версию."""


class PublisherTrustError(UpdateTrustError):
    """Подлинность издателя обновления не подтверждена."""


class TrustPolicyError(UpdateTrustError):
    """Некорректная или небезопасная политика доверия обновлений."""


def _is_strict_int(value: object) -> TypeGuard[int]:
    return isinstance(value, int) and not isinstance(value, bool)


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"Duplicate JSON key: {key}")
        result[key] = value
    return result


def _reject_non_standard_float(token: str) -> Any:
    raise ValueError(f"Unsupported JSON constant: {token}")


def _parse_strict_json_object(
    raw: bytes | str,
    *,
    max_bytes: int,
    error_cls: type[UpdateTrustError],
    label: str,
) -> dict[str, Any]:
    if isinstance(raw, bytes):
        raw_bytes = raw
    elif isinstance(raw, str):
        raw_bytes = raw.encode("utf-8")
    else:
        raise error_cls(f"Некорректный формат данных ({label}).")

    if not raw_bytes:
        raise error_cls(f"Получен пустой документ ({label}).")
    if len(raw_bytes) > max_bytes:
        raise error_cls(f"Размер документа ({label}) превышает допустимый предел.")

    try:
        text = raw_bytes.decode("utf-8")
        payload = json.loads(
            text,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_non_standard_float,
        )
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise error_cls(f"Повреждённый JSON-документ ({label}).") from None

    if not isinstance(payload, dict):
        raise error_cls(f"Документ ({label}) должен быть JSON-объектом.")
    return payload


def _validate_sha256_hex(
    value: object,
    *,
    error_cls: type[UpdateTrustError],
    label: str,
    forbid_zero: bool = False,
) -> str:
    if not isinstance(value, str):
        raise error_cls(f"Некорректная контрольная сумма ({label}).")
    if not _SHA256_LOWER_PATTERN.fullmatch(value):
        raise error_cls(f"Некорректный формат SHA-256 ({label}).")
    if forbid_zero and value == _ZERO_SHA256:
        raise error_cls(f"Пустой отпечаток сертификата ({label}) запрещён.")
    return value


def _parse_utc_timestamp(
    value: object,
    *,
    error_cls: type[UpdateTrustError],
    label: str,
) -> datetime:
    if not isinstance(value, str) or not value.strip():
        raise error_cls(f"Не указана дата публикации ({label}).")
    cleaned = value.strip()
    iso_value = cleaned[:-1] + "+00:00" if cleaned.endswith(("Z", "z")) else cleaned
    try:
        parsed = datetime.fromisoformat(iso_value)
    except ValueError:
        raise error_cls(f"Некорректный формат даты публикации ({label}).") from None
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise error_cls(f"Дата публикации ({label}) должна содержать часовой пояс UTC.")
    if parsed.utcoffset() != UTC.utcoffset(parsed):
        raise error_cls(f"Дата публикации ({label}) должна быть задана в UTC.")
    return parsed.astimezone(UTC)


def _format_utc_timestamp(value: datetime) -> str:
    if value.tzinfo is None or value.utcoffset() is None:
        raise ManifestValidationError("Дата публикации должна быть задана в UTC.")
    return value.astimezone(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _parse_channel(value: object, *, error_cls: type[UpdateTrustError]) -> UpdateChannel:
    if isinstance(value, UpdateChannel):
        return value
    if not isinstance(value, str):
        raise error_cls("Неизвестный канал обновлений.")
    try:
        return UpdateChannel(value)
    except ValueError:
        raise error_cls("Неизвестный канал обновлений.") from None


def _parse_key_id(value: object, *, error_cls: type[UpdateTrustError]) -> str:
    if not isinstance(value, str) or not _KEY_ID_PATTERN.fullmatch(value):
        raise error_cls("Некорректный идентификатор ключа издателя.")
    return value


def _parse_ed25519_public_key_bytes(value: object) -> bytes:
    if not isinstance(value, str) or not value.strip():
        raise TrustPolicyError("Не указан открытый ключ Ed25519.")
    cleaned = value.strip()
    raw: bytes
    if re.fullmatch(r"[0-9a-fA-F]{64}", cleaned):
        raw = bytes.fromhex(cleaned)
    else:
        try:
            raw = base64.b64decode(cleaned, validate=True)
        except (binascii.Error, ValueError):
            raise TrustPolicyError("Некорректная кодировка открытого ключа Ed25519.") from None
    if len(raw) != 32:
        raise TrustPolicyError("Открытый ключ Ed25519 должен иметь длину 32 байта.")
    try:
        Ed25519PublicKey.from_public_bytes(raw)
    except ValueError:
        raise TrustPolicyError("Некорректный открытый ключ Ed25519.") from None
    return raw


@dataclass(frozen=True, slots=True)
class SemVer:
    """Строгое представление версии SemVer 2.0.0.

    Равенство датакласса учитывает все поля (включая ``build``), а для
    приоритета и защиты от отката используются ``precedence_key()``,
    ``compare_versions()`` и ``is_newer_version()``.
    """

    major: int
    minor: int
    patch: int
    prerelease: tuple[int | str, ...] = ()
    build: tuple[str, ...] = ()

    @property
    def is_prerelease(self) -> bool:
        return bool(self.prerelease)

    @property
    def core_and_prerelease(self) -> str:
        base = f"{self.major}.{self.minor}.{self.patch}"
        if self.prerelease:
            suffix = ".".join(str(part) for part in self.prerelease)
            return f"{base}-{suffix}"
        return base

    @property
    def canonical(self) -> str:
        if self.build:
            return f"{self.core_and_prerelease}+{'.'.join(self.build)}"
        return self.core_and_prerelease

    def precedence_key(
        self,
    ) -> tuple[int, int, int, int, tuple[tuple[int, int | str], ...]]:
        """Ключ сравнения по правилам приоритета SemVer 2.0.0 §11."""
        if not self.prerelease:
            return (self.major, self.minor, self.patch, 1, ())
        parts: list[tuple[int, int | str]] = [
            (0, item) if isinstance(item, int) else (1, item) for item in self.prerelease
        ]
        return (self.major, self.minor, self.patch, 0, tuple(parts))

    def __str__(self) -> str:
        return self.canonical


def parse_semver(
    raw: str,
    *,
    allow_v_prefix: bool = False,
    allow_build_metadata: bool = True,
) -> SemVer:
    """Разбирает и строго проверяет строку версии по SemVer 2.0.0."""
    if not isinstance(raw, str):
        raise VersionFormatError("Версия должна быть строкой в формате SemVer.")
    if raw != raw.strip() or not raw:
        raise VersionFormatError("Некорректный формат версии SemVer.")

    candidate = raw
    if candidate.startswith("v"):
        if not allow_v_prefix:
            raise VersionFormatError("Версия не должна содержать префикс «v».")
        candidate = candidate[1:]
    elif candidate.startswith("V"):
        raise VersionFormatError("Версия не должна содержать префикс «V».")

    match = SEMVER_PATTERN.fullmatch(candidate)
    if match is None:
        raise VersionFormatError("Версия должна соответствовать формату SemVer (например, 1.2.3).")

    major_s, minor_s, patch_s, prerelease_s, build_s = match.groups()
    if build_s is not None and not allow_build_metadata:
        raise VersionFormatError("Версия релиза не должна содержать метаданные сборки (+build).")

    prerelease: tuple[int | str, ...] = ()
    if prerelease_s is not None:
        prerelease = tuple(
            int(part) if part.isdigit() else part for part in prerelease_s.split(".")
        )
    build: tuple[str, ...] = tuple(build_s.split(".")) if build_s is not None else ()
    return SemVer(
        major=int(major_s),
        minor=int(minor_s),
        patch=int(patch_s),
        prerelease=prerelease,
        build=build,
    )


def _coerce_semver(value: str | SemVer) -> SemVer:
    if isinstance(value, SemVer):
        return value
    return parse_semver(value, allow_v_prefix=False, allow_build_metadata=True)


def compare_versions(left: str | SemVer, right: str | SemVer) -> int:
    """Сравнивает две версии SemVer 2.0.0 (-1, 0 или 1); build metadata игнорируется."""
    left_key = _coerce_semver(left).precedence_key()
    right_key = _coerce_semver(right).precedence_key()
    if left_key < right_key:
        return -1
    if left_key > right_key:
        return 1
    return 0


def is_newer_version(candidate: str | SemVer, current: str | SemVer) -> bool:
    """Возвращает True, если ``candidate`` строго новее ``current`` по SemVer 2.0.0."""
    return compare_versions(candidate, current) > 0


def default_channel_for_version(current: str | SemVer) -> UpdateChannel:
    """Определяет канал по умолчанию для установленной версии."""
    ver = _coerce_semver(current)
    return UpdateChannel.PREVIEW if ver.is_prerelease else UpdateChannel.STABLE


def expected_installer_name(version: str | SemVer) -> str:
    """Ожидаемое имя файла установщика для указанной версии релиза."""
    ver = parse_semver(str(version), allow_v_prefix=False, allow_build_metadata=False)
    return f"Chimera-Setup-{ver.canonical}.exe"


def expected_release_tag(version: str | SemVer) -> str:
    """Ожидаемый Git-тег для указанной версии релиза."""
    ver = parse_semver(str(version), allow_v_prefix=False, allow_build_metadata=False)
    return f"v{ver.canonical}"


def validate_tag_for_version(
    version: str | SemVer,
    tag: str,
    *,
    channel: UpdateChannel,
) -> SemVer:
    """Проверяет точное соответствие версии, тега и канала публикации."""
    ver = (
        parse_semver(version, allow_v_prefix=False, allow_build_metadata=False)
        if isinstance(version, str)
        else parse_semver(version.canonical, allow_v_prefix=False, allow_build_metadata=False)
    )
    if not isinstance(tag, str) or tag != f"v{ver.canonical}":
        raise VersionFormatError("Тег релиза не совпадает с версией приложения.")
    parsed_channel = _parse_channel(channel, error_cls=VersionFormatError)
    if parsed_channel is UpdateChannel.STABLE and ver.is_prerelease:
        raise VersionFormatError("Предварительная версия не допускается в стабильном канале.")
    if parsed_channel is UpdateChannel.PREVIEW and not ver.is_prerelease:
        raise VersionFormatError(
            "Предварительный канал требует предварительный суффикс версии SemVer."
        )
    return ver


def _reject_bad_url_chars(url: str, *, error_cls: type[UpdateTrustError], label: str) -> None:
    if not isinstance(url, str) or not url:
        raise error_cls(f"Не указан адрес ({label}).")
    if any(ord(char) < 32 or char.isspace() for char in url) or "\\" in url or url != url.strip():
        raise error_cls(f"Адрес ({label}) содержит недопустимые символы.")


def validate_release_asset_url(
    url: str,
    *,
    tag: str,
    asset_name: str,
    repository: str = TRUSTED_GITHUB_REPOSITORY,
) -> str:
    """Проверяет, что ссылка указывает точно на файл официального релиза GitHub."""
    if repository != TRUSTED_GITHUB_REPOSITORY:
        raise ReleaseMetadataError("Недоверенный репозиторий обновлений.")
    _reject_bad_url_chars(url, error_cls=ReleaseMetadataError, label="файл релиза")
    parsed = urlsplit(url)
    if "%" in parsed.path:
        raise ReleaseMetadataError("Адрес файла релиза не должен содержать percent-encoding.")
    if parsed.scheme != "https":
        raise ReleaseMetadataError("Загрузка обновления разрешена только по HTTPS.")
    if (parsed.hostname or "").lower() != TRUSTED_GITHUB_HOST:
        raise ReleaseMetadataError("Файл обновления должен размещаться на github.com.")
    if parsed.port not in (None, 443):
        raise ReleaseMetadataError("Недопустимый порт в адресе файла обновления.")
    if parsed.username is not None or parsed.password is not None:
        raise ReleaseMetadataError("Адрес файла обновления не должен содержать учётные данные.")
    if parsed.query or parsed.fragment:
        raise ReleaseMetadataError(
            "Адрес файла обновления не должен содержать параметры или якорь."
        )
    expected_path = f"/{TRUSTED_GITHUB_REPOSITORY}/releases/download/{tag}/{asset_name}"
    if parsed.path != expected_path:
        raise ReleaseMetadataError(
            "Ссылка файла обновления не соответствует репозиторию, тегу и имени."
        )
    return url


def validate_download_redirect_url(
    url: str,
    *,
    allowed_hosts: tuple[str, ...] = ALLOWED_DOWNLOAD_HOSTS,
) -> str:
    """Проверяет целевой адрес перенаправления при скачивании обновления."""
    normalized_allowed = tuple(host.lower() for host in allowed_hosts)
    if not normalized_allowed or not set(normalized_allowed).issubset(_ALLOWED_DOWNLOAD_HOST_SET):
        raise TrustPolicyError("Список разрешённых узлов загрузки содержит недопустимый домен.")
    _reject_bad_url_chars(url, error_cls=ReleaseMetadataError, label="перенаправление")
    parsed = urlsplit(url)
    if parsed.scheme != "https":
        raise ReleaseMetadataError("Перенаправление на небезопасный протокол запрещено.")
    hostname = (parsed.hostname or "").lower()
    if hostname not in normalized_allowed:
        raise ReleaseMetadataError("Перенаправление на недоверенный узел загрузки запрещено.")
    if parsed.port not in (None, 443):
        raise ReleaseMetadataError("Недопустимый порт при перенаправлении загрузки.")
    if parsed.username is not None or parsed.password is not None:
        raise ReleaseMetadataError("Перенаправление с учётными данными в адресе запрещено.")
    return url


def validate_tls_context(context: ssl.SSLContext) -> None:
    """Запрещает отключение проверки сертификата, имени узла и устаревшие версии TLS."""
    if not isinstance(context, ssl.SSLContext):
        raise TrustPolicyError("Передан некорректный контекст TLS.")
    if context.verify_mode != ssl.CERT_REQUIRED:
        raise TrustPolicyError("Проверка TLS-сертификата не может быть отключена.")
    if not context.check_hostname:
        raise TrustPolicyError("Проверка имени узла TLS не может быть отключена.")
    if context.minimum_version < ssl.TLSVersion.TLSv1_2:
        raise TrustPolicyError("Требуется протокол TLS версии не ниже 1.2.")


def _validate_release_html_url(url: str, *, tag: str) -> str:
    _reject_bad_url_chars(url, error_cls=ReleaseMetadataError, label="страница релиза")
    parsed = urlsplit(url)
    expected = f"https://{TRUSTED_GITHUB_HOST}/{TRUSTED_GITHUB_REPOSITORY}/releases/tag/{tag}"
    if (
        parsed.scheme != "https"
        or (parsed.hostname or "").lower() != TRUSTED_GITHUB_HOST
        or parsed.port not in (None, 443)
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
        or url != expected
    ):
        raise ReleaseMetadataError(
            "Ссылка на страницу релиза не соответствует официальному репозиторию."
        )
    return url


@dataclass(frozen=True, slots=True)
class PinnedEd25519Key:
    """Закреплённый открытый ключ Ed25519 для проверки отделённой подписи манифеста."""

    key_id: str
    public_key_bytes: bytes

    def __post_init__(self) -> None:
        _parse_key_id(self.key_id, error_cls=TrustPolicyError)
        if not isinstance(self.public_key_bytes, bytes) or len(self.public_key_bytes) != 32:
            raise TrustPolicyError("Открытый ключ Ed25519 должен иметь длину 32 байта.")
        try:
            Ed25519PublicKey.from_public_bytes(self.public_key_bytes)
        except ValueError:
            raise TrustPolicyError("Некорректный открытый ключ Ed25519.") from None


@dataclass(frozen=True, slots=True)
class TrustPolicy:
    """Встроенная политика доверия обновлений Windows-клиента."""

    schema_version: int = TRUST_POLICY_SCHEMA_VERSION
    product: str = TRUSTED_PRODUCT
    repository: str = TRUSTED_GITHUB_REPOSITORY
    require_mode: TrustMode = TrustMode.UNCONFIGURED
    authenticode_cert_sha256: tuple[str, ...] = ()
    manifest_ed25519_public_keys: tuple[PinnedEd25519Key, ...] = ()
    allowed_download_hosts: tuple[str, ...] = ALLOWED_DOWNLOAD_HOSTS
    max_installer_size: int = MAX_INSTALLER_SIZE
    min_version: SemVer | None = None
    tls_verify: bool = True
    allow_pinned_untrusted_root: bool = False

    def __post_init__(self) -> None:
        if (
            not _is_strict_int(self.schema_version)
            or self.schema_version != TRUST_POLICY_SCHEMA_VERSION
        ):
            raise TrustPolicyError("Неподдерживаемая версия политики доверия обновлений.")
        if self.product != TRUSTED_PRODUCT:
            raise TrustPolicyError("Политика доверия не соответствует продукту Chimera.")
        if self.repository != TRUSTED_GITHUB_REPOSITORY:
            raise TrustPolicyError(
                "Политика доверия разрешает только официальный репозиторий Chimera."
            )
        if not isinstance(self.require_mode, TrustMode):
            raise TrustPolicyError("Неизвестный режим проверки подписи в политике доверия.")
        if self.tls_verify is not True:
            raise TrustPolicyError("Отключение проверки TLS в политике доверия запрещено.")
        if not isinstance(self.allow_pinned_untrusted_root, bool):
            raise TrustPolicyError("Некорректный флаг доверия закреплённому корневому сертификату.")
        if (
            not _is_strict_int(self.max_installer_size)
            or self.max_installer_size <= 0
            or self.max_installer_size > MAX_INSTALLER_SIZE
        ):
            raise TrustPolicyError("Недопустимый предел размера установщика в политике доверия.")
        if not self.allowed_download_hosts or any(
            not isinstance(host, str) or host.lower() not in _ALLOWED_DOWNLOAD_HOST_SET
            for host in self.allowed_download_hosts
        ):
            raise TrustPolicyError("Список разрешённых узлов загрузки содержит недопустимый домен.")

        seen_certs: set[str] = set()
        for fingerprint in self.authenticode_cert_sha256:
            validated = _validate_sha256_hex(
                fingerprint,
                error_cls=TrustPolicyError,
                label="сертификат Authenticode",
                forbid_zero=True,
            )
            if validated in seen_certs:
                raise TrustPolicyError("Отпечаток сертификата Authenticode указан дважды.")
            seen_certs.add(validated)

        seen_key_ids: set[str] = set()
        for pinned in self.manifest_ed25519_public_keys:
            if not isinstance(pinned, PinnedEd25519Key):
                raise TrustPolicyError("Некорректная запись ключа Ed25519 в политике доверия.")
            if pinned.key_id in seen_key_ids:
                raise TrustPolicyError("Идентификатор ключа Ed25519 указан дважды.")
            seen_key_ids.add(pinned.key_id)

        if self.min_version is not None and not isinstance(self.min_version, SemVer):
            raise TrustPolicyError("Минимально допустимая версия должна быть в формате SemVer.")

        if self.require_mode in {TrustMode.AUTHENTICODE, TrustMode.BOTH} and not seen_certs:
            raise TrustPolicyError("Не задан закреплённый сертификат Authenticode.")
        if self.require_mode in {TrustMode.DETACHED_ED25519, TrustMode.BOTH} and not seen_key_ids:
            raise TrustPolicyError("Не задан закреплённый открытый ключ Ed25519.")
        if (
            self.require_mode is TrustMode.AUTHENTICODE_OR_DETACHED
            and not seen_certs
            and not seen_key_ids
        ):
            raise TrustPolicyError(
                "Требуется хотя бы один закреплённый сертификат или открытый ключ издателя."
            )

    @property
    def can_trust_updates(self) -> bool:
        """Возвращает False в режиме ``UNCONFIGURED`` (fail-closed)."""
        return self.require_mode is not TrustMode.UNCONFIGURED


def default_unconfigured_trust_policy() -> TrustPolicy:
    """Политика по умолчанию без закреплённых ключей: не доверяет ни одному пакету."""
    return TrustPolicy()


def parse_trust_policy(raw: bytes | str | Mapping[str, Any]) -> TrustPolicy:
    """Разбирает и строго проверяет JSON-политику доверия обновлений."""
    if isinstance(raw, Mapping):
        payload = dict(raw)
    else:
        payload = _parse_strict_json_object(
            raw,
            max_bytes=MAX_MANIFEST_BYTES,
            error_cls=TrustPolicyError,
            label="политика доверия",
        )

    unknown = set(payload) - _TRUST_POLICY_ALLOWED_KEYS
    if unknown:
        raise TrustPolicyError("Политика доверия содержит недопустимые параметры.")

    raw_mode = payload.get("require_mode", TrustMode.UNCONFIGURED.value)
    if not isinstance(raw_mode, str):
        raise TrustPolicyError("Некорректный режим проверки подписи.")
    try:
        mode = TrustMode(raw_mode)
    except ValueError:
        raise TrustPolicyError("Неизвестный режим проверки подписи в политике доверия.") from None

    raw_certs = payload.get("authenticode_cert_sha256", [])
    if not isinstance(raw_certs, list):
        raise TrustPolicyError("Список сертификатов Authenticode должен быть массивом.")
    certs = tuple(
        _validate_sha256_hex(
            item,
            error_cls=TrustPolicyError,
            label="сертификат Authenticode",
            forbid_zero=True,
        )
        for item in raw_certs
    )

    raw_keys = payload.get("manifest_ed25519_public_keys", [])
    if not isinstance(raw_keys, list):
        raise TrustPolicyError("Список ключей Ed25519 должен быть массивом.")
    pinned_keys: list[PinnedEd25519Key] = []
    for entry in raw_keys:
        if not isinstance(entry, dict) or set(entry) != _PINNED_KEY_ALLOWED_KEYS:
            raise TrustPolicyError("Некорректное описание ключа Ed25519 в политике доверия.")
        key_id = _parse_key_id(entry.get("key_id"), error_cls=TrustPolicyError)
        public_key_bytes = _parse_ed25519_public_key_bytes(entry.get("public_key"))
        pinned_keys.append(PinnedEd25519Key(key_id=key_id, public_key_bytes=public_key_bytes))

    raw_hosts = payload.get("allowed_download_hosts", list(ALLOWED_DOWNLOAD_HOSTS))
    if not isinstance(raw_hosts, list) or any(not isinstance(h, str) for h in raw_hosts):
        raise TrustPolicyError("Список разрешённых узлов загрузки должен быть массивом строк.")
    hosts = tuple(host.lower() for host in raw_hosts)

    raw_min_version = payload.get("min_version")
    try:
        min_version = (
            parse_semver(raw_min_version, allow_v_prefix=False, allow_build_metadata=False)
            if raw_min_version is not None
            else None
        )
    except VersionFormatError as exc:
        raise TrustPolicyError(str(exc)) from None

    return TrustPolicy(
        schema_version=payload.get("schema_version", TRUST_POLICY_SCHEMA_VERSION),
        product=payload.get("product", TRUSTED_PRODUCT),
        repository=payload.get("repository", TRUSTED_GITHUB_REPOSITORY),
        require_mode=mode,
        authenticode_cert_sha256=certs,
        manifest_ed25519_public_keys=tuple(pinned_keys),
        allowed_download_hosts=hosts,
        max_installer_size=payload.get("max_installer_size", MAX_INSTALLER_SIZE),
        min_version=min_version,
        tls_verify=payload.get("tls_verify", True),
        allow_pinned_untrusted_root=payload.get("allow_pinned_untrusted_root", False),
    )


@dataclass(frozen=True, slots=True)
class InstallerArtifact:
    """Описание файла Windows-установщика в манифесте релиза."""

    name: str
    url: str
    size: int
    sha256: str
    architecture: str = _INSTALLER_ARCH
    format: str = _INSTALLER_FORMAT


@dataclass(frozen=True, slots=True)
class ReleaseManifest:
    """Канонический манифест релиза ``desktop-update.json`` (схема v1)."""

    schema_version: int
    product: str
    repository: str
    channel: UpdateChannel
    version: SemVer
    tag: str
    published_at: datetime
    installer: InstallerArtifact
    migration_head: str | None = None
    min_windows_version: str | None = None
    release_notes_sha256: str | None = None


def parse_release_manifest(
    raw: bytes | str | Mapping[str, Any],
    *,
    max_installer_size: int = MAX_INSTALLER_SIZE,
) -> ReleaseManifest:
    """Разбирает и строго проверяет манифест ``desktop-update.json``."""
    if isinstance(raw, Mapping):
        payload = dict(raw)
    else:
        payload = _parse_strict_json_object(
            raw,
            max_bytes=MAX_MANIFEST_BYTES,
            error_cls=ManifestValidationError,
            label=MANIFEST_FILENAME,
        )

    keys = set(payload)
    if keys - _MANIFEST_ALLOWED_KEYS:
        raise ManifestValidationError("Манифест обновления содержит неизвестные поля.")
    if not _MANIFEST_REQUIRED_KEYS.issubset(keys):
        raise ManifestValidationError("В манифесте обновления отсутствуют обязательные поля.")

    schema_version = payload["schema_version"]
    if not _is_strict_int(schema_version) or schema_version != MANIFEST_SCHEMA_VERSION:
        raise ManifestValidationError("Неподдерживаемая версия схемы манифеста обновления.")
    if payload["product"] != TRUSTED_PRODUCT:
        raise ManifestValidationError("Манифест обновления не относится к продукту Chimera.")
    if payload["repository"] != TRUSTED_GITHUB_REPOSITORY:
        raise ManifestValidationError("Манифест обновления указывает недоверенный репозиторий.")

    channel = _parse_channel(payload["channel"], error_cls=ManifestValidationError)
    try:
        version = parse_semver(
            payload["version"],
            allow_v_prefix=False,
            allow_build_metadata=False,
        )
        tag = payload["tag"]
        validate_tag_for_version(version, tag, channel=channel)
    except VersionFormatError as exc:
        raise ManifestValidationError(str(exc)) from None
    published_at = _parse_utc_timestamp(
        payload["published_at"],
        error_cls=ManifestValidationError,
        label=MANIFEST_FILENAME,
    )

    raw_installer = payload["installer"]
    if not isinstance(raw_installer, dict):
        raise ManifestValidationError("Поле installer в манифесте должно быть объектом.")
    if set(raw_installer) != _INSTALLER_ALLOWED_KEYS:
        raise ManifestValidationError("Поле installer в манифесте содержит недопустимые поля.")

    expected_name = expected_installer_name(version)
    installer_name = raw_installer["name"]
    if not isinstance(installer_name, str) or installer_name != expected_name:
        raise ManifestValidationError("Имя файла установщика не соответствует версии релиза.")
    try:
        installer_url = validate_release_asset_url(
            raw_installer["url"],
            tag=tag,
            asset_name=expected_name,
            repository=TRUSTED_GITHUB_REPOSITORY,
        )
    except ReleaseMetadataError as exc:
        raise ManifestValidationError(str(exc)) from None

    size = raw_installer["size"]
    if not _is_strict_int(size) or size <= 0 or size > max_installer_size:
        raise ManifestValidationError("Размер установщика в манифесте недопустим.")
    sha256 = _validate_sha256_hex(
        raw_installer["sha256"],
        error_cls=ManifestValidationError,
        label="установщик",
    )
    architecture = raw_installer["architecture"]
    if architecture != _INSTALLER_ARCH:
        raise ManifestValidationError("Поддерживается только архитектура установщика x64.")
    artifact_format = raw_installer["format"]
    if artifact_format != _INSTALLER_FORMAT:
        raise ManifestValidationError("Неподдерживаемый формат установщика в манифесте.")

    migration_head = payload.get("migration_head")
    if migration_head is not None and (
        not isinstance(migration_head, str) or not _MIGRATION_HEAD_PATTERN.fullmatch(migration_head)
    ):
        raise ManifestValidationError("Некорректное значение migration_head в манифесте.")

    min_windows_version = payload.get("min_windows_version")
    if min_windows_version is not None and (
        not isinstance(min_windows_version, str)
        or not _WIN_VERSION_PATTERN.fullmatch(min_windows_version)
    ):
        raise ManifestValidationError("Некорректное значение min_windows_version в манифесте.")

    release_notes_sha256 = payload.get("release_notes_sha256")
    if release_notes_sha256 is not None:
        release_notes_sha256 = _validate_sha256_hex(
            release_notes_sha256,
            error_cls=ManifestValidationError,
            label="описание изменений",
        )

    return ReleaseManifest(
        schema_version=schema_version,
        product=TRUSTED_PRODUCT,
        repository=TRUSTED_GITHUB_REPOSITORY,
        channel=channel,
        version=version,
        tag=tag,
        published_at=published_at,
        installer=InstallerArtifact(
            name=expected_name,
            url=installer_url,
            size=size,
            sha256=sha256,
            architecture=_INSTALLER_ARCH,
            format=_INSTALLER_FORMAT,
        ),
        migration_head=migration_head,
        min_windows_version=min_windows_version,
        release_notes_sha256=release_notes_sha256,
    )


def serialize_release_manifest(manifest: ReleaseManifest) -> bytes:
    """Сериализует проверенный манифест в канонический UTF-8 JSON."""
    payload: dict[str, Any] = {
        "schema_version": manifest.schema_version,
        "product": manifest.product,
        "repository": manifest.repository,
        "channel": manifest.channel.value,
        "version": manifest.version.canonical,
        "tag": manifest.tag,
        "published_at": _format_utc_timestamp(manifest.published_at),
        "installer": {
            "name": manifest.installer.name,
            "url": manifest.installer.url,
            "size": manifest.installer.size,
            "sha256": manifest.installer.sha256,
            "architecture": manifest.installer.architecture,
            "format": manifest.installer.format,
        },
    }
    if manifest.migration_head is not None:
        payload["migration_head"] = manifest.migration_head
    if manifest.min_windows_version is not None:
        payload["min_windows_version"] = manifest.min_windows_version
    if manifest.release_notes_sha256 is not None:
        payload["release_notes_sha256"] = manifest.release_notes_sha256

    serialized = (json.dumps(payload, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    # Самопроверка перед выдачей или записью на диск.
    parse_release_manifest(serialized)
    return serialized


@dataclass(frozen=True, slots=True)
class GitHubReleaseAsset:
    """Проверенный файл релиза из ответа GitHub Releases API."""

    asset_id: int
    name: str
    url: str
    size: int
    sha256: str | None = None


@dataclass(frozen=True, slots=True)
class GitHubReleaseMetadata:
    """Проверенные метаданные релиза GitHub."""

    repository: str
    release_id: int
    tag_name: str
    version: SemVer
    channel: UpdateChannel
    prerelease: bool
    published_at: datetime | None
    html_url: str
    installer: GitHubReleaseAsset
    manifest_asset: GitHubReleaseAsset | None = None
    signature_asset: GitHubReleaseAsset | None = None


def _parse_github_asset_digest(value: object) -> str:
    if not isinstance(value, str):
        raise ReleaseMetadataError("В метаданных GitHub отсутствует SHA-256 файла релиза.")
    cleaned = value.strip().lower()
    if not cleaned.startswith("sha256:"):
        raise ReleaseMetadataError("Контрольная сумма файла релиза должна иметь префикс sha256:.")
    return _validate_sha256_hex(
        cleaned[7:],
        error_cls=ReleaseMetadataError,
        label="GitHub asset digest",
    )


def _validate_github_asset(
    raw: Mapping[str, Any],
    *,
    tag_name: str,
    expected_name: str,
    max_size: int,
    require_digest: bool,
) -> GitHubReleaseAsset:
    asset_id = raw.get("id")
    if not _is_strict_int(asset_id) or asset_id <= 0:
        raise ReleaseMetadataError("Некорректный идентификатор файла в метаданных GitHub.")
    size = raw.get("size")
    if not _is_strict_int(size) or size <= 0 or size > max_size:
        raise ReleaseMetadataError("Недопустимый размер файла в метаданных GitHub.")
    url = validate_release_asset_url(
        raw.get("browser_download_url", ""),
        tag=tag_name,
        asset_name=expected_name,
        repository=TRUSTED_GITHUB_REPOSITORY,
    )
    digest: str | None = None
    raw_digest = raw.get("digest")
    if require_digest or raw_digest is not None:
        digest = _parse_github_asset_digest(raw_digest)
    return GitHubReleaseAsset(
        asset_id=asset_id,
        name=expected_name,
        url=url,
        size=size,
        sha256=digest,
    )


def _single_named_asset(
    assets: Sequence[Any],
    name: str,
    *,
    required: bool,
    label: str,
) -> Mapping[str, Any] | None:
    matches = [item for item in assets if isinstance(item, Mapping) and item.get("name") == name]
    if len(matches) > 1:
        raise ReleaseMetadataError(f"В релизе обнаружено несколько файлов {label}.")
    if not matches:
        if required:
            raise ReleaseMetadataError(f"В релизе отсутствует обязательный файл {label}.")
        return None
    return matches[0]


def validate_github_release(
    payload: Mapping[str, Any],
    *,
    channel: UpdateChannel,
    max_installer_size: int = MAX_INSTALLER_SIZE,
    require_manifest_assets: bool = False,
) -> GitHubReleaseMetadata:
    """Проверяет метаданные одного релиза из GitHub Releases API."""
    if not isinstance(payload, Mapping):
        raise ReleaseMetadataError("GitHub API вернул некорректное описание релиза.")
    parsed_channel = _parse_channel(channel, error_cls=ReleaseMetadataError)

    if payload.get("draft") is True:
        raise ReleaseMetadataError("Черновик релиза нельзя предлагать пользователям.")
    release_id = payload.get("id")
    if not _is_strict_int(release_id) or release_id <= 0:
        raise ReleaseMetadataError("Некорректный идентификатор релиза GitHub.")

    tag_name = payload.get("tag_name")
    if not isinstance(tag_name, str) or not tag_name.startswith("v"):
        raise ReleaseMetadataError("Тег релиза должен начинаться с «v» и соответствовать SemVer.")
    try:
        version = parse_semver(tag_name, allow_v_prefix=True, allow_build_metadata=False)
    except VersionFormatError as exc:
        raise ReleaseMetadataError(str(exc)) from None
    if tag_name != f"v{version.canonical}":
        raise ReleaseMetadataError("Тег релиза не соответствует каноническому формату SemVer.")

    prerelease_flag = payload.get("prerelease", False)
    if not isinstance(prerelease_flag, bool):
        raise ReleaseMetadataError("Некорректный флаг prerelease в метаданных GitHub.")
    preliminary = prerelease_flag or version.is_prerelease
    if parsed_channel is UpdateChannel.STABLE and preliminary:
        raise ReleaseMetadataError(
            "Предварительный релиз не допускается в стабильном канале обновлений."
        )
    if parsed_channel is UpdateChannel.PREVIEW and not preliminary:
        raise ReleaseMetadataError(
            "Стабильный релиз без предварительного статуса не допускается в канале preview."
        )

    published_at: datetime | None = None
    raw_published_at = payload.get("published_at")
    if raw_published_at is not None and raw_published_at != "":
        published_at = _parse_utc_timestamp(
            raw_published_at,
            error_cls=ReleaseMetadataError,
            label="GitHub Release",
        )

    raw_html_url = payload.get("html_url")
    html_url = ""
    if raw_html_url is not None and raw_html_url != "":
        html_url = _validate_release_html_url(raw_html_url, tag=tag_name)

    assets = payload.get("assets")
    if not isinstance(assets, list):
        raise ReleaseMetadataError("GitHub API не вернул список файлов релиза.")

    installer_name = expected_installer_name(version)
    raw_installer = _single_named_asset(
        assets,
        installer_name,
        required=True,
        label=installer_name,
    )
    if raw_installer is None:  # pragma: no cover - guarded by required=True
        raise ReleaseMetadataError("В релизе отсутствует установщик Windows.")
    installer_asset = _validate_github_asset(
        raw_installer,
        tag_name=tag_name,
        expected_name=installer_name,
        max_size=max_installer_size,
        require_digest=True,
    )

    raw_manifest = _single_named_asset(
        assets,
        MANIFEST_FILENAME,
        required=require_manifest_assets,
        label=MANIFEST_FILENAME,
    )
    manifest_asset = (
        _validate_github_asset(
            raw_manifest,
            tag_name=tag_name,
            expected_name=MANIFEST_FILENAME,
            max_size=MAX_MANIFEST_BYTES,
            require_digest=False,
        )
        if raw_manifest is not None
        else None
    )

    raw_signature = _single_named_asset(
        assets,
        SIGNATURE_FILENAME,
        required=require_manifest_assets,
        label=SIGNATURE_FILENAME,
    )
    signature_asset = (
        _validate_github_asset(
            raw_signature,
            tag_name=tag_name,
            expected_name=SIGNATURE_FILENAME,
            max_size=MAX_SIGNATURE_BYTES,
            require_digest=False,
        )
        if raw_signature is not None
        else None
    )

    return GitHubReleaseMetadata(
        repository=TRUSTED_GITHUB_REPOSITORY,
        release_id=release_id,
        tag_name=tag_name,
        version=version,
        channel=parsed_channel,
        prerelease=prerelease_flag,
        published_at=published_at,
        html_url=html_url,
        installer=installer_asset,
        manifest_asset=manifest_asset,
        signature_asset=signature_asset,
    )


def select_release_candidate(
    releases: Sequence[Mapping[str, Any]],
    *,
    channel: UpdateChannel,
    allow_stable_graduation: bool = False,
    max_installer_size: int = MAX_INSTALLER_SIZE,
    require_manifest_assets: bool = False,
) -> GitHubReleaseMetadata | None:
    """Выбирает новейший по SemVer релиз выбранного канала без тихого отката.

    Если самый новый подходящий релиз повреждён или не соответствует политике,
    поднимается ``ReleaseMetadataError`` вместо скрытого выбора более старого.
    """
    parsed_channel = _parse_channel(channel, error_cls=ReleaseMetadataError)
    if not isinstance(releases, Sequence) or isinstance(releases, (str, bytes)):
        raise ReleaseMetadataError("GitHub API вернул некорректный список релизов.")

    candidates: list[tuple[SemVer, Mapping[str, Any]]] = []
    for item in releases:
        if not isinstance(item, Mapping):
            raise ReleaseMetadataError("Элемент списка релизов GitHub имеет некорректный формат.")
        if item.get("draft") is True:
            continue
        raw_tag = item.get("tag_name")
        if not isinstance(raw_tag, str) or not raw_tag.startswith("v"):
            continue
        try:
            ver = parse_semver(raw_tag, allow_v_prefix=True, allow_build_metadata=False)
        except VersionFormatError:
            continue
        if raw_tag != f"v{ver.canonical}":
            continue
        prerelease_flag = bool(item.get("prerelease", False))
        preliminary = prerelease_flag or ver.is_prerelease
        if parsed_channel is UpdateChannel.STABLE and preliminary:
            continue
        if (
            parsed_channel is UpdateChannel.PREVIEW
            and not allow_stable_graduation
            and not preliminary
        ):
            continue
        candidates.append((ver, item))

    if not candidates:
        return None

    best_version = max((ver for ver, _item in candidates), key=lambda v: v.precedence_key())
    best_items = [
        item for ver, item in candidates if ver.precedence_key() == best_version.precedence_key()
    ]
    if len(best_items) > 1:
        raise ReleaseMetadataError("В канале обнаружены дублирующиеся релизы с одинаковой версией.")

    best_item = best_items[0]
    effective_channel = (
        UpdateChannel.STABLE
        if parsed_channel is UpdateChannel.PREVIEW
        and allow_stable_graduation
        and not (bool(best_item.get("prerelease", False)) or best_version.is_prerelease)
        else parsed_channel
    )
    return validate_github_release(
        best_item,
        channel=effective_channel,
        max_installer_size=max_installer_size,
        require_manifest_assets=require_manifest_assets,
    )


def cross_validate_release_and_manifest(
    release: GitHubReleaseMetadata,
    manifest: ReleaseManifest,
) -> None:
    """Сверяет метаданные GitHub Releases API и манифест ``desktop-update.json``."""
    if (
        release.repository != TRUSTED_GITHUB_REPOSITORY
        or manifest.repository != TRUSTED_GITHUB_REPOSITORY
    ):
        raise ReleaseMetadataError("Несовпадение репозитория в метаданных и манифесте обновления.")
    if release.channel is not manifest.channel:
        raise ManifestValidationError("Канал в манифесте не совпадает с каналом релиза.")
    if release.tag_name != manifest.tag or release.version.canonical != manifest.version.canonical:
        raise ManifestValidationError("Версия или тег в манифесте не совпадают с релизом GitHub.")
    if release.installer.name != manifest.installer.name:
        raise ManifestValidationError("Имя установщика в манифесте не совпадает с релизом GitHub.")
    if release.installer.url != manifest.installer.url:
        raise ManifestValidationError(
            "Ссылка установщика в манифесте не совпадает с релизом GitHub."
        )
    if release.installer.size != manifest.installer.size:
        raise ManifestValidationError(
            "Размер установщика в манифесте не совпадает с релизом GitHub."
        )
    if release.installer.sha256 is None or not hmac.compare_digest(
        release.installer.sha256,
        manifest.installer.sha256,
    ):
        raise ManifestValidationError(
            "Контрольная сумма установщика в манифесте не совпадает с релизом GitHub."
        )


def check_rollback_protection(
    candidate_version: str | SemVer,
    current_version: str | SemVer,
    *,
    min_version: str | SemVer | None = None,
) -> None:
    """Запрещает установку равной, более старой или ниже политики безопасности версии."""
    candidate = _coerce_semver(candidate_version)
    current = _coerce_semver(current_version)
    if compare_versions(candidate, current) <= 0:
        raise RollbackError("Версия обновления должна быть новее установленной версии.")
    if min_version is not None:
        floor = _coerce_semver(min_version)
        if compare_versions(candidate, floor) < 0:
            raise RollbackError(
                "Версия обновления ниже минимально допустимой политикой безопасности."
            )


@dataclass(frozen=True, slots=True)
class DetachedSignatureEnvelope:
    """Отделённая подпись Ed25519 для ``desktop-update.json``."""

    schema_version: int
    algorithm: str
    key_id: str
    manifest_sha256: str
    signature_bytes: bytes


def parse_detached_signature(raw: bytes | str) -> DetachedSignatureEnvelope:
    """Разбирает и строго проверяет файл отделённой подписи ``desktop-update.json.sig``."""
    payload = _parse_strict_json_object(
        raw,
        max_bytes=MAX_SIGNATURE_BYTES,
        error_cls=PublisherTrustError,
        label=SIGNATURE_FILENAME,
    )
    if set(payload) != _SIGNATURE_ALLOWED_KEYS:
        raise PublisherTrustError("Файл подписи содержит недопустимые поля.")
    schema_version = payload["schema_version"]
    if not _is_strict_int(schema_version) or schema_version != SIGNATURE_SCHEMA_VERSION:
        raise PublisherTrustError("Неподдерживаемая версия схемы подписи.")
    if payload["algorithm"] != _SIGNATURE_ALGORITHM:
        raise PublisherTrustError("Неподдерживаемый алгоритм подписи обновления.")
    key_id = _parse_key_id(payload["key_id"], error_cls=PublisherTrustError)
    manifest_sha256 = _validate_sha256_hex(
        payload["manifest_sha256"],
        error_cls=PublisherTrustError,
        label=MANIFEST_FILENAME,
    )
    raw_signature = payload["signature"]
    if not isinstance(raw_signature, str) or not raw_signature.strip():
        raise PublisherTrustError("В файле подписи отсутствует значение подписи.")
    try:
        signature_bytes = base64.b64decode(raw_signature.strip(), validate=True)
    except (binascii.Error, ValueError):
        raise PublisherTrustError("Некорректная кодировка подписи обновления.") from None
    if len(signature_bytes) != 64:
        raise PublisherTrustError("Некорректная длина подписи Ed25519.")
    return DetachedSignatureEnvelope(
        schema_version=schema_version,
        algorithm=_SIGNATURE_ALGORITHM,
        key_id=key_id,
        manifest_sha256=manifest_sha256,
        signature_bytes=signature_bytes,
    )


def sign_manifest_bytes(
    manifest_bytes: bytes,
    *,
    private_key: Ed25519PrivateKey,
    key_id: str,
) -> bytes:
    """Подписывает байты проверенного манифеста и формирует ``desktop-update.json.sig``."""
    parse_release_manifest(manifest_bytes)
    normalized_key_id = _parse_key_id(key_id, error_cls=PublisherTrustError)
    manifest_sha256 = hashlib.sha256(manifest_bytes).hexdigest()
    signature = private_key.sign(DETACHED_SIGNATURE_DOMAIN + manifest_bytes)
    envelope = {
        "schema_version": SIGNATURE_SCHEMA_VERSION,
        "algorithm": _SIGNATURE_ALGORITHM,
        "key_id": normalized_key_id,
        "manifest_sha256": manifest_sha256,
        "signature": base64.b64encode(signature).decode("ascii"),
    }
    return (json.dumps(envelope, ensure_ascii=False, indent=2) + "\n").encode("utf-8")


def verify_detached_manifest_signature(
    manifest_bytes: bytes,
    signature_bytes: bytes,
    policy: TrustPolicy,
) -> tuple[ReleaseManifest, str]:
    """Проверяет отделённую подпись Ed25519 закреплённым ключом издателя."""
    if not isinstance(manifest_bytes, bytes) or not manifest_bytes:
        raise PublisherTrustError("Отсутствует манифест для проверки подписи.")
    if len(manifest_bytes) > MAX_MANIFEST_BYTES:
        raise ManifestValidationError("Размер манифеста обновления превышает допустимый предел.")
    if not isinstance(signature_bytes, bytes) or not signature_bytes:
        raise PublisherTrustError("Отсутствует файл отделённой подписи манифеста.")

    envelope = parse_detached_signature(signature_bytes)
    actual_manifest_sha256 = hashlib.sha256(manifest_bytes).hexdigest()
    if not hmac.compare_digest(actual_manifest_sha256, envelope.manifest_sha256):
        raise PublisherTrustError("Хеш манифеста не совпадает с указанным в файле подписи.")

    pinned_map = {key.key_id: key for key in policy.manifest_ed25519_public_keys}
    pinned = pinned_map.get(envelope.key_id)
    if pinned is None:
        raise PublisherTrustError(
            "Подпись выполнена неизвестным или не закреплённым ключом издателя."
        )

    public_key = Ed25519PublicKey.from_public_bytes(pinned.public_key_bytes)
    try:
        public_key.verify(envelope.signature_bytes, DETACHED_SIGNATURE_DOMAIN + manifest_bytes)
    except InvalidSignature:
        raise PublisherTrustError(
            "Цифровая подпись манифеста обновления недействительна."
        ) from None

    manifest = parse_release_manifest(
        manifest_bytes,
        max_installer_size=policy.max_installer_size,
    )
    return manifest, envelope.key_id


@dataclass(frozen=True, slots=True)
class AuthenticodeEvidence:
    """Результат системной проверки Authenticode (без вызова WinVerifyTrust в этом модуле)."""

    signed: bool
    signer_cert_sha256: str | None
    win_verify_trust_status: int
    timestamped: bool = False


def verify_authenticode_evidence(
    evidence: AuthenticodeEvidence,
    policy: TrustPolicy,
) -> str:
    """Проверяет свидетельство Authenticode по закреплённому списку сертификатов."""
    if not policy.authenticode_cert_sha256:
        raise PublisherTrustError("В политике доверия не закреплён сертификат Authenticode.")
    if evidence.signed is not True:
        raise PublisherTrustError("Установщик не содержит цифровой подписи Authenticode.")
    if not _is_strict_int(evidence.win_verify_trust_status):
        raise PublisherTrustError("Некорректный статус проверки подписи Authenticode.")

    actual_fingerprint = _validate_sha256_hex(
        evidence.signer_cert_sha256,
        error_cls=PublisherTrustError,
        label="сертификат Authenticode",
        forbid_zero=True,
    )
    matched = any(
        hmac.compare_digest(actual_fingerprint, pinned)
        for pinned in policy.authenticode_cert_sha256
    )
    if not matched:
        raise PublisherTrustError("Установщик подписан незакреплённым сертификатом издателя.")

    status = evidence.win_verify_trust_status
    if status == WINTRUST_SUCCESS:
        return actual_fingerprint
    if status == WINTRUST_UNTRUSTED_ROOT and policy.allow_pinned_untrusted_root:
        return actual_fingerprint
    raise PublisherTrustError(
        "Цифровая подпись Windows-установщика недействительна, просрочена или отозвана."
    )


def _reject_path_links(path: Path) -> None:
    absolute = path.absolute()
    for entry in (*reversed(absolute.parents), absolute):
        try:
            info = entry.lstat()
        except FileNotFoundError:
            continue
        except OSError:
            raise ManifestValidationError(
                "Не удалось безопасно проверить путь к файлу обновления."
            ) from None
        if stat.S_ISLNK(info.st_mode) or (
            getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
        ):
            raise ManifestValidationError(
                "Для файла обновления запрещены символические ссылки и переходы."
            )


@dataclass(frozen=True, slots=True)
class IntegrityResult:
    """Результат проверки целостности файла.

    Поле ``publisher_authenticated`` всегда равно ``False``: совпадение SHA-256
    подтверждает только целостность байтов, но не личность издателя.
    """

    ok: bool
    size: int
    sha256: str
    publisher_authenticated: bool = False


def verify_artifact_integrity(
    path: Path,
    *,
    expected_size: int,
    expected_sha256: str,
    max_size: int = MAX_INSTALLER_SIZE,
) -> IntegrityResult:
    """Проверяет размер и SHA-256 скачанного файла без подтверждения издателя."""
    normalized_sha = _validate_sha256_hex(
        expected_sha256,
        error_cls=ManifestValidationError,
        label="ожидаемый файл обновления",
    )
    if not _is_strict_int(expected_size) or expected_size <= 0 or expected_size > max_size:
        raise ManifestValidationError("Недопустимый ожидаемый размер файла обновления.")

    _reject_path_links(path)
    try:
        info = path.lstat()
    except OSError:
        raise ManifestValidationError("Файл обновления недоступен для проверки.") from None
    if not stat.S_ISREG(info.st_mode):
        raise ManifestValidationError("Файл обновления должен быть обычным файлом.")
    if info.st_size != expected_size:
        raise ManifestValidationError("Размер файла обновления не совпадает с опубликованным.")

    digest = hashlib.sha256()
    read_total = 0
    try:
        with path.open("rb") as stream:
            while True:
                chunk = stream.read(1024 * 1024)
                if not chunk:
                    break
                read_total += len(chunk)
                if read_total > expected_size or read_total > max_size:
                    raise ManifestValidationError("Размер файла обновления превышает ожидаемый.")
                digest.update(chunk)
    except ManifestValidationError:
        raise
    except OSError:
        raise ManifestValidationError(
            "Не удалось прочитать файл обновления для проверки."
        ) from None

    actual_sha = digest.hexdigest()
    if read_total != expected_size or not hmac.compare_digest(actual_sha, normalized_sha):
        raise ManifestValidationError("Проверка целостности файла обновления не пройдена.")
    return IntegrityResult(
        ok=True,
        size=read_total,
        sha256=actual_sha,
        publisher_authenticated=False,
    )


@dataclass(frozen=True, slots=True)
class TrustVerdict:
    """Итоговое решение о доверии к кандидату на обновление."""

    trusted: bool
    status: PublisherTrustStatus
    version: SemVer
    channel: UpdateChannel
    installer_name: str
    installer_sha256: str
    installer_size: int
    signer_cert_sha256: str | None = None
    detached_key_id: str | None = None


def evaluate_update_trust(
    *,
    current_version: str | SemVer,
    policy: TrustPolicy,
    release: GitHubReleaseMetadata | None = None,
    manifest_bytes: bytes | None = None,
    signature_bytes: bytes | None = None,
    authenticode: AuthenticodeEvidence | None = None,
    artifact_path: Path | None = None,
) -> TrustVerdict:
    """Выполняет полную проверку доверия кандидата обновления (fail-closed)."""
    if policy.repository != TRUSTED_GITHUB_REPOSITORY or policy.tls_verify is not True:
        raise TrustPolicyError("Политика доверия нарушает обязательные ограничения безопасности.")
    if release is None and manifest_bytes is None:
        raise ManifestValidationError("Не переданы метаданные или манифест обновления.")

    manifest: ReleaseManifest | None = None
    if manifest_bytes is not None:
        manifest = parse_release_manifest(
            manifest_bytes,
            max_installer_size=policy.max_installer_size,
        )
    if release is not None and manifest is not None:
        cross_validate_release_and_manifest(release, manifest)

    if manifest is not None:
        candidate_version = manifest.version
        candidate_channel = manifest.channel
        installer_name = manifest.installer.name
        installer_size = manifest.installer.size
        installer_sha256 = manifest.installer.sha256
    elif release is not None:
        if release.installer.sha256 is None:
            raise ReleaseMetadataError("В метаданных GitHub отсутствует SHA-256 установщика.")
        candidate_version = release.version
        candidate_channel = release.channel
        installer_name = release.installer.name
        installer_size = release.installer.size
        installer_sha256 = release.installer.sha256
    else:  # pragma: no cover - guarded above
        raise ManifestValidationError("Не переданы метаданные или манифест обновления.")

    check_rollback_protection(
        candidate_version,
        current_version,
        min_version=policy.min_version,
    )

    if artifact_path is not None:
        verify_artifact_integrity(
            artifact_path,
            expected_size=installer_size,
            expected_sha256=installer_sha256,
            max_size=policy.max_installer_size,
        )

    if policy.require_mode is TrustMode.UNCONFIGURED:
        raise PublisherTrustError(
            "В сборке не закреплён сертификат или ключ издателя. "
            "Контрольная сумма SHA-256 без подписи не подтверждает подлинность издателя."
        )

    verified_cert: str | None = None
    verified_key_id: str | None = None

    if policy.require_mode is TrustMode.AUTHENTICODE:
        if signature_bytes is not None:
            if manifest_bytes is None:
                raise PublisherTrustError("Отсутствует манифест для переданной подписи.")
            _, verified_key_id = verify_detached_manifest_signature(
                manifest_bytes, signature_bytes, policy
            )
        if authenticode is None:
            raise PublisherTrustError("Отсутствует цифровая подпись Authenticode установщика.")
        verified_cert = verify_authenticode_evidence(authenticode, policy)
        status = (
            PublisherTrustStatus.TRUSTED_BOTH
            if verified_key_id is not None
            else PublisherTrustStatus.TRUSTED_AUTHENTICODE
        )

    elif policy.require_mode is TrustMode.DETACHED_ED25519:
        if manifest_bytes is None or signature_bytes is None:
            raise PublisherTrustError(
                "Отсутствует манифест или отделённая подпись издателя Ed25519."
            )
        _, verified_key_id = verify_detached_manifest_signature(
            manifest_bytes, signature_bytes, policy
        )
        if authenticode is not None:
            verified_cert = verify_authenticode_evidence(authenticode, policy)
        status = (
            PublisherTrustStatus.TRUSTED_BOTH
            if verified_cert is not None
            else PublisherTrustStatus.TRUSTED_DETACHED_ED25519
        )

    elif policy.require_mode is TrustMode.AUTHENTICODE_OR_DETACHED:
        if signature_bytes is not None:
            if manifest_bytes is None:
                raise PublisherTrustError("Отсутствует манифест для переданной подписи.")
            _, verified_key_id = verify_detached_manifest_signature(
                manifest_bytes, signature_bytes, policy
            )
        if authenticode is not None:
            verified_cert = verify_authenticode_evidence(authenticode, policy)
        if verified_cert is None and verified_key_id is None:
            raise PublisherTrustError(
                "Не предоставлена ни подпись Authenticode, ни отделённая подпись манифеста."
            )
        if verified_cert is not None and verified_key_id is not None:
            status = PublisherTrustStatus.TRUSTED_BOTH
        elif verified_cert is not None:
            status = PublisherTrustStatus.TRUSTED_AUTHENTICODE
        else:
            status = PublisherTrustStatus.TRUSTED_DETACHED_ED25519

    else:  # TrustMode.BOTH
        if manifest_bytes is None or signature_bytes is None:
            raise PublisherTrustError(
                "Режим строгой проверки требует отделённую подпись манифеста Ed25519."
            )
        if authenticode is None:
            raise PublisherTrustError(
                "Режим строгой проверки требует цифровую подпись Authenticode установщика."
            )
        _, verified_key_id = verify_detached_manifest_signature(
            manifest_bytes, signature_bytes, policy
        )
        verified_cert = verify_authenticode_evidence(authenticode, policy)
        status = PublisherTrustStatus.TRUSTED_BOTH

    return TrustVerdict(
        trusted=True,
        status=status,
        version=candidate_version,
        channel=candidate_channel,
        installer_name=installer_name,
        installer_sha256=installer_sha256,
        installer_size=installer_size,
        signer_cert_sha256=verified_cert,
        detached_key_id=verified_key_id,
    )
