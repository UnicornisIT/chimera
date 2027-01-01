"""Предпусковая read-only проверка серверной конфигурации `.env` и TLS-файлов.

Скрипт не изменяет файлы, не подключается к базе данных и не выводит значения
секретов, паролей, ключей или содержимое сертификатов.
"""

from __future__ import annotations

import argparse
import os
import re
import stat
import sys
import tempfile
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, rsa
from dotenv import dotenv_values
from sqlalchemy.engine import make_url
from sqlalchemy.exc import ArgumentError

from chimera.core.config import PROJECT_ROOT, ConfigError, load_settings
from chimera.core.security import password_problems

_MIN_POSTGRES_PASSWORD_LENGTH = 12
_PLACEHOLDER_MARKERS = (
    "replace-with",
    "changeme",
    "change-me",
    "chimera-dev",
    "password",
)
_DNS_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_PORT_SUFFIX_RE = re.compile(r"^:([0-9]{1,5})$")
_SUPPORTED_TLS_KEYS = (
    rsa.RSAPrivateKey,
    ec.EllipticCurvePrivateKey,
    ed25519.Ed25519PrivateKey,
    ed448.Ed448PrivateKey,
)


def _is_valid_dns_name(value: str) -> bool:
    if not value or len(value) > 253:
        return False
    lowered = value.lower()
    if lowered == "localhost" or any(char in lowered for char in ("*", "_", " ", "/", ":", "\\")):
        return False
    labels = lowered.split(".")
    if len(labels) < 2:
        return False
    return all(_DNS_LABEL_RE.fullmatch(label) for label in labels)


def _dns_name_matches(pattern: str, server_name: str) -> bool:
    pat = pattern.lower().rstrip(".")
    host = server_name.lower().rstrip(".")
    if pat == host:
        return True
    if pat.startswith("*."):
        suffix = pat[2:]
        if not suffix or "." not in suffix or "*" in suffix:
            return False
        if not host.endswith("." + suffix):
            return False
        prefix = host[: -(len(suffix) + 1)]
        return bool(prefix) and "." not in prefix
    return False


def _is_inside(candidate: Path, root: Path) -> bool:
    try:
        return candidate.resolve().is_relative_to(root.resolve())
    except (OSError, ValueError):
        return False


def _check_port(values: Mapping[str, str], name: str, errors: list[str]) -> None:
    raw = (values.get(name) or "").strip()
    if not raw:
        return
    try:
        port = int(raw)
    except ValueError:
        errors.append(f"{name}: ожидалось целое число порта (1–65535).")
        return
    if not 1 <= port <= 65535:
        errors.append(f"{name}: порт должен быть в диапазоне 1–65535.")


def _check_data_dir_value(values: Mapping[str, str], name: str, errors: list[str]) -> None:
    if name not in values:
        return
    raw = values[name]
    if not raw.strip() or any(ord(char) < 32 for char in raw):
        errors.append(f"{name}: задан пустой или некорректный путь.")


def validate_tls_files(
    cert_path: Path,
    key_path: Path,
    server_name: str,
    *,
    repo_root: Path | None = PROJECT_ROOT,
) -> list[str]:
    """Проверяет сертификат, SAN, срок действия, пару ключ/сертификат и права ключа."""
    errors: list[str] = []
    if repo_root is not None:
        if _is_inside(cert_path, repo_root):
            errors.append("TLS_CERT_PATH: файл сертификата не должен храниться внутри репозитория.")
        if _is_inside(key_path, repo_root):
            errors.append("TLS_KEY_PATH: приватный ключ не должен храниться внутри репозитория.")

    cert_data: bytes | None = None
    key_data: bytes | None = None
    key_mode: int | None = None

    try:
        if not cert_path.is_file():
            errors.append(
                "TLS_CERT_PATH: файл сертификата не найден или не является обычным файлом."
            )
        else:
            cert_data = cert_path.read_bytes()
    except OSError:
        errors.append("TLS_CERT_PATH: не удалось прочитать файл сертификата.")

    try:
        st = key_path.stat()
        if not stat.S_ISREG(st.st_mode):
            errors.append("TLS_KEY_PATH: файл ключа не является обычным файлом.")
        else:
            key_mode = stat.S_IMODE(st.st_mode)
            key_data = key_path.read_bytes()
    except FileNotFoundError:
        errors.append("TLS_KEY_PATH: файл приватного ключа не найден.")
    except OSError:
        errors.append("TLS_KEY_PATH: не удалось прочитать файл приватного ключа.")

    if os.name != "nt" and key_mode is not None and (key_mode & 0o077) != 0:
        errors.append("TLS_KEY_PATH: права приватного ключа слишком широкие (рекомендуется 0600).")

    leaf: x509.Certificate | None = None
    if cert_data is not None:
        try:
            chain = x509.load_pem_x509_certificates(cert_data)
        except ValueError:
            errors.append("TLS_CERT_PATH: не удалось разобрать PEM-цепочку сертификатов.")
        else:
            if not chain:
                errors.append("TLS_CERT_PATH: файл не содержит ни одного X.509 сертификата.")
            else:
                leaf = chain[0]
                now = datetime.now(UTC)
                if now < leaf.not_valid_before_utc or now >= leaf.not_valid_after_utc:
                    errors.append("TLS_CERT_PATH: срок действия сертификата неактивен или истёк.")
                try:
                    san = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName)
                    dns_names = san.value.get_values_for_type(x509.DNSName)
                except x509.ExtensionNotFound:
                    dns_names = []
                if not any(_dns_name_matches(name, server_name) for name in dns_names):
                    errors.append(
                        "TLS_CERT_PATH: расширение SAN не содержит DNS-имя из CHIMERA_SERVER_NAME."
                    )

    if key_data is not None and leaf is not None:
        try:
            private_key = serialization.load_pem_private_key(key_data, password=None)
        except (TypeError, ValueError):
            errors.append(
                "TLS_KEY_PATH: не удалось загрузить незашифрованный PEM приватного ключа."
            )
        else:
            if not isinstance(private_key, _SUPPORTED_TLS_KEYS):
                errors.append("TLS_KEY_PATH: неподдерживаемый тип приватного ключа.")
            else:
                cert_pub = leaf.public_key().public_bytes(
                    serialization.Encoding.DER,
                    serialization.PublicFormat.SubjectPublicKeyInfo,
                )
                key_pub = private_key.public_key().public_bytes(
                    serialization.Encoding.DER,
                    serialization.PublicFormat.SubjectPublicKeyInfo,
                )
                if cert_pub != key_pub:
                    errors.append(
                        "TLS_KEY_PATH: приватный ключ не соответствует публичному "
                        "ключу сертификата."
                    )

    return errors


def validate_server_env(
    values: Mapping[str, str],
    *,
    https: bool = False,
    check_cert_files: bool = False,
    repo_root: Path | None = PROJECT_ROOT,
) -> list[str]:
    """Проверяет словарь настроек серверного `.env` без доступа к БД и окружению хоста."""
    errors: list[str] = []

    mode = (values.get("CHIMERA_MODE") or "").strip()
    if mode != "server":
        errors.append("CHIMERA_MODE должен быть явно равен 'server'.")

    raw_db_url = (values.get("DATABASE_URL") or "").strip()
    parsed_url = None
    if not raw_db_url:
        errors.append("DATABASE_URL обязателен в режиме server (SQLite fallback запрещён).")
    else:
        try:
            parsed_url = make_url(raw_db_url)
        except ArgumentError:
            errors.append("DATABASE_URL: некорректный URL базы данных.")
        else:
            if parsed_url.drivername not in {"postgres", "postgresql", "postgresql+psycopg"}:
                errors.append(
                    "DATABASE_URL: в режиме server допускается только PostgreSQL (psycopg)."
                )
                parsed_url = None

    pg_password = values.get("POSTGRES_PASSWORD") or ""
    pg_db = (values.get("POSTGRES_DB") or "chimera").strip()
    pg_user = (values.get("POSTGRES_USER") or "chimera").strip()
    if not pg_password:
        errors.append("POSTGRES_PASSWORD обязателен для Docker Compose PostgreSQL 16.")
    elif len(pg_password) < _MIN_POSTGRES_PASSWORD_LENGTH or any(
        marker in pg_password.casefold() for marker in _PLACEHOLDER_MARKERS
    ):
        errors.append(
            "POSTGRES_PASSWORD: задайте стойкий пароль длиной от 12 символов без заглушек."
        )

    if parsed_url is not None and parsed_url.host == "db":
        if (parsed_url.database or "") != pg_db:
            errors.append("DATABASE_URL: имя базы не совпадает с POSTGRES_DB.")
        if (parsed_url.username or "") != pg_user:
            errors.append("DATABASE_URL: пользователь не совпадает с POSTGRES_USER.")
        if pg_password and (parsed_url.password or "") != pg_password:
            errors.append(
                "DATABASE_URL: пароль не совпадает с POSTGRES_PASSWORD "
                "(проверьте percent-encoding спецсимволов)."
            )

    for dir_var in ("CHIMERA_DATA_DIR", "CHIMERA_UPLOAD_DIR", "CHIMERA_BACKUP_DIR"):
        _check_data_dir_value(values, dir_var, errors)

    oidc_ca_raw = (values.get("OIDC_CA_BUNDLE") or "").strip()
    if oidc_ca_raw:
        ca_path = Path(oidc_ca_raw)
        if repo_root is not None and _is_inside(ca_path, repo_root):
            errors.append("OIDC_CA_BUNDLE: файл CA не должен храниться внутри репозитория.")
        if check_cert_files:
            try:
                if not ca_path.is_file():
                    errors.append("OIDC_CA_BUNDLE: файл сертификата CA не найден.")
                else:
                    chain = x509.load_pem_x509_certificates(ca_path.read_bytes())
                    if not chain:
                        errors.append("OIDC_CA_BUNDLE: файл не содержит X.509 сертификатов.")
            except (OSError, ValueError):
                errors.append("OIDC_CA_BUNDLE: не удалось прочитать PEM-файл сертификата CA.")

    # Используем временный каталог, чтобы Linux-пути (/var/lib/chimera) проверялись и на Windows.
    with tempfile.TemporaryDirectory() as temp_dir:
        sanitized = dict(values)
        sanitized["CHIMERA_DATA_DIR"] = temp_dir
        sanitized.pop("CHIMERA_UPLOAD_DIR", None)
        sanitized.pop("CHIMERA_BACKUP_DIR", None)
        if oidc_ca_raw and not check_cert_files:
            sanitized.pop("OIDC_CA_BUNDLE", None)
        try:
            load_settings(env=sanitized, require_secrets=True)
        except ConfigError as exc:
            errors.append(str(exc))

    admin_password = values.get("ADMIN_DEFAULT_PASSWORD") or ""
    if admin_password:
        username = (values.get("ADMIN_DEFAULT_USERNAME") or "admin").strip()
        for problem in password_problems(admin_password, username=username):
            errors.append(f"ADMIN_DEFAULT_PASSWORD: {problem}")

    if https:
        server_name = (values.get("CHIMERA_SERVER_NAME") or "").strip()
        if not server_name:
            errors.append("CHIMERA_SERVER_NAME обязателен для HTTPS-режима.")
        elif not _is_valid_dns_name(server_name):
            errors.append(
                "CHIMERA_SERVER_NAME: укажите корректное DNS-имя "
                "(без схемы, порта, пути, wildcard и localhost)."
            )

        port_suffix = (values.get("CHIMERA_HTTPS_PORT_SUFFIX") or "").strip()
        if port_suffix:
            match = _PORT_SUFFIX_RE.fullmatch(port_suffix)
            if match is None or not 1 <= int(match.group(1)) <= 65535:
                errors.append(
                    "CHIMERA_HTTPS_PORT_SUFFIX: укажите пустое значение или формат ':ПОРТ'."
                )

        _check_port(values, "HTTPS_PORT", errors)
        _check_port(values, "HTTP_PORT", errors)

        cert_raw = (values.get("TLS_CERT_PATH") or "").strip()
        key_raw = (values.get("TLS_KEY_PATH") or "").strip()
        if not cert_raw:
            errors.append("TLS_CERT_PATH обязателен для HTTPS-режима.")
        if not key_raw:
            errors.append("TLS_KEY_PATH обязателен для HTTPS-режима.")

        if cert_raw and key_raw:
            cert_path = Path(cert_raw)
            key_path = Path(key_raw)
            if repo_root is not None and not check_cert_files:
                if _is_inside(cert_path, repo_root):
                    errors.append(
                        "TLS_CERT_PATH: файл сертификата не должен храниться внутри репозитория."
                    )
                if _is_inside(key_path, repo_root):
                    errors.append(
                        "TLS_KEY_PATH: приватный ключ не должен храниться внутри репозитория."
                    )
            if check_cert_files and server_name and _is_valid_dns_name(server_name):
                errors.extend(
                    validate_tls_files(cert_path, key_path, server_name, repo_root=repo_root)
                )

    return errors


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m scripts.check_server_deploy",
        description=(
            "Read-only проверка серверного .env и TLS-файлов перед запуском Docker Compose."
        ),
    )
    parser.add_argument(
        "--env-file",
        type=Path,
        required=True,
        help="путь к файлу настроек .env",
    )
    parser.add_argument(
        "--https",
        action="store_true",
        help="проверить параметры HTTPS-overlay (deploy/docker-compose.https.yml)",
    )
    parser.add_argument(
        "--check-cert-files",
        action="store_true",
        help="проверить файлы сертификата и ключа (требует --https)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    if args.check_cert_files and not args.https:
        print("Параметр --check-cert-files используется только вместе с --https.", file=sys.stderr)
        return 2

    env_path: Path = args.env_file
    try:
        if not env_path.is_file():
            print("Файл настроек не найден.", file=sys.stderr)
            return 2
        raw_values = dotenv_values(env_path)
    except (OSError, UnicodeError):
        print("Не удалось прочитать файл настроек.", file=sys.stderr)
        return 2

    values = {key: value for key, value in raw_values.items() if value is not None}
    errors = validate_server_env(
        values,
        https=bool(args.https),
        check_cert_files=bool(args.check_cert_files),
    )
    if errors:
        print("Обнаружены проблемы серверной конфигурации:", file=sys.stderr)
        for item in errors:
            print(f"- {item}", file=sys.stderr)
        return 1
    print("Серверная конфигурация проверена: ошибок не найдено.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
