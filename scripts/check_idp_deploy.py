"""Read-only проверка конфигурации тестового IdP и безопасный рендер realm JSON.

Скрипт не подключается к IdP или базе данных и никогда не выводит значения
секретов, паролей, ключей или содержимое сертификатов.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from dotenv import dotenv_values

from chimera.core.config import PROJECT_ROOT
from chimera.core.security import password_problems
from scripts.check_server_deploy import (
    _PORT_SUFFIX_RE,
    _check_port,
    _is_inside,
    _is_valid_dns_name,
    validate_tls_files,
)

DEFAULT_REALM_TEMPLATE = PROJECT_ROOT / "deploy" / "idp" / "realm-chimera-test.template.json"
_MIN_DB_PASSWORD_LENGTH = 16
_MIN_ADMIN_PASSWORD_LENGTH = 14
_MIN_CLIENT_SECRET_LENGTH = 32
_PLACEHOLDER_MARKERS = (
    "replace-with",
    "changeme",
    "change-me",
    "chimera-dev",
    "password",
    "__chimera_",
    "__manticore_",
)
_LEFTOVER_MARKER_RE = re.compile(r"__[A-Z0-9_]+__")


def _has_placeholder(value: str) -> bool:
    folded = value.casefold()
    return any(marker in folded for marker in _PLACEHOLDER_MARKERS)


def _check_secret_value(
    values: Mapping[str, str],
    name: str,
    *,
    min_length: int,
    errors: list[str],
) -> str:
    raw = values.get(name) or ""
    if not raw:
        errors.append(f"{name}: обязательное значение не задано.")
        return ""
    if len(raw) < min_length or _has_placeholder(raw) or raw.strip() != raw:
        errors.append(
            f"{name}: задайте стойкое значение длиной от {min_length} символов "
            "без пробелов по краям и без заглушек."
        )
    return raw


def _check_port_suffix(values: Mapping[str, str], name: str, errors: list[str]) -> str:
    suffix = (values.get(name) or "").strip()
    if not suffix:
        return ""
    match = _PORT_SUFFIX_RE.fullmatch(suffix)
    if match is None or not 1 <= int(match.group(1)) <= 65535:
        errors.append(f"{name}: укажите пустое значение или формат ':ПОРТ'.")
        return ""
    return suffix


def _check_external_path(
    values: Mapping[str, str],
    name: str,
    label: str,
    *,
    repo_root: Path | None,
    errors: list[str],
) -> Path | None:
    raw = (values.get(name) or "").strip()
    if not raw:
        errors.append(f"{name}: путь не задан.")
        return None
    if any(ord(char) < 32 for char in raw):
        errors.append(f"{name}: задан некорректный путь.")
        return None
    candidate = Path(raw)
    if repo_root is not None and _is_inside(candidate, repo_root):
        errors.append(f"{name}: {label} не должен храниться внутри репозитория.")
    return candidate


def _base_url(values: Mapping[str, str], name_var: str, suffix_var: str) -> str:
    host = (values.get(name_var) or "").strip()
    suffix = (values.get(suffix_var) or "").strip()
    return f"https://{host}{suffix}"


def _substitute(node: Any, replacements: Mapping[str, str]) -> Any:
    if isinstance(node, str):
        result = node
        for marker, value in replacements.items():
            result = result.replace(marker, value)
        return result
    if isinstance(node, list):
        return [_substitute(item, replacements) for item in node]
    if isinstance(node, dict):
        return {key: _substitute(val, replacements) for key, val in node.items()}
    return node


def _find_leftover_markers(node: Any) -> list[str]:
    found: list[str] = []
    if isinstance(node, str):
        found.extend(_LEFTOVER_MARKER_RE.findall(node))
    elif isinstance(node, list):
        for item in node:
            found.extend(_find_leftover_markers(item))
    elif isinstance(node, dict):
        for val in node.values():
            found.extend(_find_leftover_markers(val))
    return found


def validate_idp_env(
    values: Mapping[str, str],
    *,
    check_cert_files: bool = False,
    repo_root: Path | None = PROJECT_ROOT,
) -> list[str]:
    """Проверяет настройки тестового IdP без доступа к сети, Docker и БД."""
    errors: list[str] = []

    dns_names: dict[str, str] = {}
    for var_name in ("IDP_SERVER_NAME", "CHIMERA_SERVER_NAME", "MANTICORE_SERVER_NAME"):
        host = (values.get(var_name) or "").strip()
        if not host:
            errors.append(f"{var_name}: обязательное DNS-имя не задано.")
        elif not _is_valid_dns_name(host):
            errors.append(
                f"{var_name}: укажите корректное DNS-имя "
                "(без схемы, порта, пути, wildcard и localhost)."
            )
        else:
            dns_names[var_name] = host.lower()

    if len(dns_names) == 3 and len(set(dns_names.values())) != 3:
        errors.append(
            "IDP_SERVER_NAME, CHIMERA_SERVER_NAME и MANTICORE_SERVER_NAME "
            "должны быть попарно различными."
        )

    _check_port_suffix(values, "IDP_HTTPS_PORT_SUFFIX", errors)
    _check_port_suffix(values, "CHIMERA_HTTPS_PORT_SUFFIX", errors)
    _check_port_suffix(values, "MANTICORE_HTTPS_PORT_SUFFIX", errors)
    _check_port(values, "IDP_HTTPS_PORT", errors)
    _check_port(values, "IDP_HTTP_PORT", errors)

    _check_secret_value(
        values,
        "IDP_POSTGRES_PASSWORD",
        min_length=_MIN_DB_PASSWORD_LENGTH,
        errors=errors,
    )

    admin_password = values.get("KC_BOOTSTRAP_ADMIN_PASSWORD") or ""
    admin_user = (values.get("KC_BOOTSTRAP_ADMIN_USERNAME") or "idp-admin").strip()
    if not admin_password:
        errors.append("KC_BOOTSTRAP_ADMIN_PASSWORD: обязательное значение не задано.")
    else:
        if len(admin_password) < _MIN_ADMIN_PASSWORD_LENGTH or _has_placeholder(admin_password):
            errors.append(
                f"KC_BOOTSTRAP_ADMIN_PASSWORD: задайте стойкий пароль длиной от "
                f"{_MIN_ADMIN_PASSWORD_LENGTH} символов без заглушек."
            )
        for problem in password_problems(admin_password, username=admin_user):
            errors.append(f"KC_BOOTSTRAP_ADMIN_PASSWORD: {problem}")

    chimera_secret = _check_secret_value(
        values,
        "CHIMERA_OIDC_CLIENT_SECRET",
        min_length=_MIN_CLIENT_SECRET_LENGTH,
        errors=errors,
    )
    manticore_secret = _check_secret_value(
        values,
        "MANTICORE_OIDC_CLIENT_SECRET",
        min_length=_MIN_CLIENT_SECRET_LENGTH,
        errors=errors,
    )
    if chimera_secret and manticore_secret and chimera_secret == manticore_secret:
        errors.append(
            "CHIMERA_OIDC_CLIENT_SECRET и MANTICORE_OIDC_CLIENT_SECRET должны быть различными."
        )

    cert_path = _check_external_path(
        values,
        "IDP_TLS_CERT_PATH",
        "файл сертификата",
        repo_root=repo_root,
        errors=errors,
    )
    key_path = _check_external_path(
        values,
        "IDP_TLS_KEY_PATH",
        "приватный ключ",
        repo_root=repo_root,
        errors=errors,
    )
    _check_external_path(
        values,
        "IDP_RENDERED_REALM_PATH",
        "отрендеренный файл realm",
        repo_root=repo_root,
        errors=errors,
    )

    if check_cert_files and cert_path is not None and key_path is not None:
        idp_host = dns_names.get("IDP_SERVER_NAME")
        if idp_host is not None:
            tls_errors = validate_tls_files(cert_path, key_path, idp_host, repo_root=repo_root)
            for item in tls_errors:
                errors.append(item.replace("CHIMERA_SERVER_NAME", "IDP_SERVER_NAME"))

    return errors


def render_test_realm(
    values: Mapping[str, str],
    output_path: Path,
    *,
    template_path: Path = DEFAULT_REALM_TEMPLATE,
    repo_root: Path | None = PROJECT_ROOT,
) -> Path:
    """Рендерит realm JSON для тестового Keycloak во внешний файл без утечки секретов."""
    errors = validate_idp_env(values, check_cert_files=False, repo_root=repo_root)
    if errors:
        raise ValueError("Конфигурация IdP не прошла проверку:\n- " + "\n- ".join(errors))
    if output_path.is_symlink():
        raise ValueError("Целевой путь realm не должен быть символической ссылкой.")
    if repo_root is not None and _is_inside(output_path, repo_root):
        raise ValueError("Отрендеренный файл realm нельзя сохранять внутри репозитория.")

    raw_template = template_path.read_text(encoding="utf-8")
    data = json.loads(raw_template)
    replacements = {
        "__CHIMERA_BASE_URL__": _base_url(
            values, "CHIMERA_SERVER_NAME", "CHIMERA_HTTPS_PORT_SUFFIX"
        ),
        "__MANTICORE_BASE_URL__": _base_url(
            values, "MANTICORE_SERVER_NAME", "MANTICORE_HTTPS_PORT_SUFFIX"
        ),
        "__CHIMERA_OIDC_CLIENT_SECRET__": values["CHIMERA_OIDC_CLIENT_SECRET"],
        "__MANTICORE_OIDC_CLIENT_SECRET__": values["MANTICORE_OIDC_CLIENT_SECRET"],
    }
    rendered = _substitute(data, replacements)
    leftover = sorted(set(_find_leftover_markers(rendered)))
    if leftover:
        raise ValueError("В шаблоне realm остались незаполненные плейсхолдеры.")

    payload = (json.dumps(rendered, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    output_path.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(output_path, flags, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(payload)
    if os.name != "nt":
        output_path.chmod(0o600)
    return output_path


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m scripts.check_idp_deploy",
        description=(
            "Read-only проверка idp.env, TLS-файлов и безопасный рендер realm JSON "
            "для тестового IdP (Keycloak 26.2)."
        ),
    )
    parser.add_argument(
        "--env-file",
        type=Path,
        required=True,
        help="путь к файлу настроек idp.env",
    )
    parser.add_argument(
        "--check-cert-files",
        action="store_true",
        help="проверить файлы сертификата и приватного ключа IdP",
    )
    parser.add_argument(
        "--render-realm",
        type=Path,
        default=None,
        help="сохранить отрендеренный realm JSON по указанному пути вне репозитория",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    env_path: Path = args.env_file
    try:
        if not env_path.is_file():
            print("Файл настроек IdP не найден.", file=sys.stderr)
            return 2
        raw_values = dotenv_values(env_path)
    except (OSError, UnicodeError):
        print("Не удалось прочитать файл настроек IdP.", file=sys.stderr)
        return 2

    values = {key: value for key, value in raw_values.items() if value is not None}
    errors = validate_idp_env(values, check_cert_files=bool(args.check_cert_files))
    if errors:
        print("Обнаружены проблемы конфигурации тестового IdP:", file=sys.stderr)
        for item in errors:
            print(f"- {item}", file=sys.stderr)
        return 1

    if args.render_realm is not None:
        try:
            render_test_realm(values, args.render_realm)
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            print(f"Не удалось подготовить файл realm: {exc}", file=sys.stderr)
            return 1
        print("Файл realm для тестового IdP успешно сформирован.")

    print("Конфигурация тестового IdP проверена: ошибок не найдено.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
