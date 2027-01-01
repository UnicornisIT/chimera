"""Конфигурация режима работы Windows-клиента Chimera и проверка HTTPS."""

from __future__ import annotations

import contextlib
import json
import os
import ssl
import stat
import sys
import tempfile
import urllib.error
import urllib.request
from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path, PureWindowsPath
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from chimera.core.config import PROJECT_ROOT

CONFIG_FILENAME = "client-config.json"
CONFIG_VERSION = 1
ALLOWED_CONFIG_KEYS = frozenset({"version", "mode", "server_url", "remember"})
_DB_SCHEMES = frozenset(
    {
        "postgresql",
        "postgres",
        "postgresql+psycopg",
        "postgresql+psycopg2",
        "sqlite",
        "mysql",
        "mssql",
    }
)


class ClientMode(StrEnum):
    LOCAL = "local"
    SERVER = "server"


class ClientConfigError(RuntimeError):
    """Ошибка настроек Windows-клиента с понятным сообщением на русском."""


@dataclass(frozen=True, slots=True)
class ClientConfig:
    mode: ClientMode = ClientMode.LOCAL
    server_url: str | None = None
    remember: bool = True


def _reject_links(path: Path) -> None:
    absolute = path.absolute()
    if ".." in absolute.parts:
        raise ClientConfigError("Укажите путь к настройкам без переходов в родительский каталог.")
    for entry in (*reversed(absolute.parents), absolute):
        try:
            info = entry.lstat()
        except FileNotFoundError:
            continue
        except OSError:
            raise ClientConfigError("Не удалось проверить каталог настроек клиента.") from None
        if stat.S_ISLNK(info.st_mode) or (
            getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
        ):
            raise ClientConfigError("Для файла настроек клиента запрещены ссылки.")


def _check_not_bundle_dir(path: Path) -> None:
    roots = [PROJECT_ROOT / "build", PROJECT_ROOT / "dist", PROJECT_ROOT / "chimera"]
    bundle = getattr(sys, "_MEIPASS", None)
    if bundle:
        roots.append(Path(bundle))
    if getattr(sys, "frozen", False):
        roots.append(Path(sys.executable).resolve().parent)
    resolved = path.resolve()
    if any(resolved.is_relative_to(root.resolve()) for root in roots):
        raise ClientConfigError("Настройки клиента нельзя хранить в каталоге программы.")


def default_client_config_dir(environ: Mapping[str, str] | None = None) -> Path:
    env = os.environ if environ is None else environ
    override = env.get("CHIMERA_CLIENT_CONFIG_DIR")
    if override is not None:
        raw = override.strip()
        if not raw or any(ord(char) < 32 for char in raw):
            raise ClientConfigError("Указан некорректный каталог настроек клиента.")
        windows = PureWindowsPath(raw)
        if os.name == "nt" and any(
            PureWindowsPath(part).is_reserved()
            or part.endswith((" ", "."))
            or any(char in part for char in '<>:"|?*')
            for part in windows.parts[bool(windows.anchor) :]
            if part != ".."
        ):
            raise ClientConfigError("Указан недопустимый путь каталога настроек клиента.")
        candidate = Path(raw).expanduser().absolute()
        _reject_links(candidate)
        _check_not_bundle_dir(candidate)
        return candidate.resolve()

    if os.name == "nt":
        local_app_data = (env.get("LOCALAPPDATA") or "").strip()
        base = Path(local_app_data) if local_app_data else Path.home() / "AppData" / "Local"
        return (base / "Chimera").absolute()

    xdg = (env.get("XDG_CONFIG_HOME") or "").strip()
    base = Path(xdg).expanduser() if xdg else Path.home() / ".config"
    return (base / "chimera").absolute()


def validate_server_url(raw: str) -> str:
    if not isinstance(raw, str):
        raise ClientConfigError("Укажите корректный HTTPS-адрес сервера Chimera.")
    cleaned = raw.strip()
    if not cleaned:
        raise ClientConfigError("Введите адрес сервера Chimera.")
    if any(ord(char) < 32 or char.isspace() for char in cleaned) or "\\" in cleaned:
        raise ClientConfigError("Адрес сервера содержит недопустимые символы.")

    parts = urlsplit(cleaned)
    scheme = parts.scheme.lower()
    if scheme in _DB_SCHEMES or scheme.startswith(("postgresql+", "postgres+")):
        raise ClientConfigError(
            "Укажите HTTPS-адрес веб-сервера Chimera, а не прямое подключение к базе данных."
        )
    if scheme != "https":
        raise ClientConfigError("Подключение к серверу разрешено только по защищённому HTTPS.")
    if parts.username is not None or parts.password is not None:
        raise ClientConfigError("Не указывайте логин и пароль в адресе сервера.")
    if parts.query or parts.fragment:
        raise ClientConfigError("Укажите базовый адрес сервера без параметров и якоря.")

    hostname = parts.hostname
    if not hostname:
        raise ClientConfigError("Не удалось определить адрес сервера. Проверьте ссылку.")
    try:
        port = parts.port
    except ValueError:
        raise ClientConfigError("Указан некорректный порт в адресе сервера.") from None
    if port is not None and not (1 <= port <= 65535):
        raise ClientConfigError("Порт сервера должен быть в диапазоне от 1 до 65535.")

    raw_path = parts.path or ""
    if ".." in raw_path.split("/"):
        raise ClientConfigError("Адрес сервера содержит недопустимый путь.")
    normalized_path = raw_path.rstrip("/")

    host_display = f"[{hostname}]" if ":" in hostname else hostname.lower()
    netloc = host_display if port in (None, 443) else f"{host_display}:{port}"
    return urlunsplit(("https", netloc, normalized_path, "", ""))


class _HttpsOnlyRedirectHandler(urllib.request.HTTPRedirectHandler):
    def __init__(self, expected_origin: tuple[str, str]) -> None:
        super().__init__()
        self._expected_origin = expected_origin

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
        scheme = parsed.scheme.lower()
        if scheme != "https" or not parsed.hostname:
            raise ClientConfigError(
                "Сервер попытался перенаправить подключение на небезопасный адрес."
            )
        if parsed.username is not None or parsed.password is not None:
            raise ClientConfigError(
                "Сервер попытался перенаправить подключение на адрес с учётными данными."
            )
        try:
            port = parsed.port
        except ValueError:
            raise ClientConfigError(
                "Сервер попытался перенаправить подключение на некорректный адрес."
            ) from None
        host_display = f"[{parsed.hostname}]" if ":" in parsed.hostname else parsed.hostname.lower()
        netloc = host_display if port in (None, 443) else f"{host_display}:{port}"
        if (scheme, netloc) != self._expected_origin:
            raise ClientConfigError("Сервер попытался перенаправить подключение на другой адрес.")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def probe_https_server(
    url: str,
    *,
    timeout: float = 5.0,
    ssl_context: ssl.SSLContext | None = None,
) -> None:
    normalized = validate_server_url(url)
    parsed = urlsplit(normalized)
    expected_origin = (parsed.scheme.lower(), parsed.netloc.lower())
    if ssl_context is None:
        context = ssl.create_default_context()
        context.minimum_version = ssl.TLSVersion.TLSv1_2
    else:
        context = ssl_context
    if context.verify_mode != ssl.CERT_REQUIRED or not context.check_hostname:
        raise ClientConfigError("Отключение проверки TLS-сертификата запрещено.")
    if context.minimum_version in {
        ssl.TLSVersion.SSLv3,
        ssl.TLSVersion.TLSv1,
        ssl.TLSVersion.TLSv1_1,
    }:
        raise ClientConfigError("Использование устаревших версий TLS запрещено.")

    opener = urllib.request.build_opener(
        _HttpsOnlyRedirectHandler(expected_origin),
        urllib.request.HTTPSHandler(context=context),
    )
    for method in ("HEAD", "GET"):
        request = urllib.request.Request(normalized, method=method)  # noqa: S310
        try:
            with opener.open(request, timeout=timeout):
                return
        except urllib.error.HTTPError as exc:
            if exc.code == 405 and method == "HEAD":
                continue
            if exc.code >= 500:
                raise ClientConfigError(
                    "Сервер организации временно недоступен. Повторите попытку позже."
                ) from None
            return
        except ssl.SSLError:
            raise ClientConfigError(
                "Не удалось проверить TLS-сертификат сервера. "
                "Подключение по недоверенному HTTPS запрещено."
            ) from None
        except urllib.error.URLError as exc:
            if isinstance(exc.reason, ssl.SSLError):
                raise ClientConfigError(
                    "Не удалось проверить TLS-сертификат сервера. "
                    "Подключение по недоверенному HTTPS запрещено."
                ) from None
            if isinstance(exc.reason, TimeoutError):
                raise ClientConfigError(
                    "Сервер Chimera не ответил вовремя. Проверьте сеть и повторите попытку."
                ) from None
            raise ClientConfigError(
                "Не удалось подключиться к серверу Chimera. Проверьте адрес и сеть."
            ) from None
        except TimeoutError:
            raise ClientConfigError(
                "Сервер Chimera не ответил вовремя. Проверьте сеть и повторите попытку."
            ) from None
        except OSError:
            raise ClientConfigError(
                "Не удалось подключиться к серверу Chimera. Проверьте адрес и сеть."
            ) from None


def fetch_server_oidc_origin(
    server_url: str,
    *,
    timeout: float = 5.0,
    ssl_context: ssl.SSLContext | None = None,
) -> str | None:
    """Читает доверенный HTTPS origin IdP из /auth/oidc/metadata сервера Chimera."""
    normalized = validate_server_url(server_url)
    parsed = urlsplit(normalized)
    expected_origin = (parsed.scheme.lower(), parsed.netloc.lower())
    if ssl_context is None:
        context = ssl.create_default_context()
        context.minimum_version = ssl.TLSVersion.TLSv1_2
    else:
        context = ssl_context
    if context.verify_mode != ssl.CERT_REQUIRED or not context.check_hostname:
        raise ClientConfigError("Отключение проверки TLS-сертификата запрещено.")
    if context.minimum_version in {
        ssl.TLSVersion.SSLv3,
        ssl.TLSVersion.TLSv1,
        ssl.TLSVersion.TLSv1_1,
    }:
        raise ClientConfigError("Использование устаревших версий TLS запрещено.")

    metadata_url = f"{normalized}/auth/oidc/metadata"
    opener = urllib.request.build_opener(
        _HttpsOnlyRedirectHandler(expected_origin),
        urllib.request.HTTPSHandler(context=context),
    )
    request = urllib.request.Request(metadata_url, method="GET")  # noqa: S310
    try:
        with opener.open(request, timeout=timeout) as response:
            if response.status != 200:
                return None
            raw = response.read(16 * 1024)
    except (urllib.error.URLError, TimeoutError, OSError, ssl.SSLError, ClientConfigError):
        return None
    try:
        payload = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return None
    if not isinstance(payload, dict) or not payload.get("oidc_enabled"):
        return None
    raw_idp = payload.get("idp_origin")
    if not isinstance(raw_idp, str) or not raw_idp.strip():
        return None
    try:
        validated_idp = validate_server_url(raw_idp)
    except ClientConfigError:
        return None
    idp_parts = urlsplit(validated_idp)
    return f"https://{idp_parts.netloc.lower()}"


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    data = dict(pairs)
    if len(data) != len(pairs):
        raise ClientConfigError("Файл настроек клиента повреждён.")
    return data


def _config_path(config_dir: Path) -> Path:
    _reject_links(config_dir)
    path = config_dir / CONFIG_FILENAME
    _reject_links(path)
    return path


def load_client_config(config_dir: Path) -> ClientConfig | None:
    path = _config_path(config_dir)
    try:
        raw_text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return None
    except OSError:
        raise ClientConfigError("Не удалось прочитать настройки клиента.") from None

    try:
        payload = json.loads(raw_text, object_pairs_hook=_unique_object)
    except (ValueError, RecursionError):
        raise ClientConfigError("Файл настроек клиента повреждён.") from None

    if not isinstance(payload, dict) or set(payload) != ALLOWED_CONFIG_KEYS:
        raise ClientConfigError("Файл настроек клиента содержит недопустимые параметры.")
    if payload.get("version") != CONFIG_VERSION:
        raise ClientConfigError("Версия файла настроек клиента не поддерживается.")

    raw_mode = payload.get("mode")
    if raw_mode not in {ClientMode.LOCAL.value, ClientMode.SERVER.value}:
        raise ClientConfigError("В настройках указан неизвестный режим работы.")
    remember = payload.get("remember")
    if not isinstance(remember, bool):
        raise ClientConfigError("Параметр запоминания выбора повреждён.")

    raw_url = payload.get("server_url")
    if raw_url is None:
        server_url = None
    elif isinstance(raw_url, str):
        server_url = validate_server_url(raw_url)
    else:
        raise ClientConfigError("Адрес сервера в настройках повреждён.")

    mode = ClientMode(raw_mode)
    if mode is ClientMode.SERVER and server_url is None:
        raise ClientConfigError("Для серверного режима не указан HTTPS-адрес.")
    return ClientConfig(mode=mode, server_url=server_url, remember=remember)


def save_client_config(config_dir: Path, config: ClientConfig) -> Path:
    normalized_url = validate_server_url(config.server_url) if config.server_url else None
    if config.mode is ClientMode.SERVER and normalized_url is None:
        raise ClientConfigError("Введите HTTPS-адрес сервера Chimera.")
    if not isinstance(config.remember, bool):
        raise ClientConfigError("Некорректное значение параметра запоминания.")

    target = _config_path(config_dir)
    _check_not_bundle_dir(config_dir)
    try:
        config_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    except OSError:
        raise ClientConfigError("Не удалось создать каталог настроек клиента.") from None

    payload = {
        "version": CONFIG_VERSION,
        "mode": config.mode.value,
        "server_url": normalized_url,
        "remember": config.remember,
    }
    serialized = json.dumps(payload, ensure_ascii=False, indent=2) + "\n"

    fd, temp_name = tempfile.mkstemp(prefix=".client-config-", suffix=".tmp", dir=config_dir)
    temp_path = Path(temp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(serialized)
            stream.flush()
            os.fsync(stream.fileno())
        with contextlib.suppress(OSError):
            temp_path.chmod(0o600)
        _reject_links(target)
        os.replace(temp_path, target)
    except OSError:
        with contextlib.suppress(OSError):
            temp_path.unlink(missing_ok=True)
        raise ClientConfigError("Не удалось сохранить настройки режима работы.") from None
    return target


def should_show_chooser(config: ClientConfig | None, *, force_chooser: bool = False) -> bool:
    if force_chooser or config is None:
        return True
    return not config.remember
