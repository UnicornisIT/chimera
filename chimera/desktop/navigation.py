"""Политика навигации и доверенных внешних ссылок для оболочки WebView."""

from __future__ import annotations

import logging
import webbrowser
from collections.abc import Callable
from dataclasses import dataclass
from enum import StrEnum
from urllib.parse import urlsplit, urlunsplit

from chimera.core.config import LOOPBACK
from chimera.core.metadata import APP_METADATA
from chimera.desktop.config import ClientConfigError, validate_server_url

log = logging.getLogger("chimera.desktop")

_BLOCKED_REASON = "Переход по внешней ссылке запрещён политикой безопасности."


class NavigationAction(StrEnum):
    ALLOW_IN_APP = "allow-in-app"
    OPEN_EXTERNAL = "open-external"
    BLOCK = "block"


@dataclass(frozen=True, slots=True)
class NavigationDecision:
    action: NavigationAction
    url: str
    reason: str = ""


def _normalized_origin_and_path(raw_url: str) -> tuple[str, str, str] | None:
    if not isinstance(raw_url, str):
        return None
    cleaned = raw_url.strip()
    if not cleaned or any(ord(char) < 32 or char.isspace() for char in cleaned) or "\\" in cleaned:
        return None
    parts = urlsplit(cleaned)
    scheme = parts.scheme.lower()
    if scheme not in {"http", "https"}:
        return None
    if parts.username is not None or parts.password is not None:
        return None
    hostname = parts.hostname
    if not hostname:
        return None
    try:
        port = parts.port
    except ValueError:
        return None
    if port is not None and not 1 <= port <= 65535:
        return None
    raw_path = parts.path or "/"
    if ".." in raw_path.split("/"):
        return None
    host_display = f"[{hostname}]" if ":" in hostname else hostname.lower()
    default_port = 443 if scheme == "https" else 80
    netloc = host_display if port in (None, default_port) else f"{host_display}:{port}"
    return scheme, netloc, raw_path


def _trusted_external_roots() -> tuple[tuple[str, str, str, bool], ...]:
    """Разрешённые HTTPS-адреса из APP_METADATA: (scheme, netloc, path, allow_subpath)."""
    roots: list[tuple[str, str, str, bool]] = []
    for key, allow_subpath in (
        ("github_url", False),
        ("repository_url", True),
        ("telegram_url", False),
    ):
        raw = APP_METADATA.get(key, "")
        parsed = _normalized_origin_and_path(raw)
        if parsed is None or parsed[0] != "https":
            continue
        roots.append((parsed[0], parsed[1], parsed[2].rstrip("/") or "/", allow_subpath))
    return tuple(roots)


def _trusted_mailto() -> str:
    email = APP_METADATA.get("developer_email", "").strip()
    return f"mailto:{email}" if email else ""


def validate_external_url(raw_url: str) -> str:
    """Разрешает только доверенные внешние ссылки разработчика из APP_METADATA."""
    if not isinstance(raw_url, str):
        raise ClientConfigError(_BLOCKED_REASON)
    cleaned = raw_url.strip()
    if not cleaned or any(ord(char) < 32 or char.isspace() for char in cleaned) or "\\" in cleaned:
        raise ClientConfigError(_BLOCKED_REASON)

    parts = urlsplit(cleaned)
    scheme = parts.scheme.lower()
    if scheme == "mailto":
        trusted_mail = _trusted_mailto()
        if (
            not trusted_mail
            or parts.netloc
            or parts.query
            or parts.fragment
            or cleaned.lower() != trusted_mail.lower()
        ):
            raise ClientConfigError(_BLOCKED_REASON)
        return trusted_mail

    normalized = _normalized_origin_and_path(cleaned)
    if normalized is None or normalized[0] != "https":
        raise ClientConfigError(_BLOCKED_REASON)
    _scheme, netloc, path = normalized
    path_clean = path.rstrip("/") or "/"
    for allowed_scheme, allowed_netloc, allowed_path, allow_subpath in _trusted_external_roots():
        if _scheme != allowed_scheme or netloc != allowed_netloc:
            continue
        if path_clean == allowed_path:
            return urlunsplit(("https", netloc, path_clean, parts.query, parts.fragment))
        if allow_subpath and path_clean.startswith(allowed_path + "/"):
            return urlunsplit(("https", netloc, path_clean, parts.query, parts.fragment))
    raise ClientConfigError(_BLOCKED_REASON)


def open_external_url(
    raw_url: str,
    *,
    opener: Callable[[str], bool] = webbrowser.open,
) -> str:
    """Открывает только проверенную доверенную внешнюю ссылку в системном браузере."""
    normalized = validate_external_url(raw_url)
    try:
        opened = opener(normalized)
    except Exception as exc:
        log.warning("Failed to open trusted external URL (%s)", type(exc).__name__)
        raise ClientConfigError("Не удалось открыть ссылку во внешнем браузере.") from None
    if not opened:
        log.warning("System handler declined trusted external URL")
        raise ClientConfigError("Не удалось открыть ссылку во внешнем браузере.")
    return normalized


class NavigationPolicy:
    """Контролирует переходы WebView: разрешает только локальный UI и активное приложение."""

    def __init__(
        self,
        *,
        ui_origin: tuple[str, str],
        app_origin: tuple[str, str] | None = None,
        app_path_prefix: str = "",
        idp_origin: tuple[str, str] | None = None,
    ) -> None:
        self._ui_origin = (ui_origin[0].lower(), ui_origin[1].lower())
        self._app_origin: tuple[str, str] | None = (
            (app_origin[0].lower(), app_origin[1].lower()) if app_origin is not None else None
        )
        self._app_path_prefix = app_path_prefix.rstrip("/")
        self._idp_origin: tuple[str, str] | None = (
            (idp_origin[0].lower(), idp_origin[1].lower()) if idp_origin is not None else None
        )

    @property
    def ui_origin(self) -> tuple[str, str]:
        return self._ui_origin

    @property
    def app_origin(self) -> tuple[str, str] | None:
        return self._app_origin

    @property
    def app_path_prefix(self) -> str:
        return self._app_path_prefix

    @property
    def idp_origin(self) -> tuple[str, str] | None:
        return self._idp_origin

    def set_idp_url(self, target_url: str | None) -> None:
        if not target_url:
            self._idp_origin = None
            return
        normalized = validate_server_url(target_url)
        parts = urlsplit(normalized)
        self._idp_origin = (parts.scheme.lower(), parts.netloc.lower())

    def set_app_url(self, target_url: str | None) -> None:
        if not target_url:
            self._app_origin = None
            self._app_path_prefix = ""
            self._idp_origin = None
            return
        parsed = _normalized_origin_and_path(target_url)
        if parsed is None:
            raise ClientConfigError("Некорректный адрес приложения для оболочки WebView.")
        scheme, netloc, _path = parsed
        if scheme == "http":
            host = urlsplit(f"http://{netloc}").hostname
            if host != LOOPBACK:
                raise ClientConfigError(
                    "Незащищённый HTTP разрешён только для локального адреса 127.0.0.1."
                )
            self._app_origin = (scheme, netloc)
            self._app_path_prefix = ""
            self._idp_origin = None
            return
        normalized = validate_server_url(target_url)
        server_parts = urlsplit(normalized)
        self._app_origin = (scheme, netloc)
        self._app_path_prefix = server_parts.path.rstrip("/")
        self._idp_origin = None

    def evaluate(self, raw_url: str) -> NavigationDecision:
        if not isinstance(raw_url, str):
            return NavigationDecision(NavigationAction.BLOCK, "", _BLOCKED_REASON)
        cleaned = raw_url.strip()
        if (
            not cleaned
            or any(ord(char) < 32 or char.isspace() for char in cleaned)
            or "\\" in cleaned
        ):
            return NavigationDecision(NavigationAction.BLOCK, "", _BLOCKED_REASON)

        normalized = _normalized_origin_and_path(cleaned)
        if normalized is not None:
            scheme, netloc, path = normalized
            if (scheme, netloc) == self._ui_origin:
                return NavigationDecision(NavigationAction.ALLOW_IN_APP, cleaned)
            if self._app_origin is not None and (scheme, netloc) == self._app_origin:
                if (
                    not self._app_path_prefix
                    or path == self._app_path_prefix
                    or path.startswith(self._app_path_prefix + "/")
                ):
                    return NavigationDecision(NavigationAction.ALLOW_IN_APP, cleaned)
                return NavigationDecision(NavigationAction.BLOCK, "", _BLOCKED_REASON)
            if (
                self._idp_origin is not None
                and self._app_origin is not None
                and self._app_origin[0] == "https"
                and scheme == "https"
                and (scheme, netloc) == self._idp_origin
            ):
                return NavigationDecision(NavigationAction.ALLOW_IN_APP, cleaned)

        try:
            trusted = validate_external_url(cleaned)
        except ClientConfigError:
            return NavigationDecision(NavigationAction.BLOCK, "", _BLOCKED_REASON)
        return NavigationDecision(NavigationAction.OPEN_EXTERNAL, trusted)
