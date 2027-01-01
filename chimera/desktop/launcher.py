"""Оркестрация выбора режима, запуска и восстановления после ошибок подключения."""

from __future__ import annotations

import logging
import re
import threading
import webbrowser
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from chimera.core.config import ConfigError
from chimera.core.metadata import app_version
from chimera.core.redaction import sanitize_diagnostic_text
from chimera.desktop.config import (
    ClientConfig,
    ClientConfigError,
    ClientMode,
    load_client_config,
    probe_https_server,
    save_client_config,
    should_show_chooser,
    validate_server_url,
)
from chimera.desktop.local_server import LocalBackendRunner
from chimera.desktop.navigation import open_external_url as open_trusted_external_url
from chimera.desktop.updater import DesktopUpdateManager, disabled_update_status

MODE_LABELS: dict[ClientMode, str] = {
    ClientMode.LOCAL: "Работать на этом компьютере",
    ClientMode.SERVER: "Сервер организации",
}

_SERVER_HINTS: tuple[str, ...] = (
    "Сервер организации временно недоступен",
    "Нет подключения к сети или внутренней сети организации",
    "Неверный HTTPS-адрес или проблема сертификата TLS",
)

_LOCAL_HINTS: tuple[str, ...] = (
    "Приложение уже запущено в другом окне на этом компьютере",
    "Недостаточно прав или свободного места для работы с профилем",
    "Если проблема повторяется, обратитесь к администратору",
)

_SERVER_HELP_TITLE = "Как восстановить подключение"
_SERVER_HELP_STEPS: tuple[str, ...] = (
    "Проверьте, что компьютер подключён к сети или внутренней сети организации.",
    "Убедитесь, что HTTPS-адрес сервера указан без опечаток, и нажмите «Повторить».",
    "Если ошибка сертификата повторяется, попросите администратора проверить сертификат сервера.",
    "При необходимости нажмите «Изменить режим работы», чтобы выбрать другой режим.",
    "Передавая сообщение в поддержку, не отправляйте пароли, токены или файлы ключей.",
)

_LOCAL_HELP_TITLE = "Как восстановить работу на этом компьютере"
_LOCAL_HELP_STEPS: tuple[str, ...] = (
    "Закройте другие запущенные окна приложения и нажмите «Повторить».",
    "Убедитесь, что на диске достаточно свободного места и у учётной записи есть права записи.",
    "Если файл данных повреждён, не перезаписывайте и не удаляйте его — обратитесь к "
    "администратору для восстановления из резервной копии.",
    "При необходимости нажмите «Изменить режим работы», чтобы подключиться к серверу организации.",
)

_SENSITIVE_PATTERN = re.compile(
    r"(?:traceback|file\s+\"|[a-z]:[\\/]|/(?:home|users|var|etc|tmp|opt)/"
    r"|secret_key|data_encryption\.key|blind_index_key|chimera\.db|select\s+)",
    re.IGNORECASE,
)

log = logging.getLogger("chimera.desktop")

_LOCAL_FALLBACK_ERROR = (
    "Не удалось запустить рабочее место на этом компьютере. "
    "Закройте другие копии приложения и повторите попытку."
)
_SERVER_FALLBACK_ERROR = (
    "Не удалось подключиться к серверу организации. Проверьте сеть, адрес и сертификат HTTPS."
)


def _sanitize_user_error(exc: BaseException, fallback: str) -> str:
    if isinstance(exc, (ClientConfigError, ConfigError)):
        message = str(exc).strip()
        if message and "\n" not in message and not _SENSITIVE_PATTERN.search(message):
            return message
    return fallback


class BackendRunner(Protocol):
    @property
    def host(self) -> str: ...

    @property
    def url(self) -> str | None: ...

    @property
    def running(self) -> bool: ...

    def start(self) -> str: ...

    def stop(self) -> None: ...


@dataclass(frozen=True, slots=True)
class LaunchDecision:
    show_chooser: bool
    mode: ClientMode
    target_url: str | None = None
    error: str | None = None
    show_error: bool = False


@dataclass(frozen=True, slots=True)
class ConnectionErrorState:
    mode: ClientMode
    title: str
    message: str
    target_url: str
    hints: tuple[str, ...]


class DesktopController:
    """Хранит состояние Windows-клиента без смешивания локальной и серверной БД."""

    def __init__(
        self,
        *,
        config_dir: Path,
        data_dir: Path | None = None,
        local_port: int = 0,
        server_verifier: Callable[[str], None] = probe_https_server,
        backend_factory: Callable[[Path | None, int], BackendRunner] | None = None,
        on_navigate: Callable[[str], None] | None = None,
        on_open_chooser: Callable[[], None] | None = None,
        on_close: Callable[[], None] | None = None,
    ) -> None:
        self._config_dir = config_dir
        self._data_dir = data_dir
        self._local_port = local_port
        self._server_verifier = server_verifier
        self._backend_factory = backend_factory or (
            lambda target_dir, port: LocalBackendRunner(data_dir=target_dir, port=port)
        )
        self._on_navigate = on_navigate
        self._on_open_chooser = on_open_chooser
        self._on_close = on_close
        self._backend: BackendRunner | None = None
        self._active_mode: ClientMode = ClientMode.LOCAL
        self._active_server_url: str | None = None
        self._active_target_url: str | None = None
        self._reconfiguring = False
        self._last_error: str | None = None
        self._connection_error: ConnectionErrorState | None = None
        self._attempt_lock = threading.Lock()
        self._attempt_seq = 0

    def _begin_attempt(self) -> int:
        with self._attempt_lock:
            self._attempt_seq += 1
            return self._attempt_seq

    def _is_current_attempt(self, attempt: int) -> bool:
        with self._attempt_lock:
            return self._attempt_seq == attempt

    def cancel_connection(self) -> dict[str, object]:
        self._begin_attempt()
        return {"ok": True, "cancelled": True}

    @property
    def config_dir(self) -> Path:
        return self._config_dir

    @property
    def active_mode(self) -> ClientMode:
        return self._active_mode

    @property
    def active_server_url(self) -> str | None:
        return self._active_server_url

    @property
    def backend(self) -> BackendRunner | None:
        return self._backend

    @property
    def reconfiguring(self) -> bool:
        return self._reconfiguring

    def _set_server_error(self, server_url: str, message: str) -> None:
        self._last_error = message
        self._active_mode = ClientMode.SERVER
        self._active_server_url = server_url
        self._connection_error = ConnectionErrorState(
            mode=ClientMode.SERVER,
            title="Не удалось подключиться к серверу организации",
            message=message,
            target_url=server_url,
            hints=_SERVER_HINTS,
        )

    def _set_local_error(self, message: str) -> None:
        self._last_error = message
        self._active_mode = ClientMode.LOCAL
        self._connection_error = ConnectionErrorState(
            mode=ClientMode.LOCAL,
            title="Не удалось запустить рабочее место",
            message=message,
            target_url="",
            hints=_LOCAL_HINTS,
        )

    def initial_screen(self, *, force_chooser: bool = False) -> LaunchDecision:
        self._last_error = None
        self._connection_error = None
        try:
            saved = load_client_config(self._config_dir)
        except Exception as exc:
            message = _sanitize_user_error(exc, "Не удалось прочитать настройки запуска.")
            log.warning("Failed to load client configuration (%s): %s", type(exc).__name__, message)
            self._last_error = message
            self._reconfiguring = False
            return LaunchDecision(show_chooser=True, mode=ClientMode.LOCAL, error=message)

        if saved is None or should_show_chooser(saved, force_chooser=force_chooser):
            self._reconfiguring = force_chooser and saved is not None
            if self._reconfiguring and saved is not None:
                self._active_mode = saved.mode
                self._active_server_url = saved.server_url
            log.info("Opening mode chooser (reconfiguring=%s)", self._reconfiguring)
            return LaunchDecision(show_chooser=True, mode=ClientMode.LOCAL)

        if saved.mode is ClientMode.LOCAL:
            self._active_mode = ClientMode.LOCAL
            self._active_server_url = saved.server_url
            try:
                target_url = self._start_local_backend()
            except Exception as exc:
                message = _sanitize_user_error(exc, _LOCAL_FALLBACK_ERROR)
                log.error("Local backend start failed (%s): %s", type(exc).__name__, message)
                self._set_local_error(message)
                return LaunchDecision(
                    show_chooser=False,
                    show_error=True,
                    mode=ClientMode.LOCAL,
                    error=message,
                )
            log.info("Started local desktop mode")
            self._active_target_url = target_url
            return LaunchDecision(show_chooser=False, mode=ClientMode.LOCAL, target_url=target_url)

        # Серверный режим не создаёт локальную SQLite и не обращается к PostgreSQL напрямую.
        if saved.server_url is None:
            message = "Для подключения к серверу организации не указан HTTPS-адрес."
            log.warning("Server mode missing HTTPS URL")
            self._set_server_error("", message)
            return LaunchDecision(
                show_chooser=False,
                show_error=True,
                mode=ClientMode.SERVER,
                error=message,
            )
        try:
            normalized = validate_server_url(saved.server_url)
            self._server_verifier(normalized)
        except Exception as exc:
            message = _sanitize_user_error(exc, _SERVER_FALLBACK_ERROR)
            log.warning("Server connection check failed (%s): %s", type(exc).__name__, message)
            self._set_server_error(saved.server_url, message)
            return LaunchDecision(
                show_chooser=False,
                show_error=True,
                mode=ClientMode.SERVER,
                target_url=saved.server_url,
                error=message,
            )
        self.stop_local_backend()
        self._active_mode = ClientMode.SERVER
        self._active_server_url = normalized
        self._active_target_url = normalized
        log.info("Connected to remote HTTPS mode")
        return LaunchDecision(show_chooser=False, mode=ClientMode.SERVER, target_url=normalized)

    def _start_local_backend(self) -> str:
        if self._backend is not None and self._backend.running and self._backend.url is not None:
            return self._backend.url
        runner = self._backend_factory(self._data_dir, self._local_port)
        target_url = runner.start()
        self._backend = runner
        return target_url

    def stop_local_backend(self) -> None:
        runner = self._backend
        self._backend = None
        if runner is not None:
            runner.stop()

    def get_startup_state(self) -> dict[str, object]:
        return {
            "version": app_version(),
            "status": "Запуск приложения…",
            "mode": self._active_mode.value,
        }

    def get_connection_state(self) -> dict[str, object]:
        error = self._connection_error
        if error is None:
            is_local = self._active_mode is ClientMode.LOCAL
            return {
                "mode": self._active_mode.value,
                "title": (
                    "Не удалось запустить рабочее место"
                    if is_local
                    else "Не удалось подключиться к серверу организации"
                ),
                "message": "Проверьте соединение и повторите попытку.",
                "url": "",
                "hints": list(_LOCAL_HINTS if is_local else _SERVER_HINTS),
                "help_title": _LOCAL_HELP_TITLE if is_local else _SERVER_HELP_TITLE,
                "help_steps": list(_LOCAL_HELP_STEPS if is_local else _SERVER_HELP_STEPS),
            }
        is_local = error.mode is ClientMode.LOCAL
        return {
            "mode": error.mode.value,
            "title": error.title,
            "message": error.message,
            "url": "" if is_local else sanitize_diagnostic_text(error.target_url),
            "hints": list(error.hints),
            "help_title": _LOCAL_HELP_TITLE if is_local else _SERVER_HELP_TITLE,
            "help_steps": list(_LOCAL_HELP_STEPS if is_local else _SERVER_HELP_STEPS),
        }

    def retry_connection(self) -> dict[str, object]:
        mode = (
            self._connection_error.mode if self._connection_error is not None else self._active_mode
        )
        if mode is ClientMode.SERVER:
            raw_url = (
                self._connection_error.target_url
                if self._connection_error is not None and self._connection_error.target_url
                else (self._active_server_url or "")
            )
            if not raw_url:
                try:
                    saved = load_client_config(self._config_dir)
                except Exception:
                    saved = None
                raw_url = saved.server_url if saved is not None and saved.server_url else ""
            attempt = self._begin_attempt()
            try:
                normalized = validate_server_url(raw_url)
                self._server_verifier(normalized)
            except Exception as exc:
                if not self._is_current_attempt(attempt):
                    return {"ok": False, "cancelled": True, "error": "Подключение отменено."}
                message = _sanitize_user_error(exc, _SERVER_FALLBACK_ERROR)
                self._set_server_error(raw_url, message)
                return {"ok": False, "error": message}

            if not self._is_current_attempt(attempt):
                return {"ok": False, "cancelled": True, "error": "Подключение отменено."}

            self.stop_local_backend()
            self._connection_error = None
            self._last_error = None
            self._active_mode = ClientMode.SERVER
            self._active_server_url = normalized
            self._active_target_url = normalized
            if self._on_navigate is not None:
                self._on_navigate(normalized)
            return {"ok": True, "mode": ClientMode.SERVER.value, "target_url": normalized}

        try:
            target_url = self._start_local_backend()
        except Exception as exc:
            message = _sanitize_user_error(exc, _LOCAL_FALLBACK_ERROR)
            self._set_local_error(message)
            return {"ok": False, "error": message}

        self._connection_error = None
        self._last_error = None
        self._active_mode = ClientMode.LOCAL
        self._active_target_url = target_url
        if self._on_navigate is not None:
            self._on_navigate(target_url)
        return {"ok": True, "mode": ClientMode.LOCAL.value, "target_url": target_url}

    def get_state(self) -> dict[str, object]:
        try:
            saved = load_client_config(self._config_dir)
        except ClientConfigError:
            saved = None

        if self._reconfiguring:
            mode = self._active_mode
            remember = saved.remember if saved is not None else True
            server_url = self._active_server_url or (
                saved.server_url if saved is not None and saved.server_url else ""
            )
        else:
            # На первом запуске или при выключенном запоминании всегда выбран локальный режим.
            mode = ClientMode.LOCAL
            remember = True
            server_url = self._active_server_url or (
                saved.server_url if saved is not None and saved.server_url else ""
            )

        return {
            "version": app_version(),
            "mode": mode.value,
            "server_url": server_url,
            "remember": remember,
            "reconfiguring": self._reconfiguring,
            "error": self._last_error or "",
        }

    def submit_choice(self, payload: Mapping[str, object]) -> dict[str, object]:
        raw_mode = payload.get("mode")
        if raw_mode not in {ClientMode.LOCAL.value, ClientMode.SERVER.value}:
            return {"ok": False, "error": "Выберите один из двух режимов работы."}
        mode = ClientMode(raw_mode)

        raw_remember = payload.get("remember", True)
        if not isinstance(raw_remember, bool):
            return {"ok": False, "error": "Некорректное значение параметра запоминания."}
        remember = raw_remember

        try:
            existing = load_client_config(self._config_dir)
        except ClientConfigError:
            existing = None

        if mode is ClientMode.SERVER:
            raw_url = payload.get("server_url", "")
            if not isinstance(raw_url, str):
                return {"ok": False, "error": "Введите корректный HTTPS-адрес сервера организации."}
            attempt = self._begin_attempt()
            try:
                normalized_url = validate_server_url(raw_url)
                self._server_verifier(normalized_url)
            except Exception as exc:
                if not self._is_current_attempt(attempt):
                    return {"ok": False, "cancelled": True, "error": "Подключение отменено."}
                message = _sanitize_user_error(exc, _SERVER_FALLBACK_ERROR)
                self._last_error = message
                return {"ok": False, "error": message}

            if not self._is_current_attempt(attempt):
                return {"ok": False, "cancelled": True, "error": "Подключение отменено."}

            try:
                save_client_config(
                    self._config_dir,
                    ClientConfig(
                        mode=ClientMode.SERVER, server_url=normalized_url, remember=remember
                    ),
                )
            except Exception as exc:
                message = _sanitize_user_error(exc, _SERVER_FALLBACK_ERROR)
                self._last_error = message
                return {"ok": False, "error": message}

            # Переключение на сервер останавливает loopback-процесс, но не трогает локальную базу.
            self.stop_local_backend()
            self._active_mode = ClientMode.SERVER
            self._active_server_url = normalized_url
            self._active_target_url = normalized_url
            self._reconfiguring = False
            self._last_error = None
            self._connection_error = None
            if self._on_navigate is not None:
                self._on_navigate(normalized_url)
            return {"ok": True, "mode": ClientMode.SERVER.value, "target_url": normalized_url}

        # В локальном режиме адрес сервера не требуется и не проверяется.
        preserved_server_url = existing.server_url if existing is not None else None
        try:
            save_client_config(
                self._config_dir,
                ClientConfig(
                    mode=ClientMode.LOCAL,
                    server_url=preserved_server_url,
                    remember=remember,
                ),
            )
            target_url = self._start_local_backend()
        except Exception as exc:
            message = _sanitize_user_error(exc, _LOCAL_FALLBACK_ERROR)
            self._last_error = message
            return {"ok": False, "error": message}

        self._active_mode = ClientMode.LOCAL
        self._active_server_url = preserved_server_url
        self._active_target_url = target_url
        self._reconfiguring = False
        self._last_error = None
        self._connection_error = None
        if self._on_navigate is not None:
            self._on_navigate(target_url)
        return {"ok": True, "mode": ClientMode.LOCAL.value, "target_url": target_url}

    def get_client_info(self) -> dict[str, object]:
        return {
            "version": app_version(),
            "mode": self._active_mode.value,
            "mode_label": MODE_LABELS[self._active_mode],
            "server_url": (
                self._active_server_url if self._active_mode is ClientMode.SERVER else ""
            ),
        }

    def open_mode_chooser(self) -> dict[str, object]:
        self._begin_attempt()
        self._reconfiguring = True
        self._last_error = None
        if self._on_open_chooser is not None:
            self._on_open_chooser()
        return {"ok": True, "target_url": "/"}

    def cancel(self) -> dict[str, object]:
        self._begin_attempt()
        if self._reconfiguring and self._active_target_url is not None:
            self._reconfiguring = False
            if self._on_navigate is not None:
                self._on_navigate(self._active_target_url)
            return {"ok": True, "target_url": self._active_target_url}
        if self._on_close is not None:
            self._on_close()
        return {"ok": True}

    def shutdown(self) -> None:
        if self._backend is not None:
            log.info("Stopping local desktop backend")
        self.stop_local_backend()


class ModeChooserApi:
    """Мост pywebview с минимальным набором методов для стартового окна и настроек."""

    def __init__(
        self,
        controller: DesktopController,
        *,
        update_manager: DesktopUpdateManager | None = None,
        external_opener: Callable[[str], bool] = webbrowser.open,
    ) -> None:
        self._controller = controller
        self._update_manager = update_manager
        self._external_opener = external_opener

    def get_state(self) -> dict[str, object]:
        return self._controller.get_state()

    def get_startup_state(self) -> dict[str, object]:
        return self._controller.get_startup_state()

    def get_connection_state(self) -> dict[str, object]:
        return self._controller.get_connection_state()

    def retry_connection(self) -> dict[str, object]:
        return self._controller.retry_connection()

    def cancel_connection(self) -> dict[str, object]:
        return self._controller.cancel_connection()

    def open_external_url(self, url: str) -> dict[str, object]:
        try:
            opened = open_trusted_external_url(url, opener=self._external_opener)
        except Exception as exc:
            message = _sanitize_user_error(
                exc, "Переход по внешней ссылке запрещён политикой безопасности."
            )
            return {"ok": False, "error": message}
        return {"ok": True, "url": opened}

    def submit_choice(self, payload: Mapping[str, object]) -> dict[str, object]:
        return self._controller.submit_choice(payload)

    def get_client_info(self) -> dict[str, object]:
        return self._controller.get_client_info()

    def open_mode_chooser(self) -> dict[str, object]:
        return self._controller.open_mode_chooser()

    def cancel(self) -> dict[str, object]:
        return self._controller.cancel()

    def get_update_status(self, channel: str = "") -> dict[str, object]:
        if self._update_manager is None:
            resolved = channel if channel in {"stable", "preview"} else "stable"
            return disabled_update_status(resolved, app_version())
        return self._update_manager.get_status(channel)

    def get_update_channels(self) -> dict[str, dict[str, object]]:
        if self._update_manager is None:
            version = app_version()
            return {
                "stable": disabled_update_status("stable", version),
                "preview": disabled_update_status("preview", version),
            }
        return self._update_manager.get_channels()

    def check_for_update(self, channel: str = "") -> dict[str, object]:
        if self._update_manager is None:
            resolved = channel if channel in {"stable", "preview"} else "stable"
            return disabled_update_status(resolved, app_version())
        return self._update_manager.check(channel, background=False)

    def download_update(self, channel: str = "") -> dict[str, object]:
        if self._update_manager is None:
            resolved = channel if channel in {"stable", "preview"} else "stable"
            return disabled_update_status(resolved, app_version())
        return self._update_manager.download(channel)

    def dismiss_update_notice(self, channel: str = "") -> dict[str, object]:
        if self._update_manager is None:
            resolved = channel if channel in {"stable", "preview"} else "stable"
            return disabled_update_status(resolved, app_version())
        return self._update_manager.dismiss_notice(channel)

    def install_update(self, channel: str = "") -> dict[str, object]:
        if self._update_manager is None:
            resolved = channel if channel in {"stable", "preview"} else "stable"
            return disabled_update_status(resolved, app_version())
        return self._update_manager.install(channel)
