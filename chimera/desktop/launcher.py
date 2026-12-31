"""Оркестрация выбора режима и переключения между SQLite и HTTPS-сервером."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from chimera.core.config import ConfigError
from chimera.core.metadata import app_version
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

MODE_LABELS: dict[ClientMode, str] = {
    ClientMode.LOCAL: "Локальная база SQLite",
    ClientMode.SERVER: "Сервер Chimera (HTTPS)",
}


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

    def initial_screen(self, *, force_chooser: bool = False) -> LaunchDecision:
        self._last_error = None
        try:
            saved = load_client_config(self._config_dir)
        except ClientConfigError as exc:
            self._last_error = str(exc)
            self._reconfiguring = False
            return LaunchDecision(show_chooser=True, mode=ClientMode.LOCAL, error=str(exc))

        if saved is None or should_show_chooser(saved, force_chooser=force_chooser):
            self._reconfiguring = force_chooser and saved is not None
            if self._reconfiguring and saved is not None:
                self._active_mode = saved.mode
                self._active_server_url = saved.server_url
            return LaunchDecision(show_chooser=True, mode=ClientMode.LOCAL)

        if saved.mode is ClientMode.LOCAL:
            try:
                target_url = self._start_local_backend()
            except (ConfigError, ClientConfigError) as exc:
                self._last_error = str(exc)
                return LaunchDecision(show_chooser=True, mode=ClientMode.LOCAL, error=str(exc))
            self._active_mode = ClientMode.LOCAL
            self._active_server_url = saved.server_url
            self._active_target_url = target_url
            return LaunchDecision(show_chooser=False, mode=ClientMode.LOCAL, target_url=target_url)

        # Серверный режим не создаёт локальную SQLite и не обращается к PostgreSQL напрямую.
        if saved.server_url is None:
            message = "Для серверного режима не указан HTTPS-адрес."
            self._last_error = message
            return LaunchDecision(show_chooser=True, mode=ClientMode.SERVER, error=message)
        try:
            normalized = validate_server_url(saved.server_url)
            self._server_verifier(normalized)
        except ClientConfigError as exc:
            self._last_error = str(exc)
            self._active_server_url = saved.server_url
            return LaunchDecision(show_chooser=True, mode=ClientMode.SERVER, error=str(exc))
        self.stop_local_backend()
        self._active_mode = ClientMode.SERVER
        self._active_server_url = normalized
        self._active_target_url = normalized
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
            # На первом запуске или при выключенном запоминании всегда выбран SQLite по умолчанию.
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
                return {"ok": False, "error": "Введите корректный HTTPS-адрес сервера Chimera."}
            try:
                normalized_url = validate_server_url(raw_url)
                self._server_verifier(normalized_url)
                save_client_config(
                    self._config_dir,
                    ClientConfig(
                        mode=ClientMode.SERVER, server_url=normalized_url, remember=remember
                    ),
                )
            except ClientConfigError as exc:
                self._last_error = str(exc)
                return {"ok": False, "error": str(exc)}

            # Переключение на сервер останавливает loopback-процесс, но не трогает локальную базу.
            self.stop_local_backend()
            self._active_mode = ClientMode.SERVER
            self._active_server_url = normalized_url
            self._active_target_url = normalized_url
            self._reconfiguring = False
            self._last_error = None
            if self._on_navigate is not None:
                self._on_navigate(normalized_url)
            return {"ok": True, "mode": ClientMode.SERVER.value, "target_url": normalized_url}

        # В локальном режиме URL сервера не требуется и не проверяется.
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
        except (ClientConfigError, ConfigError) as exc:
            self._last_error = str(exc)
            return {"ok": False, "error": str(exc)}

        self._active_mode = ClientMode.LOCAL
        self._active_server_url = preserved_server_url
        self._active_target_url = target_url
        self._reconfiguring = False
        self._last_error = None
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
        self._reconfiguring = True
        self._last_error = None
        if self._on_open_chooser is not None:
            self._on_open_chooser()
        return {"ok": True}

    def cancel(self) -> dict[str, object]:
        if self._reconfiguring and self._active_target_url is not None:
            self._reconfiguring = False
            if self._on_navigate is not None:
                self._on_navigate(self._active_target_url)
            return {"ok": True, "target_url": self._active_target_url}
        if self._on_close is not None:
            self._on_close()
        return {"ok": True}

    def shutdown(self) -> None:
        self.stop_local_backend()


class ModeChooserApi:
    """Мост pywebview с минимальным набором методов для стартового окна и настроек."""

    def __init__(self, controller: DesktopController) -> None:
        self._controller = controller

    def get_state(self) -> dict[str, object]:
        return self._controller.get_state()

    def submit_choice(self, payload: Mapping[str, object]) -> dict[str, object]:
        return self._controller.submit_choice(payload)

    def get_client_info(self) -> dict[str, object]:
        return self._controller.get_client_info()

    def open_mode_chooser(self) -> dict[str, object]:
        return self._controller.open_mode_chooser()

    def cancel(self) -> dict[str, object]:
        return self._controller.cancel()
