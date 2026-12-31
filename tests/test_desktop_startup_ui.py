"""Тесты полировки стартового окна, заставки и экранов восстановления (Этап 09)."""

from __future__ import annotations

import types
from pathlib import Path

import pytest

from chimera.core.config import ConfigError
from chimera.desktop import (
    CONFIG_FILENAME,
    ClientConfig,
    ClientConfigError,
    ClientMode,
    save_client_config,
)
from chimera.desktop.chooser_web import UI_DIR, create_chooser_app
from chimera.desktop.launcher import DesktopController, ModeChooserApi
from chimera.desktop.window import _run_webview


class _FakeBackend:
    def __init__(self, target_url: str = "http://127.0.0.1:59100/login") -> None:
        self._target_url = target_url
        self._running = False

    @property
    def host(self) -> str:
        return "127.0.0.1"

    @property
    def url(self) -> str | None:
        return self._target_url if self._running else None

    @property
    def running(self) -> bool:
        return self._running

    def start(self) -> str:
        self._running = True
        return self._target_url

    def stop(self) -> None:
        self._running = False


def test_polished_setup_screen_copy_and_collapsible_details() -> None:
    html = (UI_DIR / "setup.html").read_text(encoding="utf-8")
    assert "Работать на этом компьютере" in html
    assert "Подключиться к серверу организации" in html
    assert 'value="local" checked' in html
    assert 'id="server-fields" class="fields-panel" hidden' in html
    assert 'id="remember-choice" name="remember" type="checkbox" checked' in html
    assert '<details class="mode-help">' in html
    assert "Подробнее о режимах" in html
    # Технические названия СУБД находятся только внутри раскрываемой справки.
    before_details = html.split('<details class="mode-help">', 1)[0]
    assert "SQLite" not in before_details
    assert "PostgreSQL" not in before_details
    assert "Manticore" not in html
    assert "<script>" not in html.lower()
    assert "onclick=" not in html.lower()


def test_startup_and_error_assets_served_with_strict_csp(tmp_path: Path) -> None:
    controller = DesktopController(config_dir=tmp_path / "cfg", data_dir=tmp_path / "data")
    app = create_chooser_app(controller, authority="127.0.0.1:59200")
    client = app.test_client()
    origin = "http://127.0.0.1:59200"

    for path in (
        "/startup.html",
        "/startup.js",
        "/system.css",
        "/connection_error.html",
        "/connection_error.js",
        "/favicon.ico",
    ):
        resp = client.get(path, base_url=origin)
        assert resp.status_code == 200, path
        assert "script-src 'self'" in resp.headers["Content-Security-Policy"]
        assert client.get(path, base_url="http://evil.test").status_code == 403

    startup_html = client.get("/startup.html", base_url=origin).get_data(as_text=True)
    assert "Chimera" in startup_html
    assert "Manticore" not in startup_html
    assert "<script>" not in startup_html.lower()

    error_html = client.get("/connection_error.html", base_url=origin).get_data(as_text=True)
    assert "Изменить режим работы" in error_html
    assert "Повторить" in error_html
    assert "Manticore" not in error_html
    assert "<script>" not in error_html.lower()


def test_server_unreachable_shows_error_without_local_fallback_and_recovers(
    tmp_path: Path,
) -> None:
    shared_dir = tmp_path / "profile"
    save_client_config(
        shared_dir,
        ClientConfig(
            mode=ClientMode.SERVER, server_url="https://chimera.example.ru", remember=True
        ),
    )
    online = False

    def verifier(_url: str) -> None:
        if not online:
            raise ClientConfigError(
                "Не удалось подключиться к серверу организации. Проверьте адрес и сеть."
            )

    navigated: list[str] = []
    controller = DesktopController(
        config_dir=shared_dir,
        data_dir=shared_dir,
        server_verifier=verifier,
        on_navigate=navigated.append,
    )
    decision = controller.initial_screen()
    assert decision.show_error is True
    assert decision.show_chooser is False
    assert decision.mode is ClientMode.SERVER
    # Никакого автоматического создания локальной SQLite при недоступности сервера.
    assert sorted(p.name for p in shared_dir.iterdir()) == [CONFIG_FILENAME]

    app = create_chooser_app(controller, authority="127.0.0.1:59201")
    client = app.test_client()
    origin = "http://127.0.0.1:59201"
    conn_state = client.get("/api/connection-state", base_url=origin).get_json()
    assert conn_state["mode"] == "server"
    assert conn_state["url"] == "https://chimera.example.ru"
    assert conn_state["hints"]

    # Повтор при недоступности сервера возвращает 400 и понятное сообщение.
    failed = client.post("/api/retry", base_url=origin, headers={"Origin": origin})
    assert failed.status_code == 400
    assert failed.get_json()["ok"] is False
    assert sorted(p.name for p in shared_dir.iterdir()) == [CONFIG_FILENAME]

    # После восстановления сети повтор успешно подключает к HTTPS-серверу.
    online = True
    recovered = client.post("/api/retry", base_url=origin, headers={"Origin": origin})
    assert recovered.status_code == 200
    assert recovered.get_json() == {
        "ok": True,
        "mode": "server",
        "target_url": "https://chimera.example.ru",
    }
    assert navigated == ["https://chimera.example.ru"]
    assert sorted(p.name for p in shared_dir.iterdir()) == [CONFIG_FILENAME]


def test_open_chooser_from_error_screen_switches_to_local(tmp_path: Path) -> None:
    cfg_dir = tmp_path / "cfg"
    save_client_config(
        cfg_dir,
        ClientConfig(
            mode=ClientMode.SERVER, server_url="https://chimera.example.ru", remember=True
        ),
    )

    def fail_verify(_url: str) -> None:
        raise ClientConfigError("Сервер временно недоступен.")

    controller = DesktopController(
        config_dir=cfg_dir,
        data_dir=tmp_path / "data",
        server_verifier=fail_verify,
        backend_factory=lambda *_: _FakeBackend(),
    )
    assert controller.initial_screen().show_error is True

    app = create_chooser_app(controller, authority="127.0.0.1:59202")
    client = app.test_client()
    origin = "http://127.0.0.1:59202"

    opened = client.post("/api/open-chooser", base_url=origin, headers={"Origin": origin})
    assert opened.status_code == 200
    assert opened.get_json()["target_url"] == "/"
    assert controller.reconfiguring is True

    switched = client.post(
        "/api/submit",
        base_url=origin,
        headers={"Origin": origin},
        json={"mode": "local", "remember": True},
    )
    assert switched.status_code == 200
    assert switched.get_json()["mode"] == "local"
    controller.shutdown()


def test_local_startup_failure_hides_paths_and_recovers_on_retry(tmp_path: Path) -> None:
    cfg_dir = tmp_path / "cfg"
    save_client_config(cfg_dir, ClientConfig(mode=ClientMode.LOCAL, remember=True))
    locked = True

    class _FlakyBackend(_FakeBackend):
        def start(self) -> str:
            if locked:
                raise ConfigError("Локальный профиль уже открыт другим процессом.")
            return super().start()

    controller = DesktopController(
        config_dir=cfg_dir,
        data_dir=tmp_path / "data",
        backend_factory=lambda *_: _FlakyBackend(),
    )
    decision = controller.initial_screen()
    assert decision.show_error is True
    assert decision.mode is ClientMode.LOCAL
    conn_state = ModeChooserApi(controller).get_connection_state()
    assert conn_state["url"] == ""
    assert str(tmp_path) not in conn_state["message"]
    assert "другим процессом" in conn_state["message"]

    locked = False
    retry = ModeChooserApi(controller).retry_connection()
    assert retry["ok"] is True
    assert retry["mode"] == "local"
    controller.shutdown()


def test_unexpected_internal_errors_are_sanitized(tmp_path: Path) -> None:
    cfg_dir = tmp_path / "cfg"
    save_client_config(
        cfg_dir,
        ClientConfig(
            mode=ClientMode.SERVER, server_url="https://chimera.example.ru", remember=True
        ),
    )

    def boom(_url: str) -> None:
        raise RuntimeError(r"Traceback: C:\secret\chimera.db secret_key=TOPSECRET")

    controller = DesktopController(
        config_dir=cfg_dir,
        data_dir=tmp_path / "data",
        server_verifier=boom,
    )
    decision = controller.initial_screen()
    assert decision.show_error is True
    state = controller.get_connection_state()
    for sensitive in ("Traceback", r"C:\secret", "chimera.db", "secret_key", "TOPSECRET"):
        assert sensitive not in (decision.error or "")
        assert sensitive not in str(state["message"])


@pytest.mark.parametrize("scenario", ("first_run", "server_error"))
def test_webview_loads_startup_first_and_navigates(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, scenario: str
) -> None:
    cfg_dir = tmp_path / "cfg"
    if scenario == "server_error":
        save_client_config(
            cfg_dir,
            ClientConfig(
                mode=ClientMode.SERVER,
                server_url="https://127.0.0.1:1",
                remember=True,
            ),
        )

    loaded_urls: list[str] = []

    class _FakeWindow:
        def __init__(self, initial_url: str) -> None:
            loaded_urls.append(initial_url)

        def load_url(self, url: str) -> None:
            loaded_urls.append(url)

        def destroy(self) -> None:
            return None

    fake_webview = types.ModuleType("webview")
    fake_webview.create_window = lambda _title, url, **_kw: _FakeWindow(url)  # type: ignore[attr-defined]
    fake_webview.start = lambda callback, **_kw: callback()  # type: ignore[attr-defined]

    monkeypatch.setattr(
        "chimera.desktop.window.importlib.import_module",
        lambda name: fake_webview if name == "webview" else None,
    )

    code = _run_webview(cfg_dir, tmp_path / "data", force_chooser=False)
    assert code == 0
    assert loaded_urls[0].endswith("/startup.html")
    expected_suffix = "/setup.html" if scenario == "first_run" else "/connection_error.html"
    assert loaded_urls[1].endswith(expected_suffix)
