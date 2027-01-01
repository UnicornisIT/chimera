"""Тесты remote-подключения Windows-клиента к серверной Chimera (Этап 16)."""

from __future__ import annotations

import datetime
import hashlib
import http.server
import ipaddress
import re
import ssl
import threading
import types
import urllib.request
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from sqlalchemy import select

from chimera.core.config import load_settings
from chimera.core.metadata import APP_METADATA
from chimera.desktop import (
    CONFIG_FILENAME,
    ClientConfig,
    ClientConfigError,
    ClientMode,
    NavigationAction,
    NavigationPolicy,
    load_client_config,
    open_external_url,
    probe_https_server,
    save_client_config,
    validate_external_url,
)
from chimera.desktop.chooser_web import UI_DIR, create_chooser_app
from chimera.desktop.launcher import DesktopController, ModeChooserApi
from chimera.desktop.window import _run_webview
from chimera.models import User
from chimera.services.auth import ensure_initial_admin
from chimera.web import create_app


class _FakeBackend:
    def __init__(self, target_url: str = "http://127.0.0.1:59600/login") -> None:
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


def _make_cert(
    directory: Path,
    *,
    ip: str = "127.0.0.1",
    dns: str | None = None,
    not_before: datetime.datetime | None = None,
    not_after: datetime.datetime | None = None,
) -> tuple[Path, Path]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    cn = dns or ip
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    san: list[x509.GeneralName] = (
        [x509.DNSName(dns)] if dns else [x509.IPAddress(ipaddress.ip_address(ip))]
    )
    now = datetime.datetime.now(datetime.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before or now - datetime.timedelta(minutes=5))
        .not_valid_after(not_after or now + datetime.timedelta(days=2))
        .add_extension(x509.SubjectAlternativeName(san), critical=False)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    cert_path = directory / "cert.pem"
    key_path = directory / "key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return cert_path, key_path


@contextmanager
def _tls_server(
    cert_path: Path,
    key_path: Path,
    *,
    status: int = 200,
    redirect_to: str | None = None,
    body: bytes = b"ok",
) -> Iterator[str]:
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_HEAD(self) -> None:
            self.send_response(302 if redirect_to else status)
            if redirect_to:
                self.send_header("Location", redirect_to)
            self.end_headers()

        def do_GET(self) -> None:
            self.send_response(302 if redirect_to else status)
            if redirect_to:
                self.send_header("Location", redirect_to)
            self.end_headers()
            if not redirect_to:
                self.wfile.write(body)

        def log_message(self, _format: str, *_args: object) -> None:
            return None

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"https://127.0.0.1:{server.server_port}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


@contextmanager
def _flask_https_proxy(
    tmp_path: Path,
) -> Iterator[tuple[str, Path]]:
    """Поднимает реальное приложение Chimera за локальным HTTPS-сервером."""
    env = {"CHIMERA_MODE": "desktop-local", "CHIMERA_DATA_DIR": str(tmp_path / "srv-data")}
    settings = replace(load_settings(env), admin_default_password="Remote-Test-Password-9")
    flask_app = create_app(settings)
    db = flask_app.extensions["chimera.db"]
    with db.transaction() as session:
        ensure_initial_admin(session, settings)
        admin = session.scalar(select(User).where(User.username == "admin"))
        assert admin is not None
        admin.must_change_password = False

    cert_path, key_path = _make_cert(tmp_path / "tls-cert")
    from werkzeug.serving import ThreadedWSGIServer, make_server

    server = ThreadedWSGIServer(
        "127.0.0.1",
        0,
        flask_app,
        ssl_context=(str(cert_path), str(key_path)),
    )
    del make_server  # keep import unused check clean
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"https://127.0.0.1:{server.server_port}", cert_path
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
        db.dispose()


def test_remote_end_to_end_login_and_no_local_sqlite(tmp_path: Path) -> None:
    (tmp_path / "tls-cert").mkdir()
    client_profile = tmp_path / "client-profile"
    client_profile.mkdir()

    with _flask_https_proxy(tmp_path) as (server_url, cert_path):
        trusted_ctx = ssl.create_default_context(cafile=str(cert_path))
        controller = DesktopController(
            config_dir=client_profile,
            data_dir=client_profile,
            server_verifier=lambda url: probe_https_server(
                url, timeout=5.0, ssl_context=trusted_ctx
            ),
        )
        res = controller.submit_choice(
            {"mode": "server", "server_url": server_url, "remember": True}
        )
        assert res["ok"] is True
        assert res["target_url"] == server_url
        # Серверный режим не создаёт локальную SQLite и ключи в профиле клиента.
        assert sorted(p.name for p in client_profile.iterdir()) == [CONFIG_FILENAME]

        # Загружаем экран входа по HTTPS с проверкой доверенного CA.
        opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=trusted_ctx))
        with opener.open(f"{server_url}/login", timeout=5) as resp:
            assert resp.status == 200
            html = resp.read().decode("utf-8")
            assert "data-desktop-mode-panel hidden" in html
            assert "Изменить режим работы" in html
            assert "desktop-mode.js" in html
            assert "script-src 'self'" in resp.headers["Content-Security-Policy"]
            assert re.search(r'name="csrf_token" value="[^"]+"', html)


def test_probe_rejects_expired_wrong_host_tls11_redirects_and_5xx(tmp_path: Path) -> None:
    now = datetime.datetime.now(datetime.UTC)

    # 1. Просроченный сертификат.
    exp_dir = tmp_path / "expired"
    exp_dir.mkdir()
    exp_cert, exp_key = _make_cert(
        exp_dir,
        not_before=now - datetime.timedelta(days=5),
        not_after=now - datetime.timedelta(days=1),
    )
    with _tls_server(exp_cert, exp_key) as url:
        ctx = ssl.create_default_context(cafile=str(exp_cert))
        with pytest.raises(ClientConfigError, match="TLS-сертификат"):
            probe_https_server(url, timeout=3.0, ssl_context=ctx)

    # 2. Несоответствие имени хоста (SAN mismatch).
    wrong_dir = tmp_path / "wrong-host"
    wrong_dir.mkdir()
    wrong_cert, wrong_key = _make_cert(wrong_dir, dns="other.chimera.test")
    with _tls_server(wrong_cert, wrong_key) as url:
        ctx = ssl.create_default_context(cafile=str(wrong_cert))
        with pytest.raises(ClientConfigError, match="TLS-сертификат"):
            probe_https_server(url, timeout=3.0, ssl_context=ctx)

    # 3. Устаревшая минимальная версия TLS (< 1.2) запрещена.
    ok_dir = tmp_path / "ok"
    ok_dir.mkdir()
    ok_cert, ok_key = _make_cert(ok_dir)
    old_ctx = ssl.create_default_context(cafile=str(ok_cert))
    import warnings

    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        old_ctx.minimum_version = ssl.TLSVersion.TLSv1_1
    with pytest.raises(ClientConfigError, match="устаревших версий TLS"):
        probe_https_server("https://127.0.0.1:443", ssl_context=old_ctx)

    # 4. Редирект на HTTP (downgrade) и на другой внешний домен запрещены.
    with _tls_server(ok_cert, ok_key, redirect_to="http://127.0.0.1:8080/login") as url:
        ctx = ssl.create_default_context(cafile=str(ok_cert))
        with pytest.raises(ClientConfigError, match="небезопасный адрес"):
            probe_https_server(url, timeout=3.0, ssl_context=ctx)

    with _tls_server(ok_cert, ok_key, redirect_to="https://evil.example/phish") as url:
        ctx = ssl.create_default_context(cafile=str(ok_cert))
        with pytest.raises(ClientConfigError, match="другой адрес"):
            probe_https_server(url, timeout=3.0, ssl_context=ctx)

    # 5. HTTP 502/503 отклоняются понятным русским сообщением.
    for code in (502, 503):
        with _tls_server(ok_cert, ok_key, status=code) as url:
            ctx = ssl.create_default_context(cafile=str(ok_cert))
            with pytest.raises(ClientConfigError, match="временно недоступен"):
                probe_https_server(url, timeout=3.0, ssl_context=ctx)


def test_cancel_inflight_server_connection_has_no_side_effects(tmp_path: Path) -> None:
    cfg_dir = tmp_path / "cfg"
    entered = threading.Event()
    release = threading.Event()

    def slow_verify(_url: str) -> None:
        entered.set()
        release.wait(timeout=5.0)

    navigated: list[str] = []
    controller = DesktopController(
        config_dir=cfg_dir,
        data_dir=tmp_path / "data",
        server_verifier=slow_verify,
        on_navigate=navigated.append,
    )
    outcome: dict[str, object] = {}

    worker = threading.Thread(
        target=lambda: outcome.update(
            controller.submit_choice(
                {"mode": "server", "server_url": "https://chimera.lan.example", "remember": True}
            )
        )
    )
    worker.start()
    assert entered.wait(timeout=3.0)

    # Отменяем подключение через HTTP-маршрут локального UI.
    app = create_chooser_app(controller, authority="127.0.0.1:59610")
    ui_client = app.test_client()
    origin = "http://127.0.0.1:59610"
    cancel_resp = ui_client.post(
        "/api/cancel-connection", base_url=origin, headers={"Origin": origin}
    )
    assert cancel_resp.status_code == 200
    assert cancel_resp.get_json() == {"ok": True, "cancelled": True}

    release.set()
    worker.join(timeout=5.0)
    assert outcome["ok"] is False
    assert outcome["cancelled"] is True
    assert navigated == []
    assert not (cfg_dir / CONFIG_FILENAME).exists()


def test_restart_in_server_mode_and_switch_back_preserves_local_data(tmp_path: Path) -> None:
    profile_dir = tmp_path / "profile"
    profile_dir.mkdir()
    server_url = "https://chimera-test.lan.example"

    def ok_verify(_url: str) -> None:
        return None

    # 1. Создаём локальные данные и ключи.
    local_ctrl = DesktopController(
        config_dir=profile_dir,
        data_dir=profile_dir,
        server_verifier=ok_verify,
    )
    assert local_ctrl.submit_choice({"mode": "local", "remember": True})["ok"] is True
    local_ctrl.stop_local_backend()
    tracked = [
        profile_dir / "chimera.db",
        profile_dir / "secret_key",
        profile_dir / "data_encryption.key",
    ]
    before_hashes = {path: hashlib.sha256(path.read_bytes()).hexdigest() for path in tracked}

    # 2. Переключаемся на server и имитируем перезапуск.
    assert (
        local_ctrl.submit_choice({"mode": "server", "server_url": server_url, "remember": True})[
            "ok"
        ]
        is True
    )
    local_ctrl.shutdown()

    restarted_srv = DesktopController(
        config_dir=profile_dir,
        data_dir=profile_dir,
        server_verifier=ok_verify,
    )
    decision = restarted_srv.initial_screen()
    assert decision.show_chooser is False
    assert decision.show_error is False
    assert decision.mode is ClientMode.SERVER
    assert decision.target_url == server_url
    assert load_client_config(profile_dir) == ClientConfig(
        mode=ClientMode.SERVER, server_url=server_url, remember=True
    )
    assert {
        path: hashlib.sha256(path.read_bytes()).hexdigest() for path in tracked
    } == before_hashes

    # 3. Переключение обратно на local возвращает ту же БД и ключи.
    back = restarted_srv.submit_choice({"mode": "local", "remember": True})
    assert back["ok"] is True
    assert back["mode"] == "local"
    restarted_srv.shutdown()
    assert {
        path: hashlib.sha256(path.read_bytes()).hexdigest() for path in tracked
    } == before_hashes


def test_offline_startup_and_error_screen_controls(tmp_path: Path) -> None:
    cfg_dir = tmp_path / "cfg"
    save_client_config(
        cfg_dir,
        ClientConfig(
            mode=ClientMode.SERVER, server_url="https://chimera.lan.example", remember=True
        ),
    )

    def offline(_url: str) -> None:
        raise ClientConfigError(
            "Не удалось подключиться к серверу Chimera. Проверьте адрес и сеть."
        )

    controller = DesktopController(config_dir=cfg_dir, data_dir=cfg_dir, server_verifier=offline)
    decision = controller.initial_screen()
    assert decision.show_error is True
    assert sorted(p.name for p in cfg_dir.iterdir()) == [CONFIG_FILENAME]

    error_html = (UI_DIR / "connection_error.html").read_text(encoding="utf-8")
    assert 'id="cancel-button"' in error_html
    assert 'id="change-mode-button"' in error_html
    assert 'id="retry-button"' in error_html


def test_navigation_policy_and_external_url_allowlist() -> None:
    policy = NavigationPolicy(ui_origin=("http", "127.0.0.1:50123"))
    policy.set_app_url("https://chimera.lan.example/app")

    assert (
        policy.evaluate("http://127.0.0.1:50123/setup.html").action is NavigationAction.ALLOW_IN_APP
    )
    assert (
        policy.evaluate("https://chimera.lan.example/app/login").action
        is NavigationAction.ALLOW_IN_APP
    )
    assert (
        policy.evaluate("https://chimera.lan.example/other/path").action is NavigationAction.BLOCK
    )

    # Доверенные внешние ссылки из APP_METADATA.
    for trusted in (
        APP_METADATA["github_url"],
        APP_METADATA["repository_url"],
        f"{APP_METADATA['repository_url']}/releases",
        APP_METADATA["telegram_url"],
        f"mailto:{APP_METADATA['developer_email']}",
    ):
        assert validate_external_url(trusted)
        assert policy.evaluate(trusted).action is NavigationAction.OPEN_EXTERNAL

    # Запрещённые домены и небезопасные схемы.
    for blocked in (
        "https://evil.example/",
        "https://github.com/other/repo",
        "http://github.com/UnicornisIT/chimera",
        "file:///C:/Windows/System32/cmd.exe",
        "javascript:alert(1)",
        "vbscript:msgbox(1)",
        "data:text/html,<script>alert(1)</script>",
        "blob:https://chimera.lan.example/123",
        "ftp://chimera.lan.example/file",
        "smb://server/share",
        "ms-msdt:/id PCWDiagnostic",
        "postgresql://user:pass@db:5432/chimera",
        "sqlite:///chimera.db",
        "https://user:pass@chimera.lan.example/app/login",
        "https://chimera.lan.example/app/../secret",
        "mailto:attacker@evil.example",
    ):
        with pytest.raises(ClientConfigError):
            validate_external_url(blocked)
        assert policy.evaluate(blocked).action is NavigationAction.BLOCK, blocked

    opened: list[str] = []
    api = ModeChooserApi(
        DesktopController(config_dir=Path("/nonexistent"), data_dir=None),
        external_opener=lambda url: (opened.append(url), True)[1],
    )
    ok_res = api.open_external_url(APP_METADATA["repository_url"])
    assert ok_res["ok"] is True
    assert opened == [APP_METADATA["repository_url"]]
    bad_res = api.open_external_url("javascript:alert(1)")
    assert bad_res["ok"] is False
    assert opened == [APP_METADATA["repository_url"]]
    with pytest.raises(ClientConfigError):
        open_external_url("https://evil.example/", opener=lambda _u: True)


def test_webview_enforces_navigation_guard_and_injects_script(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg_dir = tmp_path / "cfg"
    save_client_config(cfg_dir, ClientConfig(mode=ClientMode.LOCAL, remember=True))

    loaded_urls: list[str] = []
    evaluated_scripts: list[str] = []
    opened_external: list[str] = []
    current_url = ""
    loaded_handlers: list[Any] = []

    class _EventHook:
        def __init__(self, target: list[Any]) -> None:
            self._target = target

        def __iadd__(self, fn: Any) -> _EventHook:
            self._target.append(fn)
            return self

    class _FakeWindow:
        def __init__(self, initial_url: str) -> None:
            nonlocal current_url
            current_url = initial_url
            loaded_urls.append(initial_url)
            self.events = types.SimpleNamespace(
                loaded=_EventHook(loaded_handlers),
                closing=_EventHook([]),
            )

        def load_url(self, url: str) -> None:
            nonlocal current_url
            current_url = url
            loaded_urls.append(url)

        def get_current_url(self) -> str:
            return current_url

        def evaluate_js(self, script: str) -> None:
            evaluated_scripts.append(script)

        def destroy(self) -> None:
            return None

    fake_webview = types.ModuleType("webview")
    fake_webview.settings = {}  # type: ignore[attr-defined]
    fake_webview.create_window = lambda _title, url, **_kw: _FakeWindow(url)  # type: ignore[attr-defined]

    def fake_start(bootstrap: Any, **_kw: Any) -> None:
        bootstrap()

    fake_webview.start = fake_start  # type: ignore[attr-defined]

    from chimera.desktop import launcher as launcher_mod
    from chimera.desktop import window as window_mod

    monkeypatch.setattr(window_mod.sys, "platform", "linux")
    monkeypatch.setattr(
        window_mod.importlib,
        "import_module",
        lambda name: fake_webview if name == "webview" else None,
    )
    monkeypatch.setattr(
        window_mod,
        "open_external_url",
        lambda url: (opened_external.append(url), url)[1],
    )
    monkeypatch.setattr(
        launcher_mod,
        "LocalBackendRunner",
        lambda *_a, **_kw: _FakeBackend("http://127.0.0.1:59620/login"),
    )

    code = _run_webview(cfg_dir, tmp_path / "data", force_chooser=False, skip_update=True)
    assert code == 0
    assert fake_webview.settings["ALLOW_DOWNLOADS"] is True  # type: ignore[attr-defined]
    assert fake_webview.settings["OPEN_EXTERNAL_LINKS_IN_BROWSER"] is False  # type: ignore[attr-defined]

    # Внедряется desktop-nav-guard.js на разрешённом адресе.
    assert loaded_handlers
    current_url = "http://127.0.0.1:59620/login"
    loaded_handlers[0]()
    assert any("__chimeraNavGuardInstalled" in s for s in evaluated_scripts)

    # Недоверенный переход откатывается на безопасный адрес.
    evaluated_scripts.clear()
    current_url = "https://evil.example/steal"
    loaded_handlers[0]()
    assert loaded_urls[-1] == "http://127.0.0.1:59620/login"
    assert evaluated_scripts == []

    # Доверенная внешняя ссылка открывается во внешнем браузере и возвращает WebView.
    current_url = APP_METADATA["repository_url"]
    loaded_handlers[0]()
    assert opened_external == [APP_METADATA["repository_url"]]
    assert loaded_urls[-1] == "http://127.0.0.1:59620/login"
