"""Тесты стартового окна выбора режима Windows-клиента (Этап 08)."""

from __future__ import annotations

import datetime
import hashlib
import http.server
import ipaddress
import json
import os
import re
import ssl
import subprocess
import threading
import urllib.request
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from chimera.desktop import (
    CONFIG_FILENAME,
    ClientConfig,
    ClientConfigError,
    ClientMode,
    default_client_config_dir,
    load_client_config,
    probe_https_server,
    save_client_config,
    should_show_chooser,
    validate_server_url,
)
from chimera.desktop.chooser_web import UI_DIR, create_chooser_app
from chimera.desktop.launcher import DesktopController, ModeChooserApi
from chimera.desktop.local_server import LocalBackendRunner
from chimera.web import create_app


class _FakeBackend:
    def __init__(self, target_url: str = "http://127.0.0.1:59001/login") -> None:
        self._target_url = target_url
        self._running = False
        self.start_calls = 0
        self.stop_calls = 0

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
        self.start_calls += 1
        self._running = True
        return self._target_url

    def stop(self) -> None:
        self.stop_calls += 1
        self._running = False


def _noop_verify(_url: str) -> None:
    return None


@contextmanager
def _local_https_server(
    tmp_path: Path, *, redirect_to: str | None = None
) -> Iterator[tuple[str, Path]]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    now = datetime.datetime.now(datetime.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(
            x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]),
            critical=False,
        )
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    cert_path = tmp_path / "cert.pem"
    key_path = tmp_path / "key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
    )

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_HEAD(self) -> None:
            if redirect_to is not None:
                self.send_response(302)
                self.send_header("Location", redirect_to)
                self.end_headers()
                return
            self.send_response(200)
            self.end_headers()

        def do_GET(self) -> None:
            self.do_HEAD()

        def log_message(self, _format: str, *_args: object) -> None:
            return None

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
    server.socket = context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"https://127.0.0.1:{server.server_port}", cert_path
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_first_launch_defaults_to_local_and_remember_checked(tmp_path: Path) -> None:
    assert should_show_chooser(None) is True
    controller = DesktopController(
        config_dir=tmp_path / "cfg",
        data_dir=tmp_path / "data",
        server_verifier=_noop_verify,
        backend_factory=lambda *_: _FakeBackend(),
    )
    decision = controller.initial_screen()
    assert decision.show_chooser is True
    assert decision.mode is ClientMode.LOCAL
    state = ModeChooserApi(controller).get_state()
    assert state["mode"] == "local"
    assert state["remember"] is True
    assert state["reconfiguring"] is False
    assert state["server_url"] == ""

    html = (UI_DIR / "setup.html").read_text(encoding="utf-8")
    radios = re.findall(r'<input[^>]*type="radio"[^>]*>', html)
    assert len(radios) == 2
    assert 'value="local" checked' in html
    assert 'value="server"' in html
    assert 'id="server-fields" class="fields-panel" hidden' in html
    assert 'id="remember-choice" name="remember" type="checkbox" checked' in html
    assert "Продолжить" in html
    assert "Работать на этом компьютере" in html
    assert "Подключиться к серверу организации" in html
    assert "<script>" not in html.lower()
    assert "Manticore" not in html


def test_continue_with_sqlite_starts_loopback_and_persists_without_secrets(
    tmp_path: Path,
) -> None:
    config_dir = tmp_path / "cfg"
    data_dir = tmp_path / "data"
    controller = DesktopController(config_dir=config_dir, data_dir=data_dir)
    try:
        result = controller.submit_choice({"mode": "local", "server_url": "", "remember": True})
        assert result["ok"] is True
        assert result["mode"] == "local"
        target_url = str(result["target_url"])
        assert target_url.startswith("http://127.0.0.1:")
        assert isinstance(controller.backend, LocalBackendRunner)
        assert controller.backend.host == "127.0.0.1"
        assert controller.backend.running is True

        # Локальный backend реально отвечает по loopback без внешних настроек.
        base_url = target_url.split("#", 1)[0]
        with urllib.request.urlopen(base_url, timeout=5) as response:  # noqa: S310
            assert response.status == 200

        saved_path = config_dir / CONFIG_FILENAME
        raw_saved = json.loads(saved_path.read_text(encoding="utf-8"))
        assert raw_saved == {
            "version": 1,
            "mode": "local",
            "server_url": None,
            "remember": True,
        }
    finally:
        controller.shutdown()

    # Повторный запуск с remember=True сразу открывает local без окна выбора.
    restarted = DesktopController(
        config_dir=config_dir,
        data_dir=data_dir,
        backend_factory=lambda *_: _FakeBackend(),
    )
    decision = restarted.initial_screen()
    assert decision.show_chooser is False
    assert decision.mode is ClientMode.LOCAL
    restarted.shutdown()


@pytest.mark.parametrize("mode", ("local", "server"))
def test_remember_false_shows_chooser_again_with_sqlite_default(tmp_path: Path, mode: str) -> None:
    config_dir = tmp_path / "cfg"
    controller = DesktopController(
        config_dir=config_dir,
        data_dir=tmp_path / "data",
        server_verifier=_noop_verify,
        backend_factory=lambda *_: _FakeBackend(),
    )
    result = controller.submit_choice(
        {
            "mode": mode,
            "server_url": "https://chimera.example.ru" if mode == "server" else "",
            "remember": False,
        }
    )
    assert result["ok"] is True
    controller.shutdown()

    restarted = DesktopController(
        config_dir=config_dir,
        data_dir=tmp_path / "data",
        server_verifier=_noop_verify,
        backend_factory=lambda *_: _FakeBackend(),
    )
    decision = restarted.initial_screen()
    assert decision.show_chooser is True
    assert decision.mode is ClientMode.LOCAL
    state = restarted.get_state()
    assert state["mode"] == "local"
    assert state["remember"] is True


@pytest.mark.parametrize(
    "bad_url",
    [
        "",
        "   ",
        "http://chimera.example.ru",
        "file:///C:/Windows/win.ini",
        "javascript:alert(1)",
        "data:text/html,<h1>x</h1>",
        "ftp://chimera.example.ru",
        "postgresql://user:pass@db.local:5432/chimera",
        "postgres://db.local/chimera",
        "postgresql+psycopg://user:pass@db.local:5432/chimera",
        "sqlite:///chimera.db",
        "https://user:pass@chimera.example.ru",
        "https://chimera.example.ru/path?query=1",
        "https://chimera.example.ru/#fragment",
        "https://chimera.example.ru/../secret",
        "https://chimera.example.ru\\evil",
        "https://",
        "https://chimera.example.ru:99999",
    ],
)
def test_validate_server_url_rejects_unsafe_or_database_urls(bad_url: str) -> None:
    with pytest.raises(ClientConfigError):
        validate_server_url(bad_url)


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("https://Chimera.Example.RU", "https://chimera.example.ru"),
        ("https://chimera.example.ru:443/", "https://chimera.example.ru"),
        ("https://chimera.example.ru:8443/app/", "https://chimera.example.ru:8443/app"),
    ],
)
def test_validate_server_url_normalizes_valid_https(raw: str, expected: str) -> None:
    assert validate_server_url(raw) == expected


def test_probe_https_server_enforces_strict_tls_and_blocks_downgrade(tmp_path: Path) -> None:
    with _local_https_server(tmp_path) as (url, cert_path):
        # Недоверенный самоподписанный сертификат должен отклоняться.
        with pytest.raises(ClientConfigError, match="TLS-сертификат"):
            probe_https_server(url, timeout=3.0)

        # Отключение verify_mode или check_hostname запрещено.
        insecure = ssl.create_default_context()
        insecure.check_hostname = False
        insecure.verify_mode = ssl.CERT_NONE
        with pytest.raises(ClientConfigError, match="запрещено"):
            probe_https_server(url, ssl_context=insecure)

        no_host = ssl.create_default_context(cafile=str(cert_path))
        no_host.check_hostname = False
        with pytest.raises(ClientConfigError, match="запрещено"):
            probe_https_server(url, ssl_context=no_host)

        # Строгий контекст с доверенным тестовым CA проходит.
        trusted = ssl.create_default_context(cafile=str(cert_path))
        probe_https_server(url, timeout=3.0, ssl_context=trusted)

    with _local_https_server(tmp_path, redirect_to="http://127.0.0.1:8080/login") as (
        redirect_url,
        redirect_cert,
    ):
        trusted_redirect = ssl.create_default_context(cafile=str(redirect_cert))
        with pytest.raises(ClientConfigError, match="небезопасный адрес"):
            probe_https_server(redirect_url, timeout=3.0, ssl_context=trusted_redirect)


def test_server_mode_creates_no_local_db_and_preserves_existing_data(tmp_path: Path) -> None:
    shared_dir = tmp_path / "profile"
    controller = DesktopController(
        config_dir=shared_dir,
        data_dir=shared_dir,
        server_verifier=_noop_verify,
    )
    # 1. В новом каталоге выбор server НЕ создаёт SQLite, ключи и вложения.
    res = controller.submit_choice(
        {"mode": "server", "server_url": "https://chimera.example.ru", "remember": True}
    )
    assert res["ok"] is True
    assert sorted(p.name for p in shared_dir.iterdir()) == [CONFIG_FILENAME]

    # 2. Переключение server -> local в том же каталоге работает чисто (client-config.json
    # не мешает проверке первого запуска SQLite из Этапа 07).
    try:
        local_res = controller.submit_choice({"mode": "local", "remember": True})
        assert local_res["ok"] is True
        upload = shared_dir / "uploads" / "note.txt"
        upload.write_text("synthetic local attachment", encoding="utf-8")
        tracked = [
            shared_dir / "chimera.db",
            shared_dir / "secret_key",
            shared_dir / "data_encryption.key",
            upload,
        ]
        # Остановим локальный сервер, чтобы сравнить байты стабильной БД и ключей.
        controller.stop_local_backend()
        before_hashes = {path: hashlib.sha256(path.read_bytes()).hexdigest() for path in tracked}

        # 3. Открытие выбора из настроек и переключение local -> server сохраняет файлы байт в байт.
        controller.open_mode_chooser()
        assert controller.reconfiguring is True
        state = controller.get_state()
        assert state["reconfiguring"] is True
        assert state["mode"] == "local"
        assert state["server_url"] == "https://chimera.example.ru"

        srv_res = controller.submit_choice(
            {"mode": "server", "server_url": "https://chimera.example.ru", "remember": True}
        )
        assert srv_res["ok"] is True
        assert controller.backend is None
        after_hashes = {path: hashlib.sha256(path.read_bytes()).hexdigest() for path in tracked}
        assert after_hashes == before_hashes

        # 4. Возврат server -> local использует прежнюю БД и ключи.
        back_res = controller.submit_choice({"mode": "local", "remember": True})
        assert back_res["ok"] is True
        assert back_res["target_url"].startswith("http://127.0.0.1:")
    finally:
        controller.shutdown()


def test_config_rejects_secrets_and_corrupted_values(tmp_path: Path) -> None:
    cfg_dir = tmp_path / "cfg"
    cfg_dir.mkdir()
    bad_payloads = [
        {"version": 1, "mode": "local", "server_url": None, "remember": True, "password": "x"},
        {"version": 1, "mode": "local", "server_url": None, "remember": True, "token": "abc"},
        {"version": 2, "mode": "local", "server_url": None, "remember": True},
        {"version": 1, "mode": "server", "server_url": None, "remember": True},
        {"version": 1, "mode": "unknown", "server_url": None, "remember": True},
        {"version": 1, "mode": "local", "server_url": None, "remember": "yes"},
    ]
    for payload in bad_payloads:
        (cfg_dir / CONFIG_FILENAME).write_text(json.dumps(payload), encoding="utf-8")
        with pytest.raises(ClientConfigError):
            load_client_config(cfg_dir)

    save_client_config(cfg_dir, ClientConfig(mode=ClientMode.LOCAL, server_url=None, remember=True))
    loaded = load_client_config(cfg_dir)
    assert loaded == ClientConfig(mode=ClientMode.LOCAL, server_url=None, remember=True)

    # Дублирующиеся ключи JSON отклоняются.
    (cfg_dir / CONFIG_FILENAME).write_text(
        '{"version":1,"mode":"local","mode":"server","server_url":null,"remember":true}',
        encoding="utf-8",
    )
    with pytest.raises(ClientConfigError):
        load_client_config(cfg_dir)


def test_config_rejects_symlink_or_junction(tmp_path: Path) -> None:
    link = tmp_path / "link"
    target = tmp_path / "target"
    target.mkdir()
    try:
        link.symlink_to(target, target_is_directory=True)
    except OSError:
        if os.name != "nt":
            raise
        result = subprocess.run(  # noqa: S603
            [
                str(Path(os.environ["SYSTEMROOT"]) / "System32/cmd.exe"),
                "/d",
                "/c",
                "mklink",
                "/J",
                str(link),
                str(target),
            ],
            capture_output=True,
            check=False,
        )
        if result.returncode:
            pytest.skip("Windows не разрешила создание ссылки или junction на тестовом томе")
    with pytest.raises(ClientConfigError, match="ссылки"):
        save_client_config(link, ClientConfig(mode=ClientMode.LOCAL))


def test_default_client_config_dir_respects_override(tmp_path: Path) -> None:
    override = tmp_path / "custom-cfg"
    assert default_client_config_dir({"CHIMERA_CLIENT_CONFIG_DIR": str(override)}) == (
        override.resolve()
    )
    with pytest.raises(ClientConfigError):
        default_client_config_dir({"CHIMERA_CLIENT_CONFIG_DIR": ""})


def test_chooser_web_prototype_and_csp(tmp_path: Path) -> None:
    fake = _FakeBackend()
    controller = DesktopController(
        config_dir=tmp_path / "cfg",
        data_dir=tmp_path / "data",
        server_verifier=_noop_verify,
        backend_factory=lambda *_: fake,
    )
    app = create_chooser_app(controller, authority="127.0.0.1:59123")
    client = app.test_client()
    origin = "http://127.0.0.1:59123"

    resp = client.get("/", base_url=origin)
    assert resp.status_code == 200
    assert "script-src 'self'" in resp.headers["Content-Security-Policy"]
    assert "Работать на этом компьютере" in resp.get_data(as_text=True)

    favicon = client.get("/favicon.ico", base_url=origin)
    assert favicon.status_code == 200 and len(favicon.data) > 0
    assert client.get("/favicon.ico", base_url="http://evil.test").status_code == 403
    brand_icon = client.get("/assets/chimera-head.png", base_url=origin)
    assert brand_icon.status_code == 200 and len(brand_icon.data) > 0
    assert client.get("/assets/chimera-head.png", base_url="http://evil.test").status_code == 403

    assert client.get("/api/state", base_url="http://evil.test").status_code == 403
    state = client.get("/api/state", base_url=origin).get_json()
    assert state["mode"] == "local" and state["remember"] is True

    bad = client.post(
        "/api/submit",
        base_url=origin,
        headers={"Origin": origin},
        json={"mode": "server", "server_url": "http://insecure.example", "remember": True},
    )
    assert bad.status_code == 400
    assert bad.get_json()["ok"] is False

    bad_origin = client.post(
        "/api/submit",
        base_url=origin,
        headers={"Origin": "http://attacker.test"},
        json={"mode": "local", "remember": True},
    )
    assert bad_origin.status_code == 403

    ok = client.post(
        "/api/submit",
        base_url=origin,
        headers={"Origin": origin},
        json={"mode": "local", "remember": True},
    )
    assert ok.status_code == 200
    assert ok.get_json()["ok"] is True
    assert fake.start_calls == 1


def test_profile_includes_hidden_desktop_mode_panel(tmp_path: Path) -> None:
    from dataclasses import replace

    from sqlalchemy import select

    from chimera.core.config import load_settings
    from chimera.models import User
    from chimera.services.auth import ensure_initial_admin

    env = {"CHIMERA_MODE": "desktop-local", "CHIMERA_DATA_DIR": str(tmp_path)}
    settings = replace(load_settings(env), admin_default_password="Synthetic-Password-9")
    app = create_app(settings)
    db = app.extensions["chimera.db"]
    try:
        with db.transaction() as session:
            ensure_initial_admin(session, settings)
            admin = session.scalar(select(User).where(User.username == "admin"))
            assert admin is not None
            admin.must_change_password = False
        client = app.test_client()
        login_page = client.get("/login", base_url="http://127.0.0.1:5000").get_data(as_text=True)
        match = re.search(r'name="csrf_token" value="([^"]+)"', login_page)
        assert match
        login_resp = client.post(
            "/login",
            base_url="http://127.0.0.1:5000",
            data={"username": "admin", "password": "Synthetic-Password-9", "csrf_token": match[1]},
        )
        assert login_resp.status_code == 302
        profile_resp = client.get("/profile", base_url="http://127.0.0.1:5000")
        assert profile_resp.status_code == 200
        body = profile_resp.get_data(as_text=True)
        assert "data-desktop-mode-panel hidden" in body
        assert "Изменить режим работы" in body
        assert "desktop-mode.js" in body
        assert "script-src 'self'" in profile_resp.headers["Content-Security-Policy"]
    finally:
        db.dispose()
