"""Сквозные автотесты SSO для Этапа 23 (REQ-23-01..REQ-23-05)."""

from __future__ import annotations

import datetime
import ipaddress
import re
import socket
import ssl
import threading
import time
from dataclasses import replace
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

import pytest
import requests
from authlib.jose import JsonWebKey, JsonWebToken
from cryptography import x509
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from flask import Flask
from sqlalchemy import select
from werkzeug.serving import ThreadedWSGIServer

from chimera.core.audit import AuditLog
from chimera.core.config import AppMode, OidcAuthMode, Settings, load_settings
from chimera.core.db import Database
from chimera.core.permissions import Role
from chimera.core.security import hash_password
from chimera.core.tenancy import unscoped
from chimera.core.terms import OrgType
from chimera.desktop.config import (
    ClientConfig,
    ClientMode,
    fetch_server_oidc_origin,
    probe_https_server,
    save_client_config,
)
from chimera.desktop.launcher import DesktopController
from chimera.desktop.navigation import NavigationAction, NavigationPolicy
from chimera.models import Membership, Organization, User, UserIdentity, UserStatus
from chimera.services.oidc_client import OidcClient
from chimera.web import create_app
from tests.conftest import PASSWORD, World, csrf

ISSUER = "https://idp.sso.test/realms/chimera-test"
AUTH_ENDPOINT = f"{ISSUER}/protocol/openid-connect/auth"
TOKEN_ENDPOINT = f"{ISSUER}/protocol/openid-connect/token"
JWKS_URI = f"{ISSUER}/protocol/openid-connect/certs"
END_SESSION_ENDPOINT = f"{ISSUER}/protocol/openid-connect/logout"
CLIENT_ID = "chimera-server"
REDIRECT_URI = "https://chimera.sso.test/auth/oidc/callback"
POST_LOGOUT_URI = "https://chimera.sso.test/login?logged_out=1"
_CSRF_RE = re.compile(r'name="csrf_token" value="([^"]+)"')


def _extract_csrf(html_text: str) -> str:
    match = _CSRF_RE.search(html_text)
    assert match is not None, "CSRF-токен не найден в ответе"
    return match.group(1)


def _make_rsa_key(kid: str = "s23-rsa-1") -> tuple[Any, dict[str, Any]]:
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem_priv = private_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    pem_pub = private_key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    pub_jwk = JsonWebKey.import_key(  # type: ignore[no-untyped-call]
        pem_pub, {"kty": "RSA", "kid": kid, "use": "sig"}
    )
    priv_jwk = JsonWebKey.import_key(  # type: ignore[no-untyped-call]
        pem_priv, {"kty": "RSA", "kid": kid, "use": "sig"}
    )
    return priv_jwk, dict(pub_jwk.as_dict())


def _sign_id_token(
    key: Any,
    *,
    subject: str,
    nonce: str,
    kid: str = "s23-rsa-1",
) -> str:
    now = int(time.time())
    claims = {
        "iss": ISSUER,
        "sub": subject,
        "aud": CLIENT_ID,
        "iat": now,
        "exp": now + 300,
        "nonce": nonce,
        "preferred_username": "sso.employee",
    }
    jwt = JsonWebToken(["RS256"])  # type: ignore[no-untyped-call]
    encoded: bytes = jwt.encode(  # type: ignore[no-untyped-call]
        {"alg": "RS256", "typ": "JWT", "kid": kid}, claims, key
    )
    return encoded.decode("ascii")


class _FakeHttpResponse:
    def __init__(self, status_code: int, payload: dict[str, Any]) -> None:
        self.status_code = status_code
        self._payload = payload

    def json(self) -> dict[str, Any]:
        return self._payload


class _FakeOidcHttp:
    def __init__(self, public_jwk: dict[str, Any]) -> None:
        self.public_jwk = public_jwk
        self.token_response = _FakeHttpResponse(500, {"error": "unset"})

    def get(self, url: str, **_kwargs: Any) -> _FakeHttpResponse:
        if url.endswith("/.well-known/openid-configuration"):
            return _FakeHttpResponse(
                200,
                {
                    "issuer": ISSUER,
                    "authorization_endpoint": AUTH_ENDPOINT,
                    "token_endpoint": TOKEN_ENDPOINT,
                    "jwks_uri": JWKS_URI,
                    "end_session_endpoint": END_SESSION_ENDPOINT,
                },
            )
        if url == JWKS_URI:
            return _FakeHttpResponse(200, {"keys": [self.public_jwk]})
        return _FakeHttpResponse(404, {"error": "not_found"})

    def post(self, url: str, **_kwargs: Any) -> _FakeHttpResponse:
        if url == TOKEN_ENDPOINT:
            return self.token_response
        return _FakeHttpResponse(404, {"error": "not_found"})


def _build_server_oidc_app(
    settings: Settings,
    *,
    auth_mode: OidcAuthMode = OidcAuthMode.OIDC_REQUIRED,
) -> tuple[Flask, _FakeOidcHttp, Any]:
    priv_key, pub_jwk = _make_rsa_key()
    http = _FakeOidcHttp(pub_jwk)
    client_secret = "synthetic-stage23-client-secret-value-0001"
    server_settings = replace(
        settings,
        mode=AppMode.SERVER,
        host="127.0.0.1",
        session_cookie_secure=False,
        enable_hsts=False,
        testing=True,
        data_encryption_key=settings.data_encryption_key or Fernet.generate_key().decode("ascii"),
        oidc_auth_mode=auth_mode,
        oidc_issuer=ISSUER,
        oidc_client_id=CLIENT_ID,
        oidc_client_secret=client_secret,
        oidc_redirect_uri=REDIRECT_URI,
        oidc_post_logout_redirect_uri=POST_LOGOUT_URI,
    )
    app = create_app(settings)
    app.config["SESSION_COOKIE_SECURE"] = True
    app.extensions["chimera.settings"] = server_settings
    app.extensions["chimera.oidc"] = OidcClient(server_settings, http_session=http)
    return app, http, priv_key


def _oidc_login(client: Any, http: _FakeOidcHttp, priv_key: Any, *, subject: str) -> None:
    start = client.get("/auth/oidc/login", base_url="https://chimera.sso.test")
    assert start.status_code == 302
    params = parse_qs(urlsplit(start.headers["Location"]).query)
    state = params["state"][0]
    with client.session_transaction(base_url="https://chimera.sso.test") as sess:
        nonce = sess["oidc_flow"]["nonce"]
    http.token_response = _FakeHttpResponse(
        200,
        {"id_token": _sign_id_token(priv_key, subject=subject, nonce=nonce)},
    )
    cb = client.get(
        f"/auth/oidc/callback?code=synth-code-23&state={state}",
        base_url="https://chimera.sso.test",
    )
    assert cb.status_code == 302
    assert cb.headers["Location"] == "/"


def _self_signed_localhost_cert(tmp_path: Path) -> tuple[Path, Path]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.datetime.now(datetime.UTC)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=2))
        .add_extension(
            x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]),
            critical=False,
        )
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    cert_path = tmp_path / "s23-ca.pem"
    key_path = tmp_path / "s23-key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return cert_path, key_path


def test_multiorg_switch_role_revocation_and_cookie_isolation(
    settings: Settings, database: Database, world: World
) -> None:
    """REQ-23-02: переключение организаций, независимый отзыв прав и изоляция cookie."""
    shared_user = world.college.users[Role.CURATOR]
    with database.transaction() as s:
        s.add(
            Membership(
                user_id=shared_user.id,
                organization_id=world.university.organization.id,
                role=Role.VIEWER,
                is_active=True,
            )
        )
        s.add(
            UserIdentity(
                user_id=shared_user.id,
                issuer=ISSUER,
                subject="sso-shared-sub-23",
                preferred_username="sso.employee",
            )
        )

    app, http, priv_key = _build_server_oidc_app(settings)
    client = app.test_client()

    # Чужая cookie manticore_session не даёт доступа к Chimera.
    client.set_cookie("manticore_session", "foreign-manticore-session-value")
    assert client.get("/", base_url="https://chimera.sso.test").status_code == 302

    _oidc_login(client, http, priv_key, subject="sso-shared-sub-23")
    home = client.get("/", base_url="https://chimera.sso.test")
    assert home.status_code == 200
    assert world.college.organization.short_name in home.get_data(as_text=True)

    # Переключение организации через POST /organization/switch с CSRF.
    token = _extract_csrf(home.get_data(as_text=True))
    switched = client.post(
        "/organization/switch",
        data={"organization_id": str(world.university.organization.id), "csrf_token": token},
        base_url="https://chimera.sso.test",
    )
    assert switched.status_code == 302
    uni_home = client.get("/", base_url="https://chimera.sso.test")
    assert uni_home.status_code == 200
    assert world.university.organization.short_name in uni_home.get_data(as_text=True)

    # Проверка флагов изоляции cookie chimera_session (без Domain).
    raw_cookies = [v for k, v in home.headers.items() if k.lower() == "set-cookie"]
    assert all("domain=" not in header.lower() for header in raw_cookies)
    login_start = client.get("/auth/oidc/login", base_url="https://chimera.sso.test")
    set_cookie_headers = [v for k, v in login_start.headers.items() if k.lower() == "set-cookie"]
    chimera_cookies = [h for h in set_cookie_headers if h.startswith("chimera_session=")]
    assert chimera_cookies
    assert all(
        "httponly" in h.lower()
        and "secure" in h.lower()
        and "samesite=lax" in h.lower()
        and "domain=" not in h.lower()
        for h in chimera_cookies
    )

    # Отключение доступа к Вузу запрещает переключение туда, но не ломает Колледж.
    with database.transaction() as s:
        uni_membership = s.scalars(
            unscoped(
                select(Membership).where(
                    Membership.user_id == shared_user.id,
                    Membership.organization_id == world.university.organization.id,
                )
            )
        ).one()
        uni_membership.is_active = False

    col_token = _extract_csrf(
        client.get("/", base_url="https://chimera.sso.test").get_data(as_text=True)
    )
    forbidden_switch = client.post(
        "/organization/switch",
        data={
            "organization_id": str(world.university.organization.id),
            "csrf_token": col_token,
        },
        base_url="https://chimera.sso.test",
    )
    assert forbidden_switch.status_code == 403

    # Отключение последней роли + session_version немедленно обрывает сессию.
    with database.transaction() as s:
        col_membership = s.scalars(
            unscoped(
                select(Membership).where(
                    Membership.user_id == shared_user.id,
                    Membership.organization_id == world.college.organization.id,
                )
            )
        ).one()
        col_membership.is_active = False
        user = s.get(User, shared_user.id)
        assert user is not None
        user.session_version += 1

    revoked = client.get("/", base_url="https://chimera.sso.test")
    assert revoked.status_code == 302
    assert "/login" in revoked.headers["Location"]

    with database.transaction() as s:
        actions = {e.action for e in s.scalars(select(AuditLog)).all()}
    assert "organization.switched" in actions


def test_windows_remote_tls_policy_and_no_local_sqlite(
    settings: Settings, database: Database, tmp_path: Path
) -> None:
    """REQ-23-04: Windows Remote работает по строгому HTTPS TLS и не создаёт локальную SQLite."""
    _ = database
    app, _, _ = _build_server_oidc_app(settings, auth_mode=OidcAuthMode.OIDC_REQUIRED)
    cert_path, key_path = _self_signed_localhost_cert(tmp_path)
    server = ThreadedWSGIServer(
        "127.0.0.1",
        0,
        app,
        ssl_context=(str(cert_path), str(key_path)),
    )
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    server_url = f"https://127.0.0.1:{server.server_port}"
    try:
        trusted_ctx = ssl.create_default_context(cafile=str(cert_path))
        trusted_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        probe_https_server(server_url, timeout=5.0, ssl_context=trusted_ctx)
        idp_origin = fetch_server_oidc_origin(server_url, timeout=5.0, ssl_context=trusted_ctx)
        assert idp_origin == "https://idp.sso.test"

        # Без доверенного CA подключение отклоняется (обход TLS запрещён).
        untrusted_ctx = ssl.create_default_context()
        untrusted_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        assert fetch_server_oidc_origin(server_url, timeout=5.0, ssl_context=untrusted_ctx) is None

        policy = NavigationPolicy(ui_origin=("http", "127.0.0.1:50300"))
        policy.set_app_url(server_url)
        policy.set_idp_url(idp_origin)
        assert (
            policy.evaluate(f"{idp_origin}/realms/chimera-test/protocol/openid-connect/auth").action
            is NavigationAction.ALLOW_IN_APP
        )
        assert policy.evaluate("https://untrusted.example/login").action is NavigationAction.BLOCK

        # Запуск контроллера в режиме Server/Remote не создаёт локальную SQLite БД.
        config_dir = tmp_path / "client-cfg"
        data_dir = tmp_path / "client-data"
        save_client_config(config_dir, ClientConfig(mode=ClientMode.SERVER, server_url=server_url))
        controller = DesktopController(
            config_dir=config_dir,
            data_dir=data_dir,
            server_verifier=lambda url: probe_https_server(
                url, timeout=5.0, ssl_context=trusted_ctx
            ),
        )
        decision = controller.initial_screen(force_chooser=False)
        assert not decision.show_chooser
        assert not decision.show_error
        assert decision.mode is ClientMode.SERVER
        assert decision.target_url == server_url
        assert not list(data_dir.rglob("*.db"))
        assert not list(data_dir.rglob("*.sqlite*"))
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_desktop_local_starts_and_authenticates_with_idp_down(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """REQ-23-05: полностью недоступный IdP не мешает автономному desktop-local SQLite."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe_sock:
        probe_sock.bind(("127.0.0.1", 0))
        dead_port = probe_sock.getsockname()[1]

    def _forbid_network(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("desktop-local не должен выполнять сетевые запросы к IdP")

    monkeypatch.setattr(requests.Session, "get", _forbid_network)
    monkeypatch.setattr(requests.Session, "post", _forbid_network)

    data_dir = tmp_path / "local-profile"
    data_dir.mkdir()
    local_settings = load_settings(
        {
            "CHIMERA_MODE": "desktop-local",
            "CHIMERA_DATA_DIR": str(data_dir),
            "SECRET_KEY": "local-offline-secret-key-0123456789abcdef",
            "OIDC_ISSUER": f"https://127.0.0.1:{dead_port}/realms/offline",
        }
    )
    assert not local_settings.oidc_enabled
    local_app = create_app(local_settings)
    local_db: Database = local_app.extensions["chimera.db"]

    with local_db.transaction() as s:
        org = Organization(
            name="Автономный колледж",
            short_name="АК",
            org_type=OrgType.COLLEGE,
        )
        s.add(org)
        s.flush()
        user = User(
            username="local.admin",
            full_name="Локальный Администратор",
            password_hash=hash_password(PASSWORD),
            status=UserStatus.ACTIVE,
            is_superadmin=True,
            must_change_password=False,
        )
        s.add(user)
        s.flush()
        s.add(
            Membership(
                user_id=user.id,
                organization_id=org.id,
                role=Role.ADMIN,
                is_active=True,
            )
        )

    client = local_app.test_client()
    login_page = client.get("/login")
    assert login_page.status_code == 200
    assert 'name="password"' in login_page.get_data(as_text=True)
    resp = client.post(
        "/login",
        data={
            "username": "local.admin",
            "password": PASSWORD,
            "csrf_token": csrf(client, "/login"),
        },
        follow_redirects=False,
    )
    assert resp.status_code == 302
    dashboard = client.get("/")
    assert dashboard.status_code == 200
    assert "АК" in dashboard.get_data(as_text=True)


def test_webview_before_load_enforces_policy_without_evaluate_js(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """before_load работает на UI-потоке WebView2 и не вызывает evaluate_js."""
    import types

    from chimera.desktop import launcher as launcher_mod
    from chimera.desktop import window as window_mod

    cfg_dir = tmp_path / "wv-cfg"
    server_url = "https://chimera.sso.test"
    save_client_config(
        cfg_dir,
        ClientConfig(mode=ClientMode.SERVER, server_url=server_url, remember=True),
    )
    before_handlers: list[Any] = []
    loaded_handlers: list[Any] = []
    evaluated_scripts: list[str] = []
    loaded_urls: list[str] = []
    current_url = ""

    class _Hook:
        def __init__(self, target: list[Any]) -> None:
            self._target = target

        def __iadd__(self, fn: Any) -> _Hook:
            self._target.append(fn)
            return self

    class _Win:
        def __init__(self, url: str) -> None:
            nonlocal current_url
            current_url = url
            self.events = types.SimpleNamespace(
                before_load=_Hook(before_handlers),
                loaded=_Hook(loaded_handlers),
                closing=_Hook([]),
            )

        def load_url(self, url: str) -> None:
            nonlocal current_url
            loaded_urls.append(url)
            current_url = url

        def get_current_url(self) -> str:
            return current_url

        def evaluate_js(self, script: str) -> None:
            evaluated_scripts.append(script)

        def destroy(self) -> None:
            return None

    fake_webview = types.ModuleType("webview")
    fake_webview.settings = {}  # type: ignore[attr-defined]
    fake_webview.create_window = lambda _t, url, **_kw: _Win(url)  # type: ignore[attr-defined]
    fake_webview.start = lambda bootstrap, **_kw: bootstrap()  # type: ignore[attr-defined]

    monkeypatch.setattr(window_mod.sys, "platform", "linux")
    monkeypatch.setattr(window_mod.importlib, "import_module", lambda _name: fake_webview)
    orig_init = launcher_mod.DesktopController.__init__

    def _patched_init(self: Any, **kwargs: Any) -> None:
        kwargs["server_verifier"] = lambda _url: None
        orig_init(self, **kwargs)

    monkeypatch.setattr(launcher_mod.DesktopController, "__init__", _patched_init)
    monkeypatch.setattr(window_mod, "fetch_server_oidc_origin", lambda _url: "https://idp.sso.test")

    assert (
        window_mod._run_webview(cfg_dir, tmp_path / "data", force_chooser=False, skip_update=True)
        == 0
    )
    assert before_handlers and loaded_handlers

    # before_load никогда не вызывает evaluate_js на разрешённых origin.
    for url in (
        f"{server_url}/login",
        "https://idp.sso.test/realms/chimera-test/protocol/openid-connect/auth",
    ):
        current_url = url
        before_handlers[0]()
        assert evaluated_scripts == []

    # Недоверенный адрес блокируется и возвращается к приложению без evaluate_js.
    current_url = "https://untrusted.example/phish"
    before_handlers[0]()
    assert loaded_urls[-1] == server_url
    assert evaluated_scripts == []

    # loaded (фоновый поток) внедряет nav-guard; updater.js — только на app_origin.
    current_url = "https://idp.sso.test/realms/chimera-test/login"
    loaded_handlers[0]()
    assert any("__chimeraNavGuardInstalled" in s for s in evaluated_scripts)
    assert not any("check_for_update" in s for s in evaluated_scripts)

    evaluated_scripts.clear()
    current_url = f"{server_url}/login"
    loaded_handlers[0]()
    assert any("__chimeraNavGuardInstalled" in s for s in evaluated_scripts)
    assert any("check_for_update" in s for s in evaluated_scripts)
