"""Тесты OIDC SSO для серверной Chimera (Этап 21, REQ-21-01..REQ-21-14)."""

from __future__ import annotations

import base64
import datetime
import hashlib
import json
import secrets
import ssl
import time
import types
from dataclasses import replace
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

import pytest
import requests
from alembic import command
from authlib.jose import JsonWebKey, JsonWebToken
from cryptography import x509
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID
from flask import Flask
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from chimera.core.audit import AuditLog
from chimera.core.config import (
    AppMode,
    ConfigError,
    OidcAuthMode,
    Settings,
    load_settings,
    validate_settings,
)
from chimera.core.context import NotFound, PermissionDenied, ServiceError
from chimera.core.db import Database
from chimera.core.migrations import alembic_config, schema_state
from chimera.core.permissions import Role
from chimera.core.redaction import sanitize_diagnostic_text
from chimera.core.security import OIDC_ONLY_PASSWORD_HASH, hash_password, verify_password
from chimera.core.tenancy import unscoped
from chimera.desktop.config import (
    ClientConfig,
    ClientConfigError,
    ClientMode,
    fetch_server_oidc_origin,
    save_client_config,
)
from chimera.desktop.navigation import NavigationAction, NavigationPolicy
from chimera.desktop.window import _run_webview
from chimera.models import Membership, User, UserIdentity, UserStatus
from chimera.services import auth as auth_service
from chimera.services import oidc as oidc_service
from chimera.services import users as users_service
from chimera.services.oidc_client import (
    BACKCHANNEL_LOGOUT_EVENT,
    OidcClient,
    OidcConfigurationError,
    OidcTokenError,
    OidcUnavailableError,
)
from chimera.web import create_app
from tests.conftest import PASSWORD, World, csrf, post

ISSUER = "https://idp-test.lan.example/realms/chimera-test"
AUTH_ENDPOINT = f"{ISSUER}/protocol/openid-connect/auth"
TOKEN_ENDPOINT = f"{ISSUER}/protocol/openid-connect/token"
JWKS_URI = f"{ISSUER}/protocol/openid-connect/certs"
END_SESSION_ENDPOINT = f"{ISSUER}/protocol/openid-connect/logout"
CLIENT_ID = "chimera-server"
CLIENT_SECRET = "Synthetic-OIDC-Secret-Value-123456"
REDIRECT_URI = "https://chimera-test.lan.example/auth/oidc/callback"
POST_LOGOUT_URI = "https://chimera-test.lan.example/login?logged_out=1"
BG_PASSWORD = "Break-Glass-Super-Strong-Pass-987!"


def _generate_rsa_jwk(kid: str = "rsa-key-1") -> tuple[Any, dict[str, Any]]:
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
    jwk_obj = JsonWebKey.import_key(pem_pub, {"kty": "RSA", "kid": kid, "use": "sig"})
    return JsonWebKey.import_key(pem_priv, {"kty": "RSA", "kid": kid, "use": "sig"}), dict(
        jwk_obj.as_dict()
    )


def _generate_ec_jwk(kid: str = "ec-key-1") -> tuple[Any, dict[str, Any]]:
    private_key = ec.generate_private_key(ec.SECP256R1())
    pem_priv = private_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    pem_pub = private_key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    jwk_obj = JsonWebKey.import_key(pem_pub, {"kty": "EC", "kid": kid, "use": "sig"})
    return JsonWebKey.import_key(pem_priv, {"kty": "EC", "kid": kid, "use": "sig"}), dict(
        jwk_obj.as_dict()
    )


def _sign_jwt(
    key: Any,
    claims: dict[str, Any],
    *,
    alg: str = "RS256",
    kid: str | None = "rsa-key-1",
) -> str:
    header: dict[str, Any] = {"alg": alg, "typ": "JWT"}
    if kid is not None:
        header["kid"] = kid
    jwt = JsonWebToken([alg])
    return jwt.encode(header, claims, key).decode("ascii")


def _unsigned_jwt(claims: dict[str, Any]) -> str:
    def _b64(obj: dict[str, Any]) -> str:
        raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")

    return f"{_b64({'alg': 'none', 'typ': 'JWT'})}.{_b64(claims)}.sig"


class _FakeResponse:
    def __init__(self, status_code: int, payload: Any) -> None:
        self.status_code = status_code
        self._payload = payload

    def json(self) -> Any:
        if isinstance(self._payload, Exception):
            raise self._payload
        return self._payload


class _FakeHttpSession:
    def __init__(
        self,
        jwks_keys: list[dict[str, Any]],
        *,
        discovery_override: dict[str, Any] | None = None,
    ) -> None:
        self.jwks_keys = list(jwks_keys)
        self.discovery_override = discovery_override
        self.token_response: _FakeResponse = _FakeResponse(500, {"error": "unset"})
        self.fail_discovery: Exception | None = None
        self.fail_token: Exception | None = None
        self.calls: list[tuple[str, str, dict[str, Any]]] = []
        self.last_token_data: dict[str, Any] | None = None
        self.jwks_fetches = 0

    def get(self, url: str, **kwargs: Any) -> _FakeResponse:
        self.calls.append(("GET", url, kwargs))
        if self.fail_discovery is not None:
            raise self.fail_discovery
        if url.endswith("/.well-known/openid-configuration"):
            doc = self.discovery_override or {
                "issuer": ISSUER,
                "authorization_endpoint": AUTH_ENDPOINT,
                "token_endpoint": TOKEN_ENDPOINT,
                "jwks_uri": JWKS_URI,
                "end_session_endpoint": END_SESSION_ENDPOINT,
            }
            return _FakeResponse(200, doc)
        if url == JWKS_URI:
            self.jwks_fetches += 1
            return _FakeResponse(200, {"keys": list(self.jwks_keys)})
        return _FakeResponse(404, {"error": "not_found"})

    def post(self, url: str, data: dict[str, Any] | None = None, **kwargs: Any) -> _FakeResponse:
        self.calls.append(("POST", url, kwargs))
        self.last_token_data = dict(data or {})
        if self.fail_token is not None:
            raise self.fail_token
        return self.token_response


def _oidc_settings(
    base_settings: Settings,
    *,
    auth_mode: OidcAuthMode = OidcAuthMode.HYBRID,
    backchannel: bool = False,
    break_glass: bool = False,
    break_glass_users: tuple[str, ...] = ("root",),
    ca_bundle: Path | None = None,
) -> Settings:
    return replace(
        base_settings,
        mode=AppMode.SERVER,
        host="127.0.0.1",
        session_cookie_secure=False,
        enable_hsts=False,
        oidc_auth_mode=auth_mode,
        oidc_issuer=ISSUER,
        oidc_client_id=CLIENT_ID,
        oidc_client_secret=CLIENT_SECRET,
        oidc_redirect_uri=REDIRECT_URI,
        oidc_post_logout_redirect_uri=POST_LOGOUT_URI,
        oidc_ca_bundle=ca_bundle,
        oidc_backchannel_logout_enabled=backchannel,
        break_glass_enabled=break_glass,
        break_glass_allowed_usernames=break_glass_users,
    )


def _base_server_env(tmp_path: Path) -> dict[str, str]:
    return {
        "CHIMERA_MODE": "server",
        "DATABASE_URL": "postgresql+psycopg://chimera:secret@db.internal:5432/chimera",
        "CHIMERA_DATA_DIR": str(tmp_path),
        "SECRET_KEY": secrets.token_urlsafe(48),
        "DATA_ENCRYPTION_KEY": Fernet.generate_key().decode("ascii"),
        "SESSION_COOKIE_SECURE": "true",
    }


def _make_server_app_with_fake_oidc(
    settings: Settings,
    database: Database,
    *,
    auth_mode: OidcAuthMode = OidcAuthMode.HYBRID,
    backchannel: bool = False,
    break_glass: bool = False,
    break_glass_users: tuple[str, ...] = ("root",),
    fake_http: _FakeHttpSession | None = None,
) -> tuple[Flask, OidcClient, _FakeHttpSession, Any, dict[str, Any]]:
    priv_key, pub_jwk = _generate_rsa_jwk()
    http = fake_http or _FakeHttpSession([pub_jwk])
    # Подготавливаем Flask-приложение с теми же маршрутами/хуками, используя SQLite/PG фикстуры.
    app = create_app(settings)
    oidc_cfg = _oidc_settings(
        settings,
        auth_mode=auth_mode,
        backchannel=backchannel,
        break_glass=break_glass,
        break_glass_users=break_glass_users,
    )
    client_obj = OidcClient(oidc_cfg, http_session=http)
    app.extensions["chimera.settings"] = oidc_cfg
    app.extensions["chimera.oidc"] = client_obj
    # Сохраняем существующий экземпляр БД (для SQLite/PostgreSQL фикстур).
    app.extensions["chimera.db"].dispose()
    app.extensions["chimera.db"] = database
    return app, client_obj, http, priv_key, pub_jwk


def _make_id_token(
    priv_key: Any,
    *,
    nonce: str,
    sub: str = "sub-test-user-001",
    iss: str = ISSUER,
    aud: str | list[str] = CLIENT_ID,
    azp: str | None = None,
    exp_offset: int = 300,
    iat_offset: int = 0,
    nbf_offset: int | None = None,
    preferred_username: str | None = "test.user",
    email: str | None = "test.user@example.org",
    alg: str = "RS256",
    kid: str | None = "rsa-key-1",
) -> str:
    now = int(time.time())
    claims: dict[str, Any] = {
        "iss": iss,
        "sub": sub,
        "aud": aud,
        "exp": now + exp_offset,
        "iat": now + iat_offset,
        "nonce": nonce,
    }
    if azp is not None:
        claims["azp"] = azp
    if nbf_offset is not None:
        claims["nbf"] = now + nbf_offset
    if preferred_username is not None:
        claims["preferred_username"] = preferred_username
    if email is not None:
        claims["email"] = email
    return _sign_jwt(priv_key, claims, alg=alg, kid=kid)


def _start_oidc_flow(flask_client: Any, *, next_url: str | None = None) -> tuple[str, str]:
    path = f"/auth/oidc/login?next={next_url}" if next_url else "/auth/oidc/login"
    resp = flask_client.get(path)
    assert resp.status_code == 302
    loc = resp.headers["Location"]
    assert loc.startswith(AUTH_ENDPOINT)
    qs = parse_qs(urlsplit(loc).query)
    assert qs["code_challenge_method"] == ["S256"]
    assert qs["code_challenge"][0]
    assert qs["redirect_uri"] == [REDIRECT_URI]
    assert qs["client_id"] == [CLIENT_ID]
    assert len(qs["state"][0]) >= 32
    assert len(qs["nonce"][0]) >= 32
    return qs["state"][0], qs["nonce"][0]


def _link(database: Database, user_id: int, sub: str, issuer: str = ISSUER) -> None:
    with database.transaction() as s:
        s.add(UserIdentity(user_id=user_id, issuer=issuer, subject=sub))


# --- REQ-21-01: Authlib и строгая проверка TLS ------------------------------------------


def test_oidc_client_rejects_verify_false_and_uses_ca_bundle(
    settings: Settings, tmp_path: Path
) -> None:
    ca_file = tmp_path / "ca.pem"
    ca_file.write_text("dummy-pem", encoding="ascii")
    oidc_cfg = _oidc_settings(settings, ca_bundle=ca_file)
    with pytest.raises(OidcConfigurationError, match="TLS"):
        OidcClient(oidc_cfg, verify=False)

    _, pub_jwk = _generate_rsa_jwk()
    http = _FakeHttpSession([pub_jwk])
    client_obj = OidcClient(oidc_cfg, http_session=http)
    assert client_obj.verify_tls == str(ca_file)
    client_obj.get_discovery()
    assert http.calls[0][2]["verify"] == str(ca_file)
    assert http.calls[0][2]["allow_redirects"] is False


# --- REQ-21-02: Alembic-миграция 0002 и ограничения -------------------------------------


def test_migration_0002_roundtrip_and_constraints(tmp_path: Path) -> None:
    db_file = tmp_path / "mig0002.db"
    url = f"sqlite:///{db_file.as_posix()}"
    db = Database(url)
    try:
        with db.engine.connect() as conn:
            cfg = alembic_config(url)
            cfg.attributes["connection"] = conn
            command.upgrade(cfg, "0001")
            assert schema_state(db.engine, url).current == "0001"
            command.upgrade(cfg, "0002")
            assert schema_state(db.engine, url).current == "0002"
            command.downgrade(cfg, "0001")
            assert schema_state(db.engine, url).current == "0001"
            command.upgrade(cfg, "0002")
            assert schema_state(db.engine, url).current == "0002"

        with db.transaction() as s:
            u1 = User(username="u1", full_name="Первый", password_hash=OIDC_ONLY_PASSWORD_HASH)
            u2 = User(username="u2", full_name="Второй", password_hash=hash_password(PASSWORD))
            s.add_all([u1, u2])
            s.flush()
            assert u1.session_version == 1
            assert not verify_password(u1.password_hash, "anything")
            s.add(UserIdentity(user_id=u1.id, issuer=ISSUER, subject="sub-1"))
            s.flush()
            with pytest.raises(IntegrityError), s.begin_nested():
                s.add(UserIdentity(user_id=u2.id, issuer=ISSUER, subject="sub-1"))
                s.flush()
            with pytest.raises(IntegrityError), s.begin_nested():
                s.add(UserIdentity(user_id=u1.id, issuer=ISSUER, subject="sub-2"))
                s.flush()
    finally:
        db.dispose()


# --- REQ-21-03: Полная изоляция CHIMERA_MODE=desktop-local ------------------------------


def test_desktop_local_is_completely_isolated_from_oidc(tmp_path: Path) -> None:
    env = {
        "CHIMERA_MODE": "desktop-local",
        "CHIMERA_DATA_DIR": str(tmp_path),
        # Даже небезопасные OIDC_ISSUER игнорируются в desktop-local, когда OIDC_AUTH_MODE=local.
        "OIDC_ISSUER": "http://insecure.example",
    }
    loaded = load_settings(env)
    assert loaded.oidc_enabled is False
    assert loaded.oidc_auth_mode is OidcAuthMode.LOCAL
    assert loaded.break_glass_enabled is False

    app = create_app(loaded)
    try:
        assert app.extensions["chimera.oidc"] is None
        c = app.test_client()
        assert c.get("/login").status_code == 200
        assert c.get("/auth/oidc/login").status_code == 404
        assert c.get("/auth/emergency-login").status_code == 404
        meta = c.get("/auth/oidc/metadata")
        assert meta.status_code == 200
        assert meta.get_json() == {
            "auth_mode": "local",
            "oidc_enabled": False,
            "idp_origin": None,
        }
    finally:
        app.extensions["chimera.db"].dispose()

    with pytest.raises(ConfigError, match="desktop-local"):
        load_settings({**env, "OIDC_AUTH_MODE": "hybrid"})
    with pytest.raises(ConfigError, match="desktop-local"):
        load_settings({**env, "BREAK_GLASS_ENABLED": "true"})


# --- REQ-21-04: Валидация конфигурации сервера (fail-fast) ------------------------------


def test_server_oidc_config_validation_fail_fast(tmp_path: Path) -> None:
    base = _base_server_env(tmp_path)
    ca_file = tmp_path / "ca.pem"
    ca_file.write_text("ca", encoding="ascii")
    valid = {
        **base,
        "OIDC_AUTH_MODE": "oidc_required",
        "OIDC_ISSUER": ISSUER,
        "OIDC_CLIENT_ID": CLIENT_ID,
        "OIDC_CLIENT_SECRET": CLIENT_SECRET,
        "OIDC_REDIRECT_URI": REDIRECT_URI,
        "OIDC_POST_LOGOUT_REDIRECT_URI": POST_LOGOUT_URI,
        "OIDC_CA_BUNDLE": str(ca_file),
    }
    loaded = load_settings(valid)
    assert loaded.oidc_enabled is True
    assert loaded.oidc_auth_mode is OidcAuthMode.OIDC_REQUIRED
    assert loaded.oidc_post_logout_redirect_uri == POST_LOGOUT_URI

    for key, bad_value, expected in [
        ("OIDC_AUTH_MODE", "magic", "OIDC_AUTH_MODE"),
        ("OIDC_ISSUER", "", "OIDC_ISSUER"),
        ("OIDC_ISSUER", "http://idp.example/realms/x", "HTTPS"),
        ("OIDC_ISSUER", ISSUER + "/", "/"),
        ("OIDC_CLIENT_ID", "", "OIDC_CLIENT_ID"),
        ("OIDC_CLIENT_SECRET", "short", "OIDC_CLIENT_SECRET"),
        ("OIDC_CLIENT_SECRET", "replace-with-real-secret-value", "OIDC_CLIENT_SECRET"),
        ("OIDC_REDIRECT_URI", "http://chimera.example/auth/oidc/callback", "HTTPS"),
        ("OIDC_REDIRECT_URI", "https://chimera.example/wrong", "/auth/oidc/callback"),
        ("OIDC_REDIRECT_URI", "https://*.example/auth/oidc/callback", "wildcard"),
        ("OIDC_REDIRECT_URI", REDIRECT_URI + "?x=1", "параметры"),
        ("OIDC_POST_LOGOUT_REDIRECT_URI", POST_LOGOUT_URI + "#frag", "якорь"),
        ("OIDC_SCOPES", "profile email", "openid"),
        ("OIDC_HTTP_TIMEOUT", "1", "OIDC_HTTP_TIMEOUT"),
        ("OIDC_STATE_TTL_SECONDS", "601", "OIDC_STATE_TTL_SECONDS"),
        ("OIDC_CLOCK_SKEW_SECONDS", "61", "OIDC_CLOCK_SKEW_SECONDS"),
        ("OIDC_CA_BUNDLE", str(tmp_path / "missing.pem"), "OIDC_CA_BUNDLE"),
        ("BREAK_GLASS_ENABLED", "true", "BREAK_GLASS_ALLOWED_USERNAMES"),
    ]:
        env = {**valid, key: bad_value}
        with pytest.raises(ConfigError, match=expected):
            load_settings(env)

    # Прямое создание Settings также проверяется validate_settings.
    with pytest.raises(ConfigError, match="OIDC_CLIENT_SECRET"):
        validate_settings(replace(loaded, oidc_client_secret="short"))


# --- REQ-21-05: PKCE S256, одноразовые state/nonce, TTL ---------------------------------


def test_oidc_pkce_state_replay_mismatch_and_expiry(
    settings: Settings, database: Database, world: World
) -> None:
    _link(database, world.college.users[Role.CURATOR].id, "sub-curator-1")
    app, _, http, priv_key, _ = _make_server_app_with_fake_oidc(settings, database)
    c = app.test_client()

    # 1. Подменённый state отклоняется, flow удаляется (повтор с правильным state невозможен).
    good_state, nonce = _start_oidc_flow(c)
    bad = c.get("/auth/oidc/callback?code=abc&state=wrong-state")
    assert bad.status_code == 302
    assert "/login" in bad.headers["Location"]
    assert c.get(f"/auth/oidc/callback?code=abc&state={good_state}").status_code == 302
    assert "Не удалось" in c.get("/login").get_data(as_text=True) or (
        "устарела" in c.get("/login").get_data(as_text=True)
    )

    # 2. Просроченный flow (> 600 с) отклоняется.
    st2, nonce2 = _start_oidc_flow(c)
    with c.session_transaction() as sess:
        expired_flow = dict(sess["oidc_flow"])
        expired_flow["created_at"] = time.time() - 601
        sess["oidc_flow"] = expired_flow
    expired = c.get(f"/auth/oidc/callback?code=abc&state={st2}")
    assert expired.status_code == 302
    assert "истекло" in c.get("/login").get_data(as_text=True)

    # 3. Успешный вход проверяет PKCE S256 code_verifier и очищает flow.
    st3, nonce3 = _start_oidc_flow(c)
    with c.session_transaction() as sess:
        verifier = sess["oidc_flow"]["code_verifier"]
    http.token_response = _FakeResponse(
        200,
        {
            "id_token": _make_id_token(priv_key, nonce=nonce3, sub="sub-curator-1"),
            "access_token": "secret-access-token-marker",
        },
    )
    cb = c.get(f"/auth/oidc/callback?code=auth-code-marker&state={st3}")
    assert cb.status_code == 302
    assert cb.headers["Location"] == "/"
    assert http.last_token_data is not None
    assert http.last_token_data["code_verifier"] == verifier
    assert http.last_token_data["client_secret"] == CLIENT_SECRET
    assert c.get("/").status_code == 200
    assert nonce != nonce2


# --- REQ-21-06: Проверка подписи JWKS, алгоритмов и claims ------------------------------


def test_id_token_validation_and_jwks_refresh(settings: Settings) -> None:
    rsa_priv, rsa_pub = _generate_rsa_jwk("rsa-1")
    ec_priv, ec_pub = _generate_ec_jwk("ec-1")
    other_rsa_priv, _ = _generate_rsa_jwk("rsa-1")
    http = _FakeHttpSession([rsa_pub])
    client_obj = OidcClient(_oidc_settings(settings), http_session=http)

    # Валидный RS256.
    tok = _make_id_token(rsa_priv, nonce="n1", kid="rsa-1", sub="sub-ok")
    parsed = client_obj.validate_id_token(tok, expected_nonce="n1")
    assert (parsed.issuer, parsed.subject) == (ISSUER, "sub-ok")

    # Обновление JWKS при появлении нового kid (ES256).
    http.jwks_keys.append(ec_pub)
    client_obj._jwks_last_fetch_at -= 60.0
    ec_tok = _make_id_token(ec_priv, nonce="n2", alg="ES256", kid="ec-1", sub="sub-ec")
    parsed_ec = client_obj.validate_id_token(ec_tok, expected_nonce="n2")
    assert parsed_ec.subject == "sub-ec"
    assert http.jwks_fetches == 2

    # Недопустимые алгоритмы и поддельные подписи.
    hs_tok = _sign_jwt(
        b"shared-secret-key-32-bytes-long!", {"iss": ISSUER, "sub": "x"}, alg="HS256"
    )
    for bad_token, reason in [
        (_unsigned_jwt({"iss": ISSUER, "sub": "x", "aud": CLIENT_ID, "nonce": "n1"}), "alg=none"),
        (hs_tok, "alg=HS256"),
        (_make_id_token(other_rsa_priv, nonce="n1", kid="rsa-1"), "bad_sig"),
        (_make_id_token(rsa_priv, nonce="n1", kid="rsa-1", iss="https://evil.example"), "bad_iss"),
        (_make_id_token(rsa_priv, nonce="n1", kid="rsa-1", aud="other-client"), "bad_aud"),
        (
            _make_id_token(
                rsa_priv, nonce="n1", kid="rsa-1", aud=[CLIENT_ID, "other"], azp="other"
            ),
            "bad_azp",
        ),
        (
            _make_id_token(rsa_priv, nonce="n1", kid="rsa-1", aud=[CLIENT_ID, "other"]),
            "missing_azp",
        ),
        (_make_id_token(rsa_priv, nonce="n1", kid="rsa-1", exp_offset=-120), "expired"),
        (_make_id_token(rsa_priv, nonce="n1", kid="rsa-1", nbf_offset=120), "future_nbf"),
        (_make_id_token(rsa_priv, nonce="n1", kid="rsa-1", iat_offset=120), "future_iat"),
        (_make_id_token(rsa_priv, nonce="wrong", kid="rsa-1"), "bad_nonce"),
        (_make_id_token(rsa_priv, nonce="n1", kid="rsa-1", sub=""), "empty_sub"),
        (_make_id_token(rsa_priv, nonce="n1", kid="rsa-1", sub="a" * 256), "long_sub"),
    ]:
        with pytest.raises(OidcTokenError):
            client_obj.validate_id_token(bad_token, expected_nonce="n1")
        _ = reason


# --- REQ-21-07, 08, 09, 13: Строгая привязка, fail-closed, права и аудит ----------------


def test_strict_issuer_sub_no_auto_link_and_fail_closed(
    settings: Settings, database: Database, session: Session, world: World
) -> None:
    app, _, http, priv_key, _ = _make_server_app_with_fake_oidc(
        settings, database, auth_mode=OidcAuthMode.OIDC_REQUIRED
    )
    c = app.test_client()

    # 1. Прямой POST /login запрещён при oidc_required (на экране входа нет формы пароля).
    assert 'name="password"' not in c.get("/login").get_data(as_text=True)
    with c.session_transaction() as sess:
        sess["_csrf_token"] = "test-oidc-csrf"
    blocked = c.post(
        "/login",
        data={
            "username": "col.admin",
            "password": PASSWORD,
            "csrf_token": "test-oidc-csrf",
        },
    )
    assert blocked.status_code == 403
    assert "отключён" in blocked.get_data(as_text=True)
    assert c.get("/register").status_code == 403

    # 2. Совпадение username и email без UserIdentity -> fail-closed auth.oidc_unlinked.
    st, nonce = _start_oidc_flow(c)
    raw_id_token = _make_id_token(
        priv_key,
        nonce=nonce,
        sub="unlinked-sub",
        preferred_username="col.curator",
        email="col.curator@example.org",
    )
    http.token_response = _FakeResponse(
        200,
        {"id_token": raw_id_token, "access_token": "super-secret-access-token"},
    )
    cb = c.get(f"/auth/oidc/callback?code=one-time-code-xyz&state={st}")
    assert cb.status_code == 302
    assert c.get("/").status_code == 302
    assert "не привязана" in c.get("/login").get_data(as_text=True)

    # 3. Отключённый пользователь -> auth.oidc_denied.
    disabled_user = world.college.users[Role.VIEWER]
    with database.transaction() as s:
        u = s.get(User, disabled_user.id)
        assert u is not None
        u.status = UserStatus.DISABLED
        s.add(UserIdentity(user_id=disabled_user.id, issuer=ISSUER, subject="sub-disabled"))
    st2, nonce2 = _start_oidc_flow(c)
    http.token_response = _FakeResponse(
        200, {"id_token": _make_id_token(priv_key, nonce=nonce2, sub="sub-disabled")}
    )
    assert c.get(f"/auth/oidc/callback?code=c2&state={st2}").status_code == 302
    assert "отключена" in c.get("/login").get_data(as_text=True)

    # 4. Пользователь без активных Membership -> auth.oidc_denied.
    no_org_user = world.college.users[Role.STAROSTA]
    with database.transaction() as s:
        for m in s.scalars(
            unscoped(select(Membership).where(Membership.user_id == no_org_user.id))
        ):
            m.is_active = False
        s.add(UserIdentity(user_id=no_org_user.id, issuer=ISSUER, subject="sub-no-org"))
    st3, nonce3 = _start_oidc_flow(c)
    http.token_response = _FakeResponse(
        200, {"id_token": _make_id_token(priv_key, nonce=nonce3, sub="sub-no-org")}
    )
    assert c.get(f"/auth/oidc/callback?code=c3&state={st3}").status_code == 302
    assert "нет активного доступа" in c.get("/login").get_data(as_text=True)

    # 5. Недоступный IdP -> fail-closed, /healthz остаётся 200 OK.
    http.fail_discovery = requests.ConnectionError("boom")
    app.extensions["chimera.oidc"]._discovery = None
    assert c.get("/auth/oidc/login").status_code == 302
    assert "временно недоступна" in c.get("/login").get_data(as_text=True)
    assert c.get("/healthz").status_code == 200

    # 6. В audit_log нет секретов/токенов/кодов.
    with database.transaction() as s:
        entries = s.scalars(select(AuditLog)).all()
    actions = {e.action for e in entries}
    assert {
        "auth.login_blocked_oidc_required",
        "auth.oidc_unlinked",
        "auth.oidc_denied",
    } <= actions
    serialized = " ".join(f"{e.message or ''} {e.changes or ''}" for e in entries)
    for forbidden in (
        raw_id_token,
        "super-secret-access-token",
        CLIENT_SECRET,
        "one-time-code-xyz",
    ):
        assert forbidden not in serialized


def test_admin_link_unlink_and_conflict_protection(session: Session, world: World) -> None:
    curator_m = session.scalars(
        unscoped(
            select(Membership).where(Membership.user_id == world.college.users[Role.CURATOR].id)
        )
    ).one()
    viewer_m = session.scalars(
        unscoped(
            select(Membership).where(Membership.user_id == world.college.users[Role.VIEWER].id)
        )
    ).one()
    col_ctx = world.ctx(session, world.college, Role.ADMIN)

    ident = oidc_service.link_identity(
        col_ctx, curator_m.id, issuer=ISSUER, subject="sub-shared-check", preferred_username="cur"
    )
    session.commit()

    # MIG-11: конфликт (issuer, sub) отклоняется без раскрытия чужих ПДн.
    with pytest.raises(ServiceError, match="другому пользователю"):
        oidc_service.link_identity(col_ctx, viewer_m.id, issuer=ISSUER, subject="sub-shared-check")

    # Изоляция организаций: админ вуза не может управлять пользователем колледжа.
    uni_ctx = world.ctx(session, world.university, Role.ADMIN)
    with pytest.raises(NotFound):
        oidc_service.link_identity(uni_ctx, curator_m.id, issuer=ISSUER, subject="sub-other")

    # Защита общих/системных учёток.
    root_m = session.scalars(
        unscoped(select(Membership).where(Membership.user_id == world.superadmin.id))
    ).one()
    with pytest.raises(PermissionDenied):
        oidc_service.link_identity(uni_ctx, root_m.id, issuer=ISSUER, subject="sub-root")

    # Отвязка увеличивает session_version.
    col_ctx = world.ctx(session, world.college, Role.ADMIN)
    curator_id = world.college.users[Role.CURATOR].id
    before_user = session.get(User, curator_id)
    assert before_user is not None
    before_ver = before_user.session_version
    oidc_service.unlink_identity(col_ctx, curator_m.id, ident.id)
    session.commit()
    session.expire_all()
    refreshed = session.get(User, curator_id)
    assert refreshed is not None and refreshed.session_version == before_ver + 1


# --- REQ-21-10: RP-Initiated Logout, session_version, Back-Channel Logout ---------------


def test_rp_logout_session_version_and_backchannel_logout(
    settings: Settings, database: Database, world: World
) -> None:
    curator = world.college.users[Role.CURATOR]
    _link(database, curator.id, "sub-logout-1")
    app, _, http, priv_key, _ = _make_server_app_with_fake_oidc(
        settings, database, backchannel=True
    )
    c = app.test_client()

    st, nonce = _start_oidc_flow(c)
    http.token_response = _FakeResponse(
        200, {"id_token": _make_id_token(priv_key, nonce=nonce, sub="sub-logout-1")}
    )
    assert c.get(f"/auth/oidc/callback?code=c1&state={st}").status_code == 302
    assert c.get("/").status_code == 200

    # Back-Channel Logout с nonce отклоняется (400).
    bad_bcl = _sign_jwt(
        priv_key,
        {
            "iss": ISSUER,
            "aud": CLIENT_ID,
            "sub": "sub-logout-1",
            "iat": int(time.time()),
            "nonce": "forbidden",
            "events": {BACKCHANNEL_LOGOUT_EVENT: {}},
        },
    )
    assert (
        c.post("/auth/oidc/backchannel-logout", data={"logout_token": bad_bcl}).status_code == 400
    )

    # Валидный Back-Channel Logout немедленно обрывает активную сессию.
    good_bcl = _sign_jwt(
        priv_key,
        {
            "iss": ISSUER,
            "aud": CLIENT_ID,
            "sub": "sub-logout-1",
            "iat": int(time.time()),
            "events": {BACKCHANNEL_LOGOUT_EVENT: {}},
        },
    )
    bcl_resp = c.post("/auth/oidc/backchannel-logout", data={"logout_token": good_bcl})
    assert bcl_resp.status_code == 200
    assert c.get("/").status_code == 302

    # Повторный вход и RP-Initiated Logout (POST /logout с CSRF -> 302 GET на IdP).
    st2, nonce2 = _start_oidc_flow(c)
    http.token_response = _FakeResponse(
        200, {"id_token": _make_id_token(priv_key, nonce=nonce2, sub="sub-logout-1")}
    )
    assert c.get(f"/auth/oidc/callback?code=c2&state={st2}").status_code == 302
    assert c.post("/logout").status_code == 400  # CSRF обязателен для активной сессии
    logout_resp = post(c, "/logout")
    assert logout_resp.status_code == 302  # type: ignore[attr-defined]
    loc = logout_resp.headers["Location"]  # type: ignore[attr-defined]
    assert loc.startswith(END_SESSION_ENDPOINT)
    assert f"client_id={CLIENT_ID}" in loc
    assert "logged_out%3D1" in loc
    assert "Вы вышли из системы." in c.get("/login?logged_out=1").get_data(as_text=True)
    assert c.get("/").status_code == 302

    # Выключенный Back-Channel Logout возвращает 404.
    app_no_bcl, _, _, _, _ = _make_server_app_with_fake_oidc(settings, database, backchannel=False)
    assert (
        app_no_bcl.test_client()
        .post("/auth/oidc/backchannel-logout", data={"logout_token": good_bcl})
        .status_code
        == 404
    )


# --- REQ-21-11: CSP без ослабления и отсутствие inline-кода -----------------------------


def test_oidc_templates_csp_and_no_inline_code(
    settings: Settings, database: Database, world: World
) -> None:
    app, _, _, _, _ = _make_server_app_with_fake_oidc(
        settings, database, auth_mode=OidcAuthMode.HYBRID, break_glass=True
    )
    c = app.test_client()
    for url in ("/login", "/auth/emergency-login"):
        r = c.get(url)
        assert r.status_code == 200
        csp = r.headers["Content-Security-Policy"]
        assert "form-action 'self'" in csp
        assert "unsafe-inline" not in csp
        body = r.get_data(as_text=True)
        assert "<script>" not in body
        assert " style=" not in body
        assert " onclick=" not in body

    # Панель Break-Glass не отображается на экране обычного входа.
    assert "emergency-login" not in c.get("/login").get_data(as_text=True)


# --- REQ-21-12: Break-Glass политика ----------------------------------------------------


def test_break_glass_disabled_by_default_and_strict_when_enabled(
    settings: Settings, database: Database, world: World
) -> None:
    app_off, _, _, _, _ = _make_server_app_with_fake_oidc(settings, database, break_glass=False)
    assert app_off.test_client().get("/auth/emergency-login").status_code == 404

    with database.transaction() as s:
        root = s.get(User, world.superadmin.id)
        assert root is not None
        root.password_hash = hash_password(BG_PASSWORD)

    app_on, _, _, _, _ = _make_server_app_with_fake_oidc(
        settings,
        database,
        auth_mode=OidcAuthMode.OIDC_REQUIRED,
        break_glass=True,
        break_glass_users=("root",),
    )
    c = app_on.test_client()

    # Обычный админ не из белого списка отклонён.
    tok = csrf(c, "/auth/emergency-login")
    deny = c.post(
        "/auth/emergency-login",
        data={"username": "col.admin", "password": BG_PASSWORD, "csrf_token": tok},
    )
    assert "отклонён" in deny.get_data(as_text=True)

    # Суперадминистратор из белого списка входит, видит баннер, аудит фиксируется.
    tok2 = csrf(c, "/auth/emergency-login")
    ok = c.post(
        "/auth/emergency-login",
        data={"username": "root", "password": BG_PASSWORD, "csrf_token": tok2},
    )
    assert ok.status_code == 302
    dash = c.get("/").get_data(as_text=True)
    assert "break-glass-banner" in dash
    with database.transaction() as s:
        assert (
            s.scalar(
                select(func.count(AuditLog.id)).where(AuditLog.action == "auth.break_glass_login")
            )
            == 1
        )
    # Имя пользователя также проходит redaction в логах.
    assert "<redacted>" in sanitize_diagnostic_text(
        "oidc_client_secret=abc id_token=def access_token=ghi code_verifier=jkl"
    )
    _ = (auth_service, users_service)


# --- REQ-21-14: NavigationPolicy и fetch_server_oidc_origin -----------------------------


def test_navigation_policy_idp_allowlist_and_desktop_metadata(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    policy = NavigationPolicy(ui_origin=("http", "127.0.0.1:50100"))
    policy.set_app_url("https://chimera-test.lan.example")
    policy.set_idp_url("https://idp-test.lan.example")

    assert (
        policy.evaluate(
            "https://idp-test.lan.example/realms/chimera-test/protocol/openid-connect/auth"
        ).action
        is NavigationAction.ALLOW_IN_APP
    )
    assert policy.evaluate("https://evil.example/phish").action is NavigationAction.BLOCK
    # В локальном loopback-режиме idp_origin автоматически очищается.
    policy.set_app_url("http://127.0.0.1:50200")
    assert policy.idp_origin is None
    assert (
        policy.evaluate("https://idp-test.lan.example/realms/chimera-test").action
        is NavigationAction.BLOCK
    )

    # TLS 1.2+ проверяется строго.
    bad_ctx = ssl.create_default_context()
    bad_ctx.check_hostname = False
    bad_ctx.verify_mode = ssl.CERT_NONE
    with pytest.raises(ClientConfigError, match="TLS"):
        fetch_server_oidc_origin("https://chimera-test.lan.example", ssl_context=bad_ctx)

    # _run_webview подтягивает idp_origin и НЕ внедряет desktop-updater.js на страницах IdP.
    cfg_dir = tmp_path / "desktop-cfg"
    save_client_config(
        cfg_dir,
        ClientConfig(
            mode=ClientMode.SERVER,
            server_url="https://chimera-test.lan.example",
            remember=True,
        ),
    )
    loaded_handlers: list[Any] = []
    evaluated_scripts: list[str] = []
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
                loaded=_Hook(loaded_handlers),
                closing=_Hook([]),
            )

        def load_url(self, url: str) -> None:
            nonlocal current_url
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

    from chimera.desktop import launcher as launcher_mod
    from chimera.desktop import window as window_mod

    monkeypatch.setattr(window_mod.sys, "platform", "linux")
    monkeypatch.setattr(window_mod.importlib, "import_module", lambda name: fake_webview)
    orig_init = launcher_mod.DesktopController.__init__

    def _patched_init(self: Any, **kwargs: Any) -> None:
        kwargs["server_verifier"] = lambda _url: None
        orig_init(self, **kwargs)

    monkeypatch.setattr(launcher_mod.DesktopController, "__init__", _patched_init)
    monkeypatch.setattr(
        window_mod,
        "fetch_server_oidc_origin",
        lambda _url: "https://idp-test.lan.example",
    )

    assert _run_webview(cfg_dir, tmp_path / "data", force_chooser=False, skip_update=True) == 0
    assert loaded_handlers
    # На странице IdP внедряется только nav-guard, без desktop-updater.js.
    evaluated_scripts.clear()
    current_url = "https://idp-test.lan.example/realms/chimera-test/login"
    loaded_handlers[0]()
    assert any("__chimeraNavGuardInstalled" in s for s in evaluated_scripts)
    assert not any("chimeraUpdater" in s or "check_for_update" in s for s in evaluated_scripts)
    # На странице app_origin внедряются оба скрипта.
    evaluated_scripts.clear()
    current_url = "https://chimera-test.lan.example/login"
    loaded_handlers[0]()
    assert any("__chimeraNavGuardInstalled" in s for s in evaluated_scripts)
    assert any("check_for_update" in s for s in evaluated_scripts)

    # Убираем warning о неиспользованных вспомогательных импортах.
    _ = (datetime, hashlib, x509, NameOID, OidcUnavailableError)


def test_desktop_remote_live_https_metadata_and_navigation_policy(
    settings: Settings, database: Database, tmp_path: Path
) -> None:
    import ipaddress
    import threading

    from cryptography.hazmat.primitives import hashes
    from werkzeug.serving import ThreadedWSGIServer

    from chimera.desktop.config import probe_https_server

    app, _, _, _, _ = _make_server_app_with_fake_oidc(
        settings, database, auth_mode=OidcAuthMode.OIDC_REQUIRED
    )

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
    cert_path = tmp_path / "remote-ca.pem"
    key_path = tmp_path / "remote-key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )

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
        # Реальный TLS-запрос проверки сервера и чтения /auth/oidc/metadata.
        probe_https_server(server_url, timeout=5.0, ssl_context=trusted_ctx)
        idp_origin = fetch_server_oidc_origin(server_url, timeout=5.0, ssl_context=trusted_ctx)
        assert idp_origin == "https://idp-test.lan.example"

        # Недоверенный CA отклоняется без обхода TLS (возвращает None).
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
        assert policy.evaluate("https://evil.example/login").action is NavigationAction.BLOCK
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
