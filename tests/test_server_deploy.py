"""Тесты серверной конфигурации PostgreSQL 16 + HTTPS в LAN (Этап 15)."""

from __future__ import annotations

import ipaddress
import os
import runpy
import secrets
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import Mock

import pytest
import yaml
from cryptography import x509
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from flask import Flask
from flask.testing import FlaskClient
from sqlalchemy import select
from sqlalchemy.exc import OperationalError
from werkzeug.middleware.proxy_fix import ProxyFix

from chimera.core import config
from chimera.core.audit import AuditLog
from chimera.core.config import Settings, load_settings
from chimera.core.db import Database
from chimera.core.permissions import Role
from chimera.web import create_app
from scripts import check_server_deploy
from tests.conftest import World, csrf, login

ROOT = Path(__file__).resolve().parents[1]
COMPOSE_BASE = ROOT / "deploy" / "docker-compose.yml"
COMPOSE_HTTPS = ROOT / "deploy" / "docker-compose.https.yml"
NGINX_BASE = ROOT / "deploy" / "nginx.conf"
NGINX_HTTPS_TEMPLATE = ROOT / "deploy" / "nginx-https-docker.conf.template"
NGINX_HTTPS_EXAMPLE = ROOT / "deploy" / "nginx-https.example.conf"
DOCKERFILE = ROOT / "deploy" / "Dockerfile"
SYSTEMD_COMPOSE = ROOT / "deploy" / "systemd" / "chimera-compose.service"
ENV_EXAMPLE = ROOT / ".env.example"
DOC_LAN_HTTPS = ROOT / "docs" / "server-lan-https.md"
CI_WORKFLOW = ROOT / ".github" / "workflows" / "ci.yml"


def _valid_server_env() -> dict[str, str]:
    db_password = "Pg-" + secrets.token_urlsafe(12) + "@:1"
    from urllib.parse import quote

    return {
        "CHIMERA_MODE": "server",
        "POSTGRES_DB": "chimera",
        "POSTGRES_USER": "chimera",
        "POSTGRES_PASSWORD": db_password,
        "DATABASE_URL": (
            f"postgresql+psycopg://chimera:{quote(db_password, safe='')}@db:5432/chimera"
        ),
        "SECRET_KEY": secrets.token_urlsafe(48),
        "DATA_ENCRYPTION_KEY": Fernet.generate_key().decode(),
        "CHIMERA_DATA_DIR": "/var/lib/chimera",
        "SESSION_COOKIE_SECURE": "true",
        "ENABLE_HSTS": "false",
        "ADMIN_DEFAULT_USERNAME": "admin",
        "ADMIN_DEFAULT_PASSWORD": "Admin-" + secrets.token_urlsafe(12) + "-9",
    }


def _generate_cert_pair(
    directory: Path,
    *,
    dns_names: list[str],
    not_before: datetime | None = None,
    not_after: datetime | None = None,
    key_mode: int | None = 0o600,
) -> tuple[Path, Path]:
    now = datetime.now(UTC)
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, dns_names[0])])
    san_entries: list[x509.GeneralName] = [x509.DNSName(name) for name in dns_names]
    san_entries.append(x509.IPAddress(ipaddress.ip_address("127.0.0.1")))
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before or now - timedelta(hours=1))
        .not_valid_after(not_after or now + timedelta(days=7))
        .add_extension(x509.SubjectAlternativeName(san_entries), critical=False)
        .sign(private_key, hashes.SHA256())
    )
    cert_path = directory / "fullchain.pem"
    key_path = directory / "privkey.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    if key_mode is not None and os.name != "nt":
        key_path.chmod(key_mode)
    return cert_path, key_path


# --- Контракт Docker Compose, nginx, Dockerfile, systemd, CI и документации -------------


def test_base_compose_contract() -> None:
    data = yaml.safe_load(COMPOSE_BASE.read_text(encoding="utf-8"))
    services = data["services"]
    networks = data["networks"]

    assert networks["backend"]["internal"] is True
    assert "frontend" in networks

    db = services["db"]
    assert db["image"] == "postgres:16"
    assert "ports" not in db
    assert db["networks"] == ["backend"]
    assert db["restart"] == "unless-stopped"
    assert "healthcheck" in db
    assert db["logging"]["driver"] == "json-file"

    app = services["app"]
    assert "ports" not in app
    assert app["expose"] == ["8000"]
    assert set(app["networks"]) == {"backend", "frontend"}
    assert app["environment"]["CHIMERA_MODE"] == "server"
    assert app["environment"]["DATABASE_URL"].startswith("${DATABASE_URL:?")
    assert app["environment"]["SESSION_COOKIE_SECURE"] == "true"
    assert app["depends_on"]["db"]["condition"] == "service_healthy"
    assert "/healthz" in " ".join(app["healthcheck"]["test"])
    assert app["restart"] == "unless-stopped"
    assert app["logging"]["driver"] == "json-file"

    nginx = services["nginx"]
    assert nginx["networks"] == ["frontend"]
    assert "backend" not in nginx["networks"]
    assert nginx["environment"]["NGINX_ENVSUBST_FILTER"] == "^CHIMERA_"
    assert nginx["ports"] == ["${HTTP_BIND:-127.0.0.1}:${HTTP_PORT:-80}:80"]
    assert nginx["volumes"] == ["./nginx.conf:/etc/nginx/templates/default.conf.template:ro"]
    assert nginx["depends_on"]["app"]["condition"] == "service_healthy"
    assert "/healthz" in " ".join(nginx["healthcheck"]["test"])
    assert nginx["restart"] == "unless-stopped"
    assert nginx["logging"]["driver"] == "json-file"


def test_https_compose_overlay_contract() -> None:
    overlay = yaml.safe_load(COMPOSE_HTTPS.read_text(encoding="utf-8"))
    services = overlay["services"]

    app_env = services["app"]["environment"]
    assert app_env["CHIMERA_MODE"] == "server"
    assert app_env["SESSION_COOKIE_SECURE"] == "true"
    assert "ENABLE_HSTS" in app_env

    nginx = services["nginx"]
    assert nginx["environment"]["NGINX_ENVSUBST_FILTER"] == "^CHIMERA_"
    assert nginx["environment"]["CHIMERA_SERVER_NAME"].startswith("${CHIMERA_SERVER_NAME:?")
    assert "CHIMERA_HTTPS_PORT_SUFFIX" in nginx["environment"]
    # Порт 80 не дублируется в overlay, чтобы избежать коллизии при слиянии ports:.
    assert nginx["ports"] == ["${HTTPS_BIND:-0.0.0.0}:${HTTPS_PORT:-443}:443"]
    assert all(":80" not in port for port in nginx["ports"])
    volumes = nginx["volumes"]
    assert "./nginx-https-docker.conf.template:/etc/nginx/templates/default.conf.template:ro" in (
        volumes
    )
    assert any(
        item.startswith("${TLS_CERT_PATH:?") and item.endswith(":/etc/nginx/certs/fullchain.pem:ro")
        for item in volumes
    )
    assert any(
        item.startswith("${TLS_KEY_PATH:?") and item.endswith(":/etc/nginx/certs/privkey.pem:ro")
        for item in volumes
    )
    health_cmd = " ".join(nginx["healthcheck"]["test"])
    assert "http://127.0.0.1:8080/healthz" in health_cmd
    assert "--no-check-certificate" not in health_cmd


def test_nginx_and_deploy_files_contract() -> None:
    base_conf = NGINX_BASE.read_text(encoding="utf-8")
    assert "proxy_set_header X-Forwarded-For $remote_addr;" in base_conf
    assert "proxy_set_header Host $http_host;" in base_conf
    assert "proxy_hide_header X-Frame-Options;" in base_conf
    assert 'add_header X-Frame-Options "DENY" always;' in base_conf

    https_conf = NGINX_HTTPS_TEMPLATE.read_text(encoding="utf-8")
    assert "listen [::]:" not in https_conf
    assert "return 301 https://${CHIMERA_SERVER_NAME}${CHIMERA_HTTPS_PORT_SUFFIX}$request_uri;" in (
        https_conf
    )
    assert "ssl_protocols       TLSv1.2 TLSv1.3;" in https_conf
    assert "ssl_session_tickets off;" in https_conf
    assert "proxy_set_header X-Forwarded-Proto https;" in https_conf
    assert "proxy_set_header X-Forwarded-For $remote_addr;" in https_conf
    assert "listen 127.0.0.1:8080;" in https_conf
    assert "location = /healthz" in https_conf

    example_conf = NGINX_HTTPS_EXAMPLE.read_text(encoding="utf-8")
    assert "ssl_protocols       TLSv1.2 TLSv1.3;" in example_conf
    assert "ssl_session_tickets off;" in example_conf
    assert "proxy_set_header X-Forwarded-Proto https;" in example_conf
    assert "proxy_set_header X-Forwarded-For $remote_addr;" in example_conf

    dockerfile = DOCKERFILE.read_text(encoding="utf-8")
    assert "http://127.0.0.1:8000/healthz" in dockerfile
    assert "CHIMERA_MODE=server" in dockerfile

    systemd_unit = SYSTEMD_COMPOSE.read_text(encoding="utf-8")
    assert "Requires=docker.service" in systemd_unit
    assert "deploy/docker-compose.https.yml" in systemd_unit
    assert "Type=oneshot" in systemd_unit

    env_example = ENV_EXAMPLE.read_text(encoding="utf-8")
    for key in (
        "CHIMERA_SERVER_NAME",
        "CHIMERA_HTTPS_PORT_SUFFIX",
        "HTTPS_BIND",
        "HTTPS_PORT",
        "HTTP_BIND",
        "HTTP_PORT",
        "TLS_CERT_PATH",
        "TLS_KEY_PATH",
    ):
        assert key in env_example

    doc = DOC_LAN_HTTPS.read_text(encoding="utf-8")
    assert "NOT TESTED" not in doc
    assert "HTTPS нельзя считать работоспособным" in doc
    assert "Test-NetConnection" in doc
    assert "AutomaticStartAction Start" in doc

    ci = yaml.safe_load(CI_WORKFLOW.read_text(encoding="utf-8"))
    docker_steps = "\n".join(step.get("run", "") for step in ci["jobs"]["docker"]["steps"])
    assert "/healthz" in docker_steps
    assert "deploy/docker-compose.https.yml" in docker_steps
    assert "--cacert" in docker_steps
    assert " -k " not in docker_steps and "--insecure" not in docker_steps


# --- /healthz и авторизация /admin/* ----------------------------------------------------


def test_healthz_ok_minimal_and_no_session_cookie(client: FlaskClient) -> None:
    response = client.get("/healthz")
    assert response.status_code == 200
    assert response.get_json() == {"status": "ok"}
    assert "Set-Cookie" not in response.headers
    assert response.headers["Cache-Control"] == "no-store"
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert response.headers["X-Frame-Options"] == "DENY"
    body = response.get_data(as_text=True).lower()
    for forbidden in ("sqlite", "postgres", "alembic", "traceback", "version", "chimera.db"):
        assert forbidden not in body

    head_response = client.head("/healthz")
    assert head_response.status_code == 200
    assert "Set-Cookie" not in head_response.headers


def test_healthz_db_failure_hides_internal_details(
    app: Flask, client: FlaskClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    secret = "db-internal-secret-marker"
    db_obj = app.extensions["chimera.db"]
    monkeypatch.setattr(
        db_obj.engine,
        "connect",
        Mock(side_effect=OperationalError("SELECT 1", {}, Exception(secret))),
    )
    response = client.get("/healthz")
    assert response.status_code == 503
    assert response.get_json() == {"status": "unavailable"}
    assert secret not in response.get_data(as_text=True)
    assert "Traceback" not in response.get_data(as_text=True)
    assert "Set-Cookie" not in response.headers


def test_healthz_keeps_loopback_guard_in_desktop_local(tmp_path: Path) -> None:
    settings = load_settings(
        {"CHIMERA_MODE": "desktop-local", "CHIMERA_DATA_DIR": str(tmp_path)},
        require_secrets=True,
    )
    local_app = create_app(settings)
    try:
        local_client = local_app.test_client()
        ok = local_client.get(
            "/healthz", environ_overrides={"REMOTE_ADDR": "127.0.0.1", "HTTP_HOST": "127.0.0.1"}
        )
        assert ok.status_code == 200
        blocked = local_client.get(
            "/healthz", environ_overrides={"REMOTE_ADDR": "192.0.2.55", "HTTP_HOST": "192.0.2.55"}
        )
        assert blocked.status_code == 400
    finally:
        local_app.extensions["chimera.db"].dispose()


def _sample_rule_url(rule_string: str) -> str:
    return (
        rule_string.replace("<int:organization_id>", "1")
        .replace("<int:division_id>", "1")
        .replace("<int:membership_id>", "1")
        .replace("<int:request_id>", "1")
        .replace("<name>", "sample.dump")
    )


def test_all_admin_routes_require_auth_and_permissions(app: Flask, world: World) -> None:
    admin_rules = [rule for rule in app.url_map.iter_rules() if rule.rule.startswith("/admin")]
    assert admin_rules

    anon = app.test_client()
    for rule in admin_rules:
        url = _sample_rule_url(rule.rule)
        if "GET" in (rule.methods or ()):
            res = anon.get(url)
            assert res.status_code == 302, f"GET {url} returned {res.status_code}"
            assert "/login" in res.headers["Location"]
        if "POST" in (rule.methods or ()):
            assert anon.post(url).status_code == 400, f"POST {url} without CSRF"
            token = csrf(anon, "/login")
            res_post = anon.post(url, data={"csrf_token": token})
            assert res_post.status_code == 302, (
                f"POST {url} with CSRF returned {res_post.status_code}"
            )
            assert "/login" in res_post.headers["Location"]

    for role in (Role.CURATOR, Role.VIEWER):
        limited = app.test_client()
        login(limited, world.college.users[role].username)
        for rule in admin_rules:
            if "GET" in (rule.methods or ()):
                url = _sample_rule_url(rule.rule)
                res = limited.get(url)
                assert res.status_code == 403, f"{role} GET {url} returned {res.status_code}"

    org_admin = app.test_client()
    login(org_admin, world.college.users[Role.ADMIN].username)
    assert org_admin.get("/admin/backups").status_code == 403
    assert org_admin.get("/admin/diagnostics").status_code == 403
    assert org_admin.get("/admin/diagnostics/export").status_code == 403
    assert org_admin.get("/admin/organizations/new").status_code == 403


def test_proxy_fix_https_headers_and_multiuser_isolation(
    app: Flask, database: Database, world: World
) -> None:
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)  # type: ignore[method-assign]
    app.config["SESSION_COOKIE_SECURE"] = True

    c_admin = app.test_client()
    c_curator = app.test_client()
    c_uni_admin = app.test_client()

    https_admin = {"X-Forwarded-Proto": "https", "X-Forwarded-For": "10.0.1.10"}
    https_curator = {"X-Forwarded-Proto": "https", "X-Forwarded-For": "10.0.1.20"}
    https_uni = {"X-Forwarded-Proto": "https", "X-Forwarded-For": "10.0.2.30"}

    # Проверка Secure cookie и отсутствия HSTS по умолчанию.
    res = c_admin.get("/login", headers=https_admin)
    assert res.status_code == 200
    assert "Secure" in res.headers["Set-Cookie"]
    assert "Strict-Transport-Security" not in res.headers

    # Одновременный вход трёх пользователей в разных сессиях.
    for client_obj, username, headers in (
        (c_admin, "col.admin", https_admin),
        (c_curator, "col.curator", https_curator),
        (c_uni_admin, "uni.admin", https_uni),
    ):
        page = client_obj.get("/login", headers=headers)
        token = (
            page.get_data(as_text=True).split('name="csrf_token" value="', 1)[1].split('"', 1)[0]
        )
        posted = client_obj.post(
            "/login",
            data={"username": username, "password": "Test-pass-123", "csrf_token": token},
            headers=headers,
        )
        assert posted.status_code == 302

    assert c_admin.get("/admin/users", headers=https_admin).status_code == 200
    assert c_curator.get("/admin/users", headers=https_curator).status_code == 403
    uni_users = c_uni_admin.get("/admin/users", headers=https_uni).get_data(as_text=True)
    assert "col.curator" not in uni_users
    assert "uni.curator" in uni_users

    with database.transaction() as s:
        logs = s.scalars(select(AuditLog).where(AuditLog.action == "auth.login")).all()
        ips_by_user = {entry.username: entry.ip for entry in logs}
    assert ips_by_user == {
        "col.admin": "10.0.1.10",
        "col.curator": "10.0.1.20",
        "uni.admin": "10.0.2.30",
    }


def test_hsts_header_when_enabled(tmp_path: Path) -> None:
    from chimera.core.security import security_headers

    assert "Strict-Transport-Security" not in security_headers(hsts=False)
    assert "max-age=31536000" in security_headers(hsts=True)["Strict-Transport-Security"]


def test_wsgi_server_healthz_and_multiuser_on_live_postgres(
    database: Database, settings: Settings, world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    if database.dialect != "postgresql":
        pytest.skip("проверка wsgi server выполняется на выделенном PostgreSQL 16")
    env = {
        "CHIMERA_MODE": "server",
        "CHIMERA_DATA_DIR": str(settings.data_dir),
        "DATABASE_URL": settings.database_url,
        "SECRET_KEY": settings.secret_key,
        "DATA_ENCRYPTION_KEY": settings.data_encryption_key,
        "ENABLE_HSTS": "true",
    }
    monkeypatch.setattr(config, "_read_env", lambda *_: env)
    server_app = runpy.run_module("chimera.wsgi")["app"]
    try:
        assert server_app.config["SESSION_COOKIE_SECURE"] is True
        c1 = server_app.test_client()
        c2 = server_app.test_client()
        headers = {"X-Forwarded-Proto": "https", "X-Forwarded-For": "10.0.5.1"}
        health = c1.get("/healthz", headers=headers)
        assert health.status_code == 200
        assert health.get_json() == {"status": "ok"}
        assert "Set-Cookie" not in health.headers
        assert "Strict-Transport-Security" in health.headers

        login_res = c1.get("/login", headers=headers)
        assert "Secure" in login_res.headers["Set-Cookie"]
        assert c1.get("/admin/", headers=headers).status_code == 302

        login(c1, "col.admin")
        login(c2, "col.curator")
        assert c1.get("/admin/", headers=headers).status_code == 200
        assert c2.get("/admin/", headers=headers).status_code == 403
    finally:
        server_app.extensions["chimera.db"].dispose()


# --- Валидатор scripts/check_server_deploy.py --------------------------------------------


def test_validator_accepts_valid_server_env() -> None:
    env = _valid_server_env()
    assert check_server_deploy.validate_server_env(env) == []


@pytest.mark.parametrize(
    ("key", "value", "expected"),
    [
        ("CHIMERA_MODE", "desktop-local", "server"),
        ("DATABASE_URL", "", "DATABASE_URL"),
        ("DATABASE_URL", "sqlite:///tmp/chimera.db", "PostgreSQL"),
        ("POSTGRES_PASSWORD", "short", "POSTGRES_PASSWORD"),
        ("POSTGRES_PASSWORD", "replace-with-strong-db-password", "POSTGRES_PASSWORD"),
        ("SECRET_KEY", "too-short", "SECRET_KEY"),
        ("DATA_ENCRYPTION_KEY", "not-a-fernet-key", "DATA_ENCRYPTION_KEY"),
        ("SESSION_COOKIE_SECURE", "false", "SESSION_COOKIE_SECURE"),
        ("APP_DEBUG", "true", "APP_DEBUG"),
        ("ADMIN_DEFAULT_PASSWORD", "weak", "ADMIN_DEFAULT_PASSWORD"),
    ],
)
def test_validator_rejects_invalid_server_env(key: str, value: str, expected: str) -> None:
    env = _valid_server_env()
    env[key] = value
    errors = check_server_deploy.validate_server_env(env)
    assert any(expected in err for err in errors), errors
    if value and key in {"POSTGRES_PASSWORD", "SECRET_KEY", "DATA_ENCRYPTION_KEY"}:
        assert all(value not in err for err in errors)


def test_validator_checks_postgres_url_matches_compose_env() -> None:
    env = _valid_server_env()
    env["DATABASE_URL"] = "postgresql+psycopg://chimera:wrong-pass@db:5432/chimera"
    errors = check_server_deploy.validate_server_env(env)
    assert any("не совпадает с POSTGRES_PASSWORD" in err for err in errors)
    assert all("wrong-pass" not in err for err in errors)


def test_validator_https_and_tls_certificates(tmp_path: Path) -> None:
    cert_path, key_path = _generate_cert_pair(tmp_path, dns_names=["chimera-test.lan.example"])
    env = _valid_server_env()
    env.update(
        {
            "CHIMERA_SERVER_NAME": "chimera-test.lan.example",
            "CHIMERA_HTTPS_PORT_SUFFIX": "",
            "HTTPS_PORT": "443",
            "HTTP_PORT": "80",
            "TLS_CERT_PATH": str(cert_path),
            "TLS_KEY_PATH": str(key_path),
        }
    )
    assert (
        check_server_deploy.validate_server_env(
            env, https=True, check_cert_files=True, repo_root=ROOT
        )
        == []
    )

    # Неверное имя хоста в SAN.
    bad_san_env = {**env, "CHIMERA_SERVER_NAME": "other-host.lan.example"}
    san_errors = check_server_deploy.validate_server_env(
        bad_san_env, https=True, check_cert_files=True, repo_root=ROOT
    )
    assert any("SAN" in err for err in san_errors)

    # Недопустимое DNS-имя.
    bad_dns_env = {**env, "CHIMERA_SERVER_NAME": "https://chimera.lan.example"}
    dns_errors = check_server_deploy.validate_server_env(bad_dns_env, https=True, repo_root=ROOT)
    assert any("CHIMERA_SERVER_NAME" in err for err in dns_errors)

    # Просроченный сертификат.
    now = datetime.now(UTC)
    exp_dir = tmp_path / "expired"
    exp_dir.mkdir()
    exp_cert, exp_key = _generate_cert_pair(
        exp_dir,
        dns_names=["chimera-test.lan.example"],
        not_before=now - timedelta(days=10),
        not_after=now - timedelta(days=1),
    )
    exp_errors = check_server_deploy.validate_tls_files(
        exp_cert, exp_key, "chimera-test.lan.example", repo_root=ROOT
    )
    assert any("срок действия" in err for err in exp_errors)

    # Несовпадающий приватный ключ.
    other_dir = tmp_path / "other"
    other_dir.mkdir()
    _, other_key = _generate_cert_pair(other_dir, dns_names=["chimera-test.lan.example"])
    mismatch_errors = check_server_deploy.validate_tls_files(
        cert_path, other_key, "chimera-test.lan.example", repo_root=ROOT
    )
    assert any("не соответствует публичному ключу" in err for err in mismatch_errors)

    # Файлы внутри репозитория запрещены.
    inside_errors = check_server_deploy.validate_tls_files(
        ROOT / "deploy" / "fake.pem",
        ROOT / "deploy" / "fake.key",
        "chimera-test.lan.example",
        repo_root=ROOT,
    )
    assert any("внутри репозитория" in err for err in inside_errors)

    if os.name != "nt":
        wide_dir = tmp_path / "wide"
        wide_dir.mkdir()
        wide_cert, wide_key = _generate_cert_pair(
            wide_dir, dns_names=["chimera-test.lan.example"], key_mode=0o644
        )
        wide_errors = check_server_deploy.validate_tls_files(
            wide_cert, wide_key, "chimera-test.lan.example", repo_root=ROOT
        )
        assert any("0600" in err for err in wide_errors)


def test_validator_cli_exit_codes_and_redaction(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    env_file = tmp_path / "server.env"
    env = _valid_server_env()
    env_file.write_text("\n".join(f"{k}={v}" for k, v in env.items()) + "\n", encoding="utf-8")
    assert check_server_deploy.main(["--env-file", str(env_file)]) == 0
    assert "ошибок не найдено" in capsys.readouterr().out

    secret_marker = "super-secret-value-123456"
    bad_file = tmp_path / "bad.env"
    bad_file.write_text(
        f"CHIMERA_MODE=server\nDATABASE_URL=sqlite:///x.db\nPOSTGRES_PASSWORD={secret_marker}\n"
        f"SECRET_KEY={secret_marker}\n",
        encoding="utf-8",
    )
    assert check_server_deploy.main(["--env-file", str(bad_file)]) == 1
    captured = capsys.readouterr()
    assert secret_marker not in captured.out and secret_marker not in captured.err

    assert check_server_deploy.main(["--env-file", str(env_file), "--check-cert-files"]) == 2
