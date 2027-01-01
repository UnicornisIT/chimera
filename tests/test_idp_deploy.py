"""Тесты изолированного тестового IdP (Keycloak 26.2, Этап 20)."""

from __future__ import annotations

import ipaddress
import json
import os
import secrets
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
import yaml
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from scripts import check_forbidden_files, check_idp_deploy

ROOT = Path(__file__).resolve().parents[1]
IDP_COMPOSE = ROOT / "deploy" / "idp" / "docker-compose.yml"
IDP_NGINX = ROOT / "deploy" / "idp" / "nginx-idp-https.conf.template"
IDP_REALM_TEMPLATE = ROOT / "deploy" / "idp" / "realm-chimera-test.template.json"
IDP_ENV_EXAMPLE = ROOT / "deploy" / "idp" / "idp.env.example"
IDP_SYSTEMD = ROOT / "deploy" / "systemd" / "chimera-idp-test.service"
IDP_DOC = ROOT / "docs" / "idp-test-deploy.md"


def _valid_idp_env(external_dir: Path) -> dict[str, str]:
    return {
        "IDP_POSTGRES_DB": "keycloak",
        "IDP_POSTGRES_USER": "keycloak",
        "IDP_POSTGRES_PASSWORD": "Db-" + secrets.token_urlsafe(18) + "-7",
        "KC_BOOTSTRAP_ADMIN_USERNAME": "idp-admin",
        "KC_BOOTSTRAP_ADMIN_PASSWORD": "Adm-" + secrets.token_urlsafe(18) + "-9",
        "IDP_SERVER_NAME": "idp-test.lan.example",
        "IDP_HTTPS_PORT_SUFFIX": "",
        "IDP_HTTPS_BIND": "127.0.0.1",
        "IDP_HTTPS_PORT": "443",
        "IDP_HTTP_BIND": "127.0.0.1",
        "IDP_HTTP_PORT": "80",
        "CHIMERA_SERVER_NAME": "chimera-test.lan.example",
        "CHIMERA_HTTPS_PORT_SUFFIX": "",
        "MANTICORE_SERVER_NAME": "manticore-test.lan.example",
        "MANTICORE_HTTPS_PORT_SUFFIX": "",
        "CHIMERA_OIDC_CLIENT_SECRET": "ch-" + secrets.token_urlsafe(36),
        "MANTICORE_OIDC_CLIENT_SECRET": "mt-" + secrets.token_urlsafe(36),
        "IDP_TLS_CERT_PATH": str(external_dir / "fullchain.pem"),
        "IDP_TLS_KEY_PATH": str(external_dir / "privkey.pem"),
        "IDP_RENDERED_REALM_PATH": str(external_dir / "realm-chimera-test.json"),
    }


def _generate_cert_pair(directory: Path, dns_name: str) -> tuple[Path, Path]:
    now = datetime.now(UTC)
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, dns_name)])
    san = x509.SubjectAlternativeName(
        [x509.DNSName(dns_name), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]
    )
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(hours=1))
        .not_valid_after(now + timedelta(days=7))
        .add_extension(san, critical=False)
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
    if os.name != "nt":
        key_path.chmod(0o600)
    return cert_path, key_path


def test_idp_compose_contract() -> None:
    data = yaml.safe_load(IDP_COMPOSE.read_text(encoding="utf-8"))
    assert data["name"] == "chimera-idp-test"
    networks = data["networks"]
    assert networks["idp_backend"]["internal"] is True
    assert "idp_frontend" in networks

    services = data["services"]
    db = services["idp_db"]
    assert db["image"] == "postgres:16"
    assert "ports" not in db
    assert db["networks"] == ["idp_backend"]
    assert db["restart"] == "unless-stopped"
    assert "healthcheck" in db
    assert db["logging"]["driver"] == "json-file"

    kc = services["keycloak"]
    assert kc["image"] == "quay.io/keycloak/keycloak:26.2"
    assert kc["command"] == ["start", "--import-realm"]
    assert "start-dev" not in " ".join(kc["command"])
    assert "ports" not in kc
    assert set(kc["expose"]) == {"8080", "9000"}
    assert set(kc["networks"]) == {"idp_backend", "idp_frontend"}
    assert kc["depends_on"]["idp_db"]["condition"] == "service_healthy"
    assert "/health/ready" in " ".join(kc["healthcheck"]["test"])
    assert any(v.endswith(":ro") for v in kc["volumes"])
    assert kc["environment"]["KC_HOSTNAME_STRICT"] == "true"
    assert kc["environment"]["KC_HEALTH_ENABLED"] == "true"
    assert kc["environment"]["KC_METRICS_ENABLED"] == "false"

    nginx = services["idp_nginx"]
    assert nginx["image"] == "nginx:1.27-alpine"
    assert nginx["networks"] == ["idp_frontend"]
    assert "idp_backend" not in nginx["networks"]
    assert nginx["depends_on"]["keycloak"]["condition"] == "service_healthy"
    assert nginx["environment"]["NGINX_ENVSUBST_FILTER"] == "^IDP_"
    assert all(v.endswith(":ro") for v in nginx["volumes"])
    assert "http://127.0.0.1:8080/healthz" in " ".join(nginx["healthcheck"]["test"])


def test_idp_nginx_template_contract() -> None:
    text = IDP_NGINX.read_text(encoding="utf-8")
    assert "ssl_protocols       TLSv1.2 TLSv1.3;" in text
    assert "ssl_session_tickets off;" in text
    assert "http2 on;" in text
    assert "return 301 https://${IDP_SERVER_NAME}${IDP_HTTPS_PORT_SUFFIX}$request_uri;" in text
    assert "proxy_set_header X-Forwarded-Proto https;" in text
    assert "proxy_buffer_size 128k;" in text
    assert "location ~ ^/(health|metrics)" in text
    assert "return 404;" in text
    assert "listen 127.0.0.1:8080;" in text
    assert "proxy_pass http://keycloak:9000/health/ready;" in text


def test_realm_template_security_contract() -> None:
    realm = json.loads(IDP_REALM_TEMPLATE.read_text(encoding="utf-8"))
    assert realm["realm"] == "chimera-test"
    assert realm["enabled"] is True
    assert realm["registrationAllowed"] is False
    assert realm["loginWithEmailAllowed"] is False
    assert realm["verifyEmail"] is False
    assert realm["bruteForceProtected"] is True
    assert realm["users"] == []

    clients = {c["clientId"]: c for c in realm["clients"]}
    assert set(clients) == {"chimera-server", "manticore-server"}

    secrets_seen = set()
    for client_id, client in clients.items():
        assert client["protocol"] == "openid-connect"
        assert client["enabled"] is True
        assert client["publicClient"] is False
        assert client["standardFlowEnabled"] is True
        assert client["implicitFlowEnabled"] is False
        assert client["directAccessGrantsEnabled"] is False
        assert client["serviceAccountsEnabled"] is False
        assert client["fullScopeAllowed"] is False
        assert client["attributes"]["pkce.code.challenge.method"] == "S256"
        assert client["attributes"]["id.token.signed.response.alg"] == "RS256"
        assert client["secret"].startswith("__") and client["secret"].endswith("__"), client_id
        secrets_seen.add(client["secret"])
        for uri in client["redirectUris"]:
            assert "*" not in uri
            assert uri.endswith("/auth/oidc/callback")
        assert "*" not in client["attributes"]["post.logout.redirect.uris"]
    assert len(secrets_seen) == 2


def test_idp_env_example_systemd_and_doc_contract() -> None:
    env_text = IDP_ENV_EXAMPLE.read_text(encoding="utf-8")
    for secret_key in (
        "IDP_POSTGRES_PASSWORD",
        "KC_BOOTSTRAP_ADMIN_PASSWORD",
        "CHIMERA_OIDC_CLIENT_SECRET",
        "MANTICORE_OIDC_CLIENT_SECRET",
    ):
        assert f"{secret_key}=\n" in env_text or env_text.endswith(f"{secret_key}=")

    systemd_text = IDP_SYSTEMD.read_text(encoding="utf-8")
    assert "Requires=docker.service" in systemd_text
    assert "deploy/idp/docker-compose.yml" in systemd_text
    assert "/etc/chimera-idp/idp.env" in systemd_text

    doc_text = IDP_DOC.read_text(encoding="utf-8")
    assert "kcadm.sh" in doc_text
    assert "enabled=false" in doc_text
    assert "pg_dump -U keycloak -Fc keycloak" in doc_text
    assert "sub" in doc_text
    assert "test.noemail" in doc_text
    assert " -k " not in doc_text and "--insecure" not in doc_text

    for path in (IDP_COMPOSE, IDP_NGINX, IDP_REALM_TEMPLATE, IDP_ENV_EXAMPLE, IDP_SYSTEMD, IDP_DOC):
        rel = path.relative_to(ROOT).as_posix()
        assert not check_forbidden_files.is_forbidden(rel), rel


def test_validate_idp_env_valid_and_tls(tmp_path: Path) -> None:
    env = _valid_idp_env(tmp_path)
    _generate_cert_pair(tmp_path, env["IDP_SERVER_NAME"])
    assert check_idp_deploy.validate_idp_env(env, check_cert_files=True) == []


def test_validate_idp_env_rejects_weak_duplicate_and_internal_paths(tmp_path: Path) -> None:
    env = _valid_idp_env(tmp_path)
    env["MANTICORE_OIDC_CLIENT_SECRET"] = env["CHIMERA_OIDC_CLIENT_SECRET"]
    env["IDP_POSTGRES_PASSWORD"] = "short"
    env["KC_BOOTSTRAP_ADMIN_PASSWORD"] = "changeme-123456"
    env["CHIMERA_SERVER_NAME"] = env["IDP_SERVER_NAME"]
    env["IDP_TLS_CERT_PATH"] = str(ROOT / "deploy" / "idp" / "fullchain.pem")
    env["IDP_TLS_KEY_PATH"] = str(ROOT / "deploy" / "idp" / "privkey.pem")
    env["IDP_RENDERED_REALM_PATH"] = str(ROOT / "deploy" / "idp" / "realm.json")

    errors = check_idp_deploy.validate_idp_env(env, check_cert_files=False)
    joined = "\n".join(errors)
    assert "должны быть различными" in joined
    assert "IDP_POSTGRES_PASSWORD" in joined
    assert "KC_BOOTSTRAP_ADMIN_PASSWORD" in joined
    assert "попарно различными" in joined
    assert joined.count("не должен храниться внутри репозитория") == 3
    assert env["CHIMERA_OIDC_CLIENT_SECRET"] not in joined
    assert env["IDP_POSTGRES_PASSWORD"] not in joined


def test_validate_idp_env_rejects_localhost_and_wildcard(tmp_path: Path) -> None:
    env = _valid_idp_env(tmp_path)
    env["IDP_SERVER_NAME"] = "localhost"
    env["CHIMERA_SERVER_NAME"] = "*.lan.example"
    errors = check_idp_deploy.validate_idp_env(env)
    joined = "\n".join(errors)
    assert "IDP_SERVER_NAME" in joined
    assert "CHIMERA_SERVER_NAME" in joined


def test_render_test_realm_and_guards(tmp_path: Path) -> None:
    env = _valid_idp_env(tmp_path)
    env["CHIMERA_HTTPS_PORT_SUFFIX"] = ":8443"
    out = tmp_path / "rendered" / "realm-chimera-test.json"
    written = check_idp_deploy.render_test_realm(env, out)
    assert written == out
    payload = out.read_text(encoding="utf-8")
    assert "__" not in payload
    data = json.loads(payload)
    clients = {c["clientId"]: c for c in data["clients"]}
    assert clients["chimera-server"]["secret"] == env["CHIMERA_OIDC_CLIENT_SECRET"]
    assert clients["manticore-server"]["secret"] == env["MANTICORE_OIDC_CLIENT_SECRET"]
    assert clients["chimera-server"]["redirectUris"] == [
        "https://chimera-test.lan.example:8443/auth/oidc/callback"
    ]
    assert clients["manticore-server"]["redirectUris"] == [
        "https://manticore-test.lan.example/auth/oidc/callback"
    ]

    with pytest.raises(ValueError, match="внутри репозитория"):
        check_idp_deploy.render_test_realm(env, ROOT / "deploy" / "idp" / "rendered.json")

    bad_env = dict(env)
    bad_env["MANTICORE_OIDC_CLIENT_SECRET"] = bad_env["CHIMERA_OIDC_CLIENT_SECRET"]
    blocked_out = tmp_path / "should-not-exist.json"
    with pytest.raises(ValueError, match="не прошла проверку"):
        check_idp_deploy.render_test_realm(bad_env, blocked_out)
    assert not blocked_out.exists()


def test_cli_exit_codes_and_no_secret_leak(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert check_idp_deploy.main(["--env-file", str(tmp_path / "missing.env")]) == 2

    env = _valid_idp_env(tmp_path)
    _generate_cert_pair(tmp_path, env["IDP_SERVER_NAME"])
    env_file = tmp_path / "idp.env"
    env_file.write_text("\n".join(f"{k}={v}" for k, v in env.items()) + "\n", encoding="utf-8")
    realm_out = tmp_path / "out-realm.json"
    rc = check_idp_deploy.main(
        ["--env-file", str(env_file), "--check-cert-files", "--render-realm", str(realm_out)]
    )
    assert rc == 0
    assert realm_out.is_file()
    out, err = capsys.readouterr()
    for secret in (
        env["IDP_POSTGRES_PASSWORD"],
        env["KC_BOOTSTRAP_ADMIN_PASSWORD"],
        env["CHIMERA_OIDC_CLIENT_SECRET"],
        env["MANTICORE_OIDC_CLIENT_SECRET"],
    ):
        assert secret not in out and secret not in err

    bad_file = tmp_path / "bad.env"
    bad_env = dict(env)
    bad_env["IDP_POSTGRES_PASSWORD"] = "weak"
    bad_file.write_text("\n".join(f"{k}={v}" for k, v in bad_env.items()) + "\n", encoding="utf-8")
    assert check_idp_deploy.main(["--env-file", str(bad_file)]) == 1
