"""Тесты понятных ошибок, системной диагностики и безопасного восстановления (Этап 18)."""

from __future__ import annotations

import hashlib
import sqlite3
from dataclasses import replace
from pathlib import Path
from unittest.mock import Mock

import pytest
from flask import Flask, abort
from flask.testing import FlaskClient
from sqlalchemy import select
from sqlalchemy.exc import OperationalError, SQLAlchemyError

from chimera.core.audit import AuditLog
from chimera.core.config import load_settings
from chimera.core.db import Database
from chimera.core.local_profile import own_local_profile
from chimera.core.permissions import Role
from chimera.core.redaction import sanitize_diagnostic_text
from chimera.desktop import (
    CONFIG_FILENAME,
    ClientConfig,
    ClientConfigError,
    ClientMode,
    save_client_config,
)
from chimera.desktop.chooser_web import create_chooser_app
from chimera.desktop.launcher import DesktopController
from chimera.services import diagnostics as diagnostics_service
from chimera.web import _register_error_handlers, create_app
from tests.conftest import World, csrf, login


def test_redaction_strips_pii_secrets_paths_sql_and_tracebacks() -> None:
    raw = (
        "Ошибка подключения postgresql+psycopg://chimera:SuperPass123@db.internal:5432/chimera "
        "DATABASE_URL=postgresql+psycopg://u:p@host/db "
        "SECRET_KEY=top-secret-key DATA_ENCRYPTION_KEY=enc-key BLIND_INDEX_KEY=idx-key "
        "Authorization: Bearer abc.def.ghi Basic dXNlcjpwYXNz "
        "cookie=chimera_session=sess123456 password=MyPassword! "
        "gAAAAABk1234567890abcdefghijklmnop== "
        "email=ivan.petrov@example.ru snils=123-456-789 01 passport=4510 123456 "
        "phone=+7 (999) 123-45-67 "
        "userdir=C:\\Users\\Ivan\\AppData\\Local\\Chimera\\chimera.db "
        "sysdir=/var/lib/chimera/chimera.db winfile=D:\\data\\secret.key "
        "SELECT id, full_name FROM users WHERE id = 1\n"
        "Traceback (most recent call last):\n"
        '  File "/opt/chimera/app.py", line 10, in boom\n'
        "    raise RuntimeError('secret-in-trace')\n"
    )
    cleaned = sanitize_diagnostic_text(raw)
    for forbidden in (
        "SuperPass123",
        "top-secret-key",
        "enc-key",
        "idx-key",
        "abc.def.ghi",
        "dXNlcjpwYXNz",
        "sess123456",
        "MyPassword!",
        "gAAAAABk1234567890abcdefghijklmnop",
        "ivan.petrov@example.ru",
        "123-456-789 01",
        "4510 123456",
        "999) 123-45-67",
        "Ivan",
        "chimera.db",
        "secret.key",
        "SELECT id, full_name FROM users",
        "Traceback",
        "secret-in-trace",
        "/opt/chimera/app.py",
    ):
        assert forbidden not in cleaned, f"Leaked {forbidden!r} in {cleaned!r}"
    assert "<USER_PROFILE>" in cleaned
    assert "<PATH>" in cleaned
    assert "<fernet-redacted>" in cleaned
    assert "<phone-redacted>" in cleaned
    assert "<sql-redacted>" in cleaned
    assert "<traceback-redacted>" in cleaned


def test_web_error_handlers_401_403_404_408_500_503_are_safe_and_consistent(
    tmp_path: Path,
) -> None:
    secret_marker = "internal-sql-and-secret-marker-987"
    settings = load_settings(
        {
            "CHIMERA_MODE": "desktop-local",
            "CHIMERA_DATA_DIR": str(tmp_path),
            "APP_DEBUG": "0",
        },
        require_secrets=True,
    )
    local_app = create_app(settings)
    local_app.config["TESTING"] = False
    local_app.config["PROPAGATE_EXCEPTIONS"] = False

    @local_app.route("/_test/err/<int:code>", methods=["GET", "POST"])
    def _err(code: int) -> str:
        abort(code)

    @local_app.route("/_test/boom", methods=["GET", "POST"])
    def _boom() -> str:
        msg = f"{secret_marker} SELECT * FROM users C:\\Users\\Secret\\db"  # noqa: S608
        raise RuntimeError(msg)

    @local_app.route("/_test/db-down", methods=["GET"])
    def _db_down() -> str:
        raise OperationalError("SELECT 1", {}, sqlite3.OperationalError(secret_marker))

    @local_app.route("/_test/db-err", methods=["GET"])
    def _db_err() -> str:
        msg = f"INSERT INTO users VALUES ('{secret_marker}')"  # noqa: S608
        raise SQLAlchemyError(msg)

    try:
        c = local_app.test_client()
        for code, expected_text in (
            (401, "Войти снова"),
            (403, "Доступ запрещён"),
            (404, "Страница не найдена"),
            (408, "Превышено время ожидания"),
            (500, "Не удалось выполнить запрос"),
            (503, "Повторить"),
        ):
            resp = c.get(f"/_test/err/{code}")
            assert resp.status_code == code
            body = resp.get_data(as_text=True)
            assert expected_text in body
            assert "Traceback" not in body
            assert "Открыть диагностику" not in body

        # Необработанное исключение: 500 без стектрейса, SQL, путей и секретов.
        boom_res = c.get("/_test/boom")
        assert boom_res.status_code == 500
        boom_body = boom_res.get_data(as_text=True)
        assert "Ошибка приложения" in boom_body
        assert secret_marker not in boom_body
        assert "Traceback" not in boom_body
        assert "SELECT" not in boom_body
        assert "C:\\Users\\Secret" not in boom_body

        # POST 500 содержит предупреждение о проверке результата перед повтором.
        csrf_token = csrf(c, "/login")
        boom_post = c.post("/_test/boom", data={"csrf_token": csrf_token})
        assert boom_post.status_code == 500
        assert "Проверьте результат" in boom_post.get_data(as_text=True)

        # Ошибка БД возвращает 503/500 без раскрытия деталей.
        down_res = c.get("/_test/db-down")
        assert down_res.status_code == 503
        assert secret_marker not in down_res.get_data(as_text=True)

        db_err_res = c.get("/_test/db-err")
        assert db_err_res.status_code == 500
        assert secret_marker not in db_err_res.get_data(as_text=True)

        # Диагностический буфер хранит только отредактированные события без маркера секрета.
        entries = local_app.extensions["chimera.diagnostics"].entries()
        assert any("RuntimeError" in entry.message for entry in entries)
        assert all(secret_marker not in entry.message for entry in entries)
    finally:
        local_app.extensions["chimera.db"].dispose()


def test_server_mode_operational_error_hides_details(
    app: Flask, world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    from chimera.core.config import AppMode

    server_app = Flask(
        "chimera_test_server",
        template_folder=app.template_folder,
        static_folder=app.static_folder,
    )
    server_app.config["SECRET_KEY"] = "test-secret"
    server_app.config["TESTING"] = False
    server_app.config["PROPAGATE_EXCEPTIONS"] = False
    server_settings = replace(app.extensions["chimera.settings"], mode=AppMode.SERVER)
    server_app.extensions["chimera.settings"] = server_settings
    server_app.extensions["chimera.diagnostics"] = diagnostics_service.DiagnosticBuffer()
    server_app.jinja_env.globals.update(
        app_metadata={"name": "Chimera", "github_url": "", "developer_name": ""},
        app_version="0.1.0",
        current_user=None,
        current_org=None,
        user_organizations=[],
        acting=None,
        ctx=None,
        SP=type("SP", (), {"DIAGNOSTICS_VIEW": "system.diagnostics.view"}),
        csrf_token=lambda: "t",
        csrf_field_name="csrf_token",
    )
    # Регистрируем только минимальные маршруты для url_for в base.html/error.html.
    server_app.add_url_rule("/", endpoint="main.dashboard", view_func=lambda: "ok")
    server_app.add_url_rule("/login", endpoint="auth.login", view_func=lambda: "ok")
    _register_error_handlers(server_app)

    secret = "pg-host-and-password-secret"

    @server_app.route("/_test/server-db-down", methods=["GET"])
    def _server_db_down() -> str:
        raise OperationalError(
            "SELECT 1", {}, Exception(f"postgresql://u:{secret}@db:5432/chimera")
        )

    c = server_app.test_client()
    res = c.get("/_test/server-db-down")
    assert res.status_code == 503
    body = res.get_data(as_text=True)
    assert "База данных временно недоступна" in body
    assert secret not in body
    assert "Traceback" not in body


def test_enhanced_form_401_403_400_and_logout_recovery(client: FlaskClient, world: World) -> None:
    # Неавторизованный POST с X-Chimera-Form: 1 при пустой сессии и отсутствующем/устаревшем CSRF
    # получает 401 (со ссылкой «Войти снова»), а не 400.
    stale_csrf = client.post(
        "/admin/divisions",
        data={"csrf_token": "stale-token", "name": "Тестовое отделение", "kind": "division"},
        headers={"X-Chimera-Form": "1"},
    )
    assert stale_csrf.status_code == 401
    stale_body = stale_csrf.get_data(as_text=True)
    assert "Войти снова" in stale_body
    assert "Сессия завершена" in stale_body

    missing_csrf = client.post(
        "/admin/divisions",
        data={"name": "Тестовое отделение", "kind": "division"},
        headers={"X-Chimera-Form": "1"},
    )
    assert missing_csrf.status_code == 401

    # На публичных маршрутах входа/регистрации отсутствие CSRF остаётся 400.
    login_no_csrf = client.post(
        "/login",
        data={"username": "col.curator", "password": "wrong"},
        headers={"X-Chimera-Form": "1"},
    )
    assert login_no_csrf.status_code == 400

    # Неавторизованный POST с X-Chimera-Form: 1 и валидным CSRF также получает 401 вместо 302.
    token = csrf(client, "/login")
    expired = client.post(
        "/admin/divisions",
        data={"csrf_token": token, "name": "Тестовое отделение", "kind": "division"},
        headers={"X-Chimera-Form": "1"},
    )
    assert expired.status_code == 401
    expired_body = expired.get_data(as_text=True)
    assert "Войти снова" in expired_body
    assert "Сессия завершена" in expired_body

    # Выход при уже истёкшей сессии не должен падать с 400 из-за отсутствия CSRF.
    expired_logout = client.post("/logout")
    assert expired_logout.status_code == 302
    assert "/login" in expired_logout.headers["Location"]

    # Для авторизованного пользователя CSRF на /logout и защищённых формах остаётся обязательным.
    login(client, world.college.users[Role.CURATOR].username)
    assert client.post("/logout").status_code == 400
    assert (
        client.post(
            "/admin/divisions",
            data={"name": "X", "kind": "division"},
            headers={"X-Chimera-Form": "1"},
        ).status_code
        == 400
    )
    assert client.post("/logout", data={"csrf_token": csrf(client, "/")}).status_code == 302

    # forms.js сохраняет непарольные поля при 401/403/400/ошибках сети и очищает только пароли.
    forms_js = (
        Path(__file__).resolve().parents[1] / "chimera" / "static" / "js" / "forms.js"
    ).read_text(encoding="utf-8")
    assert "preserveFormOnError" in forms_js
    assert "result.status === 401" in forms_js
    assert "result.status === 403" in forms_js
    assert "result.status === 400" in forms_js
    assert "clearPasswords(form)" in forms_js
    assert "Войти снова" in forms_js


def test_admin_diagnostics_access_control_redaction_and_export(
    app: Flask, database: Database, world: World
) -> None:
    buffer = app.extensions["chimera.diagnostics"]
    buffer.record(
        "ERROR",
        "web",
        "Сбой password=SuperSecret99 email=student@example.ru snils=123-456-789 01 "
        "C:\\Users\\Admin\\file.txt SELECT * FROM users Traceback (most recent call last): boom",
    )

    anon = app.test_client()
    assert anon.get("/admin/diagnostics").status_code == 302
    assert anon.get("/admin/diagnostics/export").status_code == 302

    for role in list(Role):
        c = app.test_client()
        login(c, world.college.users[role].username)
        assert c.get("/admin/diagnostics").status_code == 403, role
        assert c.get("/admin/diagnostics/export").status_code == 403, role

    root = app.test_client()
    login(root, world.superadmin.username)
    resp = root.get("/admin/diagnostics?level=ERROR")
    assert resp.status_code == 200
    html = resp.get_data(as_text=True)
    assert "Системная диагностика" in html
    assert '<td class="nowrap">' in html
    assert '<span class="badge badge-danger">ERROR</span>' in html
    assert "Телеметрия и отправка журналов во внешние сервисы отключены" in html
    for leaked in (
        "SuperSecret99",
        "student@example.ru",
        "123-456-789 01",
        "Admin\\file.txt",
        "SELECT * FROM users",
        "Traceback (most recent call last)",
    ):
        assert leaked not in html
    assert "<script>" not in html.lower()
    assert "onclick=" not in html.lower()

    # Экспорт отчёта и аудит.
    export = root.get("/admin/diagnostics/export?level=ERROR")
    assert export.status_code == 200
    assert export.mimetype == "text/plain"
    assert "attachment" in export.headers["Content-Disposition"]
    report = export.get_data(as_text=True)
    assert "отчёт диагностики" in report.lower()
    assert "Телеметрия и внешняя отправка журналов: отключены" in report
    assert "SuperSecret99" not in report
    assert "student@example.ru" not in report

    with database.transaction() as s:
        audit_rows = s.scalars(
            select(AuditLog).where(AuditLog.action == "diagnostics.exported")
        ).all()
        assert len(audit_rows) == 1

    # В режиме «работать как» системная диагностика закрыта.
    switch = root.post(
        "/admin/act-as",
        data={
            "csrf_token": csrf(root, "/admin/act-as"),
            "role": "curator",
            "subject_user_id": world.college.users[Role.CURATOR].id,
        },
    )
    assert switch.status_code == 302
    assert root.get("/admin/diagnostics").status_code == 403


def test_diagnostics_handles_db_unavailable_snapshot(
    app: Flask, database: Database, world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    c = app.test_client()
    login(c, world.superadmin.username)
    with database.transaction() as s:
        ctx = replace(world.ctx(s, world.college, Role.ADMIN), is_superadmin=True)
    monkeypatch.setattr(
        database.engine,
        "connect",
        Mock(side_effect=OperationalError("SELECT 1", {}, Exception("secret-conn-str"))),
    )
    snap = diagnostics_service.get_snapshot(
        ctx,
        database,
        app.extensions["chimera.settings"],
        app.extensions["chimera.diagnostics"],
    )
    assert snap.db_ok is False
    assert snap.schema_up_to_date is False
    assert snap.telemetry_enabled is False


def test_remote_mode_offline_recovery_and_help_panel(tmp_path: Path) -> None:
    cfg_dir = tmp_path / "cfg"
    save_client_config(
        cfg_dir,
        ClientConfig(
            mode=ClientMode.SERVER,
            server_url="https://chimera-test.lan.example",
            remember=True,
        ),
    )
    online = False

    def verifier(_url: str) -> None:
        if not online:
            raise ClientConfigError("Нет связи с сервером организации.")

    navigated: list[str] = []
    controller = DesktopController(
        config_dir=cfg_dir,
        data_dir=cfg_dir,
        server_verifier=verifier,
        on_navigate=navigated.append,
    )
    decision = controller.initial_screen()
    assert decision.show_error is True
    assert sorted(p.name for p in cfg_dir.iterdir()) == [CONFIG_FILENAME]

    state = controller.get_connection_state()
    assert state["mode"] == "server"
    assert state["help_title"] == "Как восстановить подключение"
    assert isinstance(state["help_steps"], list) and len(state["help_steps"]) >= 3
    joined_steps = " ".join(str(s) for s in state["help_steps"])
    assert "SQLite" not in joined_steps
    assert "PostgreSQL" not in joined_steps
    assert "Traceback" not in joined_steps

    ui_app = create_chooser_app(controller, authority="127.0.0.1:59710")
    ui_client = ui_app.test_client()
    origin = "http://127.0.0.1:59710"
    error_html = ui_client.get("/connection_error.html", base_url=origin).get_data(as_text=True)
    assert 'id="retry-button"' in error_html
    assert 'id="change-mode-button"' in error_html
    assert 'id="help-button"' in error_html
    assert "Открыть справку" in error_html
    assert 'id="recovery-help"' in error_html

    # Восстановление связи не создаёт локальную SQLite.
    online = True
    retry = controller.retry_connection()
    assert retry["ok"] is True
    assert retry["target_url"] == "https://chimera-test.lan.example"
    assert navigated == ["https://chimera-test.lan.example"]
    assert sorted(p.name for p in cfg_dir.iterdir()) == [CONFIG_FILENAME]


def test_local_corrupted_sqlite_shows_clear_error_without_modifying_file(tmp_path: Path) -> None:
    profile = tmp_path / "profile"
    profile.mkdir()
    save_client_config(profile, ClientConfig(mode=ClientMode.LOCAL, remember=True))
    db_path = profile / "chimera.db"
    corrupted_bytes = b"NOT-A-VALID-SQLITE-DATABASE-FILE-" * 32
    db_path.write_bytes(corrupted_bytes)
    before_hash = hashlib.sha256(db_path.read_bytes()).hexdigest()

    controller = DesktopController(config_dir=profile, data_dir=profile)
    decision = controller.initial_screen()
    assert decision.show_error is True
    assert decision.error is not None
    assert "SQLite" in decision.error or "баз" in decision.error.lower()
    assert "Traceback" not in decision.error
    assert str(profile) not in decision.error

    # Никакого автопересоздания, усечения или «авторемонта».
    assert db_path.exists()
    assert hashlib.sha256(db_path.read_bytes()).hexdigest() == before_hash
    state = controller.get_connection_state()
    assert state["mode"] == "local"
    assert state["help_title"] == "Как восстановить работу на этом компьютере"
    controller.shutdown()


def test_local_locked_sqlite_shows_clear_error_and_recovers_after_unlock(tmp_path: Path) -> None:
    profile = tmp_path / "profile"
    profile.mkdir()
    save_client_config(profile, ClientConfig(mode=ClientMode.LOCAL, remember=True))

    # Инициализируем рабочий локальный профиль.
    first = DesktopController(config_dir=profile, data_dir=profile)
    initial = first.initial_screen()
    assert initial.show_error is False
    first.shutdown()

    db_path = profile / "chimera.db"
    assert db_path.is_file()
    before_hash = hashlib.sha256(db_path.read_bytes()).hexdigest()

    # Удерживаем блокировку профиля от другого процесса.
    settings = load_settings(
        {"CHIMERA_MODE": "desktop-local", "CHIMERA_DATA_DIR": str(profile)},
        require_secrets=False,
    )
    second = DesktopController(config_dir=profile, data_dir=profile)
    with own_local_profile(settings):
        blocked = second.initial_screen()
        assert blocked.show_error is True
        assert blocked.error is not None
        assert "уже открыт" in blocked.error or "занят" in blocked.error.lower()
        assert "Traceback" not in blocked.error
        assert str(profile) not in blocked.error
        assert hashlib.sha256(db_path.read_bytes()).hexdigest() == before_hash

    # После снятия блокировки повторный запуск проходит успешно.
    recovered = second.retry_connection()
    assert recovered["ok"] is True
    second.shutdown()
