"""Паритетные интеграционные тесты SQLite и PostgreSQL 16 (Этап 17)."""

from __future__ import annotations

import os
import shutil
import subprocess
import threading
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path

import psycopg
import pytest
from alembic import command
from alembic.autogenerate import compare_metadata
from alembic.runtime.migration import MigrationContext
from cryptography.fernet import Fernet
from psycopg import pq, sql
from sqlalchemy import (
    Column,
    Integer,
    MetaData,
    String,
    Table,
    func,
    select,
    text,
)
from sqlalchemy.engine import make_url
from sqlalchemy.exc import IntegrityError, OperationalError, StatementError
from sqlalchemy.orm import Session

from chimera.core import crypto
from chimera.core.audit import AuditLog
from chimera.core.config import Settings, load_settings
from chimera.core.context import FieldErrors, NotFound, ServiceContext, ServiceError
from chimera.core.crypto import EncryptedString, FieldCipher, normalize_digits
from chimera.core.db import Base, Database, is_unique_violation, utcnow
from chimera.core.migrations import alembic_config, schema_state, upgrade_head
from chimera.core.permissions import Role
from chimera.core.security import hash_password
from chimera.core.tenancy import TenancyError, bind_organization, unscoped
from chimera.core.terms import OrgType
from chimera.models import (
    AccessRequest,
    AccessRequestStatus,
    Division,
    DivisionKind,
    Membership,
    Organization,
    User,
    UserIdentity,
    UserStatus,
)
from chimera.services import audit_log, auth, backup, organizations, users
from tests.conftest import PASSWORD, TEST_KEY, World


def _pg_libpq_env(database_url: str, *, dbname: str | None = None) -> dict[str, str]:
    url = make_url(database_url)
    _, connect_args = url.get_dialect()().create_connect_args(url)
    libpq_env = {
        option.keyword.decode("ascii"): option.envvar.decode("ascii")
        for option in pq.Conninfo.get_defaults()
        if option.keyword and option.envvar
    }
    env = dict(os.environ)
    for name, value in connect_args.items():
        if name in libpq_env:
            env[libpq_env[name]] = str(value)
    if dbname is not None:
        env["PGDATABASE"] = dbname
    return env


def _run_pg_admin(database_url: str, statements: list[sql.Composed]) -> None:
    url = make_url(database_url)
    _, connect_args = url.get_dialect()().create_connect_args(url)
    connect_args["dbname"] = "postgres"
    if url.host:
        connect_args["hostaddr"] = url.host
    with psycopg.connect(**connect_args, autocommit=True) as conn:
        for stmt in statements:
            conn.execute(stmt)


# --- 1. Alembic и совпадение метаданных -----------------------------------------------


def test_parity_schema_head_and_roundtrip(database: Database, tmp_path: Path) -> None:
    state = schema_state(database.engine, database.url)
    assert state.up_to_date and state.current == "0005"
    with database.engine.connect() as conn:
        diff = compare_metadata(
            MigrationContext.configure(conn, opts={"compare_type": True}),
            Base.metadata,
        )
    assert diff == []

    if database.dialect == "sqlite":
        target_url = f"sqlite:///{(tmp_path / 'mig-parity.db').as_posix()}"
        temp_db = Database(target_url)
        try:
            with temp_db.engine.connect() as conn:
                cfg = alembic_config(target_url)
                cfg.attributes["connection"] = conn
                command.upgrade(cfg, "head")
                command.downgrade(cfg, "base")
                command.upgrade(cfg, "head")
                assert (
                    compare_metadata(
                        MigrationContext.configure(conn, opts={"compare_type": True}),
                        Base.metadata,
                    )
                    == []
                )
            assert schema_state(temp_db.engine, target_url).up_to_date
        finally:
            temp_db.dispose()
        return

    temp_name = "chimera_mig_parity"
    _run_pg_admin(
        database.url,
        [
            sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(temp_name)),
            sql.SQL("CREATE DATABASE {}").format(sql.Identifier(temp_name)),
        ],
    )
    target_url = (
        make_url(database.url).set(database=temp_name).render_as_string(hide_password=False)
    )
    temp_db = Database(target_url)
    try:
        with temp_db.engine.connect() as conn:
            cfg = alembic_config(target_url)
            cfg.attributes["connection"] = conn
            command.upgrade(cfg, "head")
            command.downgrade(cfg, "base")
            command.upgrade(cfg, "head")
            assert (
                compare_metadata(
                    MigrationContext.configure(conn, opts={"compare_type": True}),
                    Base.metadata,
                )
                == []
            )
        assert schema_state(temp_db.engine, target_url).up_to_date
    finally:
        temp_db.dispose()
        _run_pg_admin(
            database.url,
            [sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(temp_name))],
        )


# --- 2. Constraints, FK, ON DELETE и CHECK enum ---------------------------------------


def test_parity_foreign_keys_uniques_and_enum_checks(
    database: Database, session: Session, world: World
) -> None:
    bind_organization(session, world.college.organization.id)

    # FK: несуществующий user_id отклоняется.
    with pytest.raises(IntegrityError), session.begin_nested():
        session.add(
            Membership(
                user_id=99999999,
                organization_id=world.college.organization.id,
                role=Role.VIEWER,
            )
        )
        session.flush()

    # UNIQUE: users.username.
    with pytest.raises(IntegrityError) as user_exc, session.begin_nested():
        session.add(
            User(
                username="col.admin",
                full_name="Дубликат",
                password_hash=hash_password(PASSWORD),
            )
        )
        session.flush()
    assert is_unique_violation(user_exc.value)

    # UNIQUE: memberships(user_id, organization_id).
    with pytest.raises(IntegrityError) as member_exc, session.begin_nested():
        session.add(
            Membership(
                user_id=world.college.users[Role.CURATOR].id,
                organization_id=world.college.organization.id,
                role=Role.VIEWER,
            )
        )
        session.flush()
    assert is_unique_violation(member_exc.value)

    # UNIQUE: divisions(organization_id, parent_id, name) при непустом parent_id.
    parent = Division(kind=DivisionKind.DIVISION, name="Отделение ИТ")
    session.add(parent)
    session.flush()
    session.add(
        Division(kind=DivisionKind.DEPARTMENT, parent_id=parent.id, name="ЦК программирования")
    )
    session.flush()
    with pytest.raises(IntegrityError) as div_exc, session.begin_nested():
        session.add(
            Division(
                kind=DivisionKind.DEPARTMENT,
                parent_id=parent.id,
                name="ЦК программирования",
            )
        )
        session.flush()
    assert is_unique_violation(div_exc.value)

    # CHECK enum_column: недопустимое значение статуса отклоняется обеими СУБД.
    with pytest.raises(IntegrityError), session.begin_nested():
        session.execute(
            text("UPDATE users SET status = :bad WHERE id = :uid"),
            {"bad": "invalid_status", "uid": world.college.users[Role.VIEWER].id},
        )

    # ON DELETE SET NULL (division -> membership.division_id).
    curator_m = session.scalar(
        select(Membership).where(Membership.user_id == world.college.users[Role.CURATOR].id)
    )
    assert curator_m is not None
    curator_m.division_id = parent.id
    session.flush()
    session.execute(text("DELETE FROM divisions WHERE id = :did"), {"did": parent.id})
    session.expire_all()
    refreshed_m = session.get(Membership, curator_m.id)
    assert refreshed_m is not None and refreshed_m.division_id is None
    # Дочернее подразделение удалено по ON DELETE CASCADE.
    assert session.scalar(select(func.count(Division.id))) == 0

    # ON DELETE CASCADE (organization -> memberships/divisions) и SET NULL (audit_log).
    temp_org = Organization(name="Временная", short_name="ВР", org_type=OrgType.COLLEGE)
    session.add(temp_org)
    session.flush()
    bind_organization(session, temp_org.id)
    temp_div = Division(kind=DivisionKind.DIVISION, name="Удаляемое")
    session.add(temp_div)
    session.flush()
    temp_log = AuditLog(organization_id=temp_org.id, action="parity.cascade_check")
    session.add(temp_log)
    session.flush()
    temp_org_id, temp_div_id, temp_log_id = temp_org.id, temp_div.id, temp_log.id
    session.execute(text("DELETE FROM organizations WHERE id = :oid"), {"oid": temp_org_id})
    session.expire_all()
    assert session.scalar(unscoped(select(Division.id).where(Division.id == temp_div_id))) is None
    kept_log = session.get(AuditLog, temp_log_id)
    assert kept_log is not None and kept_log.organization_id is None

    # user_identities: UNIQUE(issuer, subject), UNIQUE(user_id, issuer),
    # CASCADE / SET NULL и users.session_version.
    issuer = "https://idp-test.lan.example/realms/chimera-test"
    u_temp = User(
        username="oidc.temp",
        full_name="Временный OIDC",
        password_hash="!oidc-only",
    )
    u_linker = User(
        username="oidc.linker",
        full_name="Администратор привязки",
        password_hash=hash_password(PASSWORD),
    )
    session.add_all([u_temp, u_linker])
    session.flush()
    assert u_temp.session_version == 1

    ident = UserIdentity(
        user_id=u_temp.id,
        issuer=issuer,
        subject="sub-parity-001",
        linked_by_user_id=u_linker.id,
    )
    session.add(ident)
    session.flush()

    with pytest.raises(IntegrityError) as dup_sub_exc, session.begin_nested():
        session.add(UserIdentity(user_id=u_linker.id, issuer=issuer, subject="sub-parity-001"))
        session.flush()
    assert is_unique_violation(dup_sub_exc.value)

    with pytest.raises(IntegrityError) as dup_user_iss_exc, session.begin_nested():
        session.add(UserIdentity(user_id=u_temp.id, issuer=issuer, subject="sub-parity-002"))
        session.flush()
    assert is_unique_violation(dup_user_iss_exc.value)

    linker_id = u_linker.id
    temp_user_id = u_temp.id
    ident_id = ident.id
    session.execute(text("DELETE FROM users WHERE id = :uid"), {"uid": linker_id})
    session.expire_all()
    refreshed_ident = session.get(UserIdentity, ident_id)
    assert refreshed_ident is not None and refreshed_ident.linked_by_user_id is None

    session.execute(text("DELETE FROM users WHERE id = :uid"), {"uid": temp_user_id})
    session.expire_all()
    assert session.get(UserIdentity, ident_id) is None
    session.rollback()


# --- 3. UTCDateTime и часовые пояса ---------------------------------------------------


def test_parity_utc_datetime_and_range_queries(session: Session, world: World) -> None:
    msk = timezone(timedelta(hours=3))
    aware_msk = datetime(2026, 11, 15, 12, 30, 0, tzinfo=msk)
    expected_utc = datetime(2026, 11, 15, 9, 30, 0, tzinfo=UTC)

    user = session.get(User, world.college.users[Role.VIEWER].id)
    assert user is not None

    # Наивный datetime запрещён на обеих СУБД (SQLAlchemy оборачивает в StatementError).
    user.last_login_at = datetime(2026, 11, 15, 9, 30, 0)
    with pytest.raises(StatementError, match="часовым поясом"):
        session.flush()
    session.rollback()

    user = session.get(User, world.college.users[Role.VIEWER].id)
    assert user is not None
    user.last_login_at = aware_msk
    session.commit()
    session.expire_all()

    loaded = session.get(User, user.id)
    assert loaded is not None and loaded.last_login_at is not None
    assert loaded.last_login_at.tzinfo == UTC
    assert loaded.last_login_at == expected_utc

    lower = datetime(2026, 11, 15, 9, 29, 59, tzinfo=UTC)
    upper = datetime(2026, 11, 15, 9, 30, 1, tzinfo=UTC)
    found = session.scalar(
        select(User.id).where(
            User.id == user.id,
            User.last_login_at >= lower,
            User.last_login_at < upper,
        )
    )
    assert found == user.id


# --- 4. Шифрование, слепой индекс, ротация и маскирование аудита ----------------------


def test_parity_encrypted_fields_rotation_and_audit_mask(database: Database) -> None:
    old_key = Fernet.generate_key().decode()
    new_key = Fernet.generate_key().decode()
    crypto.configure(old_key, blind_index_key="parity-index-key")

    meta = MetaData()
    table = Table(
        "parity_secret_records",
        meta,
        Column("id", Integer, primary_key=True),
        Column("snils", EncryptedString()),
        Column("snils_index", String(64), index=True),
    )
    meta.create_all(database.engine)
    try:
        plain = "112-233-445 95"
        idx = crypto.blind_index("11223344595", normalize_digits)
        with Session(database.engine) as s:
            s.execute(table.insert().values(snils=plain, snils_index=idx))
            s.commit()
            raw = s.execute(text("SELECT snils FROM parity_secret_records")).scalar_one()
            assert plain not in raw
            row = s.execute(select(table.c.snils).where(table.c.snils_index == idx)).scalar_one()
            assert row == plain

        # Ротация ключей с сохранением общего blind_index_key.
        crypto.configure(f"{new_key},{old_key}", blind_index_key="parity-index-key")
        with Session(database.engine) as s:
            same_idx = crypto.blind_index(plain, normalize_digits)
            assert same_idx == idx
            assert (
                s.execute(select(table.c.snils).where(table.c.snils_index == same_idx)).scalar_one()
                == plain
            )
            rotated = FieldCipher(f"{new_key},{old_key}").rotate(
                s.execute(text("SELECT snils FROM parity_secret_records")).scalar_one()
            )
            assert FieldCipher(new_key).decrypt(rotated) == plain
    finally:
        crypto.configure(TEST_KEY)
        meta.drop_all(database.engine)


# --- 5. Кириллица в JSON-аудите и регистронезависимый поиск ---------------------------


def test_parity_cyrillic_json_audit_and_search(session: Session, world: World) -> None:
    ctx = world.ctx(session, world.college, Role.ADMIN)
    div = organizations.create_division(
        ctx, organizations.DivisionData(name="Отделение Ёлочка", kind="division")
    )
    organizations.update_division(
        ctx,
        div.id,
        organizations.DivisionData(name="Отделение Ёлочка (обновлённое)", kind="division"),
    )
    session.commit()

    raw_changes = session.execute(
        text("SELECT changes FROM audit_log WHERE action = 'division.updated'")
    ).scalar_one()
    raw_text = raw_changes if isinstance(raw_changes, str) else str(raw_changes)
    assert "Ёлочка" in raw_text

    # Поиск по кириллице во вложенном JSON работает в любом регистре на обеих СУБД.
    page = audit_log.search(ctx, audit_log.AuditFilter(query="отделение ёлочка"))
    assert page.total == 2  # division.created и division.updated

    # Поиск пользователей: буква Ё/ё и экранирование спецсимволов LIKE (% и _).
    users.create_member(
        ctx,
        users.NewUserData(
            username="yo.user",
            full_name="Ёжиков Пётр Семёнович",
            email="yo@example.org",
            password=PASSWORD,
            role="viewer",
        ),
    )
    session.commit()
    assert users.search_members(ctx, query="ёжиков", role=None, page=1).total == 1
    assert users.search_members(ctx, query="ЁЖИКОВ", role=None, page=1).total == 1
    assert users.search_members(ctx, query="100%_test", role=None, page=1).total == 0


# --- 6. Изоляция организаций на обеих СУБД --------------------------------------------


def test_parity_org_isolation(session: Session, world: World) -> None:
    uni_ctx = world.ctx(session, world.university, Role.ADMIN)
    uni_div = organizations.create_division(
        uni_ctx, organizations.DivisionData(name="Факультет Альфа", kind="division")
    )
    session.commit()

    col_ctx = world.ctx(session, world.college, Role.ADMIN)
    with pytest.raises(NotFound):
        organizations.get_division(col_ctx, uni_div.id)
    assert organizations.list_divisions(col_ctx) == []
    assert audit_log.search(col_ctx, audit_log.AuditFilter(query="альфа")).total == 0

    bind_organization(session, None)
    with pytest.raises(TenancyError):
        session.scalars(select(Division)).all()


# --- 7. SAVEPOINT и конкурентные записи -----------------------------------------------


def test_parity_savepoint_preserves_outer_transaction(session: Session, world: World) -> None:
    bind_organization(session, world.college.organization.id)
    valid = Division(kind=DivisionKind.DIVISION, name="Успешное отделение")
    session.add(valid)
    session.flush()
    with pytest.raises(IntegrityError), session.begin_nested():
        session.add(
            User(
                username="col.admin",
                full_name="Дубль",
                password_hash=hash_password(PASSWORD),
            )
        )
        session.flush()
    session.commit()
    assert (
        session.scalar(select(Division.id).where(Division.name == "Успешное отделение")) is not None
    )


def _run_two_threads(
    fn1: Callable[[], str],
    fn2: Callable[[], str],
) -> list[str]:
    barrier = threading.Barrier(2)

    def wrap(fn: Callable[[], str]) -> str:
        barrier.wait(timeout=5.0)
        return fn()

    with ThreadPoolExecutor(max_workers=2) as pool:
        f1 = pool.submit(wrap, fn1)
        f2 = pool.submit(wrap, fn2)
        return [f1.result(timeout=15.0), f2.result(timeout=15.0)]


def test_parity_concurrent_register_unique_username(database: Database, world: World) -> None:
    org_id = world.college.organization.id

    def attempt() -> str:
        s = database.session()
        try:
            auth.register(
                s,
                username="race.student",
                full_name="Тестов Тест Тестович",
                email="race@example.org",
                password=PASSWORD,
                organization_id=org_id,
                comment="parity",
                ip="127.0.0.1",
            )
            s.commit()
            return "ok"
        except FieldErrors:
            s.rollback()
            return "duplicate"
        except OperationalError as exc:
            # В SQLite при одновременном апгрейде двух read-транзакций допустим SQLITE_BUSY.
            s.rollback()
            if database.dialect == "sqlite" and "locked" in str(exc).lower():
                return "busy"
            raise
        finally:
            s.close()

    outcomes = _run_two_threads(attempt, attempt)
    assert outcomes.count("ok") == 1
    assert set(outcomes) <= {"ok", "duplicate", "busy"}
    with database.transaction() as s:
        assert s.scalar(select(func.count(User.id)).where(User.username == "race.student")) == 1


def test_parity_concurrent_approve_and_reject_request(database: Database, world: World) -> None:
    org_id = world.college.organization.id
    admin_id = world.college.users[Role.ADMIN].id
    with database.transaction() as s:
        pending_user = auth.register(
            s,
            username="pending.race",
            full_name="Заявкин Иван Иванович",
            email="pending@example.org",
            password=PASSWORD,
            organization_id=org_id,
            comment="test",
            ip="127.0.0.1",
        )
        req_id = s.scalar(select(AccessRequest.id).where(AccessRequest.user_id == pending_user.id))
        assert req_id is not None

    def approve_once() -> str:
        s = database.session()
        try:
            bind_organization(s, org_id)
            ctx = ServiceContext.build(
                s, role=Role.ADMIN, user_id=admin_id, username="col.admin", organization_id=org_id
            )
            users.approve_request(ctx, req_id, "curator")
            s.commit()
            return "ok"
        except ServiceError:
            s.rollback()
            return "already_decided"
        except OperationalError as exc:
            s.rollback()
            if database.dialect == "sqlite" and "locked" in str(exc).lower():
                return "busy"
            raise
        finally:
            s.close()

    outcomes = _run_two_threads(approve_once, approve_once)
    assert outcomes.count("ok") == 1
    assert set(outcomes) <= {"ok", "already_decided", "busy"}

    with database.transaction() as s:
        bind_organization(s, org_id)
        req = s.get(AccessRequest, req_id)
        assert req is not None and req.status is AccessRequestStatus.APPROVED
        assert (
            s.scalar(select(func.count(Membership.id)).where(Membership.user_id == pending_user.id))
            == 1
        )
        assert (
            s.scalar(select(func.count(AuditLog.id)).where(AuditLog.action == "request.approved"))
            == 1
        )


def test_parity_concurrent_division_unique_name(database: Database, world: World) -> None:
    org_id = world.college.organization.id
    admin_id = world.college.users[Role.ADMIN].id
    with database.transaction() as s:
        bind_organization(s, org_id)
        parent = Division(kind=DivisionKind.DIVISION, name="Базовое отделение")
        s.add(parent)
        s.flush()
        parent_id = parent.id

    def create_child(name: str) -> Callable[[], str]:
        def run() -> str:
            s = database.session()
            try:
                bind_organization(s, org_id)
                ctx = ServiceContext.build(
                    s,
                    role=Role.ADMIN,
                    user_id=admin_id,
                    username="col.admin",
                    organization_id=org_id,
                )
                organizations.create_division(
                    ctx,
                    organizations.DivisionData(name=name, kind="department", parent_id=parent_id),
                )
                s.commit()
                return "ok"
            except FieldErrors:
                s.rollback()
                return "duplicate"
            except OperationalError as exc:
                s.rollback()
                if database.dialect == "sqlite" and "locked" in str(exc).lower():
                    return "busy"
                raise
            finally:
                s.close()

        return run

    # Два разных подразделения создаются без потери данных (на SQLite допускается busy).
    distinct_outcomes = _run_two_threads(create_child("ЦК 1"), create_child("ЦК 2"))
    assert distinct_outcomes.count("ok") >= 1
    assert set(distinct_outcomes) <= {"ok", "busy"}

    # Два одинаковых подразделения: не более одного успеха.
    dup_outcomes = _run_two_threads(create_child("ЦК Дубль"), create_child("ЦК Дубль"))
    assert dup_outcomes.count("ok") == 1
    assert set(dup_outcomes) <= {"ok", "duplicate", "busy"}


# --- 8. Backup/restore и отсутствие авто-синхронизации --------------------------------


def test_parity_backup_and_restore_roundtrip(
    database: Database, session: Session, settings: Settings, world: World, tmp_path: Path
) -> None:
    ctx = world.ctx(session, world.college, Role.ADMIN)
    organizations.create_division(
        ctx, organizations.DivisionData(name="Отделение Бэкап Ё", kind="division")
    )
    session.commit()

    configured = replace(settings, backup_dir=tmp_path / "backups")
    root = replace(ctx, is_superadmin=True)
    created = backup.create_backup(root, database, configured)
    archive = configured.backup_dir / created.name
    assert archive.is_file() and created.size > 0

    if database.dialect == "sqlite":
        restored_path = tmp_path / "restored" / "chimera.db"
        restored_path.parent.mkdir(parents=True)
        shutil.copy2(archive, restored_path)
        restored_url = f"sqlite:///{restored_path.as_posix()}"
        restored_db = Database(restored_url)
        try:
            assert schema_state(restored_db.engine, restored_url).up_to_date
            with restored_db.transaction() as rs:
                bind_organization(rs, world.college.organization.id)
                assert (
                    rs.scalar(select(Division.name).where(Division.name == "Отделение Бэкап Ё"))
                    == "Отделение Бэкап Ё"
                )
                assert (
                    rs.scalar(
                        select(func.count(AuditLog.id)).where(AuditLog.action == "division.created")
                    )
                    == 1
                )
        finally:
            restored_db.dispose()
        return

    pg_restore = shutil.which("pg_restore")
    if pg_restore is None:
        pytest.skip("pg_restore отсутствует в PATH")
    restore_name = "chimera_restore_parity"
    _run_pg_admin(
        database.url,
        [
            sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(restore_name)),
            sql.SQL("CREATE DATABASE {}").format(sql.Identifier(restore_name)),
        ],
    )
    try:
        completed = subprocess.run(  # noqa: S603
            [pg_restore, "--no-owner", "--no-password", "-d", restore_name, str(archive)],
            env=_pg_libpq_env(database.url, dbname=restore_name),
            capture_output=True,
            text=True,
            check=False,
        )
        assert completed.returncode == 0, completed.stderr
        restored_url = (
            make_url(database.url).set(database=restore_name).render_as_string(hide_password=False)
        )
        restored_db = Database(restored_url)
        try:
            assert schema_state(restored_db.engine, restored_url).up_to_date
            with restored_db.transaction() as rs:
                bind_organization(rs, world.college.organization.id)
                assert (
                    rs.scalar(select(Division.name).where(Division.name == "Отделение Бэкап Ё"))
                    == "Отделение Бэкап Ё"
                )
                assert (
                    rs.scalar(
                        select(func.count(AuditLog.id)).where(AuditLog.action == "division.created")
                    )
                    == 1
                )
        finally:
            restored_db.dispose()
    finally:
        _run_pg_admin(
            database.url,
            [
                sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(
                    sql.Identifier(restore_name)
                )
            ],
        )


def test_desktop_local_profiles_never_auto_sync(tmp_path: Path) -> None:
    prof_a = tmp_path / "profile-a"
    prof_b = tmp_path / "profile-b"
    set_a = load_settings({"CHIMERA_MODE": "desktop-local", "CHIMERA_DATA_DIR": str(prof_a)})
    set_b = load_settings({"CHIMERA_MODE": "desktop-local", "CHIMERA_DATA_DIR": str(prof_b)})
    db_a = Database.from_settings(set_a)
    db_b = Database.from_settings(set_b)
    try:
        upgrade_head(db_a)
        upgrade_head(db_b)
        with db_a.transaction() as sa:
            org = Organization(name="Только A", short_name="A", org_type=OrgType.COLLEGE)
            sa.add(org)
            sa.flush()
            assert sa.scalar(select(func.count(Organization.id))) == 1
        with db_b.transaction() as sb:
            assert sb.scalar(select(func.count(Organization.id))) == 0
    finally:
        db_a.dispose()
        db_b.dispose()
        # Подавляем warning о неиспользованных импортах на случай рефакторинга.
        _ = (UserStatus.ACTIVE, utcnow)
