"""Тесты учебных справочников, программ и учебного календаря (Этап 26)."""

from __future__ import annotations

import re
from datetime import date
from pathlib import Path

import pytest
from alembic import command
from flask.testing import FlaskClient
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from chimera.core.audit import AuditLog
from chimera.core.context import FieldErrors, NotFound, PermissionDenied, ServiceError
from chimera.core.db import Database
from chimera.core.migrations import alembic_config, schema_state
from chimera.core.permissions import Permission, Role
from chimera.core.tenancy import TenancyError, bind_organization, unscoped
from chimera.models import (
    AcademicPeriod,
    AcademicPeriodKind,
    AcademicProgram,
    AcademicYear,
    Division,
    DivisionKind,
    Membership,
    ReferenceItem,
    ReferenceKind,
)
from chimera.services import permissions as permissions_service
from chimera.services import references as ref_service
from tests.conftest import World, csrf, login, post


def _audit(database: Database, action: str) -> list[AuditLog]:
    with database.transaction() as s:
        return list(
            s.scalars(select(AuditLog).where(AuditLog.action == action).order_by(AuditLog.id))
        )


def _division(session: Session, org_id: int, name: str) -> Division:
    bind_organization(session, org_id)
    div = Division(organization_id=org_id, kind=DivisionKind.DIVISION, name=name)
    session.add(div)
    session.flush()
    return div


def _membership_id(session: Session, org_id: int, user_id: int) -> int:
    mid = session.scalar(
        unscoped(
            select(Membership.id).where(
                Membership.organization_id == org_id,
                Membership.user_id == user_id,
            )
        )
    )
    assert mid is not None
    return mid


def _assert_strict_csp(html: str) -> None:
    assert re.search(r"<script(?![^>]*\bsrc=)", html, re.IGNORECASE) is None
    assert re.search(r"\sstyle\s*=", html, re.IGNORECASE) is None
    assert re.search(r"\son[a-z]+\s*=", html, re.IGNORECASE) is None


# --- 1. Программы (специальности / направления подготовки) -----------------------------


def test_programs_crud_uniqueness_and_usage_guard(
    client: FlaskClient, session: Session, database: Database, world: World
) -> None:
    col_org = world.college.organization
    uni_org = world.university.organization
    div = _division(session, col_org.id, "Медицинское отделение")
    uni_div = _division(session, uni_org.id, "Чужой факультет")
    session.commit()

    login(client, "col.admin")
    resp = client.get("/programs/manage")
    assert resp.status_code == 200
    _assert_strict_csp(resp.get_data(as_text=True))

    # Создание «34.02.01 Сестринское дело» и «33.02.01 Фармация».
    r1 = post(
        client,
        "/programs/manage",
        {
            "code": "34.02.01",
            "name": "Сестринское дело",
            "short_name": "СД",
            "division_id": str(div.id),
            "qualification": "Медицинская сестра",
            "valid_from": "2026-09-01",
            "is_active": "1",
        },
        csrf_from="/programs/manage",
    )
    assert r1.status_code == 302  # type: ignore[attr-defined]
    r2 = post(
        client,
        "/programs/manage",
        {"code": "33.02.01", "name": "Фармация", "is_active": "1"},
        csrf_from="/programs/manage",
    )
    assert r2.status_code == 302  # type: ignore[attr-defined]

    html = client.get("/programs/manage").get_data(as_text=True)
    assert "34.02.01" in html and "Сестринское дело" in html
    assert "33.02.01" in html and "Фармация" in html

    # Повторный код в той же организации отклоняется.
    dup = post(
        client,
        "/programs/manage",
        {"code": "34.02.01", "name": "Дубликат", "is_active": "1"},
        csrf_from="/programs/manage",
    )
    assert dup.status_code == 200  # type: ignore[attr-defined]
    assert "уже существует" in dup.get_data(as_text=True)

    # Чужое подразделение и неверный порядок дат отклоняются.
    col_ctx = world.ctx(session, world.college, Role.ADMIN)
    with pytest.raises(FieldErrors) as exc_div:
        ref_service.create_program(
            col_ctx,
            ref_service.ProgramData(code="99.02.01", name="Тест", division_id=uni_div.id),
        )
    assert "division_id" in exc_div.value.errors
    with pytest.raises(FieldErrors) as exc_dates:
        ref_service.create_program(
            col_ctx,
            ref_service.ProgramData(
                code="99.02.02",
                name="Тест",
                valid_from="2027-01-01",
                valid_to="2026-01-01",
            ),
        )
    assert "valid_to" in exc_dates.value.errors

    # В другой организации тот же код допустим.
    uni_ctx = world.ctx(session, world.university, Role.ADMIN)
    uni_prog = ref_service.create_program(
        uni_ctx, ref_service.ProgramData(code="34.02.01", name="Сестринское дело (вуз)")
    )
    session.commit()
    assert uni_prog.code == "34.02.01"

    # Редактирование и деактивация.
    col_ctx = world.ctx(session, world.college, Role.ADMIN)
    col_programs = ref_service.list_programs(col_ctx)
    nursing = next(p for p in col_programs if p.code == "34.02.01")
    edit_page = client.get(f"/programs/{nursing.id}/edit")
    assert edit_page.status_code == 200
    _assert_strict_csp(edit_page.get_data(as_text=True))

    upd = post(
        client,
        f"/programs/{nursing.id}/edit",
        {
            "code": "34.02.01",
            "name": "Сестринское дело (обн.)",
            "division_id": str(div.id),
            "valid_from": "2026-09-01",
            "valid_to": "2030-08-31",
        },
        csrf_from=f"/programs/{nursing.id}/edit",
    )
    assert upd.status_code == 302  # type: ignore[attr-defined]
    session.expire_all()
    updated = ref_service.get_program(col_ctx, nursing.id)
    assert updated.name == "Сестринское дело (обн.)"
    assert not updated.is_active

    # Блокировка удаления используемого значения.
    checker = lambda _ctx, eid: eid == nursing.id  # noqa: E731
    ref_service.register_usage_checker("academic_program", checker)
    try:
        with pytest.raises(ServiceError, match="Деактивируйте"):
            ref_service.delete_program(col_ctx, nursing.id)
    finally:
        ref_service.unregister_usage_checker("academic_program", checker)

    # Неиспользуемая программа удаляется.
    pharmacy = next(p for p in col_programs if p.code == "33.02.01")
    deleted = post(
        client,
        f"/programs/{pharmacy.id}/delete",
        {"confirmed": "1"},
        csrf_from="/programs/manage",
    )
    assert deleted.status_code == 302  # type: ignore[attr-defined]
    assert [p.code for p in ref_service.list_programs(col_ctx)] == ["34.02.01"]

    assert len(_audit(database, "program.created")) == 3
    assert len(_audit(database, "program.updated")) == 1
    assert len(_audit(database, "program.deleted")) == 1


def test_delegated_programs_manage_permission(
    client: FlaskClient, session: Session, world: World
) -> None:
    col_org = world.college.organization
    curator = world.college.users[Role.CURATOR]
    curator_mid = _membership_id(session, col_org.id, curator.id)
    col_admin = world.ctx(session, world.college, Role.ADMIN)

    c_curator = client.application.test_client()
    login(c_curator, curator.username)
    assert c_curator.get("/programs").status_code == 200
    assert c_curator.get("/programs/manage").status_code == 403

    permissions_service.update_member_permissions(
        col_admin, curator_mid, {Permission.PROGRAMS_MANAGE: "grant"}
    )
    session.commit()

    assert c_curator.get("/programs/manage").status_code == 200
    created = post(
        c_curator,
        "/programs/manage",
        {"code": "31.02.01", "name": "Лечебное дело", "is_active": "1"},
        csrf_from="/programs/manage",
    )
    assert created.status_code == 302  # type: ignore[attr-defined]

    permissions_service.update_member_permissions(
        col_admin, curator_mid, {Permission.PROGRAMS_MANAGE: "deny"}
    )
    session.commit()
    assert c_curator.get("/programs/manage").status_code == 403


# --- 2. Учебные годы и периоды ---------------------------------------------------------


def test_academic_years_and_periods_lifecycle(
    client: FlaskClient, session: Session, database: Database, world: World
) -> None:
    login(client, "col.admin")
    cal_page = client.get("/references/calendar")
    assert cal_page.status_code == 200
    _assert_strict_csp(cal_page.get_data(as_text=True))

    # Создание учебного года с автоматическими 1 и 2 семестрами.
    r_year = post(
        client,
        "/references/calendar/years",
        {
            "code": "2026-2027",
            "name": "2026/2027 учебный год",
            "start_date": "2026-09-01",
            "end_date": "2027-08-31",
            "is_current": "1",
            "is_active": "1",
            "create_default_periods": "1",
        },
        csrf_from="/references/calendar",
    )
    assert r_year.status_code == 302  # type: ignore[attr-defined]

    col_ctx = world.ctx(session, world.college, Role.ADMIN)
    years = ref_service.list_academic_years(col_ctx)
    assert len(years) == 1
    year = years[0]
    assert year.is_current
    assert [p.code for p in year.periods] == ["S1", "S2"]
    assert year.periods[0].start_date == date(2026, 9, 1)
    assert year.periods[1].end_date == date(2027, 8, 31)

    # Повторный код года отклоняется.
    dup_year = post(
        client,
        "/references/calendar/years",
        {
            "code": "2026-2027",
            "name": "Дубль",
            "start_date": "2026-09-01",
            "end_date": "2027-08-31",
            "is_active": "1",
        },
        csrf_from="/references/calendar",
    )
    assert dup_year.status_code == 400  # type: ignore[attr-defined]

    # Второй текущий год сбрасывает is_current у первого только внутри текущей организации.
    y2 = ref_service.create_academic_year(
        col_ctx,
        ref_service.AcademicYearData(
            code="2027-2028",
            name="2027/2028 учебный год",
            start_date="2027-09-01",
            end_date="2028-08-31",
            is_current=True,
        ),
    )
    session.commit()
    session.expire_all()
    assert not ref_service.get_academic_year(col_ctx, year.id).is_current
    assert ref_service.get_academic_year(col_ctx, y2.id).is_current

    # Нельзя сжать год так, чтобы существующий период вышел за границы.
    with pytest.raises(FieldErrors) as exc_shrink:
        ref_service.update_academic_year(
            col_ctx,
            year.id,
            ref_service.AcademicYearData(
                code="2026-2027",
                name="2026/2027 учебный год",
                start_date="2026-09-01",
                end_date="2027-05-01",
            ),
        )
    assert "end_date" in exc_shrink.value.errors

    # Изменение дат периода через HTTP и сохранение.
    p1 = year.periods[0]
    p_edit = client.get(f"/references/calendar/periods/{p1.id}")
    assert p_edit.status_code == 200
    _assert_strict_csp(p_edit.get_data(as_text=True))
    r_p_upd = post(
        client,
        f"/references/calendar/periods/{p1.id}",
        {
            "code": "S1",
            "name": "Осенний семестр",
            "kind": AcademicPeriodKind.SEMESTER.value,
            "start_date": "2026-09-01",
            "end_date": "2026-12-28",
            "sort_order": "1",
            "is_active": "1",
        },
        csrf_from=f"/references/calendar/periods/{p1.id}",
    )
    assert r_p_upd.status_code == 302  # type: ignore[attr-defined]
    session.expire_all()
    p1_after = ref_service.get_academic_period(col_ctx, p1.id)
    assert p1_after.name == "Осенний семестр"
    assert p1_after.end_date == date(2026, 12, 28)

    # Период вне границ учебного года отклоняется.
    with pytest.raises(FieldErrors):
        ref_service.create_academic_period(
            col_ctx,
            year.id,
            ref_service.AcademicPeriodData(
                code="BAD",
                name="Вне года",
                kind=AcademicPeriodKind.OTHER.value,
                start_date="2026-08-01",
                end_date="2026-10-01",
            ),
        )

    # Удалить год с периодами нельзя, деактивировать — можно.
    with pytest.raises(ServiceError, match="Деактивируйте"):
        ref_service.delete_academic_year(col_ctx, year.id)
    ref_service.update_academic_year(
        col_ctx,
        year.id,
        ref_service.AcademicYearData(
            code="2026-2027",
            name="2026/2027 учебный год",
            start_date="2026-09-01",
            end_date="2027-08-31",
            is_active=False,
        ),
    )
    session.commit()
    assert not ref_service.get_academic_year(col_ctx, year.id).is_active

    # Пустой год удаляется.
    ref_service.delete_academic_year(col_ctx, y2.id)
    session.commit()
    assert len(_audit(database, "academic_year.deleted")) == 1


# --- 3. Единые справочники (UI только для форм/основ; сервис для всех 9) --------------


def test_unified_reference_items_ui_and_reserved_kinds(
    client: FlaskClient, session: Session, world: World
) -> None:
    login(client, "col.admin")
    hub = client.get("/references")
    assert hub.status_code == 200
    _assert_strict_csp(hub.get_data(as_text=True))

    # Неиспользуемые в UI категории недоступны через URL справочника.
    assert client.get("/references/items/movement-reasons").status_code == 404
    assert client.get("/references/items/dormitories").status_code == 404

    # UI для форм и основ обучения.
    for slug, code, name in (
        ("study-forms", "full_time", "Очная"),
        ("study-bases", "budget", "Бюджет"),
    ):
        page = client.get(f"/references/items/{slug}")
        assert page.status_code == 200
        _assert_strict_csp(page.get_data(as_text=True))
        created = post(
            client,
            f"/references/items/{slug}",
            {"code": code, "name": name, "sort_order": "10", "is_active": "1"},
            csrf_from=f"/references/items/{slug}",
        )
        assert created.status_code == 302  # type: ignore[attr-defined]
        dup = post(
            client,
            f"/references/items/{slug}",
            {"code": code, "name": "Повтор", "sort_order": "20", "is_active": "1"},
            csrf_from=f"/references/items/{slug}",
        )
        assert dup.status_code == 200  # type: ignore[attr-defined]
        assert "уже существует" in dup.get_data(as_text=True)

    # Остальные 7 справочников работают через единый сервис.
    col_ctx = world.ctx(session, world.college, Role.ADMIN)
    reserved = [
        ReferenceKind.MOVEMENT_REASON,
        ReferenceKind.SOCIAL_CATEGORY,
        ReferenceKind.EVENT_TYPE,
        ReferenceKind.INDIVIDUAL_WORK_CATEGORY,
        ReferenceKind.DORMITORY,
        ReferenceKind.ABSENCE_REASON,
        ReferenceKind.POSITION,
    ]
    for kind in reserved:
        item = ref_service.create_reference_item(
            col_ctx, kind, ref_service.ReferenceItemData(code="base", name=f"Тест {kind.value}")
        )
        with pytest.raises(FieldErrors):
            ref_service.create_reference_item(
                col_ctx, kind, ref_service.ReferenceItemData(code="base", name="Дубликат")
            )
        checker = lambda _ctx, eid, target=item.id: eid == target  # noqa: E731
        ref_service.register_usage_checker(f"reference:{kind.value}", checker)
        try:
            with pytest.raises(ServiceError, match="Деактивируйте"):
                ref_service.delete_reference_item(col_ctx, item.id)
        finally:
            ref_service.unregister_usage_checker(f"reference:{kind.value}", checker)
        ref_service.update_reference_item(
            col_ctx,
            item.id,
            ref_service.ReferenceItemData(code="base", name=f"Тест {kind.value}", is_active=False),
        )
    session.commit()
    counts = ref_service.reference_counts(col_ctx)
    assert all(counts[k] == 1 for k in ReferenceKind)


# --- 4. Изоляция организаций и права ролей ---------------------------------------------


def test_cross_organization_isolation_and_role_guards(
    client: FlaskClient, session: Session, world: World
) -> None:
    uni_ctx = world.ctx(session, world.university, Role.ADMIN)
    uni_prog = ref_service.create_program(
        uni_ctx, ref_service.ProgramData(code="09.02.07", name="Информационные системы")
    )
    uni_year = ref_service.create_academic_year(
        uni_ctx,
        ref_service.AcademicYearData(
            code="2026-UNI",
            name="Секретный год ВУЗ",
            start_date="2026-09-01",
            end_date="2027-08-31",
            create_default_periods=True,
        ),
    )
    uni_item = ref_service.create_reference_item(
        uni_ctx,
        ReferenceKind.STUDY_FORM,
        ref_service.ReferenceItemData(code="full_time_uni", name="Очная ВУЗ"),
    )
    session.commit()

    # Администратор второй организации не видит и не меняет чужие записи.
    login(client, "col.admin")
    assert "09.02.07" not in client.get("/programs").get_data(as_text=True)
    assert "Секретный год ВУЗ" not in client.get("/references/calendar").get_data(as_text=True)
    sf_html = client.get("/references/items/study-forms").get_data(as_text=True)
    assert "Очная ВУЗ" not in sf_html and "full_time_uni" not in sf_html
    assert client.get(f"/programs/{uni_prog.id}/edit").status_code == 404
    assert client.get(f"/references/calendar/years/{uni_year.id}").status_code == 404
    assert client.get(f"/references/calendar/periods/{uni_year.periods[0].id}").status_code == 404
    assert client.get(f"/references/items/study-forms/{uni_item.id}").status_code == 404

    col_ctx = world.ctx(session, world.college, Role.ADMIN)
    with pytest.raises(NotFound):
        ref_service.get_program(col_ctx, uni_prog.id)
    with pytest.raises(NotFound):
        ref_service.get_academic_year(col_ctx, uni_year.id)
    with pytest.raises(NotFound):
        ref_service.get_reference_item(col_ctx, uni_item.id)

    # Прямая запись в чужую организацию отклоняется ORM-слоем.
    bind_organization(session, world.college.organization.id)
    session.add(
        AcademicProgram(
            organization_id=world.university.organization.id,
            code="X",
            name="Чужая",
        )
    )
    with pytest.raises(TenancyError):
        session.flush()
    session.rollback()

    # Права ролей: STAROSTA запрещён полностью, VIEWER/CURATOR/HEAD — только чтение.
    c_star = client.application.test_client()
    login(c_star, world.college.users[Role.STAROSTA].username)
    assert c_star.get("/references").status_code == 403
    assert c_star.get("/programs").status_code == 403

    for role in (Role.VIEWER, Role.CURATOR, Role.HEAD):
        c_role = client.application.test_client()
        login(c_role, world.college.users[role].username)
        assert c_role.get("/references").status_code == 200
        assert c_role.get("/programs").status_code == 200
        assert c_role.get("/references/calendar").status_code == 200
        assert c_role.get("/references/items/study-forms").status_code == 200
        tok = csrf(c_role, "/references")
        assert (
            c_role.post(
                "/references/calendar/years",
                data={
                    "csrf_token": tok,
                    "code": "2028",
                    "name": "2028",
                    "start_date": "2028-09-01",
                    "end_date": "2029-08-31",
                },
            ).status_code
            == 403
        )
        assert (
            c_role.post(
                "/references/items/study-forms",
                data={"csrf_token": tok, "code": "x", "name": "X"},
            ).status_code
            == 403
        )

    # Администратор в режиме OWN_CURATOR не может редактировать справочники.
    from chimera.models import GroupCuratorAssignment, StudyGroup

    col_org = world.college.organization
    div = _division(session, col_org.id, "Отделение справочников")
    prog = AcademicProgram(organization_id=col_org.id, code="P-REF", name="Программа")
    session.add(prog)
    session.flush()
    grp = StudyGroup(
        organization_id=col_org.id,
        name="СП-261",
        division_id=div.id,
        program_id=prog.id,
        admission_year=2026,
        graduation_year=2030,
    )
    session.add(grp)
    session.flush()
    session.add(
        GroupCuratorAssignment(
            organization_id=col_org.id,
            group_id=grp.id,
            curator_user_id=world.college.users[Role.ADMIN].id,
            is_primary=True,
            started_at=date(2026, 9, 1),
        )
    )
    session.commit()

    assert post(client, "/workspace/curator", {}, csrf_from="/admin/").status_code == 302  # type: ignore[attr-defined]
    assert client.get(f"/references/items/study-forms/{uni_item.id}").status_code == 403
    with pytest.raises(PermissionDenied):
        ref_service.create_reference_item(
            world.ctx(session, world.college, Role.CURATOR),
            ReferenceKind.STUDY_FORM,
            ref_service.ReferenceItemData(code="z", name="Z"),
        )


# --- 5. Alembic-миграция 0004: roundtrip и ограничения ---------------------------------


def test_migration_0004_roundtrip_and_constraints(tmp_path: Path) -> None:
    db_file = tmp_path / "mig0004.db"
    url = f"sqlite:///{db_file.as_posix()}"
    db = Database(url)
    try:
        with db.engine.connect() as conn:
            cfg = alembic_config(url)
            cfg.attributes["connection"] = conn
            command.upgrade(cfg, "0003")
            assert schema_state(db.engine, url).current == "0003"
            command.upgrade(cfg, "0004")
            assert schema_state(db.engine, url).current == "0004"
            command.downgrade(cfg, "0003")
            assert schema_state(db.engine, url).current == "0003"
            command.upgrade(cfg, "0004")
            assert schema_state(db.engine, url).current == "0004"

        from chimera.core.terms import OrgType
        from chimera.models import Organization

        with db.transaction() as s:
            org = Organization(name="Тест", short_name="Т", org_type=OrgType.COLLEGE)
            s.add(org)
            s.flush()
            bind_organization(s, org.id)
            year = AcademicYear(
                organization_id=org.id,
                code="2026-2027",
                name="2026/2027",
                start_date=date(2026, 9, 1),
                end_date=date(2027, 8, 31),
            )
            s.add(year)
            s.flush()

            with pytest.raises(IntegrityError), s.begin_nested():
                s.add(
                    AcademicYear(
                        organization_id=org.id,
                        code="BAD",
                        name="Обратные даты",
                        start_date=date(2027, 9, 1),
                        end_date=date(2026, 9, 1),
                    )
                )
                s.flush()

            s.add(
                AcademicPeriod(
                    organization_id=org.id,
                    academic_year_id=year.id,
                    code="S1",
                    name="1 семестр",
                    kind=AcademicPeriodKind.SEMESTER,
                    start_date=date(2026, 9, 1),
                    end_date=date(2026, 12, 31),
                )
            )
            s.flush()
            with pytest.raises(IntegrityError), s.begin_nested():
                s.add(
                    AcademicPeriod(
                        organization_id=org.id,
                        academic_year_id=year.id,
                        code="S1",
                        name="Дубль",
                        kind=AcademicPeriodKind.SEMESTER,
                        start_date=date(2027, 1, 1),
                        end_date=date(2027, 6, 30),
                    )
                )
                s.flush()

            s.add(
                ReferenceItem(
                    organization_id=org.id,
                    kind=ReferenceKind.STUDY_FORM,
                    code="full_time",
                    name="Очная",
                )
            )
            s.flush()
            with pytest.raises(IntegrityError), s.begin_nested():
                s.add(
                    ReferenceItem(
                        organization_id=org.id,
                        kind=ReferenceKind.STUDY_FORM,
                        code="full_time",
                        name="Дубль",
                    )
                )
                s.flush()
    finally:
        db.dispose()
