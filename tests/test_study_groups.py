"""Тесты учебных групп и истории назначений кураторов (Этап 27)."""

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
from chimera.core.security import hash_password
from chimera.core.tenancy import TenancyError, bind_organization
from chimera.models import (
    AcademicProgram,
    Division,
    DivisionKind,
    GroupCuratorAssignment,
    Membership,
    ReferenceItem,
    ReferenceKind,
    StudyGroup,
    User,
    UserStatus,
)
from chimera.services import groups as groups_service
from chimera.services import organizations as org_service
from chimera.services import permissions as permissions_service
from chimera.services import references as ref_service
from tests.conftest import PASSWORD, World, login, post


def _audit(database: Database, action: str) -> list[AuditLog]:
    with database.transaction() as s:
        return list(
            s.scalars(select(AuditLog).where(AuditLog.action == action).order_by(AuditLog.id))
        )


def _assert_strict_csp(html: str) -> None:
    assert re.search(r"<script(?![^>]*\bsrc=)", html, re.IGNORECASE) is None
    assert re.search(r"\sstyle\s*=", html, re.IGNORECASE) is None
    assert re.search(r"\son[a-z]+\s*=", html, re.IGNORECASE) is None


def _seed_catalog(session: Session, world: World) -> dict[str, int]:
    col_org = world.college.organization
    bind_organization(session, col_org.id)
    div1 = Division(organization_id=col_org.id, kind=DivisionKind.DIVISION, name="Медотделение")
    div2 = Division(organization_id=col_org.id, kind=DivisionKind.DIVISION, name="Фармотделение")
    prog1 = AcademicProgram(
        organization_id=col_org.id, code="34.02.01", name="Сестринское дело", division_id=None
    )
    prog2 = AcademicProgram(
        organization_id=col_org.id, code="33.02.01", name="Фармация", division_id=None
    )
    form = ReferenceItem(
        organization_id=col_org.id,
        kind=ReferenceKind.STUDY_FORM,
        code="full_time",
        name="Очная",
    )
    basis = ReferenceItem(
        organization_id=col_org.id,
        kind=ReferenceKind.STUDY_BASIS,
        code="budget",
        name="Бюджет",
    )
    curator_b = User(
        username="col.curator2",
        full_name="Второй Куратор",
        email="curator2@example.org",
        password_hash=hash_password(PASSWORD),
        status=UserStatus.ACTIVE,
        must_change_password=False,
    )
    session.add_all([div1, div2, prog1, prog2, form, basis, curator_b])
    session.flush()
    session.add(
        Membership(
            user_id=curator_b.id,
            organization_id=col_org.id,
            role=Role.CURATOR,
            division_id=div2.id,
            is_active=True,
        )
    )
    session.commit()
    return {
        "org_id": col_org.id,
        "div1": div1.id,
        "div2": div2.id,
        "prog1": prog1.id,
        "prog2": prog2.id,
        "form": form.id,
        "basis": basis.id,
        "curator_b": curator_b.id,
    }


def test_create_two_groups_edit_course_override_and_archive(
    client: FlaskClient, session: Session, database: Database, world: World
) -> None:
    seed = _seed_catalog(session, world)
    login(client, "col.admin")

    manage_resp = client.get("/groups/manage")
    assert manage_resp.status_code == 200
    _assert_strict_csp(manage_resp.get_data(as_text=True))

    # Создание двух групп разных специальностей.
    r1 = post(
        client,
        "/groups/manage",
        {
            "name": "СД-261",
            "division_id": str(seed["div1"]),
            "program_id": str(seed["prog1"]),
            "study_form_id": str(seed["form"]),
            "default_study_basis_id": str(seed["basis"]),
            "admission_year": "2026",
            "graduation_year": "2030",
        },
        csrf_from="/groups/manage",
    )
    assert r1.status_code == 302  # type: ignore[attr-defined]
    r2 = post(
        client,
        "/groups/manage",
        {
            "name": "ФМ-261",
            "division_id": str(seed["div2"]),
            "program_id": str(seed["prog2"]),
            "admission_year": "2026",
            "graduation_year": "2029",
        },
        csrf_from="/groups/manage",
    )
    assert r2.status_code == 302  # type: ignore[attr-defined]

    list_resp = client.get("/groups")
    assert list_resp.status_code == 200
    list_html = list_resp.get_data(as_text=True)
    _assert_strict_csp(list_html)
    assert "СД-261" in list_html and "ФМ-261" in list_html
    assert "34.02.01" in list_html and "33.02.01" in list_html

    col_ctx = world.ctx(session, world.college, Role.ADMIN)
    groups = groups_service.list_groups(col_ctx)
    g1 = next(g for g in groups if g.name == "СД-261")
    g2 = next(g for g in groups if g.name == "ФМ-261")

    # Открытие обеих карточек и проверка явного пояснения про шаблон основы обучения.
    d1_html = client.get(f"/groups/{g1.id}").get_data(as_text=True)
    d2_html = client.get(f"/groups/{g2.id}").get_data(as_text=True)
    _assert_strict_csp(d1_html)
    _assert_strict_csp(d2_html)
    assert "Шаблон основы обучения" in d1_html and "бюджет/платно" in d1_html
    assert "ФМ-261" in d2_html

    # Повторное название группы в той же организации отклоняется.
    with pytest.raises(FieldErrors) as exc_dup:
        groups_service.create_group(
            col_ctx,
            groups_service.GroupData(
                name="СД-261",
                division_id=seed["div1"],
                program_id=seed["prog1"],
                admission_year=2026,
                graduation_year=2030,
            ),
        )
    assert "name" in exc_dup.value.errors

    # Корректировка курса и архивирование фиксируются в аудите.
    edit_page = client.get(f"/groups/{g1.id}/edit")
    assert edit_page.status_code == 200
    _assert_strict_csp(edit_page.get_data(as_text=True))
    post(
        client,
        f"/groups/{g1.id}/edit",
        {
            "name": "СД-261",
            "division_id": str(seed["div1"]),
            "program_id": str(seed["prog1"]),
            "study_form_id": str(seed["form"]),
            "default_study_basis_id": str(seed["basis"]),
            "admission_year": "2026",
            "graduation_year": "2030",
            "course_override": "2",
            "course_override_note": "Ускоренная программа",
        },
        csrf_from=f"/groups/{g1.id}/edit",
    )
    assert len(_audit(database, "group.course_adjusted")) == 1

    post(
        client,
        f"/groups/{g2.id}/archive",
        {"confirmed": "1", "archived": "1"},
        csrf_from=f"/groups/{g2.id}",
    )
    assert len(_audit(database, "group.archived")) == 1
    assert [g.name for g in groups_service.list_groups(col_ctx)] == ["СД-261"]
    assert [g.name for g in groups_service.list_groups(col_ctx, archived_only=True)] == ["ФМ-261"]

    # Справочники и подразделения, используемые группой, нельзя удалить.
    with pytest.raises(ServiceError, match="Деактивируйте"):
        ref_service.delete_program(col_ctx, seed["prog1"])
    with pytest.raises(ServiceError, match="Деактивируйте"):
        ref_service.delete_reference_item(col_ctx, seed["form"])
    with pytest.raises(ServiceError, match="Деактивируйте"):
        ref_service.delete_reference_item(col_ctx, seed["basis"])
    with pytest.raises(ServiceError, match="Деактивируйте"):
        org_service.delete_division(col_ctx, seed["div1"])


def test_curator_history_single_active_primary_and_access_revocation(
    client: FlaskClient, session: Session, database: Database, world: World
) -> None:
    seed = _seed_catalog(session, world)
    curator_a = world.college.users[Role.CURATOR]
    col_ctx = world.ctx(session, world.college, Role.ADMIN)

    group = groups_service.create_group(
        col_ctx,
        groups_service.GroupData(
            name="ФМ-262",
            division_id=seed["div2"],
            program_id=seed["prog2"],
            admission_year=2026,
            graduation_year=2029,
        ),
    )
    session.commit()

    # Назначаем куратора A.
    login(client, "col.admin")
    a_resp = post(
        client,
        f"/groups/{group.id}/curators",
        {
            "curator_user_id": str(curator_a.id),
            "started_at": "2026-09-01",
            "reason": "Приказ №1",
        },
        csrf_from=f"/groups/{group.id}",
    )
    assert a_resp.status_code == 302  # type: ignore[attr-defined]

    # Куратор A видит группу B в /groups и /curator и открывает её карточку.
    c_cur_a = client.application.test_client()
    login(c_cur_a, curator_a.username)
    assert "ФМ-262" in c_cur_a.get("/groups").get_data(as_text=True)
    assert "ФМ-262" in c_cur_a.get("/curator").get_data(as_text=True)
    assert c_cur_a.get(f"/groups/{group.id}").status_code == 200

    # Нельзя назначить второго действующего основного куратора без замены.
    with pytest.raises(ServiceError, match="уже есть действующий основной куратор"):
        groups_service.assign_curator(
            col_ctx,
            group.id,
            groups_service.CuratorAssignmentData(
                curator_user_id=seed["curator_b"],
                started_at=date(2026, 10, 1),
                replace_current=False,
            ),
        )

    # Прямой INSERT второго действующего основного куратора отклоняется самой БД.
    with pytest.raises(IntegrityError), session.begin_nested():
        session.add(
            GroupCuratorAssignment(
                organization_id=seed["org_id"],
                group_id=group.id,
                curator_user_id=seed["curator_b"],
                is_primary=True,
                started_at=date(2026, 10, 1),
                ended_at=None,
            )
        )
        session.flush()
    session.rollback()

    # Заменяем куратора A на куратора B с сохранением истории.
    b_resp = post(
        client,
        f"/groups/{group.id}/curators",
        {
            "curator_user_id": str(seed["curator_b"]),
            "started_at": "2026-10-01",
            "reason": "Перевод",
            "replace_current": "1",
        },
        csrf_from=f"/groups/{group.id}",
    )
    assert b_resp.status_code == 302  # type: ignore[attr-defined]

    detail_html = client.get(f"/groups/{group.id}").get_data(as_text=True)
    assert curator_a.full_name in detail_html
    assert "Второй Куратор" in detail_html
    assert "2026-09-30" in detail_html
    assert "2026-10-01" in detail_html
    assert "завершено" in detail_html and "действующий" in detail_html

    # После замены куратор A больше не видит группу в списках и получает 403 по прямой ссылке.
    assert "ФМ-262" not in c_cur_a.get("/groups").get_data(as_text=True)
    assert "ФМ-262" not in c_cur_a.get("/curator").get_data(as_text=True)
    assert c_cur_a.get(f"/groups/{group.id}").status_code == 403

    # Куратор B видит группу как свою.
    c_cur_b = client.application.test_client()
    login(c_cur_b, "col.curator2")
    assert "ФМ-262" in c_cur_b.get("/groups").get_data(as_text=True)
    assert c_cur_b.get(f"/groups/{group.id}").status_code == 200

    # Пересечение дат с историческим назначением A отклоняется.
    with pytest.raises(ServiceError, match="пересекаются"):
        groups_service.assign_curator(
            col_ctx,
            group.id,
            groups_service.CuratorAssignmentData(
                curator_user_id=seed["curator_b"],
                started_at=date(2026, 9, 10),
                ended_at=date(2026, 9, 20),
            ),
        )

    assert len(_audit(database, "group.curator_assigned")) == 2
    assert len(_audit(database, "group.curator_ended")) == 1


def test_division_scoping_starosta_viewer_and_cross_org_isolation(
    client: FlaskClient, session: Session, world: World
) -> None:
    seed = _seed_catalog(session, world)
    col_ctx = world.ctx(session, world.college, Role.ADMIN)
    starosta = world.college.users[Role.STAROSTA]
    head = world.college.users[Role.HEAD]

    # Привязываем руководителя к первому отделению.
    head_mem = session.scalar(
        select(Membership).where(
            Membership.user_id == head.id,
            Membership.organization_id == seed["org_id"],
        )
    )
    assert head_mem is not None
    head_mem.division_id = seed["div1"]
    session.flush()

    g1 = groups_service.create_group(
        col_ctx,
        groups_service.GroupData(
            name="СД-265",
            division_id=seed["div1"],
            program_id=seed["prog1"],
            admission_year=2026,
            graduation_year=2030,
            starosta_user_id=starosta.id,
        ),
    )
    g2 = groups_service.create_group(
        col_ctx,
        groups_service.GroupData(
            name="ФМ-265",
            division_id=seed["div2"],
            program_id=seed["prog2"],
            admission_year=2026,
            graduation_year=2029,
        ),
    )
    session.commit()

    # HEAD видит только своё подразделение; к чужому отделению получает 403.
    c_head = client.application.test_client()
    login(c_head, head.username)
    head_list = c_head.get("/groups").get_data(as_text=True)
    assert "СД-265" in head_list and "ФМ-265" not in head_list
    assert c_head.get(f"/groups/{g1.id}").status_code == 200
    assert c_head.get(f"/groups/{g2.id}").status_code == 403

    # Делегированное право GROUPS_EDIT действует только в подразделении HEAD.
    permissions_service.update_member_permissions(
        col_ctx, head_mem.id, {Permission.GROUPS_EDIT: "grant"}
    )
    session.commit()
    assert c_head.get(f"/groups/{g1.id}/edit").status_code == 200
    assert c_head.get(f"/groups/{g2.id}/edit").status_code == 403

    # Староста видит только свою группу.
    c_star = client.application.test_client()
    login(c_star, starosta.username)
    star_list = c_star.get("/groups").get_data(as_text=True)
    assert "СД-265" in star_list and "ФМ-265" not in star_list
    assert c_star.get(f"/groups/{g1.id}").status_code == 200
    assert c_star.get(f"/groups/{g2.id}").status_code == 403

    # Наблюдатель не имеет доступа к группам.
    c_view = client.application.test_client()
    login(c_view, world.college.users[Role.VIEWER].username)
    assert c_view.get("/groups").status_code == 403
    assert c_view.get(f"/groups/{g1.id}").status_code == 403

    # Другая организация получает 404 / NotFound / TenancyError.
    login(client, "uni.admin")
    assert client.get(f"/groups/{g1.id}").status_code == 404
    uni_ctx = world.ctx(session, world.university, Role.ADMIN)
    with pytest.raises(NotFound):
        groups_service.get_group(uni_ctx, g1.id)
    with pytest.raises(PermissionDenied):
        groups_service.list_groups(world.ctx(session, world.college, Role.VIEWER))

    bind_organization(session, world.university.organization.id)
    session.add(
        StudyGroup(
            organization_id=seed["org_id"],
            name="Чужая",
            division_id=seed["div1"],
            program_id=seed["prog1"],
            admission_year=2026,
            graduation_year=2030,
        )
    )
    with pytest.raises(TenancyError):
        session.flush()
    session.rollback()


def test_migration_0005_roundtrip_and_constraints(tmp_path: Path) -> None:
    db_file = tmp_path / "mig0005.db"
    url = f"sqlite:///{db_file.as_posix()}"
    db = Database(url)
    try:
        with db.engine.connect() as conn:
            cfg = alembic_config(url)
            cfg.attributes["connection"] = conn
            command.upgrade(cfg, "0004")
            assert schema_state(db.engine, url).current == "0004"
            command.upgrade(cfg, "0005")
            assert schema_state(db.engine, url).current == "0005"
            command.downgrade(cfg, "0004")
            assert schema_state(db.engine, url).current == "0004"
            command.upgrade(cfg, "0005")
            assert schema_state(db.engine, url).current == "0005"

        from chimera.core.terms import OrgType
        from chimera.models import Organization

        with db.transaction() as s:
            org = Organization(name="Тест", short_name="Т", org_type=OrgType.COLLEGE)
            u1 = User(username="c1", full_name="Куратор 1", password_hash="x")
            u2 = User(username="c2", full_name="Куратор 2", password_hash="x")
            s.add_all([org, u1, u2])
            s.flush()
            bind_organization(s, org.id)
            div = Division(organization_id=org.id, kind=DivisionKind.DIVISION, name="Отд")
            prog = AcademicProgram(organization_id=org.id, code="34.02.01", name="СД")
            s.add_all([div, prog])
            s.flush()
            grp = StudyGroup(
                organization_id=org.id,
                name="Г-1",
                division_id=div.id,
                program_id=prog.id,
                admission_year=2026,
                graduation_year=2030,
            )
            s.add(grp)
            s.flush()
            s.add(
                GroupCuratorAssignment(
                    organization_id=org.id,
                    group_id=grp.id,
                    curator_user_id=u1.id,
                    is_primary=True,
                    started_at=date(2026, 9, 1),
                )
            )
            s.flush()
            with pytest.raises(IntegrityError), s.begin_nested():
                s.add(
                    GroupCuratorAssignment(
                        organization_id=org.id,
                        group_id=grp.id,
                        curator_user_id=u2.id,
                        is_primary=True,
                        started_at=date(2026, 9, 15),
                    )
                )
                s.flush()
    finally:
        db.dispose()
