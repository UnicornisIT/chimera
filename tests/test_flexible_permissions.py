"""Тесты гибких управляемых разрешений и объектных границ (Этап 25)."""

from __future__ import annotations

import re
from pathlib import Path

import pytest
from alembic import command
from flask.testing import FlaskClient
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from chimera.core.access import (
    ObjectScopeKind,
    can_assign_curator,
    can_create_group,
    can_edit_sensitive_student_data,
    can_manage_group,
    can_manage_program,
    can_view_sensitive_student_data,
    require_curator_assignment,
    require_group_create,
    require_group_manage,
    require_program_manage,
    require_sensitive_student_edit,
    require_sensitive_student_view,
    resolve_object_scope,
)
from chimera.core.audit import AuditLog
from chimera.core.context import NotFound, PermissionDenied, ServiceContext
from chimera.core.db import Database
from chimera.core.migrations import alembic_config, schema_state
from chimera.core.permissions import (
    DELEGABLE_ROLES,
    MANAGEABLE_PERMISSIONS,
    SENSITIVE_FORBIDDEN_ROLES,
    SENSITIVE_PERMISSIONS,
    Permission,
    Role,
    SystemPermission,
    WorkspaceMode,
    apply_permission_overrides,
    is_permission_configurable_for_role,
    is_permission_manageable,
    parse_manageable_permission,
)
from chimera.core.tenancy import TenancyError, bind_organization, unscoped
from chimera.models import (
    Division,
    DivisionKind,
    Membership,
    MembershipPermission,
    OrgRolePermission,
)
from chimera.services import permissions as permissions_service
from tests.conftest import World, csrf, login, post


def _audit(database: Database, action: str) -> list[AuditLog]:
    with database.transaction() as s:
        return list(
            s.scalars(select(AuditLog).where(AuditLog.action == action).order_by(AuditLog.id))
        )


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


def _division(session: Session, org_id: int, name: str) -> Division:
    bind_organization(session, org_id)
    div = Division(organization_id=org_id, kind=DivisionKind.DIVISION, name=name)
    session.add(div)
    session.flush()
    return div


def _assert_strict_csp(html: str) -> None:
    assert re.search(r"<script(?![^>]*\bsrc=)", html, re.IGNORECASE) is None
    assert re.search(r"\sstyle\s*=", html, re.IGNORECASE) is None
    assert re.search(r"\son[a-z]+\s*=", html, re.IGNORECASE) is None


# --- 1. Декларативные инварианты ------------------------------------------------------


def test_manageable_and_sensitive_invariants() -> None:
    assert Permission.PERMISSIONS_MANAGE not in MANAGEABLE_PERMISSIONS
    assert Permission.ORG_MANAGE not in MANAGEABLE_PERMISSIONS
    assert Permission.USERS_MANAGE not in MANAGEABLE_PERMISSIONS
    assert Permission.ROLE_ACT_AS not in MANAGEABLE_PERMISSIONS
    assert not (SENSITIVE_PERMISSIONS & MANAGEABLE_PERMISSIONS)
    assert set(DELEGABLE_ROLES) == {Role.HEAD, Role.CURATOR}
    assert Role.ADMIN not in DELEGABLE_ROLES
    assert Role.STAROSTA not in DELEGABLE_ROLES
    assert Role.VIEWER not in DELEGABLE_ROLES

    for system_perm in SystemPermission:
        assert parse_manageable_permission(system_perm.value) is None

    assert parse_manageable_permission("nonexistent.permission") is None
    assert parse_manageable_permission(Permission.PERMISSIONS_MANAGE.value) is None
    assert parse_manageable_permission(Permission.GROUPS_CREATE.value) is Permission.GROUPS_CREATE
    assert not is_permission_manageable(Permission.STUDENTS_SENSITIVE_VIEW)
    assert not is_permission_configurable_for_role(Permission.GROUPS_CREATE, Role.STAROSTA)
    assert not is_permission_configurable_for_role(Permission.GROUPS_CREATE, Role.VIEWER)
    assert not is_permission_configurable_for_role(Permission.GROUPS_CREATE, Role.ADMIN)


@pytest.mark.parametrize("role", list(SENSITIVE_FORBIDDEN_ROLES))
def test_viewer_and_starosta_never_get_sensitive_permissions(session: Session, role: Role) -> None:
    for sensitive in SENSITIVE_PERMISSIONS:
        result = apply_permission_overrides(role, role_overrides={sensitive: True})
        assert sensitive not in result
        ctx = ServiceContext.build(
            session,
            role=role,
            user_id=10,
            organization_id=1,
            permissions=frozenset(
                {Permission.GROUPS_VIEW_OWN, Permission.STUDENTS_EDIT, sensitive}
            ),
        )
        assert not ctx.can(sensitive)
        assert not can_view_sensitive_student_data(
            ctx, organization_id=1, group_id=1, assigned_group_ids=(1,)
        )
        assert not can_edit_sensitive_student_data(
            ctx, organization_id=1, group_id=1, assigned_group_ids=(1,)
        )


# --- 2. Deny-by-default и запрет «is_admin значит всё» без права/объекта -------------


def test_deny_by_default_and_no_unconditional_admin_bypass(session: Session) -> None:
    org_id = 100
    other_org = 200

    # Даже роль ADMIN/superadmin без соответствующих прав получает отказ.
    stripped_admin = ServiceContext.build(
        session,
        role=Role.ADMIN,
        user_id=1,
        organization_id=org_id,
        is_superadmin=True,
        workspace_mode=WorkspaceMode.ADMIN,
        permissions=frozenset({Permission.DASHBOARD_VIEW}),
    )
    assert resolve_object_scope(stripped_admin).kind is ObjectScopeKind.NONE
    assert not can_create_group(stripped_admin, organization_id=org_id, division_id=1)
    assert not can_manage_group(stripped_admin, organization_id=org_id, group_id=1, division_id=1)
    assert not can_assign_curator(stripped_admin, organization_id=org_id, group_id=1, division_id=1)
    assert not can_manage_program(stripped_admin, organization_id=org_id)
    assert not can_view_sensitive_student_data(
        stripped_admin, organization_id=org_id, group_id=1, division_id=1
    )

    # Полноценный администратор всё равно ограничен своей организацией и не имеет students.edit.
    admin = ServiceContext.build(
        session,
        role=Role.ADMIN,
        user_id=1,
        organization_id=org_id,
        is_superadmin=True,
        workspace_mode=WorkspaceMode.ADMIN,
    )
    assert can_create_group(admin, organization_id=org_id, division_id=1)
    assert not can_create_group(admin, organization_id=other_org, division_id=1)
    assert not can_manage_program(admin, organization_id=other_org)
    assert can_view_sensitive_student_data(admin, organization_id=org_id, group_id=1)
    assert not can_edit_sensitive_student_data(admin, organization_id=org_id, group_id=1)
    with pytest.raises(PermissionDenied):
        require_group_create(admin, organization_id=other_org, division_id=1)
    with pytest.raises(PermissionDenied):
        require_program_manage(admin, organization_id=other_org)
    with pytest.raises(PermissionDenied):
        require_sensitive_student_edit(admin, organization_id=org_id, group_id=1)


def test_delegated_object_checks_respect_division_and_own_groups(session: Session) -> None:
    head_ctx = ServiceContext.build(
        session,
        role=Role.HEAD,
        user_id=2,
        organization_id=10,
        division_id=5,
        permissions=frozenset(
            {
                Permission.GROUPS_VIEW_DIVISION,
                Permission.GROUPS_CREATE,
                Permission.GROUPS_EDIT,
                Permission.GROUPS_ASSIGN_CURATOR,
                Permission.STUDENTS_SENSITIVE_VIEW,
            }
        ),
    )
    assert can_create_group(head_ctx, organization_id=10, division_id=5)
    assert not can_create_group(head_ctx, organization_id=10, division_id=6)
    assert can_manage_group(head_ctx, organization_id=10, group_id=1, division_id=5)
    assert not can_manage_group(head_ctx, organization_id=10, group_id=1, division_id=6)
    assert can_assign_curator(head_ctx, organization_id=10, group_id=1, division_id=5)
    assert not can_assign_curator(head_ctx, organization_id=10, group_id=1, division_id=6)
    assert can_view_sensitive_student_data(head_ctx, organization_id=10, group_id=1, division_id=5)
    assert not can_view_sensitive_student_data(
        head_ctx, organization_id=10, group_id=1, division_id=6
    )
    with pytest.raises(PermissionDenied):
        require_group_manage(head_ctx, organization_id=10, group_id=1, division_id=6)
    with pytest.raises(PermissionDenied):
        require_curator_assignment(head_ctx, organization_id=10, group_id=1, division_id=6)
    with pytest.raises(PermissionDenied):
        require_sensitive_student_view(head_ctx, organization_id=10, group_id=1, division_id=6)

    curator_ctx = ServiceContext.build(
        session,
        role=Role.CURATOR,
        user_id=3,
        organization_id=10,
        permissions=frozenset(
            {
                Permission.GROUPS_VIEW_OWN,
                Permission.GROUPS_EDIT,
                Permission.STUDENTS_EDIT,
                Permission.STUDENTS_SENSITIVE_EDIT,
            }
        ),
    )
    assert can_manage_group(
        curator_ctx, organization_id=10, group_id=11, curator_user_id=3, assigned_group_ids=(11,)
    )
    assert not can_manage_group(
        curator_ctx, organization_id=10, group_id=12, curator_user_id=9, assigned_group_ids=(11,)
    )
    assert can_edit_sensitive_student_data(
        curator_ctx, organization_id=10, group_id=11, curator_user_id=3, assigned_group_ids=(11,)
    )
    with pytest.raises(PermissionDenied):
        require_sensitive_student_edit(
            curator_ctx,
            organization_id=10,
            group_id=12,
            curator_user_id=9,
            assigned_group_ids=(11,),
        )


# --- 3. Полный цикл выдачи/отзыва по HTTP, аудит и антиэскалация ---------------------


def test_grant_and_revoke_group_and_program_permissions_immediately(
    client: FlaskClient, session: Session, database: Database, world: World
) -> None:
    col_org = world.college.organization
    curator = world.college.users[Role.CURATOR]
    curator_mid = _membership_id(session, col_org.id, curator.id)
    _division(session, col_org.id, "Отделение ИТ")
    session.commit()

    # По умолчанию куратор не имеет доступа к /groups/manage и /programs/manage.
    c_curator = client.application.test_client()
    login(c_curator, curator.username)
    assert c_curator.get("/groups/manage").status_code == 403
    assert c_curator.get("/programs/manage").status_code == 403
    assert c_curator.get("/admin/permissions").status_code == 403

    # Администратор выдаёт индивидуально право создания групп и управления программами.
    login(client, "col.admin")
    perms_page = client.get("/admin/permissions")
    assert perms_page.status_code == 200
    _assert_strict_csp(perms_page.get_data(as_text=True))

    member_page = client.get(f"/admin/permissions/members/{curator_mid}")
    assert member_page.status_code == 200
    _assert_strict_csp(member_page.get_data(as_text=True))

    user_card = client.get(f"/admin/users/{curator_mid}").get_data(as_text=True)
    assert f"/admin/permissions/members/{curator_mid}" in user_card

    granted = post(
        client,
        f"/admin/permissions/members/{curator_mid}",
        {
            "mode:groups.create": "grant",
            "mode:groups.edit": "inherit",
            "mode:groups.assign_curator": "inherit",
            "mode:programs.manage": "grant",
        },
        csrf_from=f"/admin/permissions/members/{curator_mid}",
    )
    assert granted.status_code == 302  # type: ignore[attr-defined]

    # Права действуют немедленно без повторного входа куратора.
    groups_resp = c_curator.get("/groups/manage")
    assert groups_resp.status_code == 200
    groups_html = groups_resp.get_data(as_text=True)
    _assert_strict_csp(groups_html)
    assert "Создание групп" in groups_html
    assert "Редактирование групп недоступно" in groups_html

    programs_resp = c_curator.get("/programs/manage")
    assert programs_resp.status_code == 200
    _assert_strict_csp(programs_resp.get_data(as_text=True))

    # Отзыв прав запрещает доступ даже по прямой ссылке.
    revoked = post(
        client,
        f"/admin/permissions/members/{curator_mid}",
        {
            "mode:groups.create": "deny",
            "mode:groups.edit": "inherit",
            "mode:groups.assign_curator": "inherit",
            "mode:programs.manage": "inherit",
        },
        csrf_from=f"/admin/permissions/members/{curator_mid}",
    )
    assert revoked.status_code == 302  # type: ignore[attr-defined]
    assert c_curator.get("/groups/manage").status_code == 403
    assert c_curator.get("/programs/manage").status_code == 403

    events = _audit(database, "permissions.member_updated")
    assert len(events) == 2
    assert events[0].changes == {
        "groups.create": {"old": "inherit", "new": "grant"},
        "programs.manage": {"old": "inherit", "new": "grant"},
    }
    assert events[1].changes == {
        "groups.create": {"old": "grant", "new": "deny"},
        "programs.manage": {"old": "grant", "new": "inherit"},
    }


def test_role_policy_and_member_deny_precedence(
    client: FlaskClient, session: Session, database: Database, world: World
) -> None:
    col_org = world.college.organization
    uni_org = world.university.organization
    col_head = world.college.users[Role.HEAD]
    uni_head = world.university.users[Role.HEAD]
    col_head_mid = _membership_id(session, col_org.id, col_head.id)

    login(client, "col.admin")
    resp = post(
        client,
        "/admin/permissions/roles",
        {"perm:head:groups.edit": "1"},
        csrf_from="/admin/permissions",
    )
    assert resp.status_code == 302  # type: ignore[attr-defined]

    c_col_head = client.application.test_client()
    login(c_col_head, col_head.username)
    assert c_col_head.get("/groups/manage").status_code == 200

    # Вторая организация не затронута.
    c_uni_head = client.application.test_client()
    login(c_uni_head, uni_head.username)
    assert c_uni_head.get("/groups/manage").status_code == 403

    # Индивидуальный запрет перекрывает политику роли.
    denied = post(
        client,
        f"/admin/permissions/members/{col_head_mid}",
        {"mode:groups.edit": "deny"},
        csrf_from=f"/admin/permissions/members/{col_head_mid}",
    )
    assert denied.status_code == 302  # type: ignore[attr-defined]
    assert c_col_head.get("/groups/manage").status_code == 403

    # Прямое изменение БД в обход сервиса не выдаёт starosta/viewer чувствительные права.
    uni_viewer = world.university.users[Role.VIEWER]
    uni_viewer_mid = _membership_id(session, uni_org.id, uni_viewer.id)
    with database.transaction() as s:
        bind_organization(s, uni_org.id)
        s.add(
            OrgRolePermission(
                organization_id=uni_org.id,
                role=Role.VIEWER,
                permission=Permission.STUDENTS_SENSITIVE_VIEW.value,
                is_granted=True,
            )
        )
        s.add(
            MembershipPermission(
                organization_id=uni_org.id,
                membership_id=uni_viewer_mid,
                permission=Permission.STUDENTS_SENSITIVE_EDIT.value,
                is_granted=True,
            )
        )
    with database.transaction() as s:
        perms = permissions_service.resolve_effective_permissions(
            s,
            organization_id=uni_org.id,
            role=Role.VIEWER,
            membership_id=uni_viewer_mid,
        )
        assert Permission.STUDENTS_SENSITIVE_VIEW not in perms
        assert Permission.STUDENTS_SENSITIVE_EDIT not in perms

    role_events = _audit(database, "permissions.role_updated")
    assert len(role_events) == 1
    assert role_events[0].changes == {"head:groups.edit": {"old": False, "new": True}}


def test_anti_self_escalation_and_tampered_requests_rejected(
    client: FlaskClient, session: Session, world: World
) -> None:
    col_org = world.college.organization
    admin_user = world.college.users[Role.ADMIN]
    curator = world.college.users[Role.CURATOR]
    starosta = world.college.users[Role.STAROSTA]
    admin_mid = _membership_id(session, col_org.id, admin_user.id)
    curator_mid = _membership_id(session, col_org.id, curator.id)
    starosta_mid = _membership_id(session, col_org.id, starosta.id)

    # Неадминистративные роли получают 403 на всех маршрутах управления правами.
    for role in (Role.HEAD, Role.CURATOR, Role.STAROSTA, Role.VIEWER):
        c_role = client.application.test_client()
        login(c_role, world.college.users[role].username)
        assert c_role.get("/admin/permissions").status_code == 403
        assert c_role.get(f"/admin/permissions/members/{curator_mid}").status_code == 403
        tok = csrf(c_role, "/")
        assert (
            c_role.post(
                "/admin/permissions/roles",
                data={"csrf_token": tok, "perm:curator:groups.create": "1"},
            ).status_code
            == 403
        )
        assert (
            c_role.post(
                f"/admin/permissions/members/{curator_mid}",
                data={"csrf_token": tok, "mode:groups.create": "grant"},
            ).status_code
            == 403
        )

    # Администратор в режиме OWN_CURATOR и ACT_AS не может менять права.
    from datetime import date

    from chimera.models import AcademicProgram, GroupCuratorAssignment, StudyGroup

    bind_organization(session, col_org.id)
    div = _division(session, col_org.id, "Отделение прав")
    prog = AcademicProgram(organization_id=col_org.id, code="P-PERM", name="Программа прав")
    session.add(prog)
    session.flush()
    grp = StudyGroup(
        organization_id=col_org.id,
        name="ПР-261",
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
            curator_user_id=admin_user.id,
            is_primary=True,
            started_at=date(2026, 9, 1),
        )
    )
    session.commit()

    login(client, "col.admin")
    assert post(client, "/workspace/curator", {}, csrf_from="/admin/").status_code == 302  # type: ignore[attr-defined]
    assert client.get("/admin/permissions").status_code == 403
    assert post(client, "/workspace/admin", {}, csrf_from="/curator").status_code == 302  # type: ignore[attr-defined]

    act_resp = post(
        client,
        "/admin/act-as",
        {"role": "curator", "subject_user_id": curator.id},
        csrf_from="/admin/act-as",
    )
    assert act_resp.status_code == 302  # type: ignore[attr-defined]
    assert client.get("/admin/permissions").status_code == 403
    assert post(client, "/act-as/stop", {}, csrf_from="/").status_code == 302  # type: ignore[attr-defined]

    # Нельзя менять собственные права или права starosta/viewer.
    tok = csrf(client, "/admin/permissions")
    assert (
        client.post(
            f"/admin/permissions/members/{admin_mid}",
            data={"csrf_token": tok, "mode:groups.create": "grant"},
        ).status_code
        == 403
    )
    assert (
        client.post(
            f"/admin/permissions/members/{starosta_mid}",
            data={"csrf_token": tok, "mode:groups.create": "grant"},
        ).status_code
        == 403
    )

    # Подмена имени разрешения или роли в POST отклоняется с 403.
    for payload in (
        {"perm:curator:permissions.manage": "1"},
        {"perm:curator:students.sensitive.view": "1"},
        {"perm:curator:system.backups.manage": "1"},
        {"perm:starosta:students.sensitive.view": "1"},
        {"perm:viewer:groups.create": "1"},
        {"unexpected_field": "1"},
    ):
        res = client.post("/admin/permissions/roles", data={"csrf_token": tok, **payload})
        assert res.status_code == 403

    for payload in (
        {"mode:permissions.manage": "grant"},
        {"mode:students.sensitive.view": "grant"},
        {"mode:system.backups.manage": "grant"},
        {"forged": "grant"},
    ):
        res = client.post(
            f"/admin/permissions/members/{curator_mid}",
            data={"csrf_token": tok, **payload},
        )
        assert res.status_code == 403


# --- 4. Изоляция организаций и отделение системного администратора -------------------


def test_cross_organization_isolation_and_superadmin_separation(
    client: FlaskClient, session: Session, world: World
) -> None:
    uni_org = world.university.organization
    col_org = world.college.organization
    uni_curator = world.university.users[Role.CURATOR]
    uni_curator_mid = _membership_id(session, uni_org.id, uni_curator.id)

    # Администратор колледжа не видит и не меняет права сотрудника вуза.
    login(client, "col.admin")
    assert client.get(f"/admin/permissions/members/{uni_curator_mid}").status_code == 404
    tok = csrf(client, "/admin/permissions")
    assert (
        client.post(
            f"/admin/permissions/members/{uni_curator_mid}",
            data={"csrf_token": tok, "mode:groups.create": "grant"},
        ).status_code
        == 404
    )

    col_admin_ctx = world.ctx(session, world.college, Role.ADMIN)
    with pytest.raises(NotFound):
        permissions_service.get_member_permissions(col_admin_ctx, uni_curator_mid)
    with pytest.raises(NotFound):
        permissions_service.update_member_permissions(
            col_admin_ctx, uni_curator_mid, {Permission.GROUPS_CREATE: "grant"}
        )

    # Запись в чужую организацию отклоняется ORM-слоем изоляции.
    bind_organization(session, col_org.id)
    session.add(
        OrgRolePermission(
            organization_id=uni_org.id,
            role=Role.CURATOR,
            permission=Permission.GROUPS_CREATE.value,
            is_granted=True,
        )
    )
    with pytest.raises(TenancyError):
        session.flush()
    session.rollback()

    # Системные права не выдаются администратору организации.
    assert not col_admin_ctx.can_system(SystemPermission.BACKUPS_MANAGE)
    assert not col_admin_ctx.can_system(SystemPermission.ORGANIZATIONS_CREATE)
    assert not col_admin_ctx.can_system(SystemPermission.DIAGNOSTICS_VIEW)

    # Даже суперадмин не может делегировать SystemPermission через матрицу организации.
    root_ctx = ServiceContext.build(
        session,
        role=Role.ADMIN,
        user_id=world.superadmin.id,
        organization_id=col_org.id,
        is_superadmin=True,
    )
    with pytest.raises(PermissionDenied):
        permissions_service.update_role_permissions(
            root_ctx,
            {(Role.CURATOR, SystemPermission.BACKUPS_MANAGE.value): True},
        )


# --- 5. Alembic-миграция 0003: roundtrip, уникальность и CASCADE ----------------------


def test_migration_0003_roundtrip_and_constraints(tmp_path: Path) -> None:
    db_file = tmp_path / "mig0003.db"
    url = f"sqlite:///{db_file.as_posix()}"
    db = Database(url)
    try:
        with db.engine.connect() as conn:
            cfg = alembic_config(url)
            cfg.attributes["connection"] = conn
            command.upgrade(cfg, "0002")
            assert schema_state(db.engine, url).current == "0002"
            command.upgrade(cfg, "0003")
            assert schema_state(db.engine, url).current == "0003"
            command.downgrade(cfg, "0002")
            assert schema_state(db.engine, url).current == "0002"
            command.upgrade(cfg, "0003")
            assert schema_state(db.engine, url).current == "0003"

        from chimera.core.terms import OrgType
        from chimera.models import Organization, User

        with db.transaction() as s:
            org = Organization(name="Тест", short_name="Т", org_type=OrgType.COLLEGE)
            user = User(username="m03", full_name="Тестовый", password_hash="x")
            s.add_all([org, user])
            s.flush()
            bind_organization(s, org.id)
            mem = Membership(user_id=user.id, organization_id=org.id, role=Role.CURATOR)
            s.add(mem)
            s.flush()

            s.add(
                OrgRolePermission(
                    organization_id=org.id,
                    role=Role.CURATOR,
                    permission=Permission.GROUPS_CREATE.value,
                    is_granted=True,
                )
            )
            s.flush()
            with pytest.raises(IntegrityError), s.begin_nested():
                s.add(
                    OrgRolePermission(
                        organization_id=org.id,
                        role=Role.CURATOR,
                        permission=Permission.GROUPS_CREATE.value,
                        is_granted=False,
                    )
                )
                s.flush()

            s.add(
                MembershipPermission(
                    organization_id=org.id,
                    membership_id=mem.id,
                    permission=Permission.GROUPS_CREATE.value,
                    is_granted=True,
                )
            )
            s.flush()
            with pytest.raises(IntegrityError), s.begin_nested():
                s.add(
                    MembershipPermission(
                        organization_id=org.id,
                        membership_id=mem.id,
                        permission=Permission.GROUPS_CREATE.value,
                        is_granted=False,
                    )
                )
                s.flush()
    finally:
        db.dispose()
