"""Тесты собственного рабочего места администратора как куратора (Этап 24)."""

from __future__ import annotations

from dataclasses import replace
from datetime import date
from typing import Any

import pytest
from cryptography.fernet import Fernet
from flask.testing import FlaskClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from chimera.core.access import (
    ObjectScopeKind,
    can_access_group,
    can_edit_student_in_group,
    require_group_access,
    require_student_edit,
    resolve_object_scope,
)
from chimera.core.audit import AuditLog
from chimera.core.config import AppMode, OidcAuthMode, Settings
from chimera.core.context import PermissionDenied, ServiceContext, ServiceError
from chimera.core.db import Database
from chimera.core.permissions import Role, SystemPermission, WorkspaceMode
from chimera.core.security import hash_password
from chimera.core.tenancy import bind_organization
from chimera.models import (
    AcademicProgram,
    Division,
    DivisionKind,
    GroupCuratorAssignment,
    Membership,
    StudyGroup,
    User,
)
from chimera.services import workspace as workspace_service
from chimera.web import create_app
from tests.conftest import PASSWORD, World, csrf, login, post


def _audit(database: Database, action: str) -> list[AuditLog]:
    with database.transaction() as s:
        return list(
            s.scalars(select(AuditLog).where(AuditLog.action == action).order_by(AuditLog.id))
        )


def _assign_group(database: Database, org_id: int, user_id: int, name: str = "СД-261") -> None:
    with database.transaction() as s:
        bind_organization(s, org_id)
        div = Division(organization_id=org_id, kind=DivisionKind.DIVISION, name=f"Отд-{name}")
        prog = AcademicProgram(organization_id=org_id, code=f"P-{name}", name=f"Программа {name}")
        s.add_all([div, prog])
        s.flush()
        group = StudyGroup(
            organization_id=org_id,
            name=name,
            division_id=div.id,
            program_id=prog.id,
            admission_year=2026,
            graduation_year=2030,
        )
        s.add(group)
        s.flush()
        s.add(
            GroupCuratorAssignment(
                organization_id=org_id,
                group_id=group.id,
                curator_user_id=user_id,
                is_primary=True,
                started_at=date(2026, 9, 1),
            )
        )


def test_admin_lands_in_admin_panel_and_non_admins_land_in_dashboard(
    client: FlaskClient, database: Database, world: World
) -> None:
    token = csrf(client)
    res_admin = client.post(
        "/login",
        data={"username": "col.admin", "password": PASSWORD, "csrf_token": token},
    )
    assert res_admin.status_code == 302
    assert res_admin.headers["Location"] == "/admin/"
    # Повторный GET /login для авторизованного администратора также ведёт в /admin/.
    assert client.get("/login").headers["Location"] == "/admin/"

    post(client, "/logout", csrf_from="/admin/")
    res_root = client.post(
        "/login",
        data={"username": "root", "password": PASSWORD, "csrf_token": csrf(client)},
    )
    assert res_root.status_code == 302
    assert res_root.headers["Location"] == "/admin/"

    # Принудительная смена пароля для администратора после завершения также ведёт в /admin/.
    with database.transaction() as s:
        admin_user = s.get(User, world.college.users[Role.ADMIN].id)
        assert admin_user is not None
        admin_user.must_change_password = True
    c_pw = client.application.test_client()
    login(c_pw, "col.admin")
    assert c_pw.get("/admin/").headers["Location"].endswith("/password")
    changed = post(
        c_pw,
        "/password",
        {
            "current_password": PASSWORD,
            "new_password": "Admin-New-Password-123!",
            "new_password_confirm": "Admin-New-Password-123!",
        },
        csrf_from="/password",
    )
    assert changed.headers["Location"] == "/admin/"  # type: ignore[attr-defined]

    # Для неадминистративных ролей стартовой страницей остаётся /.
    for role in (Role.HEAD, Role.CURATOR, Role.STAROSTA, Role.VIEWER):
        c_role = client.application.test_client()
        tok = csrf(c_role)
        resp = c_role.post(
            "/login",
            data={
                "username": world.college.users[role].username,
                "password": PASSWORD,
                "csrf_token": tok,
            },
        )
        assert resp.status_code == 302
        assert resp.headers["Location"] == "/"


def test_break_glass_admin_lands_in_admin_panel(
    settings: Settings, database: Database, world: World
) -> None:
    bg_pass = "BreakGlass-Strong-2027!"
    with database.transaction() as s:
        root = s.get(User, world.superadmin.id)
        assert root is not None
        root.password_hash = hash_password(bg_pass)
    server_settings = replace(
        settings,
        mode=AppMode.SERVER,
        host="127.0.0.1",
        session_cookie_secure=False,
        enable_hsts=False,
        testing=True,
        data_encryption_key=settings.data_encryption_key or Fernet.generate_key().decode("ascii"),
        oidc_auth_mode=OidcAuthMode.LOCAL,
        break_glass_enabled=True,
        break_glass_allowed_usernames=("root",),
    )
    app = create_app(settings)
    app.extensions["chimera.settings"] = server_settings
    try:
        c = app.test_client()
        resp = c.post(
            "/auth/emergency-login",
            data={
                "username": "root",
                "password": bg_pass,
                "csrf_token": csrf(c, "/auth/emergency-login"),
            },
        )
        assert resp.status_code == 302
        assert resp.headers["Location"] == "/admin/"
    finally:
        app.extensions["chimera.db"].dispose()


def test_direct_curator_url_blocked_for_non_curators(client: FlaskClient, world: World) -> None:
    # Администратор в панели управления не получает права куратора переходом по URL.
    login(client, "col.admin")
    assert client.get("/curator").status_code == 403
    assert 'href="/curator"' not in client.get("/admin/").get_data(as_text=True)

    for role in (Role.HEAD, Role.STAROSTA, Role.VIEWER):
        c_role = client.application.test_client()
        login(c_role, world.college.users[role].username)
        assert c_role.get("/curator").status_code == 403

    # Обычный куратор имеет доступ к /curator.
    c_cur = client.application.test_client()
    login(c_cur, "col.curator")
    page = c_cur.get("/curator")
    assert page.status_code == 200
    assert "Рабочее место куратора" in page.get_data(as_text=True)


def test_own_curator_switch_flow_audit_and_return(
    client: FlaskClient, database: Database, world: World
) -> None:
    # Без закреплённых групп переход в собственное рабочее место куратора заблокирован.
    login(client, "root")
    blocked_html = client.get("/admin/").get_data(as_text=True)
    assert 'action="/workspace/curator"' not in blocked_html
    post(client, "/workspace/curator", csrf_from="/admin/")
    assert client.get("/curator").status_code == 403

    # После назначения группы суперадмин может войти в собственное место куратора.
    _assign_group(database, world.college.organization.id, world.superadmin.id, "СД-261")
    admin_html = client.get("/admin/").get_data(as_text=True)
    assert "Моё рабочее место куратора" in admin_html
    assert 'action="/workspace/curator"' in admin_html
    assert "Диагностика: «Работать как…»" in admin_html

    entered = post(client, "/workspace/curator", csrf_from="/admin/")
    assert entered.status_code == 302  # type: ignore[attr-defined]
    assert entered.headers["Location"] == "/curator"  # type: ignore[attr-defined]

    cur_resp = client.get("/curator")
    assert cur_resp.status_code == 200
    cur_html = cur_resp.get_data(as_text=True)
    assert "is-own-curator" in cur_html
    assert 'class="workspace-banner"' in cur_html
    assert 'class="role-banner"' not in cur_html
    assert "Вы работаете как:" not in cur_html
    assert "СД-261" in cur_html
    assert 'action="/workspace/admin"' in cur_html
    assert 'id="nav-management"' not in cur_html
    assert 'id="nav-system"' not in cur_html

    # В собственном кураторском режиме административные и системные маршруты недоступны.
    assert client.get("/admin/").status_code == 403
    assert client.get("/admin/users").status_code == 403
    assert client.get("/admin/backups").status_code == 403
    assert client.get("/admin/diagnostics").status_code == 403

    # Аудит фиксирует собственное переключение без записей act_as.request.
    entered_logs = _audit(database, "workspace.curator_entered")
    assert len(entered_logs) == 1
    assert entered_logs[0].real_role == "admin"
    assert entered_logs[0].acting_role == "admin"
    assert entered_logs[0].acting_as_user_id is None
    assert _audit(database, "act_as.request") == []

    # Ручной возврат в панель администратора.
    returned = post(client, "/workspace/admin", csrf_from="/curator")
    assert returned.status_code == 302  # type: ignore[attr-defined]
    assert returned.headers["Location"] == "/admin/"  # type: ignore[attr-defined]
    back_html = client.get("/admin/").get_data(as_text=True)
    assert "is-own-curator" not in back_html
    assert 'class="workspace-banner"' not in back_html
    assert client.get("/curator").status_code == 403
    assert client.get("/admin/users").status_code == 200
    assert client.get("/admin/backups").status_code == 200
    exited_logs = _audit(database, "workspace.curator_exited")
    assert len(exited_logs) == 1
    assert exited_logs[0].real_role == "admin"
    assert exited_logs[0].acting_role == "curator"


def test_own_curator_and_act_as_are_mutually_exclusive(
    client: FlaskClient, database: Database, world: World
) -> None:
    curator = world.college.users[Role.CURATOR]
    login(client, "col.admin")
    post(
        client,
        "/admin/act-as",
        {"role": "curator", "subject_user_id": curator.id},
        csrf_from="/admin/act-as",
    )
    act_html = client.get("/curator").get_data(as_text=True)
    assert 'class="role-banner"' in act_html
    assert "Диагностика" in act_html
    assert 'class="workspace-banner"' not in act_html
    assert f"Вы работаете как: Куратор · {curator.full_name}" in act_html

    # Из режима act_as нельзя перейти в собственное рабочее место куратора или вызвать возврат.
    blocked_enter = post(client, "/workspace/curator", csrf_from="/curator")
    assert blocked_enter.status_code == 302  # type: ignore[attr-defined]
    assert "Сначала выйдите из режима" in client.get("/curator").get_data(as_text=True)
    with client.session_transaction() as sess:
        assert sess.get("workspace_mode") is None
        assert sess.get("act_as") is not None

    blocked_exit = post(client, "/workspace/admin", csrf_from="/curator")
    assert blocked_exit.status_code == 302  # type: ignore[attr-defined]
    with client.session_transaction() as sess:
        assert sess.get("act_as") is not None

    assert _audit(database, "workspace.curator_entered") == []
    stop_resp = post(client, "/act-as/stop", csrf_from="/curator")
    assert stop_resp.status_code == 302  # type: ignore[attr-defined]
    assert stop_resp.headers["Location"] == "/admin/"  # type: ignore[attr-defined]


def test_non_admin_cannot_forge_workspace_mode_or_switch_endpoints(
    client: FlaskClient, world: World
) -> None:
    for role in (Role.HEAD, Role.CURATOR, Role.STAROSTA, Role.VIEWER):
        c_role = client.application.test_client()
        login(c_role, world.college.users[role].username)
        with c_role.session_transaction() as sess:
            sess["workspace_mode"] = WorkspaceMode.OWN_CURATOR.value
        home = c_role.get("/").get_data(as_text=True)
        assert 'class="workspace-banner"' not in home
        assert "is-own-curator" not in home
        with c_role.session_transaction() as sess:
            assert sess.get("workspace_mode") is None
        assert post(c_role, "/workspace/curator", csrf_from="/").status_code == 403  # type: ignore[attr-defined]
        assert post(c_role, "/workspace/admin", csrf_from="/").status_code == 403  # type: ignore[attr-defined]


def test_org_switch_exits_own_curator_and_redirects_by_role(
    client: FlaskClient, session: Session, database: Database, world: World
) -> None:
    admin = world.college.users[Role.ADMIN]
    uni = world.university.organization
    bind_organization(session, uni.id)
    session.add(Membership(user_id=admin.id, organization_id=uni.id, role=Role.VIEWER))
    session.commit()
    _assign_group(database, world.college.organization.id, admin.id, "СД-262")

    login(client, admin.username)
    post(client, "/workspace/curator", csrf_from="/admin/")
    assert client.get("/curator").status_code == 200

    # Переключение в организацию с ролью VIEWER автоматически закрывает own_curator.
    switched = post(
        client,
        "/organization/switch",
        {"organization_id": uni.id},
        csrf_from="/curator",
    )
    assert switched.status_code == 302  # type: ignore[attr-defined]
    assert switched.headers["Location"] == "/"  # type: ignore[attr-defined]
    assert client.get("/curator").status_code == 403
    assert client.get("/admin/").status_code == 403
    assert len(_audit(database, "workspace.curator_exited")) == 1

    # Возврат в организацию с ролью ADMIN ведёт в панель администратора.
    back = post(
        client,
        "/organization/switch",
        {"organization_id": world.college.organization.id},
        csrf_from="/",
    )
    assert back.status_code == 302  # type: ignore[attr-defined]
    assert back.headers["Location"] == "/admin/"  # type: ignore[attr-defined]


def test_workspace_service_enforces_groups_assignment_when_module_available(
    session: Session, world: World
) -> None:
    ctx = world.ctx(session, world.college, Role.ADMIN)
    no_groups = workspace_service.OwnCuratorSummary(
        assigned_group_ids=(), groups_module_available=True
    )
    with_groups = workspace_service.OwnCuratorSummary(
        assigned_group_ids=(101,), groups_module_available=True
    )
    assert not workspace_service.can_enter_own_curator_workspace(ctx, no_groups)
    with pytest.raises(PermissionDenied):
        workspace_service.enter_own_curator(ctx, no_groups)
    assert workspace_service.can_enter_own_curator_workspace(ctx, with_groups)
    assert workspace_service.enter_own_curator(ctx, with_groups).assigned_count == 1

    curator_ctx = world.ctx(session, world.college, Role.CURATOR)
    with pytest.raises(PermissionDenied):
        workspace_service.enter_own_curator(curator_ctx, with_groups)

    acting_ctx = ServiceContext.build(
        session,
        role=Role.CURATOR,
        real_role=Role.ADMIN,
        user_id=world.college.users[Role.ADMIN].id,
        organization_id=world.college.organization.id,
        acting_as_user_id=world.college.users[Role.CURATOR].id,
    )
    with pytest.raises(ServiceError):
        workspace_service.enter_own_curator(acting_ctx, with_groups)


def test_object_access_contract_is_fail_closed(session: Session, world: World) -> None:
    org_id = world.college.organization.id
    other_org_id = world.university.organization.id
    admin_id = world.college.users[Role.ADMIN].id
    curator_id = world.college.users[Role.CURATOR].id

    admin_ctx = ServiceContext.build(
        session,
        role=Role.ADMIN,
        real_role=Role.ADMIN,
        workspace_mode=WorkspaceMode.ADMIN,
        user_id=admin_id,
        organization_id=org_id,
        is_superadmin=True,
    )
    assert resolve_object_scope(admin_ctx).kind is ObjectScopeKind.ORGANIZATION
    assert admin_ctx.can_system(SystemPermission.BACKUPS_MANAGE)
    assert can_access_group(admin_ctx, organization_id=org_id, group_id=1)
    assert not can_access_group(admin_ctx, organization_id=other_org_id, group_id=1)

    own_cur_ctx = ServiceContext.build(
        session,
        role=Role.CURATOR,
        real_role=Role.ADMIN,
        workspace_mode=WorkspaceMode.OWN_CURATOR,
        user_id=admin_id,
        organization_id=org_id,
        is_superadmin=True,
    )
    assert not own_cur_ctx.can_system(SystemPermission.BACKUPS_MANAGE)
    assert resolve_object_scope(own_cur_ctx).kind is ObjectScopeKind.OWN_GROUPS
    # Без закреплённых групп доступ к любой группе запрещён.
    assert not can_access_group(own_cur_ctx, organization_id=org_id, group_id=10)
    with pytest.raises(PermissionDenied):
        require_group_access(own_cur_ctx, organization_id=org_id, group_id=10)
    # Своя группа доступна, чужая — нет.
    assert can_access_group(
        own_cur_ctx,
        organization_id=org_id,
        group_id=10,
        curator_user_id=admin_id,
        assigned_group_ids=(10,),
    )
    assert not can_access_group(
        own_cur_ctx,
        organization_id=org_id,
        group_id=10,
        curator_user_id=curator_id,
        assigned_group_ids=(10,),
    )
    assert can_edit_student_in_group(
        own_cur_ctx,
        organization_id=org_id,
        group_id=10,
        curator_user_id=admin_id,
        assigned_group_ids=(10,),
    )
    with pytest.raises(PermissionDenied):
        require_student_edit(
            own_cur_ctx,
            organization_id=org_id,
            group_id=20,
            curator_user_id=curator_id,
            assigned_group_ids=(10,),
        )

    # Руководитель без подразделения fail-closed; с подразделением видит только своё.
    head_none = ServiceContext.build(
        session, role=Role.HEAD, user_id=20, organization_id=org_id, division_id=None
    )
    assert resolve_object_scope(head_none).kind is ObjectScopeKind.NONE
    assert not can_access_group(head_none, organization_id=org_id, group_id=1, division_id=5)
    head_ok = ServiceContext.build(
        session, role=Role.HEAD, user_id=20, organization_id=org_id, division_id=5
    )
    assert can_access_group(head_ok, organization_id=org_id, group_id=1, division_id=5)
    assert not can_access_group(head_ok, organization_id=org_id, group_id=1, division_id=6)

    # Режим act_as использует acting_as_user_id как субъект владения.
    acting_ctx = ServiceContext.build(
        session,
        role=Role.CURATOR,
        real_role=Role.ADMIN,
        workspace_mode=WorkspaceMode.ACT_AS,
        user_id=admin_id,
        organization_id=org_id,
        acting_as_user_id=curator_id,
    )
    assert acting_ctx.is_acting
    assert not acting_ctx.is_own_curator_mode
    assert acting_ctx.effective_subject_user_id == curator_id
    assert can_access_group(
        acting_ctx,
        organization_id=org_id,
        group_id=15,
        curator_user_id=curator_id,
        assigned_group_ids=(15,),
    )
    assert not can_access_group(
        acting_ctx,
        organization_id=org_id,
        group_id=15,
        curator_user_id=admin_id,
        assigned_group_ids=(15,),
    )


def test_workspace_pages_preserve_strict_csp(
    client: FlaskClient, database: Database, world: World
) -> None:
    _assign_group(database, world.college.organization.id, world.superadmin.id, "СД-263")
    login(client, "root")
    admin_resp = client.get("/admin/")
    assert admin_resp.status_code == 200
    assert "unsafe-inline" not in admin_resp.headers["Content-Security-Policy"]
    admin_body: Any = admin_resp.get_data(as_text=True)
    assert (
        "<script>" not in admin_body
        and " onclick=" not in admin_body
        and " style=" not in admin_body
    )

    post(client, "/workspace/curator", csrf_from="/admin/")
    cur_resp = client.get("/curator")
    assert cur_resp.status_code == 200
    assert "unsafe-inline" not in cur_resp.headers["Content-Security-Policy"]
    cur_body = cur_resp.get_data(as_text=True)
    assert "<script>" not in cur_body and " onclick=" not in cur_body and " style=" not in cur_body
