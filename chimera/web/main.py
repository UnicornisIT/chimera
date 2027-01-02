"""Главная, переключатель организации, выход из режима «работать как»."""

from __future__ import annotations

from typing import Any

from flask import (
    Blueprint,
    Response,
    abort,
    flash,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError

from chimera.core.access import resolve_object_scope
from chimera.core.config import ConfigError
from chimera.core.context import FieldErrors, ServiceError
from chimera.core.permissions import Permission, Role, WorkspaceMode
from chimera.services import auth as auth_service
from chimera.services import dashboard as dashboard_service
from chimera.services import groups as groups_service
from chimera.services import impersonation
from chimera.services import organizations as org_service
from chimera.services import permissions as permissions_service
from chimera.services import references as ref_service
from chimera.services import workspace as workspace_service
from chimera.web.context import (
    SESSION_ACT_AS,
    SESSION_ORG,
    SESSION_WORKSPACE_MODE,
    any_permission_required,
    ctx,
    current_terms,
    database,
    db,
    form_int,
    login_required,
    permission_required,
    require_user,
    state,
)

bp = Blueprint("main", __name__)


@bp.get("/healthz")
def healthz() -> tuple[Response, int]:
    try:
        with database().engine.connect() as connection:
            connection.execute(text("SELECT 1"))
    except (SQLAlchemyError, ConfigError, OSError):
        return jsonify({"status": "unavailable"}), 503
    return jsonify({"status": "ok"}), 200


@bp.get("/")
@login_required
def dashboard() -> Any:
    cards = dashboard_service.module_cards(ctx(), current_terms())
    return render_template("dashboard.html", cards=cards)


@bp.get("/curator")
@permission_required(Permission.STUDENTS_EDIT)
def curator_workspace() -> Any:
    current = ctx()
    summary = workspace_service.own_curator_summary(current)
    scope = resolve_object_scope(current, assigned_group_ids=summary.assigned_group_ids)
    assigned_groups = (
        groups_service.list_groups(current, include_archived=True)
        if summary.assigned_group_ids
        else []
    )
    cards = dashboard_service.module_cards(current, current_terms())
    return render_template(
        "curator/workspace.html",
        summary=summary,
        assigned_groups=assigned_groups,
        scope=scope,
        cards=cards,
    )


@bp.route("/groups/manage", methods=["GET", "POST"])
@any_permission_required(
    Permission.GROUPS_CREATE,
    Permission.GROUPS_EDIT,
    Permission.GROUPS_ASSIGN_CURATOR,
)
def groups_manage() -> Any:
    from chimera.web.groups import _group_rows, group_form_choices, group_form_data

    current = ctx()
    access = permissions_service.group_management_access(current)
    errors: dict[str, str] = {}
    if request.method == "POST":
        if not access.can_create:
            abort(403)
        try:
            created = groups_service.create_group(current, group_form_data())
        except ServiceError as exc:
            db().rollback()
            if isinstance(exc, FieldErrors):
                errors = exc.errors
            else:
                flash(str(exc), "error")
        else:
            db().commit()
            flash(f"Группа «{created.name}» создана.", "success")
            return redirect(url_for("groups.detail", group_id=created.id))

    visible_groups = (
        groups_service.list_groups(current, include_archived=True)
        if current.can_any(
            Permission.GROUPS_VIEW_ALL,
            Permission.GROUPS_VIEW_DIVISION,
            Permission.GROUPS_VIEW_OWN,
        )
        else []
    )
    choices = group_form_choices(current) if access.can_create else {}
    return render_template(
        "groups/manage.html",
        access=access,
        rows=_group_rows(visible_groups),
        form=request.form,
        errors=errors,
        **choices,
    )


@bp.route("/programs/manage", methods=["GET", "POST"])
@permission_required(Permission.PROGRAMS_MANAGE)
def programs_manage() -> Any:
    from chimera.web.references import program_form_data

    current = ctx()
    permissions_service.program_management_access(current)
    errors: dict[str, str] = {}
    if request.method == "POST":
        try:
            ref_service.create_program(current, program_form_data())
        except ServiceError as exc:
            db().rollback()
            if isinstance(exc, FieldErrors):
                errors = exc.errors
            else:
                flash(str(exc), "error")
        else:
            db().commit()
            flash("Запись добавлена.", "success")
            return redirect(url_for("main.programs_manage"))
    return render_template(
        "programs/manage.html",
        programs=ref_service.list_programs(current),
        divisions=org_service.list_divisions(current, include_inactive=False),
        form=request.form,
        errors=errors,
        selected_division=form_int("division_id"),
    )


@bp.post("/workspace/curator")
@login_required
def enter_curator_workspace() -> Any:
    current = ctx()
    try:
        workspace_service.enter_own_curator(current)
    except ServiceError as exc:
        db().rollback()
        flash(str(exc), "error")
        return redirect(url_for("admin.index"))
    db().commit()
    session[SESSION_WORKSPACE_MODE] = WorkspaceMode.OWN_CURATOR.value
    flash("Вы перешли в собственное рабочее место куратора.", "info")
    return redirect(url_for("main.curator_workspace"))


@bp.post("/workspace/admin")
@login_required
def return_to_admin_workspace() -> Any:
    current = ctx()
    try:
        workspace_service.exit_own_curator(current)
    except ServiceError as exc:
        db().rollback()
        flash(str(exc), "error")
        return redirect(url_for("main.dashboard"))
    db().commit()
    session.pop(SESSION_WORKSPACE_MODE, None)
    flash("Вы вернулись в панель администратора.", "success")
    return redirect(url_for("admin.index"))


@bp.get("/about")
@login_required
def about() -> Any:
    return render_template("about.html")


@bp.get("/no-organization")
def no_organization() -> Any:
    if state().user is None:
        return redirect(url_for("auth.login"))
    if ctx().organization_id is not None:
        return redirect(url_for("main.dashboard"))
    return render_template("no_organization.html")


@bp.post("/organization/switch")
@login_required
def switch_organization() -> Any:
    user = require_user()
    target = form_int("organization_id")
    new_access = auth_service.resolve_access(db(), user, target)
    if new_access is None:
        abort(403)
    current = ctx()
    if current.is_acting:
        acting = impersonation.ActAs.from_session(session.get(SESSION_ACT_AS))
        if acting is not None:
            impersonation.stop(current, acting)
        session.pop(SESSION_ACT_AS, None)
    if current.is_own_curator_mode:
        workspace_service.exit_own_curator(current)
        session.pop(SESSION_WORKSPACE_MODE, None)
    from chimera.core import audit

    audit.record(
        current,
        "organization.switched",
        entity_type="Organization",
        entity_id=target,
        organization_id=target,
    )
    db().commit()
    session[SESSION_ORG] = target
    if new_access.role is Role.ADMIN:
        return redirect(url_for("admin.index"))
    return redirect(url_for("main.dashboard"))


@bp.post("/act-as/stop")
@login_required
def stop_acting() -> Any:
    current = ctx()
    acting = impersonation.ActAs.from_session(session.get(SESSION_ACT_AS))
    if acting is None or current.real_role is not Role.ADMIN:
        return redirect(url_for("main.dashboard"))
    impersonation.stop(current, acting)
    db().commit()
    session.pop(SESSION_ACT_AS, None)
    flash("Вы вернулись в роль администратора.", "success")
    target = request.form.get("next")
    return redirect(url_for("admin.act_as") if target == "admin" else url_for("admin.index"))
