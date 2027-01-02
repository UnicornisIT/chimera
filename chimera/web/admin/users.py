"""Пользователи, членства, заявки и режим «работать как»."""

from __future__ import annotations

from typing import Any

from flask import current_app, flash, redirect, render_template, request, session, url_for

from chimera.core.context import FieldErrors, ServiceError
from chimera.core.permissions import (
    ACTABLE_ROLES,
    DELEGABLE_ROLES,
    MANAGEABLE_PERMISSION_SPECS,
    ROLE_DESCRIPTIONS,
    Permission,
    Role,
)
from chimera.core.security import is_oidc_only_password
from chimera.services import impersonation
from chimera.services import oidc as oidc_service
from chimera.services import organizations as org_service
from chimera.services import permissions as permissions_service
from chimera.services import users as users_service
from chimera.web.admin import bp
from chimera.web.context import (
    SESSION_ACT_AS,
    SESSION_WORKSPACE_MODE,
    ctx,
    db,
    form_bool,
    form_int,
    permission_required,
    require_confirmation,
    text_arg,
)


def _role_filter() -> Role | None:
    try:
        return Role(request.args.get("role", ""))
    except ValueError:
        return None


@bp.get("/users")
@permission_required(Permission.USERS_MANAGE)
def users() -> Any:
    current = ctx()
    query = text_arg("q", 100)
    role = _role_filter()
    return render_template(
        "admin/users.html",
        page=users_service.search_members(
            current, query=query, role=role, page=request.args.get("page", 1, type=int)
        ),
        roles=list(Role),
        query=query,
        selected_role=role,
        filters={"q": query, "role": role.value if role else ""},
    )


@bp.route("/users/new", methods=["GET", "POST"])
@permission_required(Permission.USERS_MANAGE)
def user_new() -> Any:
    current = ctx()
    errors: dict[str, str] = {}
    if request.method == "POST":
        data = users_service.NewUserData(
            username=request.form.get("username", ""),
            full_name=request.form.get("full_name", ""),
            email=request.form.get("email"),
            password=request.form.get("password", ""),
            role=request.form.get("role", ""),
            division_id=form_int("division_id"),
            oidc_only=current_app.extensions["chimera.settings"].oidc_enabled
            and form_bool("oidc_only"),
        )
        try:
            users_service.create_member(current, data)
        except ServiceError as exc:
            db().rollback()
            if isinstance(exc, FieldErrors):
                errors = exc.errors
            else:
                flash(str(exc), "error")
        else:
            db().commit()
            msg = (
                "Пользователь добавлен. Привяжите его внешнюю учётную запись (OIDC)."
                if data.oidc_only
                else "Пользователь добавлен. При первом входе он сменит пароль."
            )
            flash(msg, "success")
            return redirect(url_for("admin.users"))
    return render_template(
        "admin/user_new.html",
        roles=list(Role),
        role_descriptions=ROLE_DESCRIPTIONS,
        divisions=org_service.list_divisions(current, include_inactive=False),
        form=request.form,
        errors=errors,
        selected_division=form_int("division_id"),
    )


@bp.route("/users/<int:membership_id>", methods=["GET", "POST"])
@permission_required(Permission.USERS_MANAGE)
def user_edit(membership_id: int) -> Any:
    current = ctx()
    membership = users_service.get_membership(current, membership_id)
    errors: dict[str, str] = {}
    if request.method == "POST":
        data = users_service.MembershipData(
            role=request.form.get("role", ""),
            division_id=form_int("division_id"),
            is_active=form_bool("is_active"),
            full_name=request.form.get("full_name", ""),
            email=request.form.get("email"),
        )
        try:
            users_service.update_member(current, membership_id, data)
        except ServiceError as exc:
            db().rollback()
            if isinstance(exc, FieldErrors):
                errors = exc.errors
            else:
                flash(str(exc), "error")
        else:
            db().commit()
            flash("Изменения сохранены.", "success")
            return redirect(url_for("admin.users"))
    settings = current_app.extensions["chimera.settings"]
    member_permissions = (
        permissions_service.get_member_permissions(current, membership_id)
        if current.can(Permission.PERMISSIONS_MANAGE)
        and membership.role in DELEGABLE_ROLES
        and membership.user_id != current.user_id
        else None
    )
    return render_template(
        "admin/user_edit.html",
        membership=membership,
        form=request.form,
        errors=errors,
        selected_division=form_int("division_id"),
        can_manage_account=users_service.can_manage_account(current, membership),
        identities=oidc_service.list_identities(current, membership_id),
        default_oidc_issuer=settings.oidc_issuer if settings.oidc_enabled else "",
        is_target_oidc_only=is_oidc_only_password(membership.user.password_hash),
        roles=list(Role),
        divisions=org_service.list_divisions(current, include_inactive=False),
        member_permissions=member_permissions,
        permission_specs=MANAGEABLE_PERMISSION_SPECS,
    )


@bp.post("/users/<int:membership_id>/status")
@permission_required(Permission.USERS_MANAGE)
def user_set_status(membership_id: int) -> Any:
    require_confirmation()
    active = form_bool("active")
    try:
        users_service.set_user_status(ctx(), membership_id, active=active)
    except ServiceError as exc:
        db().rollback()
        flash(str(exc), "error")
    else:
        db().commit()
        flash(
            "Учётная запись включена." if active else "Учётная запись отключена, сессии завершены.",
            "success",
        )
    return redirect(url_for("admin.user_edit", membership_id=membership_id))


@bp.post("/users/<int:membership_id>/identities/link")
@permission_required(Permission.USERS_MANAGE)
def user_link_identity(membership_id: int) -> Any:
    try:
        oidc_service.link_identity(
            ctx(),
            membership_id,
            issuer=request.form.get("issuer", ""),
            subject=request.form.get("subject", ""),
            preferred_username=request.form.get("preferred_username"),
            email_at_link=request.form.get("email_at_link"),
        )
    except FieldErrors as exc:
        db().rollback()
        flash(" ".join(exc.errors.values()), "error")
    except ServiceError as exc:
        db().rollback()
        flash(str(exc), "error")
    else:
        db().commit()
        flash("Внешняя учётная запись привязана.", "success")
    return redirect(url_for("admin.user_edit", membership_id=membership_id))


@bp.post("/users/<int:membership_id>/identities/unlink")
@permission_required(Permission.USERS_MANAGE)
def user_unlink_identity(membership_id: int) -> Any:
    require_confirmation()
    identity_id = form_int("identity_id") or 0
    try:
        oidc_service.unlink_identity(ctx(), membership_id, identity_id)
    except ServiceError as exc:
        db().rollback()
        flash(str(exc), "error")
    else:
        db().commit()
        flash("Привязка удалена, активные сессии пользователя завершены.", "success")
    return redirect(url_for("admin.user_edit", membership_id=membership_id))


@bp.post("/users/<int:membership_id>/password")
@permission_required(Permission.USERS_MANAGE)
def user_reset_password(membership_id: int) -> Any:
    require_confirmation()
    try:
        users_service.reset_password(ctx(), membership_id, request.form.get("password", ""))
    except ServiceError as exc:
        db().rollback()
        flash(str(exc), "error")
    else:
        db().commit()
        flash("Временный пароль установлен. Пользователь сменит его при входе.", "success")
    return redirect(url_for("admin.user_edit", membership_id=membership_id))


@bp.get("/requests")
@permission_required(Permission.REQUESTS_APPROVE)
def requests() -> Any:
    current = ctx()
    return render_template(
        "admin/requests.html",
        requests=users_service.list_requests(current),
        roles=list(Role),
        divisions=org_service.list_divisions(current, include_inactive=False),
    )


@bp.post("/requests/<int:request_id>/approve")
@permission_required(Permission.REQUESTS_APPROVE)
def request_approve(request_id: int) -> Any:
    try:
        users_service.approve_request(
            ctx(), request_id, request.form.get("role", ""), form_int("division_id")
        )
    except ServiceError as exc:
        db().rollback()
        flash(str(exc), "error")
    else:
        db().commit()
        flash("Заявка одобрена.", "success")
    return redirect(url_for("admin.requests"))


@bp.post("/requests/<int:request_id>/reject")
@permission_required(Permission.REQUESTS_APPROVE)
def request_reject(request_id: int) -> Any:
    require_confirmation()
    try:
        users_service.reject_request(ctx(), request_id)
    except ServiceError as exc:
        db().rollback()
        flash(str(exc), "error")
    else:
        db().commit()
        flash("Заявка отклонена.", "success")
    return redirect(url_for("admin.requests"))


@bp.route("/act-as", methods=["GET", "POST"])
@permission_required(Permission.ROLE_ACT_AS)
def act_as() -> Any:
    current = ctx()
    if request.method == "POST":
        try:
            acting = impersonation.start(
                current,
                request.form.get("role", ""),
                subject_user_id=form_int("subject_user_id"),
                division_id=form_int("division_id"),
            )
        except ServiceError as exc:
            db().rollback()
            flash(str(exc), "error")
        else:
            db().commit()
            session.pop(SESSION_WORKSPACE_MODE, None)
            session[SESSION_ACT_AS] = acting.to_session()
            flash(f"Вы работаете как: {acting.label}.", "info")
            return redirect(url_for("main.dashboard"))
    return render_template(
        "admin/act_as.html",
        choices=impersonation.choices(current),
        roles=ACTABLE_ROLES,
        role_descriptions=ROLE_DESCRIPTIONS,
    )
