"""Настройка управляемых разрешений ролей и сотрудников организации."""

from __future__ import annotations

from typing import Any

from flask import abort, flash, redirect, render_template, request, url_for

from chimera.core.context import PermissionDenied, ServiceError
from chimera.core.permissions import (
    DELEGABLE_ROLES,
    MANAGEABLE_PERMISSION_SPECS,
    ROLE_LABELS,
    Permission,
    Role,
)
from chimera.services import permissions as permissions_service
from chimera.web.admin import bp
from chimera.web.context import ctx, db, permission_required


@bp.get("/permissions")
@permission_required(Permission.PERMISSIONS_MANAGE)
def permissions() -> Any:
    current = ctx()
    return render_template(
        "admin/permissions.html",
        matrix=permissions_service.get_role_matrix(current),
        members=permissions_service.list_configurable_members(current),
        specs=MANAGEABLE_PERMISSION_SPECS,
        roles=DELEGABLE_ROLES,
        role_labels=ROLE_LABELS,
    )


@bp.post("/permissions/roles")
@permission_required(Permission.PERMISSIONS_MANAGE)
def permissions_roles_update() -> Any:
    current = ctx()
    grants: dict[tuple[str | Role, str | Permission], bool] = {
        (role, spec.permission): False
        for role in DELEGABLE_ROLES
        for spec in MANAGEABLE_PERMISSION_SPECS
    }
    for key, value in request.form.items():
        if key == "csrf_token":
            continue
        if not key.startswith("perm:"):
            abort(403)
        parts = key.split(":", 2)
        if len(parts) != 3:
            abort(403)
        _, raw_role, raw_perm = parts
        grants[(raw_role, raw_perm)] = value in {"1", "on", "true", "yes"}

    try:
        changes = permissions_service.update_role_permissions(current, grants)
    except PermissionDenied:
        db().rollback()
        abort(403)
    except ServiceError as exc:
        db().rollback()
        flash(str(exc), "error")
    else:
        db().commit()
        if changes:
            flash("Матрица разрешений ролей сохранена.", "success")
        else:
            flash("Изменений в матрице разрешений нет.", "info")
    return redirect(url_for("admin.permissions"))


@bp.route("/permissions/members/<int:membership_id>", methods=["GET", "POST"])
@permission_required(Permission.PERMISSIONS_MANAGE)
def permission_member(membership_id: int) -> Any:
    current = ctx()
    view = permissions_service.get_member_permissions(current, membership_id)
    if request.method == "POST":
        if not view.is_configurable:
            abort(403)
        modes: dict[str | Permission, str | permissions_service.OverrideMode] = {}
        for key, value in request.form.items():
            if key == "csrf_token":
                continue
            if not key.startswith("mode:"):
                abort(403)
            raw_perm = key.split(":", 1)[1]
            modes[raw_perm] = value.strip()
        try:
            changes = permissions_service.update_member_permissions(current, membership_id, modes)
        except PermissionDenied:
            db().rollback()
            abort(403)
        except ServiceError as exc:
            db().rollback()
            flash(str(exc), "error")
        else:
            db().commit()
            if changes:
                flash("Индивидуальные разрешения сотрудника сохранены.", "success")
            else:
                flash("Изменений в разрешениях сотрудника нет.", "info")
            return redirect(url_for("admin.permission_member", membership_id=membership_id))
    return render_template(
        "admin/permission_member.html",
        view=view,
        specs=MANAGEABLE_PERMISSION_SPECS,
        override_modes=permissions_service.OverrideMode,
        role_labels=ROLE_LABELS,
    )
