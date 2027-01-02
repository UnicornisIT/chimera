"""Панель администратора: организация, подразделения, пользователи, аудит, бэкапы."""

from __future__ import annotations

from typing import Any

from flask import Blueprint, render_template

from chimera.core.permissions import Permission
from chimera.services import users as users_service
from chimera.services import workspace as workspace_service
from chimera.web.context import ctx, permission_required

bp = Blueprint("admin", __name__, url_prefix="/admin")


@bp.get("/")
@permission_required(Permission.USERS_MANAGE)
def index() -> Any:
    current = ctx()
    summary = workspace_service.own_curator_summary(current)
    return render_template(
        "admin/index.html",
        pending_requests=users_service.count_pending_requests(current),
        own_curator_summary=summary,
        can_enter_own_curator=workspace_service.can_enter_own_curator_workspace(current, summary),
    )


from chimera.web.admin import organizations, permissions, system, users  # noqa: E402, F401
