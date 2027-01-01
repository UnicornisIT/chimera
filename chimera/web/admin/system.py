"""Журнал аудита и резервные копии."""

from __future__ import annotations

from datetime import date
from typing import Any

from flask import (
    Response,
    current_app,
    flash,
    redirect,
    render_template,
    request,
    send_file,
    url_for,
)

from chimera.core.context import ServiceError
from chimera.core.migrations import schema_state
from chimera.core.permissions import Permission, SystemPermission
from chimera.services import audit_log
from chimera.services import backup as backup_service
from chimera.services import diagnostics as diagnostics_service
from chimera.web.admin import bp
from chimera.web.context import (
    ctx,
    database,
    db,
    permission_required,
    require_confirmation,
    system_required,
    text_arg,
)


def _date_arg(name: str) -> date | None:
    try:
        return date.fromisoformat(request.args.get(name, ""))
    except ValueError:
        return None


def _int_arg(name: str, default: int | None = None) -> int | None:
    try:
        return int(request.args.get(name, ""))
    except ValueError:
        return default


@bp.get("/audit")
@permission_required(Permission.AUDIT_VIEW)
def audit() -> Any:
    current = ctx()
    user_id = _int_arg("user_id") or 0
    filters = audit_log.AuditFilter(
        query=text_arg("q", 100) or None,
        action=text_arg("action", 64) or None,
        user_id=user_id if 0 < user_id <= 2**31 - 1 else None,
        actor=text_arg("actor", 150).lower() or None,
        acting_only=request.args.get("acting") == "1",
        date_from=_date_arg("from"),
        date_to=_date_arg("to"),
        page=_int_arg("page", 1) or 1,
    )
    return render_template(
        "admin/audit.html",
        page=audit_log.search(current, filters),
        filters=filters,
        actions=audit_log.known_actions(current),
        actors=audit_log.suggested_actors(current),
        page_filters={
            key: value
            for key, value in {
                "q": filters.query,
                "action": filters.action,
                "actor": filters.actor,
                "user_id": filters.user_id if not filters.actor else None,
                "from": filters.date_from.isoformat() if filters.date_from else None,
                "to": filters.date_to.isoformat() if filters.date_to else None,
                "acting": 1 if filters.acting_only else None,
            }.items()
            if value
        },
    )


@bp.route("/backups", methods=["GET", "POST"])
@system_required(SystemPermission.BACKUPS_MANAGE)
def backups() -> Any:
    settings = current_app.extensions["chimera.settings"]
    current = ctx()
    if request.method == "POST":
        try:
            created = backup_service.create_backup(current, database(), settings)
        except ServiceError as exc:
            db().rollback()
            flash(str(exc), "error")
        else:
            db().commit()
            flash(f"Резервная копия {created.name} создана.", "success")
        return redirect(url_for("admin.backups"))
    db_engine = database()
    pg_dump_missing = db_engine.dialect == "postgresql" and not backup_service.find_pg_dump(
        settings.pg_dump_path
    )
    return render_template(
        "admin/backups.html",
        backups=backup_service.list_backups(current, settings),
        dialect=db_engine.dialect,
        schema=schema_state(db_engine.engine, db_engine.url),
        pg_dump_missing=pg_dump_missing,
        pg_dump_path=settings.pg_dump_path,
        retention_days=settings.backup_retention_days,
        backup_dir=settings.backup_dir,
    )


@bp.get("/backups/<name>")
@system_required(SystemPermission.BACKUPS_MANAGE)
def backup_download(name: str) -> Any:
    settings = current_app.extensions["chimera.settings"]
    current = ctx()
    path = backup_service.backup_path(current, settings, name)
    from chimera.core import audit as audit_core

    audit_core.record(current, "backup.downloaded", entity_type="Backup", entity_id=name)
    db().commit()
    return send_file(path, as_attachment=True, download_name=name)


@bp.post("/backups/<name>/delete")
@system_required(SystemPermission.BACKUPS_MANAGE)
def backup_delete(name: str) -> Any:
    require_confirmation()
    settings = current_app.extensions["chimera.settings"]
    backup_service.delete_backup(ctx(), settings, name)
    db().commit()
    flash("Резервная копия удалена.", "success")
    return redirect(url_for("admin.backups"))


@bp.get("/diagnostics")
@system_required(SystemPermission.DIAGNOSTICS_VIEW)
def diagnostics() -> Any:
    settings = current_app.extensions["chimera.settings"]
    buffer = current_app.extensions["chimera.diagnostics"]
    oidc_client = current_app.extensions.get("chimera.oidc")
    oidc_ok = oidc_client.check_health() if oidc_client is not None else None
    raw_level = text_arg("level", 16).upper()
    selected_level = raw_level if raw_level in diagnostics_service.VALID_LEVELS else ""
    snapshot = diagnostics_service.get_snapshot(
        ctx(),
        database(),
        settings,
        buffer,
        level=selected_level or None,
        oidc_ok=oidc_ok,
    )
    return render_template(
        "admin/diagnostics.html",
        snapshot=snapshot,
        selected_level=selected_level,
    )


@bp.get("/diagnostics/export")
@system_required(SystemPermission.DIAGNOSTICS_VIEW)
def diagnostics_export() -> Any:
    settings = current_app.extensions["chimera.settings"]
    buffer = current_app.extensions["chimera.diagnostics"]
    oidc_client = current_app.extensions.get("chimera.oidc")
    oidc_ok = oidc_client.check_health() if oidc_client is not None else None
    current = ctx()
    raw_level = text_arg("level", 16).upper()
    selected_level = raw_level if raw_level in diagnostics_service.VALID_LEVELS else ""
    snapshot = diagnostics_service.get_snapshot(
        current,
        database(),
        settings,
        buffer,
        level=selected_level or None,
        oidc_ok=oidc_ok,
    )
    from chimera.core import audit as audit_core

    audit_core.record(current, "diagnostics.exported", entity_type="Diagnostics")
    db().commit()
    report = diagnostics_service.render_redacted_report(snapshot)
    return Response(
        report,
        mimetype="text/plain; charset=utf-8",
        headers={
            "Content-Disposition": 'attachment; filename="chimera-diagnostics-redacted.txt"',
        },
    )
