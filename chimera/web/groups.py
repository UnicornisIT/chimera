"""Веб-маршруты учебных групп и истории назначений кураторов."""

from __future__ import annotations

from datetime import date
from typing import Any

from flask import Blueprint, flash, redirect, render_template, request, url_for

from chimera.core.access import (
    can_assign_curator,
    can_manage_group,
)
from chimera.core.context import FieldErrors, ServiceError
from chimera.core.permissions import Permission
from chimera.models import ReferenceKind
from chimera.services import groups as groups_service
from chimera.services import organizations as org_service
from chimera.services import references as ref_service
from chimera.web.context import (
    any_permission_required,
    ctx,
    db,
    form_bool,
    form_int,
    login_required,
    require_confirmation,
    text_arg,
)

bp = Blueprint("groups", __name__)


def group_form_data() -> groups_service.GroupData:
    return groups_service.GroupData(
        name=request.form.get("name", ""),
        division_id=form_int("division_id"),
        program_id=form_int("program_id"),
        study_form_id=form_int("study_form_id"),
        default_study_basis_id=form_int("default_study_basis_id"),
        admission_year=request.form.get("admission_year", ""),
        graduation_year=request.form.get("graduation_year", ""),
        course_override=request.form.get("course_override") or None,
        course_override_note=request.form.get("course_override_note"),
        starosta_user_id=form_int("starosta_user_id"),
        notes=request.form.get("notes"),
        is_archived=form_bool("is_archived"),
    )


def group_form_choices(current: Any) -> dict[str, Any]:
    return {
        "divisions": org_service.list_divisions(current, include_inactive=False),
        "programs": ref_service.list_programs(current, include_inactive=False)
        if current.can_any(Permission.PROGRAMS_VIEW, Permission.REFERENCES_VIEW)
        else [],
        "study_forms": ref_service.list_reference_items(
            current, ReferenceKind.STUDY_FORM, include_inactive=False
        )
        if current.can(Permission.REFERENCES_VIEW)
        else [],
        "study_bases": ref_service.list_reference_items(
            current, ReferenceKind.STUDY_BASIS, include_inactive=False
        )
        if current.can(Permission.REFERENCES_VIEW)
        else [],
        "starostas": groups_service.list_eligible_starostas(current),
    }


def _int_arg(name: str) -> int | None:
    try:
        raw = request.args.get(name, "").strip()
        return int(raw) if raw else None
    except ValueError:
        return None


def _group_rows(groups: list[Any]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for group in groups:
        calculated, current_course = groups_service.effective_course(group)
        rows.append(
            {
                "group": group,
                "active_curator": groups_service.active_primary_assignment(group),
                "calculated_course": calculated,
                "effective_course": current_course,
            }
        )
    return rows


@bp.get("/groups")
@any_permission_required(
    Permission.GROUPS_VIEW_ALL,
    Permission.GROUPS_VIEW_DIVISION,
    Permission.GROUPS_VIEW_OWN,
)
def index() -> Any:
    current = ctx()
    status = text_arg("status", 16)
    query = text_arg("q", 100)
    division_id = _int_arg("division_id")
    program_id = _int_arg("program_id")
    groups = groups_service.list_groups(
        current,
        include_archived=status == "all",
        archived_only=status == "archived",
        division_id=division_id,
        program_id=program_id,
        query=query or None,
    )
    can_manage_any = current.can_any(
        Permission.GROUPS_CREATE,
        Permission.GROUPS_EDIT,
        Permission.GROUPS_ASSIGN_CURATOR,
    )
    return render_template(
        "groups/index.html",
        rows=_group_rows(groups),
        status=status or "active",
        query=query,
        selected_division=division_id,
        selected_program=program_id,
        divisions=org_service.list_divisions(current, include_inactive=False)
        if current.can(Permission.GROUPS_VIEW_ALL)
        else [],
        programs=ref_service.list_programs(current, include_inactive=True)
        if current.can_any(Permission.PROGRAMS_VIEW, Permission.REFERENCES_VIEW)
        else [],
        can_manage_any=can_manage_any,
    )


def _render_detail(
    group: Any,
    *,
    assignment_errors: dict[str, str] | None = None,
    assignment_form: Any = None,
) -> Any:
    current = ctx()
    active = groups_service.active_primary_assignment(group)
    assigned = groups_service.active_group_ids_for_context(current)
    can_edit = can_manage_group(
        current,
        organization_id=group.organization_id,
        group_id=group.id,
        division_id=group.division_id,
        curator_user_id=active.curator_user_id if active is not None else None,
        assigned_group_ids=assigned,
    )
    can_assign = can_assign_curator(
        current,
        organization_id=group.organization_id,
        group_id=group.id,
        division_id=group.division_id,
        curator_user_id=active.curator_user_id if active is not None else None,
        assigned_group_ids=assigned,
    )
    calculated, current_course = groups_service.effective_course(group)
    return render_template(
        "groups/detail.html",
        group=group,
        active_curator=active,
        calculated_course=calculated,
        effective_course=current_course,
        can_edit=can_edit,
        can_assign=can_assign,
        curators=groups_service.list_eligible_curators(current) if can_assign else [],
        today_iso=date.today().isoformat(),
        assignment_errors=assignment_errors or {},
        assignment_form=assignment_form if assignment_form is not None else {},
    )


@bp.get("/groups/<int:group_id>")
@login_required
def detail(group_id: int) -> Any:
    group = groups_service.get_group(ctx(), group_id)
    return _render_detail(group)


@bp.route("/groups/<int:group_id>/edit", methods=["GET", "POST"])
@login_required
def edit(group_id: int) -> Any:
    current = ctx()
    group = groups_service.get_group(current, group_id)
    active = groups_service.active_primary_assignment(group)
    if not can_manage_group(
        current,
        organization_id=group.organization_id,
        group_id=group.id,
        division_id=group.division_id,
        curator_user_id=active.curator_user_id if active is not None else None,
        assigned_group_ids=groups_service.active_group_ids_for_context(current),
    ):
        from chimera.core.context import PermissionDenied

        raise PermissionDenied("Недостаточно прав для редактирования этой учебной группы.")
    errors: dict[str, str] = {}
    if request.method == "POST":
        try:
            groups_service.update_group(current, group_id, group_form_data())
        except ServiceError as exc:
            db().rollback()
            if isinstance(exc, FieldErrors):
                errors = exc.errors
            else:
                flash(str(exc), "error")
        else:
            db().commit()
            flash("Карточка группы сохранена.", "success")
            return redirect(url_for("groups.detail", group_id=group_id))
    return render_template(
        "groups/edit.html",
        group=group,
        form=request.form,
        errors=errors,
        **group_form_choices(current),
    )


@bp.post("/groups/<int:group_id>/archive")
@login_required
def toggle_archive(group_id: int) -> Any:
    require_confirmation()
    archived = form_bool("archived")
    try:
        groups_service.set_group_archived(ctx(), group_id, archived=archived)
    except ServiceError as exc:
        db().rollback()
        flash(str(exc), "error")
    else:
        db().commit()
        flash(
            "Группа переведена в архив." if archived else "Группа возвращена из архива.",
            "success",
        )
    return redirect(url_for("groups.detail", group_id=group_id))


@bp.post("/groups/<int:group_id>/curators")
@login_required
def assign_curator(group_id: int) -> Any:
    current = ctx()
    data = groups_service.CuratorAssignmentData(
        curator_user_id=form_int("curator_user_id"),
        started_at=request.form.get("started_at", ""),
        ended_at=request.form.get("ended_at") or None,
        reason=request.form.get("reason"),
        replace_current=form_bool("replace_current"),
    )
    try:
        groups_service.assign_curator(current, group_id, data)
    except ServiceError as exc:
        db().rollback()
        if isinstance(exc, FieldErrors):
            group = groups_service.get_group(current, group_id)
            return _render_detail(
                group, assignment_errors=exc.errors, assignment_form=request.form
            ), 400
        flash(str(exc), "error")
    else:
        db().commit()
        flash("Назначение куратора сохранено.", "success")
    return redirect(url_for("groups.detail", group_id=group_id))


@bp.post("/groups/<int:group_id>/curators/<int:assignment_id>/end")
@login_required
def end_curator(group_id: int, assignment_id: int) -> Any:
    require_confirmation()
    try:
        groups_service.end_curator_assignment(
            ctx(),
            group_id,
            assignment_id,
            ended_at=request.form.get("ended_at") or None,
            reason=request.form.get("reason"),
        )
    except ServiceError as exc:
        db().rollback()
        flash(str(exc), "error")
    else:
        db().commit()
        flash("Назначение куратора завершено и сохранено в истории.", "success")
    return redirect(url_for("groups.detail", group_id=group_id))
