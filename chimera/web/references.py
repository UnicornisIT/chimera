"""Учебные справочники, программы и календарь организации."""

from __future__ import annotations

from typing import Any

from flask import Blueprint, abort, flash, redirect, render_template, request, url_for

from chimera.core.context import FieldErrors, ServiceError
from chimera.core.permissions import Permission
from chimera.models import AcademicPeriodKind, ReferenceKind
from chimera.services import organizations as org_service
from chimera.services import references as ref_service
from chimera.web.context import (
    ctx,
    db,
    form_bool,
    form_int,
    login_required,
    permission_required,
    require_confirmation,
)

bp = Blueprint("references", __name__)


def _resolve_ui_kind(slug: str) -> ReferenceKind:
    kind = ref_service.UI_REFERENCE_SLUGS.get(slug)
    if kind is None:
        abort(404)
    return kind


def program_form_data() -> ref_service.ProgramData:
    return ref_service.ProgramData(
        code=request.form.get("code", ""),
        name=request.form.get("name", ""),
        short_name=request.form.get("short_name"),
        division_id=form_int("division_id"),
        qualification=request.form.get("qualification"),
        valid_from=request.form.get("valid_from") or None,
        valid_to=request.form.get("valid_to") or None,
        is_active=form_bool("is_active"),
    )


def _year_form_data(*, include_defaults: bool = False) -> ref_service.AcademicYearData:
    return ref_service.AcademicYearData(
        code=request.form.get("code", ""),
        name=request.form.get("name", ""),
        start_date=request.form.get("start_date", ""),
        end_date=request.form.get("end_date", ""),
        is_current=form_bool("is_current"),
        is_active=form_bool("is_active"),
        create_default_periods=include_defaults and form_bool("create_default_periods"),
    )


def _period_form_data() -> ref_service.AcademicPeriodData:
    return ref_service.AcademicPeriodData(
        code=request.form.get("code", ""),
        name=request.form.get("name", ""),
        kind=request.form.get("kind", ""),
        start_date=request.form.get("start_date", ""),
        end_date=request.form.get("end_date", ""),
        sort_order=request.form.get("sort_order", "1"),
        is_active=form_bool("is_active"),
    )


def _item_form_data() -> ref_service.ReferenceItemData:
    return ref_service.ReferenceItemData(
        code=request.form.get("code", ""),
        name=request.form.get("name", ""),
        description=request.form.get("description"),
        sort_order=request.form.get("sort_order", "100"),
        is_active=form_bool("is_active"),
    )


# --- Обзор справочников ---------------------------------------------------------------


@bp.get("/references")
@permission_required(Permission.REFERENCES_VIEW)
def index() -> Any:
    current = ctx()
    counts = ref_service.reference_counts(current)
    return render_template(
        "references/index.html",
        programs_count=len(ref_service.list_programs(current)),
        years_count=len(ref_service.list_academic_years(current)),
        study_forms_count=counts[ReferenceKind.STUDY_FORM],
        study_bases_count=counts[ReferenceKind.STUDY_BASIS],
        reserved_kinds=ref_service.RESERVED_REFERENCE_KINDS,
        counts=counts,
    )


# --- Специальности / направления подготовки -------------------------------------------


@bp.get("/programs")
@permission_required(Permission.PROGRAMS_VIEW)
def programs() -> Any:
    current = ctx()
    return render_template(
        "references/programs.html",
        programs=ref_service.list_programs(current),
        can_manage=current.can(Permission.PROGRAMS_MANAGE),
    )


@bp.route("/programs/<int:program_id>/edit", methods=["GET", "POST"])
@permission_required(Permission.PROGRAMS_MANAGE)
def program_edit(program_id: int) -> Any:
    current = ctx()
    program = ref_service.get_program(current, program_id)
    errors: dict[str, str] = {}
    if request.method == "POST":
        try:
            ref_service.update_program(current, program_id, program_form_data())
        except ServiceError as exc:
            db().rollback()
            if isinstance(exc, FieldErrors):
                errors = exc.errors
            else:
                flash(str(exc), "error")
        else:
            db().commit()
            flash("Изменения сохранены.", "success")
            return redirect(url_for("main.programs_manage"))
    return render_template(
        "references/program_edit.html",
        program=program,
        divisions=org_service.list_divisions(current, include_inactive=False),
        form=request.form,
        errors=errors,
        selected_division=form_int("division_id")
        if request.method == "POST"
        else program.division_id,
    )


@bp.post("/programs/<int:program_id>/delete")
@permission_required(Permission.PROGRAMS_MANAGE)
def program_delete(program_id: int) -> Any:
    require_confirmation()
    try:
        ref_service.delete_program(ctx(), program_id)
    except ServiceError as exc:
        db().rollback()
        flash(str(exc), "error")
    else:
        db().commit()
        flash("Запись удалена.", "success")
    return redirect(url_for("main.programs_manage"))


# --- Учебные годы и периоды ------------------------------------------------------------


def _render_calendar(
    *,
    year_errors: dict[str, str] | None = None,
    period_errors: dict[str, str] | None = None,
    period_error_year_id: int | None = None,
    year_form: Any = None,
    period_form: Any = None,
) -> Any:
    current = ctx()
    return render_template(
        "references/calendar.html",
        years=ref_service.list_academic_years(current),
        period_kinds=list(AcademicPeriodKind),
        period_kind_labels=ref_service.PERIOD_KIND_LABELS,
        can_manage=current.can(Permission.REFERENCES_MANAGE),
        year_errors=year_errors or {},
        period_errors=period_errors or {},
        period_error_year_id=period_error_year_id,
        year_form=year_form if year_form is not None else {},
        period_form=period_form if period_form is not None else {},
    )


@bp.get("/references/calendar")
@permission_required(Permission.REFERENCES_VIEW)
def calendar() -> Any:
    return _render_calendar()


@bp.post("/references/calendar/years")
@permission_required(Permission.REFERENCES_MANAGE)
def year_create() -> Any:
    try:
        ref_service.create_academic_year(ctx(), _year_form_data(include_defaults=True))
    except ServiceError as exc:
        db().rollback()
        if isinstance(exc, FieldErrors):
            return _render_calendar(year_errors=exc.errors, year_form=request.form), 400
        flash(str(exc), "error")
        return redirect(url_for("references.calendar"))
    db().commit()
    flash("Учебный год добавлен.", "success")
    return redirect(url_for("references.calendar"))


@bp.route("/references/calendar/years/<int:year_id>", methods=["GET", "POST"])
@permission_required(Permission.REFERENCES_MANAGE)
def year_edit(year_id: int) -> Any:
    current = ctx()
    year = ref_service.get_academic_year(current, year_id)
    errors: dict[str, str] = {}
    if request.method == "POST":
        try:
            ref_service.update_academic_year(current, year_id, _year_form_data())
        except ServiceError as exc:
            db().rollback()
            if isinstance(exc, FieldErrors):
                errors = exc.errors
            else:
                flash(str(exc), "error")
        else:
            db().commit()
            flash("Учебный год обновлён.", "success")
            return redirect(url_for("references.calendar"))
    return render_template(
        "references/year_edit.html",
        year=year,
        form=request.form,
        errors=errors,
    )


@bp.post("/references/calendar/years/<int:year_id>/delete")
@permission_required(Permission.REFERENCES_MANAGE)
def year_delete(year_id: int) -> Any:
    require_confirmation()
    try:
        ref_service.delete_academic_year(ctx(), year_id)
    except ServiceError as exc:
        db().rollback()
        flash(str(exc), "error")
    else:
        db().commit()
        flash("Учебный год удалён.", "success")
    return redirect(url_for("references.calendar"))


@bp.post("/references/calendar/years/<int:year_id>/periods")
@permission_required(Permission.REFERENCES_MANAGE)
def period_create(year_id: int) -> Any:
    try:
        ref_service.create_academic_period(ctx(), year_id, _period_form_data())
    except ServiceError as exc:
        db().rollback()
        if isinstance(exc, FieldErrors):
            return (
                _render_calendar(
                    period_errors=exc.errors,
                    period_error_year_id=year_id,
                    period_form=request.form,
                ),
                400,
            )
        flash(str(exc), "error")
        return redirect(url_for("references.calendar"))
    db().commit()
    flash("Учебный период добавлен.", "success")
    return redirect(url_for("references.calendar"))


@bp.route("/references/calendar/periods/<int:period_id>", methods=["GET", "POST"])
@permission_required(Permission.REFERENCES_MANAGE)
def period_edit(period_id: int) -> Any:
    current = ctx()
    period = ref_service.get_academic_period(current, period_id)
    errors: dict[str, str] = {}
    if request.method == "POST":
        try:
            ref_service.update_academic_period(current, period_id, _period_form_data())
        except ServiceError as exc:
            db().rollback()
            if isinstance(exc, FieldErrors):
                errors = exc.errors
            else:
                flash(str(exc), "error")
        else:
            db().commit()
            flash("Учебный период обновлён.", "success")
            return redirect(url_for("references.calendar"))
    return render_template(
        "references/period_edit.html",
        period=period,
        period_kinds=list(AcademicPeriodKind),
        period_kind_labels=ref_service.PERIOD_KIND_LABELS,
        form=request.form,
        errors=errors,
    )


@bp.post("/references/calendar/periods/<int:period_id>/delete")
@permission_required(Permission.REFERENCES_MANAGE)
def period_delete(period_id: int) -> Any:
    require_confirmation()
    try:
        ref_service.delete_academic_period(ctx(), period_id)
    except ServiceError as exc:
        db().rollback()
        flash(str(exc), "error")
    else:
        db().commit()
        flash("Учебный период удалён.", "success")
    return redirect(url_for("references.calendar"))


# --- Формы и основы обучения (единый справочник) ---------------------------------------


@bp.route("/references/items/<slug>", methods=["GET", "POST"])
@login_required
def items(slug: str) -> Any:
    kind = _resolve_ui_kind(slug)
    meta = ref_service.REFERENCE_KIND_META[kind]
    current = ctx()
    if request.method == "POST":
        if not current.can(Permission.REFERENCES_MANAGE):
            abort(403)
    elif not current.can(Permission.REFERENCES_VIEW):
        abort(403)

    errors: dict[str, str] = {}
    if request.method == "POST":
        try:
            ref_service.create_reference_item(current, kind, _item_form_data())
        except ServiceError as exc:
            db().rollback()
            if isinstance(exc, FieldErrors):
                errors = exc.errors
            else:
                flash(str(exc), "error")
        else:
            db().commit()
            flash("Значение добавлено в справочник.", "success")
            return redirect(url_for("references.items", slug=slug))
    return render_template(
        "references/items.html",
        slug=slug,
        meta=meta,
        items=ref_service.list_reference_items(current, kind),
        can_manage=current.can(Permission.REFERENCES_MANAGE),
        form=request.form,
        errors=errors,
    )


@bp.route("/references/items/<slug>/<int:item_id>", methods=["GET", "POST"])
@permission_required(Permission.REFERENCES_MANAGE)
def item_edit(slug: str, item_id: int) -> Any:
    kind = _resolve_ui_kind(slug)
    meta = ref_service.REFERENCE_KIND_META[kind]
    current = ctx()
    item = ref_service.get_reference_item(current, item_id, expected_kind=kind)
    errors: dict[str, str] = {}
    if request.method == "POST":
        try:
            ref_service.update_reference_item(
                current, item_id, _item_form_data(), expected_kind=kind
            )
        except ServiceError as exc:
            db().rollback()
            if isinstance(exc, FieldErrors):
                errors = exc.errors
            else:
                flash(str(exc), "error")
        else:
            db().commit()
            flash("Изменения сохранены.", "success")
            return redirect(url_for("references.items", slug=slug))
    return render_template(
        "references/item_edit.html",
        slug=slug,
        meta=meta,
        item=item,
        form=request.form,
        errors=errors,
    )


@bp.post("/references/items/<slug>/<int:item_id>/delete")
@permission_required(Permission.REFERENCES_MANAGE)
def item_delete(slug: str, item_id: int) -> Any:
    kind = _resolve_ui_kind(slug)
    require_confirmation()
    try:
        ref_service.delete_reference_item(ctx(), item_id, expected_kind=kind)
    except ServiceError as exc:
        db().rollback()
        flash(str(exc), "error")
    else:
        db().commit()
        flash("Значение удалено из справочника.", "success")
    return redirect(url_for("references.items", slug=slug))
