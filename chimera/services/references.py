"""Сервисы учебных справочников, программ и учебного календаря организации."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from datetime import date, timedelta
from types import MappingProxyType

from sqlalchemy import func, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import joinedload, selectinload

from chimera.core import audit
from chimera.core.access import require_program_manage
from chimera.core.context import FieldErrors, NotFound, ServiceContext, ServiceError
from chimera.core.db import is_unique_violation
from chimera.core.permissions import Permission
from chimera.core.validation import clean_text, optional_text
from chimera.models import (
    AcademicPeriod,
    AcademicPeriodKind,
    AcademicProgram,
    AcademicYear,
    Division,
    ReferenceItem,
    ReferenceKind,
)

UsageChecker = Callable[[ServiceContext, int], bool]

PERIOD_KIND_LABELS: MappingProxyType[AcademicPeriodKind, str] = MappingProxyType(
    {
        AcademicPeriodKind.SEMESTER: "Семестр",
        AcademicPeriodKind.TRIMESTER: "Триместр",
        AcademicPeriodKind.MODULE: "Модуль",
        AcademicPeriodKind.PRACTICE: "Практика",
        AcademicPeriodKind.VACATION: "Каникулы",
        AcademicPeriodKind.OTHER: "Другой период",
    }
)


@dataclass(frozen=True, slots=True)
class ReferenceKindMeta:
    kind: ReferenceKind
    title: str
    singular: str
    description: str
    ui_enabled: bool
    slug: str | None = None


REFERENCE_KIND_META: MappingProxyType[ReferenceKind, ReferenceKindMeta] = MappingProxyType(
    {
        ReferenceKind.STUDY_FORM: ReferenceKindMeta(
            kind=ReferenceKind.STUDY_FORM,
            title="Формы обучения",
            singular="Форма обучения",
            description="Очная, очно-заочная, заочная и другие формы получения образования.",
            ui_enabled=True,
            slug="study-forms",
        ),
        ReferenceKind.STUDY_BASIS: ReferenceKindMeta(
            kind=ReferenceKind.STUDY_BASIS,
            title="Основы обучения",
            singular="Основа обучения",
            description="Бюджет, договор (платное), целевое обучение и иные основания.",
            ui_enabled=True,
            slug="study-bases",
        ),
        ReferenceKind.MOVEMENT_REASON: ReferenceKindMeta(
            kind=ReferenceKind.MOVEMENT_REASON,
            title="Причины движения студентов",
            singular="Причина движения",
            description="Основания переводов, отчислений, восстановлений и выпусков.",
            ui_enabled=False,
        ),
        ReferenceKind.SOCIAL_CATEGORY: ReferenceKindMeta(
            kind=ReferenceKind.SOCIAL_CATEGORY,
            title="Социальные категории и льготы",
            singular="Социальная категория",
            description="Справочник категорий социальной поддержки для карточек студентов.",
            ui_enabled=False,
        ),
        ReferenceKind.EVENT_TYPE: ReferenceKindMeta(
            kind=ReferenceKind.EVENT_TYPE,
            title="Типы мероприятий",
            singular="Тип мероприятия",
            description="Классификация кураторских часов и воспитательных мероприятий.",
            ui_enabled=False,
        ),
        ReferenceKind.INDIVIDUAL_WORK_CATEGORY: ReferenceKindMeta(
            kind=ReferenceKind.INDIVIDUAL_WORK_CATEGORY,
            title="Категории индивидуальной работы",
            singular="Категория индивидуальной работы",
            description="Темы и направления индивидуальных бесед и сопровождения.",
            ui_enabled=False,
        ),
        ReferenceKind.DORMITORY: ReferenceKindMeta(
            kind=ReferenceKind.DORMITORY,
            title="Общежития",
            singular="Общежитие",
            description="Корпуса и объекты проживания для модуля общежитий.",
            ui_enabled=False,
        ),
        ReferenceKind.ABSENCE_REASON: ReferenceKindMeta(
            kind=ReferenceKind.ABSENCE_REASON,
            title="Причины пропусков",
            singular="Причина пропуска",
            description="Классификация уважительных и неуважительных причин отсутствия.",
            ui_enabled=False,
        ),
        ReferenceKind.POSITION: ReferenceKindMeta(
            kind=ReferenceKind.POSITION,
            title="Должности",
            singular="Должность",
            description="Справочник должностей сотрудников для документов и отчётов.",
            ui_enabled=False,
        ),
    }
)

UI_REFERENCE_SLUGS: MappingProxyType[str, ReferenceKind] = MappingProxyType(
    {meta.slug: meta.kind for meta in REFERENCE_KIND_META.values() if meta.ui_enabled and meta.slug}
)

RESERVED_REFERENCE_KINDS: tuple[ReferenceKindMeta, ...] = tuple(
    meta for meta in REFERENCE_KIND_META.values() if not meta.ui_enabled
)

# --- Реестр проверок использования значений справочников -------------------------------

_USAGE_CHECKERS: dict[str, list[UsageChecker]] = {}


def register_usage_checker(entity_kind: str, checker: UsageChecker) -> None:
    """Регистрирует проверку, запрещающую удаление используемого значения справочника."""
    checkers = _USAGE_CHECKERS.setdefault(entity_kind, [])
    if checker not in checkers:
        checkers.append(checker)


def unregister_usage_checker(entity_kind: str, checker: UsageChecker) -> None:
    """Снимает ранее зарегистрированную проверку использования."""
    checkers = _USAGE_CHECKERS.get(entity_kind)
    if checkers and checker in checkers:
        checkers.remove(checker)


def is_entity_in_use(ctx: ServiceContext, entity_kind: str, entity_id: int) -> bool:
    return any(checker(ctx, entity_id) for checker in _USAGE_CHECKERS.get(entity_kind, ()))


def _academic_year_has_periods(ctx: ServiceContext, year_id: int) -> bool:
    return (
        ctx.session.scalar(
            select(AcademicPeriod.id).where(AcademicPeriod.academic_year_id == year_id).limit(1)
        )
        is not None
    )


register_usage_checker("academic_year", _academic_year_has_periods)


def _normalize_code(raw: str, *, max_length: int) -> str:
    return clean_text(raw, max_length=max_length)


def _parse_iso_date(raw: date | str | None, field_name: str, errors: dict[str, str]) -> date | None:
    if raw is None or isinstance(raw, date):
        return raw
    text = raw.strip()
    if not text:
        return None
    try:
        return date.fromisoformat(text)
    except ValueError:
        errors[field_name] = "Укажите корректную дату в формате ГГГГ-ММ-ДД."
        return None


def _require_iso_date(
    raw: date | str | None, field_name: str, errors: dict[str, str]
) -> date | None:
    parsed = _parse_iso_date(raw, field_name, errors)
    if parsed is None and field_name not in errors:
        errors[field_name] = "Укажите дату."
    return parsed


def _parse_sort_order(raw: int | str | None, errors: dict[str, str], default: int) -> int:
    if raw is None or raw == "":
        return default
    try:
        value = int(raw)
    except ValueError:
        errors["sort_order"] = "Порядок сортировки должен быть целым числом."
        return default
    if value < 0:
        errors["sort_order"] = "Порядок сортировки не может быть отрицательным."
        return default
    return value


def _require_programs_read(ctx: ServiceContext) -> None:
    ctx.require_any(Permission.PROGRAMS_VIEW, Permission.REFERENCES_VIEW)


# --- Специальности / направления подготовки -------------------------------------------


@dataclass(slots=True)
class ProgramData:
    code: str
    name: str
    short_name: str | None = None
    division_id: int | None = None
    qualification: str | None = None
    valid_from: date | str | None = None
    valid_to: date | str | None = None
    is_active: bool = True


def list_programs(ctx: ServiceContext, *, include_inactive: bool = True) -> list[AcademicProgram]:
    _require_programs_read(ctx)
    ctx.require_organization()
    stmt = (
        select(AcademicProgram)
        .options(joinedload(AcademicProgram.division))
        .order_by(AcademicProgram.code, AcademicProgram.name)
    )
    if not include_inactive:
        stmt = stmt.where(AcademicProgram.is_active.is_(True))
    return list(ctx.session.scalars(stmt).unique())


def get_program(ctx: ServiceContext, program_id: int) -> AcademicProgram:
    _require_programs_read(ctx)
    ctx.require_organization()
    program = ctx.session.scalar(
        select(AcademicProgram)
        .options(joinedload(AcademicProgram.division))
        .where(AcademicProgram.id == program_id)
    )
    if program is None:
        raise NotFound("Образовательная программа не найдена.")
    return program


def _validate_program(
    ctx: ServiceContext,
    data: ProgramData,
    *,
    current: AcademicProgram | None = None,
) -> dict[str, object]:
    problems: dict[str, str] = {}
    code = _normalize_code(data.code, max_length=64)
    name = clean_text(data.name, max_length=300)
    if not code:
        problems["code"] = "Укажите код."
    if not name:
        problems["name"] = "Укажите название."

    division_id: int | None = None
    if data.division_id:
        found = ctx.session.scalar(select(Division.id).where(Division.id == data.division_id))
        if found is None:
            problems["division_id"] = "Подразделение не найдено в текущей организации."
        else:
            division_id = found

    valid_from = _parse_iso_date(data.valid_from, "valid_from", problems)
    valid_to = _parse_iso_date(data.valid_to, "valid_to", problems)
    if valid_from and valid_to and valid_from > valid_to:
        problems["valid_to"] = "Дата окончания действия не может быть раньше даты начала."

    if code:
        duplicate = ctx.session.scalar(
            select(AcademicProgram.id).where(AcademicProgram.code == code)
        )
        if duplicate is not None and (current is None or duplicate != current.id):
            problems["code"] = "Программа с таким кодом уже существует в организации."

    if problems:
        raise FieldErrors(problems)
    return {
        "code": code,
        "name": name,
        "short_name": optional_text(data.short_name, max_length=100),
        "division_id": division_id,
        "qualification": optional_text(data.qualification, max_length=200),
        "valid_from": valid_from,
        "valid_to": valid_to,
        "is_active": bool(data.is_active),
    }


def create_program(ctx: ServiceContext, data: ProgramData) -> AcademicProgram:
    org_id = ctx.require_organization()
    require_program_manage(ctx, organization_id=org_id)
    program = AcademicProgram(**_validate_program(ctx, data))
    try:
        with ctx.session.begin_nested():
            ctx.session.add(program)
            ctx.session.flush()
    except IntegrityError as exc:
        if is_unique_violation(exc):
            raise FieldErrors(
                {"code": "Программа с таким кодом уже существует в организации."}
            ) from None
        raise
    audit.record(ctx, "program.created", entity=program, after=audit.snapshot(program))
    return program


def update_program(ctx: ServiceContext, program_id: int, data: ProgramData) -> AcademicProgram:
    org_id = ctx.require_organization()
    require_program_manage(ctx, organization_id=org_id)
    program = get_program(ctx, program_id)
    values = _validate_program(ctx, data, current=program)
    before = audit.snapshot(program)
    for key, value in values.items():
        setattr(program, key, value)
    try:
        with ctx.session.begin_nested():
            ctx.session.flush()
    except IntegrityError as exc:
        if is_unique_violation(exc):
            raise FieldErrors(
                {"code": "Программа с таким кодом уже существует в организации."}
            ) from None
        raise
    audit.record(
        ctx, "program.updated", entity=program, before=before, after=audit.snapshot(program)
    )
    return program


def delete_program(ctx: ServiceContext, program_id: int) -> None:
    org_id = ctx.require_organization()
    require_program_manage(ctx, organization_id=org_id)
    program = get_program(ctx, program_id)
    if is_entity_in_use(ctx, "academic_program", program.id):
        raise ServiceError(
            "Нельзя удалить используемую программу. Деактивируйте её, чтобы сохранить историю."
        )
    before = audit.snapshot(program)
    try:
        with ctx.session.begin_nested():
            ctx.session.delete(program)
            ctx.session.flush()
    except IntegrityError as exc:
        raise ServiceError(
            "Нельзя удалить используемую программу. Деактивируйте её, чтобы сохранить историю."
        ) from exc
    audit.record(
        ctx,
        "program.deleted",
        entity_type="AcademicProgram",
        entity_id=program_id,
        before=before,
    )


# --- Учебные годы и периоды ------------------------------------------------------------


@dataclass(slots=True)
class AcademicYearData:
    code: str
    name: str
    start_date: date | str
    end_date: date | str
    is_current: bool = False
    is_active: bool = True
    create_default_periods: bool = False


@dataclass(slots=True)
class AcademicPeriodData:
    code: str
    name: str
    kind: str
    start_date: date | str
    end_date: date | str
    sort_order: int | str = 1
    is_active: bool = True


def list_academic_years(
    ctx: ServiceContext, *, include_inactive: bool = True
) -> list[AcademicYear]:
    ctx.require(Permission.REFERENCES_VIEW)
    ctx.require_organization()
    stmt = (
        select(AcademicYear)
        .options(selectinload(AcademicYear.periods))
        .order_by(AcademicYear.start_date.desc(), AcademicYear.id.desc())
    )
    if not include_inactive:
        stmt = stmt.where(AcademicYear.is_active.is_(True))
    return list(ctx.session.scalars(stmt).unique())


def get_academic_year(ctx: ServiceContext, year_id: int) -> AcademicYear:
    ctx.require(Permission.REFERENCES_VIEW)
    ctx.require_organization()
    year = ctx.session.scalar(
        select(AcademicYear)
        .options(selectinload(AcademicYear.periods))
        .where(AcademicYear.id == year_id)
    )
    if year is None:
        raise NotFound("Учебный год не найден.")
    return year


def get_academic_period(ctx: ServiceContext, period_id: int) -> AcademicPeriod:
    ctx.require(Permission.REFERENCES_VIEW)
    ctx.require_organization()
    period = ctx.session.scalar(
        select(AcademicPeriod)
        .options(joinedload(AcademicPeriod.academic_year))
        .where(AcademicPeriod.id == period_id)
    )
    if period is None:
        raise NotFound("Учебный период не найден.")
    return period


def _unset_other_current_years(ctx: ServiceContext, *, exclude_id: int | None = None) -> None:
    org_id = ctx.require_organization()
    stmt = (
        update(AcademicYear)
        .where(AcademicYear.organization_id == org_id, AcademicYear.is_current.is_(True))
        .values(is_current=False)
    )
    if exclude_id is not None:
        stmt = stmt.where(AcademicYear.id != exclude_id)
    ctx.session.execute(stmt)


def _default_semester_bounds(start_date: date, end_date: date) -> tuple[tuple[date, date], ...]:
    dec_31 = date(start_date.year, 12, 31)
    if start_date.year < end_date.year and start_date < dec_31 < end_date:
        split = dec_31
    else:
        total_days = (end_date - start_date).days
        if total_days < 1:
            return ((start_date, end_date),)
        split = start_date + timedelta(days=total_days // 2)
    return ((start_date, split), (split + timedelta(days=1), end_date))


def _validate_academic_year(
    ctx: ServiceContext,
    data: AcademicYearData,
    *,
    current: AcademicYear | None = None,
) -> dict[str, object]:
    problems: dict[str, str] = {}
    code = _normalize_code(data.code, max_length=32)
    name = clean_text(data.name, max_length=120)
    if not code:
        problems["code"] = "Укажите код учебного года."
    if not name:
        problems["name"] = "Укажите название учебного года."

    start_date = _require_iso_date(data.start_date, "start_date", problems)
    end_date = _require_iso_date(data.end_date, "end_date", problems)
    if start_date and end_date and start_date >= end_date:
        problems["end_date"] = "Дата окончания должна быть позже даты начала."

    if code:
        duplicate = ctx.session.scalar(select(AcademicYear.id).where(AcademicYear.code == code))
        if duplicate is not None and (current is None or duplicate != current.id):
            problems["code"] = "Учебный год с таким кодом уже существует в организации."

    if current is not None and start_date and end_date and start_date < end_date:
        for period in current.periods:
            if period.start_date < start_date or period.end_date > end_date:
                problems["end_date"] = (
                    f"Период «{period.name}» выходит за новые границы учебного года."
                )
                break

    if problems:
        raise FieldErrors(problems)
    return {
        "code": code,
        "name": name,
        "start_date": start_date,
        "end_date": end_date,
        "is_current": bool(data.is_current),
        "is_active": bool(data.is_active),
    }


def create_academic_year(ctx: ServiceContext, data: AcademicYearData) -> AcademicYear:
    ctx.require(Permission.REFERENCES_MANAGE)
    org_id = ctx.require_organization()
    values = _validate_academic_year(ctx, data)
    if values["is_current"]:
        _unset_other_current_years(ctx)
    year = AcademicYear(organization_id=org_id, **values)
    try:
        with ctx.session.begin_nested():
            ctx.session.add(year)
            ctx.session.flush()
    except IntegrityError as exc:
        if is_unique_violation(exc):
            raise FieldErrors(
                {"code": "Учебный год с таким кодом уже существует в организации."}
            ) from None
        raise
    audit.record(ctx, "academic_year.created", entity=year, after=audit.snapshot(year))

    if data.create_default_periods:
        bounds = _default_semester_bounds(year.start_date, year.end_date)
        for index, (p_start, p_end) in enumerate(bounds, start=1):
            period = AcademicPeriod(
                organization_id=org_id,
                academic_year_id=year.id,
                code=f"S{index}",
                name=f"{index} семестр",
                kind=AcademicPeriodKind.SEMESTER,
                start_date=p_start,
                end_date=p_end,
                sort_order=index,
                is_active=True,
            )
            ctx.session.add(period)
            ctx.session.flush()
            audit.record(
                ctx,
                "academic_period.created",
                entity=period,
                after=audit.snapshot(period),
            )
    return year


def update_academic_year(ctx: ServiceContext, year_id: int, data: AcademicYearData) -> AcademicYear:
    ctx.require(Permission.REFERENCES_MANAGE)
    year = get_academic_year(ctx, year_id)
    values = _validate_academic_year(ctx, data, current=year)
    if values["is_current"]:
        _unset_other_current_years(ctx, exclude_id=year.id)
    before = audit.snapshot(year)
    for key, value in values.items():
        setattr(year, key, value)
    try:
        with ctx.session.begin_nested():
            ctx.session.flush()
    except IntegrityError as exc:
        if is_unique_violation(exc):
            raise FieldErrors(
                {"code": "Учебный год с таким кодом уже существует в организации."}
            ) from None
        raise
    audit.record(
        ctx, "academic_year.updated", entity=year, before=before, after=audit.snapshot(year)
    )
    return year


def delete_academic_year(ctx: ServiceContext, year_id: int) -> None:
    ctx.require(Permission.REFERENCES_MANAGE)
    year = get_academic_year(ctx, year_id)
    if is_entity_in_use(ctx, "academic_year", year.id):
        raise ServiceError(
            "Нельзя удалить учебный год, пока он содержит периоды или используется в записях. "
            "Деактивируйте его вместо удаления."
        )
    before = audit.snapshot(year)
    try:
        with ctx.session.begin_nested():
            ctx.session.delete(year)
            ctx.session.flush()
    except IntegrityError as exc:
        raise ServiceError(
            "Нельзя удалить используемый учебный год. Деактивируйте его вместо удаления."
        ) from exc
    audit.record(
        ctx,
        "academic_year.deleted",
        entity_type="AcademicYear",
        entity_id=year_id,
        before=before,
    )


def _validate_academic_period(
    ctx: ServiceContext,
    year: AcademicYear,
    data: AcademicPeriodData,
    *,
    current: AcademicPeriod | None = None,
) -> dict[str, object]:
    problems: dict[str, str] = {}
    code = _normalize_code(data.code, max_length=32)
    name = clean_text(data.name, max_length=120)
    if not code:
        problems["code"] = "Укажите код периода."
    if not name:
        problems["name"] = "Укажите название периода."
    try:
        kind = AcademicPeriodKind(data.kind)
    except ValueError:
        problems["kind"] = "Выберите вид периода."
        kind = AcademicPeriodKind.SEMESTER

    start_date = _require_iso_date(data.start_date, "start_date", problems)
    end_date = _require_iso_date(data.end_date, "end_date", problems)
    if start_date and end_date:
        if start_date > end_date:
            problems["end_date"] = "Дата окончания периода не может быть раньше даты начала."
        if start_date < year.start_date or end_date > year.end_date:
            problems["start_date"] = (
                f"Даты периода должны находиться внутри учебного года "
                f"({year.start_date.isoformat()} — {year.end_date.isoformat()})."
            )

    sort_order = _parse_sort_order(data.sort_order, problems, default=1)

    if code:
        duplicate = ctx.session.scalar(
            select(AcademicPeriod.id).where(
                AcademicPeriod.academic_year_id == year.id,
                AcademicPeriod.code == code,
            )
        )
        if duplicate is not None and (current is None or duplicate != current.id):
            problems["code"] = "Период с таким кодом уже существует в этом учебном году."

    if problems:
        raise FieldErrors(problems)
    return {
        "code": code,
        "name": name,
        "kind": kind,
        "start_date": start_date,
        "end_date": end_date,
        "sort_order": sort_order,
        "is_active": bool(data.is_active),
    }


def create_academic_period(
    ctx: ServiceContext, year_id: int, data: AcademicPeriodData
) -> AcademicPeriod:
    ctx.require(Permission.REFERENCES_MANAGE)
    org_id = ctx.require_organization()
    year = get_academic_year(ctx, year_id)
    period = AcademicPeriod(
        organization_id=org_id,
        academic_year_id=year.id,
        **_validate_academic_period(ctx, year, data),
    )
    try:
        with ctx.session.begin_nested():
            ctx.session.add(period)
            ctx.session.flush()
    except IntegrityError as exc:
        if is_unique_violation(exc):
            raise FieldErrors(
                {"code": "Период с таким кодом уже существует в этом учебном году."}
            ) from None
        raise
    audit.record(ctx, "academic_period.created", entity=period, after=audit.snapshot(period))
    return period


def update_academic_period(
    ctx: ServiceContext, period_id: int, data: AcademicPeriodData
) -> AcademicPeriod:
    ctx.require(Permission.REFERENCES_MANAGE)
    period = get_academic_period(ctx, period_id)
    values = _validate_academic_period(ctx, period.academic_year, data, current=period)
    before = audit.snapshot(period)
    for key, value in values.items():
        setattr(period, key, value)
    try:
        with ctx.session.begin_nested():
            ctx.session.flush()
    except IntegrityError as exc:
        if is_unique_violation(exc):
            raise FieldErrors(
                {"code": "Период с таким кодом уже существует в этом учебном году."}
            ) from None
        raise
    audit.record(
        ctx, "academic_period.updated", entity=period, before=before, after=audit.snapshot(period)
    )
    return period


def delete_academic_period(ctx: ServiceContext, period_id: int) -> int:
    ctx.require(Permission.REFERENCES_MANAGE)
    period = get_academic_period(ctx, period_id)
    year_id = period.academic_year_id
    if is_entity_in_use(ctx, "academic_period", period.id):
        raise ServiceError(
            "Нельзя удалить используемый учебный период. "
            "Деактивируйте его, чтобы сохранить историю."
        )
    before = audit.snapshot(period)
    try:
        with ctx.session.begin_nested():
            ctx.session.delete(period)
            ctx.session.flush()
    except IntegrityError as exc:
        raise ServiceError(
            "Нельзя удалить используемый учебный период. "
            "Деактивируйте его, чтобы сохранить историю."
        ) from exc
    audit.record(
        ctx,
        "academic_period.deleted",
        entity_type="AcademicPeriod",
        entity_id=period_id,
        before=before,
    )
    return year_id


# --- Единые справочники организации ----------------------------------------------------


@dataclass(slots=True)
class ReferenceItemData:
    code: str
    name: str
    description: str | None = None
    sort_order: int | str = 100
    is_active: bool = True


def list_reference_items(
    ctx: ServiceContext,
    kind: ReferenceKind,
    *,
    include_inactive: bool = True,
) -> list[ReferenceItem]:
    ctx.require(Permission.REFERENCES_VIEW)
    ctx.require_organization()
    stmt = (
        select(ReferenceItem)
        .where(ReferenceItem.kind == kind)
        .order_by(ReferenceItem.sort_order, ReferenceItem.name, ReferenceItem.id)
    )
    if not include_inactive:
        stmt = stmt.where(ReferenceItem.is_active.is_(True))
    return list(ctx.session.scalars(stmt))


def reference_counts(ctx: ServiceContext) -> dict[ReferenceKind, int]:
    ctx.require(Permission.REFERENCES_VIEW)
    ctx.require_organization()
    rows = ctx.session.execute(
        select(ReferenceItem.kind, func.count(ReferenceItem.id)).group_by(ReferenceItem.kind)
    ).all()
    counts = {kind: 0 for kind in ReferenceKind}
    for kind, total in rows:
        counts[kind] = int(total)
    return counts


def get_reference_item(
    ctx: ServiceContext,
    item_id: int,
    *,
    expected_kind: ReferenceKind | None = None,
) -> ReferenceItem:
    ctx.require(Permission.REFERENCES_VIEW)
    ctx.require_organization()
    stmt = select(ReferenceItem).where(ReferenceItem.id == item_id)
    if expected_kind is not None:
        stmt = stmt.where(ReferenceItem.kind == expected_kind)
    item = ctx.session.scalar(stmt)
    if item is None:
        raise NotFound("Значение справочника не найдено.")
    return item


def _validate_reference_item(
    ctx: ServiceContext,
    kind: ReferenceKind,
    data: ReferenceItemData,
    *,
    current: ReferenceItem | None = None,
) -> dict[str, object]:
    problems: dict[str, str] = {}
    code = _normalize_code(data.code, max_length=64)
    name = clean_text(data.name, max_length=200)
    if not code:
        problems["code"] = "Укажите код."
    if not name:
        problems["name"] = "Укажите название."
    sort_order = _parse_sort_order(data.sort_order, problems, default=100)

    if code:
        duplicate = ctx.session.scalar(
            select(ReferenceItem.id).where(
                ReferenceItem.kind == kind,
                ReferenceItem.code == code,
            )
        )
        if duplicate is not None and (current is None or duplicate != current.id):
            problems["code"] = "Запись с таким кодом уже существует в этом справочнике."

    if problems:
        raise FieldErrors(problems)
    return {
        "code": code,
        "name": name,
        "description": optional_text(data.description, max_length=1000),
        "sort_order": sort_order,
        "is_active": bool(data.is_active),
    }


def create_reference_item(
    ctx: ServiceContext,
    kind: ReferenceKind,
    data: ReferenceItemData,
) -> ReferenceItem:
    ctx.require(Permission.REFERENCES_MANAGE)
    org_id = ctx.require_organization()
    item = ReferenceItem(
        organization_id=org_id,
        kind=kind,
        **_validate_reference_item(ctx, kind, data),
    )
    try:
        with ctx.session.begin_nested():
            ctx.session.add(item)
            ctx.session.flush()
    except IntegrityError as exc:
        if is_unique_violation(exc):
            raise FieldErrors(
                {"code": "Запись с таким кодом уже существует в этом справочнике."}
            ) from None
        raise
    audit.record(ctx, "reference_item.created", entity=item, after=audit.snapshot(item))
    return item


def update_reference_item(
    ctx: ServiceContext,
    item_id: int,
    data: ReferenceItemData,
    *,
    expected_kind: ReferenceKind | None = None,
) -> ReferenceItem:
    ctx.require(Permission.REFERENCES_MANAGE)
    item = get_reference_item(ctx, item_id, expected_kind=expected_kind)
    values = _validate_reference_item(ctx, item.kind, data, current=item)
    before = audit.snapshot(item)
    for key, value in values.items():
        setattr(item, key, value)
    try:
        with ctx.session.begin_nested():
            ctx.session.flush()
    except IntegrityError as exc:
        if is_unique_violation(exc):
            raise FieldErrors(
                {"code": "Запись с таким кодом уже существует в этом справочнике."}
            ) from None
        raise
    audit.record(
        ctx, "reference_item.updated", entity=item, before=before, after=audit.snapshot(item)
    )
    return item


def delete_reference_item(
    ctx: ServiceContext,
    item_id: int,
    *,
    expected_kind: ReferenceKind | None = None,
) -> ReferenceKind:
    ctx.require(Permission.REFERENCES_MANAGE)
    item = get_reference_item(ctx, item_id, expected_kind=expected_kind)
    kind = item.kind
    if is_entity_in_use(ctx, f"reference:{kind.value}", item.id):
        raise ServiceError(
            "Нельзя удалить используемое значение справочника. Деактивируйте его вместо удаления."
        )
    before = audit.snapshot(item)
    try:
        with ctx.session.begin_nested():
            ctx.session.delete(item)
            ctx.session.flush()
    except IntegrityError as exc:
        raise ServiceError(
            "Нельзя удалить используемое значение справочника. Деактивируйте его вместо удаления."
        ) from exc
    audit.record(
        ctx,
        "reference_item.deleted",
        entity_type="ReferenceItem",
        entity_id=item_id,
        before=before,
    )
    return kind
