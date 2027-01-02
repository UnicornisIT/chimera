"""Сервис учебных групп и истории назначений кураторов."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import date, timedelta
from typing import cast

from sqlalchemy import Select, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import joinedload, selectinload

from chimera.core import audit
from chimera.core.access import (
    ObjectScopeKind,
    require_curator_assignment,
    require_group_access,
    require_group_create,
    require_group_manage,
    resolve_object_scope,
)
from chimera.core.context import (
    FieldErrors,
    NotFound,
    PermissionDenied,
    ServiceContext,
    ServiceError,
)
from chimera.core.db import is_unique_violation
from chimera.core.permissions import Permission, Role
from chimera.core.validation import clean_text, optional_text
from chimera.models import (
    AcademicProgram,
    Division,
    GroupCuratorAssignment,
    Membership,
    ReferenceItem,
    ReferenceKind,
    StudyGroup,
    UserStatus,
)
from chimera.services.listing import contains_text
from chimera.services.references import register_usage_checker

CURATOR_ELIGIBLE_ROLES = frozenset({Role.CURATOR, Role.HEAD, Role.ADMIN})


def _program_in_use_by_groups(ctx: ServiceContext, program_id: int) -> bool:
    return (
        ctx.session.scalar(
            select(StudyGroup.id).where(StudyGroup.program_id == program_id).limit(1)
        )
        is not None
    )


def _study_form_in_use_by_groups(ctx: ServiceContext, item_id: int) -> bool:
    return (
        ctx.session.scalar(
            select(StudyGroup.id).where(StudyGroup.study_form_id == item_id).limit(1)
        )
        is not None
    )


def _study_basis_in_use_by_groups(ctx: ServiceContext, item_id: int) -> bool:
    return (
        ctx.session.scalar(
            select(StudyGroup.id).where(StudyGroup.default_study_basis_id == item_id).limit(1)
        )
        is not None
    )


register_usage_checker("academic_program", _program_in_use_by_groups)
register_usage_checker("reference:study_form", _study_form_in_use_by_groups)
register_usage_checker("reference:study_basis", _study_basis_in_use_by_groups)


def active_group_ids_for_context(ctx: ServiceContext) -> tuple[int, ...]:
    """Возвращает идентификаторы групп, закреплённых за субъектом текущего контекста."""
    if ctx.organization_id is None:
        return ()
    subject_id = ctx.effective_subject_user_id
    if subject_id is None:
        return ()
    if ctx.role is Role.CURATOR:
        rows = ctx.session.scalars(
            select(GroupCuratorAssignment.group_id)
            .where(
                GroupCuratorAssignment.organization_id == ctx.organization_id,
                GroupCuratorAssignment.curator_user_id == subject_id,
                GroupCuratorAssignment.is_primary.is_(True),
                GroupCuratorAssignment.ended_at.is_(None),
            )
            .order_by(GroupCuratorAssignment.group_id)
        )
        return tuple(rows)
    if ctx.role is Role.STAROSTA:
        rows = ctx.session.scalars(
            select(StudyGroup.id)
            .where(
                StudyGroup.organization_id == ctx.organization_id,
                StudyGroup.starosta_user_id == subject_id,
            )
            .order_by(StudyGroup.id)
        )
        return tuple(rows)
    return ()


def active_primary_assignment(group: StudyGroup) -> GroupCuratorAssignment | None:
    """Возвращает текущее действующее назначение основного куратора группы."""
    for assignment in group.curator_assignments:
        if assignment.is_primary and assignment.ended_at is None:
            return assignment
    return None


def calculate_course(
    admission_year: int,
    graduation_year: int,
    *,
    reference_date: date | None = None,
) -> int:
    """Вычисляет расчётный курс по годам поступления и выпуска."""
    today = date.today() if reference_date is None else reference_date
    academic_year_start = today.year if today.month >= 9 else today.year - 1
    duration = max(1, graduation_year - admission_year)
    raw = academic_year_start - admission_year + 1
    return max(1, min(raw, duration))


def effective_course(
    group: StudyGroup,
    *,
    reference_date: date | None = None,
) -> tuple[int, int]:
    """Возвращает пару (расчётный курс, действующий курс с учётом корректировки)."""
    calculated = calculate_course(
        group.admission_year, group.graduation_year, reference_date=reference_date
    )
    if group.course_override is not None:
        return calculated, group.course_override
    return calculated, calculated


def list_eligible_curators(ctx: ServiceContext) -> list[Membership]:
    """Сотрудники организации, которых можно назначить куратором группы."""
    ctx.require_organization()
    stmt = (
        select(Membership)
        .join(Membership.user)
        .options(joinedload(Membership.user), joinedload(Membership.division))
        .where(
            Membership.role.in_(CURATOR_ELIGIBLE_ROLES),
            Membership.is_active.is_(True),
            Membership.user.has(status=UserStatus.ACTIVE),
        )
        .order_by(Membership.role, Membership.id)
    )
    return list(ctx.session.scalars(stmt).unique())


def list_eligible_starostas(ctx: ServiceContext) -> list[Membership]:
    """Активные пользователи с ролью старосты в текущей организации."""
    ctx.require_organization()
    stmt = (
        select(Membership)
        .join(Membership.user)
        .options(joinedload(Membership.user))
        .where(
            Membership.role == Role.STAROSTA,
            Membership.is_active.is_(True),
            Membership.user.has(status=UserStatus.ACTIVE),
        )
        .order_by(Membership.id)
    )
    return list(ctx.session.scalars(stmt).unique())


def _parse_int(
    raw: int | str | None,
    field_name: str,
    errors: dict[str, str],
    *,
    required: bool,
    min_value: int,
    max_value: int,
    label: str,
) -> int | None:
    if raw is None or (isinstance(raw, str) and not raw.strip()):
        if required:
            errors[field_name] = f"Укажите {label}."
        return None
    try:
        value = int(raw)
    except ValueError:
        errors[field_name] = f"Поле «{label}» должно быть целым числом."
        return None
    if value < min_value or value > max_value:
        errors[field_name] = f"Значение «{label}» должно быть от {min_value} до {max_value}."
        return None
    return value


def _parse_date(raw: date | str | None, field_name: str, errors: dict[str, str]) -> date | None:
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


def _base_group_query() -> Select[StudyGroup]:
    return select(StudyGroup).options(
        joinedload(StudyGroup.division),
        joinedload(StudyGroup.program),
        joinedload(StudyGroup.study_form),
        joinedload(StudyGroup.default_study_basis),
        joinedload(StudyGroup.starosta_user),
        selectinload(StudyGroup.curator_assignments).joinedload(GroupCuratorAssignment.curator),
        selectinload(StudyGroup.curator_assignments).joinedload(GroupCuratorAssignment.assigned_by),
    )


def list_groups(
    ctx: ServiceContext,
    *,
    include_archived: bool = False,
    archived_only: bool = False,
    division_id: int | None = None,
    program_id: int | None = None,
    query: str | None = None,
) -> list[StudyGroup]:
    """Возвращает учебные группы строго в пределах организации и области доступа."""
    ctx.require_any(
        Permission.GROUPS_VIEW_ALL,
        Permission.GROUPS_VIEW_DIVISION,
        Permission.GROUPS_VIEW_OWN,
    )
    assigned = active_group_ids_for_context(ctx)
    scope = resolve_object_scope(ctx, assigned_group_ids=assigned)
    if scope.kind is ObjectScopeKind.NONE:
        return []
    if scope.kind is ObjectScopeKind.OWN_GROUPS and not scope.assigned_group_ids:
        return []

    stmt = _base_group_query().order_by(StudyGroup.is_archived, StudyGroup.name, StudyGroup.id)
    if scope.kind is ObjectScopeKind.DIVISION:
        stmt = stmt.where(StudyGroup.division_id == scope.division_id)
    elif scope.kind is ObjectScopeKind.OWN_GROUPS:
        stmt = stmt.where(StudyGroup.id.in_(scope.assigned_group_ids))

    if archived_only:
        stmt = stmt.where(StudyGroup.is_archived.is_(True))
    elif not include_archived:
        stmt = stmt.where(StudyGroup.is_archived.is_(False))

    if division_id:
        stmt = stmt.where(StudyGroup.division_id == division_id)
    if program_id:
        stmt = stmt.where(StudyGroup.program_id == program_id)
    if query and (cleaned := clean_text(query, max_length=100)):
        stmt = stmt.where(or_(contains_text(ctx.session, StudyGroup.name, cleaned)))

    return list(ctx.session.scalars(stmt).unique())


def _load_org_group(ctx: ServiceContext, group_id: int) -> StudyGroup:
    ctx.require_organization()
    group = ctx.session.scalar(_base_group_query().where(StudyGroup.id == group_id))
    if group is None:
        raise NotFound("Учебная группа не найдена.")
    return group


def get_group(ctx: ServiceContext, group_id: int) -> StudyGroup:
    """Возвращает карточку учебной группы с проверкой организации и области доступа."""
    group = _load_org_group(ctx, group_id)
    active = active_primary_assignment(group)
    require_group_access(
        ctx,
        organization_id=group.organization_id,
        group_id=group.id,
        division_id=group.division_id,
        curator_user_id=active.curator_user_id if active is not None else None,
        assigned_group_ids=active_group_ids_for_context(ctx),
    )
    return group


@dataclass(slots=True)
class GroupData:
    name: str
    division_id: int | None
    program_id: int | None
    admission_year: int | str
    graduation_year: int | str
    study_form_id: int | None = None
    default_study_basis_id: int | None = None
    course_override: int | str | None = None
    course_override_note: str | None = None
    starosta_user_id: int | None = None
    notes: str | None = None
    is_archived: bool = False


def _validate_reference_fk(
    ctx: ServiceContext,
    item_id: int | None,
    expected_kind: ReferenceKind,
    field_name: str,
    errors: dict[str, str],
) -> int | None:
    if not item_id:
        return None
    found = ctx.session.scalar(
        select(ReferenceItem.id).where(
            ReferenceItem.id == item_id,
            ReferenceItem.kind == expected_kind,
        )
    )
    if found is None:
        errors[field_name] = "Выбранное значение справочника не найдено в организации."
        return None
    return found


def _validate_group_data(
    ctx: ServiceContext,
    data: GroupData,
    *,
    current: StudyGroup | None = None,
) -> dict[str, object]:
    problems: dict[str, str] = {}
    name = clean_text(data.name, max_length=120)
    if not name:
        problems["name"] = "Укажите название группы."

    division_id: int | None = None
    if not data.division_id:
        problems["division_id"] = "Выберите подразделение."
    else:
        division_id = ctx.session.scalar(select(Division.id).where(Division.id == data.division_id))
        if division_id is None:
            problems["division_id"] = "Подразделение не найдено в текущей организации."

    program_id: int | None = None
    if not data.program_id:
        problems["program_id"] = "Выберите программу или специальность."
    else:
        program_id = ctx.session.scalar(
            select(AcademicProgram.id).where(AcademicProgram.id == data.program_id)
        )
        if program_id is None:
            problems["program_id"] = "Программа не найдена в текущей организации."

    study_form_id = _validate_reference_fk(
        ctx, data.study_form_id, ReferenceKind.STUDY_FORM, "study_form_id", problems
    )
    default_study_basis_id = _validate_reference_fk(
        ctx,
        data.default_study_basis_id,
        ReferenceKind.STUDY_BASIS,
        "default_study_basis_id",
        problems,
    )

    admission_year = _parse_int(
        data.admission_year,
        "admission_year",
        problems,
        required=True,
        min_value=1950,
        max_value=2100,
        label="год поступления",
    )
    graduation_year = _parse_int(
        data.graduation_year,
        "graduation_year",
        problems,
        required=True,
        min_value=1950,
        max_value=2110,
        label="год выпуска",
    )
    if (
        admission_year is not None
        and graduation_year is not None
        and graduation_year < admission_year
    ):
        problems["graduation_year"] = "Год выпуска не может быть раньше года поступления."

    course_override = _parse_int(
        data.course_override,
        "course_override",
        problems,
        required=False,
        min_value=1,
        max_value=8,
        label="корректировка курса",
    )

    starosta_user_id: int | None = None
    if data.starosta_user_id:
        starosta_ok = ctx.session.scalar(
            select(Membership.user_id)
            .join(Membership.user)
            .where(
                Membership.user_id == data.starosta_user_id,
                Membership.role == Role.STAROSTA,
                Membership.is_active.is_(True),
                Membership.user.has(status=UserStatus.ACTIVE),
            )
            .limit(1)
        )
        if starosta_ok is None:
            problems["starosta_user_id"] = (
                "Выбранный староста не найден среди активных старост организации."
            )
        else:
            starosta_user_id = starosta_ok

    if name:
        duplicate = ctx.session.scalar(select(StudyGroup.id).where(StudyGroup.name == name))
        if duplicate is not None and (current is None or duplicate != current.id):
            problems["name"] = "Группа с таким названием уже существует в организации."

    if problems:
        raise FieldErrors(problems)
    return {
        "name": name,
        "division_id": division_id,
        "program_id": program_id,
        "study_form_id": study_form_id,
        "default_study_basis_id": default_study_basis_id,
        "admission_year": admission_year,
        "graduation_year": graduation_year,
        "course_override": course_override,
        "course_override_note": optional_text(data.course_override_note, max_length=300)
        if course_override is not None
        else None,
        "starosta_user_id": starosta_user_id,
        "notes": optional_text(data.notes, max_length=2000),
        "is_archived": bool(data.is_archived),
    }


def create_group(ctx: ServiceContext, data: GroupData) -> StudyGroup:
    """Создаёт учебную группу с проверкой прав на организацию и подразделение."""
    org_id = ctx.require_organization()
    values = _validate_group_data(ctx, data)
    division_id = cast(int, values["division_id"])
    require_group_create(ctx, organization_id=org_id, division_id=division_id)
    group = StudyGroup(organization_id=org_id, **values)
    try:
        with ctx.session.begin_nested():
            ctx.session.add(group)
            ctx.session.flush()
    except IntegrityError as exc:
        if is_unique_violation(exc):
            raise FieldErrors(
                {"name": "Группа с таким названием уже существует в организации."}
            ) from None
        raise
    audit.record(ctx, "group.created", entity=group, after=audit.snapshot(group))
    return group


def update_group(ctx: ServiceContext, group_id: int, data: GroupData) -> StudyGroup:
    """Обновляет карточку учебной группы и фиксирует корректировку курса в аудите."""
    group = _load_org_group(ctx, group_id)
    active = active_primary_assignment(group)
    assigned = active_group_ids_for_context(ctx)
    require_group_manage(
        ctx,
        organization_id=group.organization_id,
        group_id=group.id,
        division_id=group.division_id,
        curator_user_id=active.curator_user_id if active is not None else None,
        assigned_group_ids=assigned,
    )
    values = _validate_group_data(ctx, data, current=group)
    new_division_id = cast(int, values["division_id"])
    if (
        new_division_id != group.division_id
        and not ctx.can(Permission.GROUPS_VIEW_ALL)
        and (ctx.division_id is None or new_division_id != ctx.division_id)
    ):
        raise PermissionDenied("Нельзя перенести группу в другое подразделение.")

    before = audit.snapshot(group)
    old_override = group.course_override
    for key, value in values.items():
        setattr(group, key, value)
    try:
        with ctx.session.begin_nested():
            ctx.session.flush()
    except IntegrityError as exc:
        if is_unique_violation(exc):
            raise FieldErrors(
                {"name": "Группа с таким названием уже существует в организации."}
            ) from None
        raise
    audit.record(ctx, "group.updated", entity=group, before=before, after=audit.snapshot(group))
    if old_override != group.course_override:
        audit.record(
            ctx,
            "group.course_adjusted",
            entity=group,
            changes={
                "course_override": {"old": old_override, "new": group.course_override},
                "note": group.course_override_note,
            },
        )
    return group


def set_group_archived(ctx: ServiceContext, group_id: int, *, archived: bool) -> StudyGroup:
    """Переводит учебную группу в архив или возвращает её в работу."""
    group = _load_org_group(ctx, group_id)
    active = active_primary_assignment(group)
    require_group_manage(
        ctx,
        organization_id=group.organization_id,
        group_id=group.id,
        division_id=group.division_id,
        curator_user_id=active.curator_user_id if active is not None else None,
        assigned_group_ids=active_group_ids_for_context(ctx),
    )
    before = audit.snapshot(group)
    group.is_archived = bool(archived)
    ctx.session.flush()
    audit.record(
        ctx,
        "group.archived" if archived else "group.restored",
        entity=group,
        before=before,
        after=audit.snapshot(group),
    )
    return group


# --- История назначений кураторов -----------------------------------------------------


@dataclass(slots=True)
class CuratorAssignmentData:
    curator_user_id: int | None
    started_at: date | str
    ended_at: date | str | None = None
    reason: str | None = None
    replace_current: bool = False


def _intervals_overlap(
    start_a: date,
    end_a: date | None,
    start_b: date,
    end_b: date | None,
) -> bool:
    if end_a is not None and start_b > end_a:
        return False
    return not (end_b is not None and start_a > end_b)


def assign_curator(
    ctx: ServiceContext,
    group_id: int,
    data: CuratorAssignmentData,
) -> GroupCuratorAssignment:
    """Назначает основного куратора группы с сохранением полной истории назначений."""
    group = _load_org_group(ctx, group_id)
    current = active_primary_assignment(group)
    require_curator_assignment(
        ctx,
        organization_id=group.organization_id,
        group_id=group.id,
        division_id=group.division_id,
        curator_user_id=current.curator_user_id if current is not None else None,
        assigned_group_ids=active_group_ids_for_context(ctx),
    )

    problems: dict[str, str] = {}
    curator_id: int | None = None
    if not data.curator_user_id:
        problems["curator_user_id"] = "Выберите куратора."
    else:
        curator_id = ctx.session.scalar(
            select(Membership.user_id)
            .join(Membership.user)
            .where(
                Membership.user_id == data.curator_user_id,
                Membership.role.in_(CURATOR_ELIGIBLE_ROLES),
                Membership.is_active.is_(True),
                Membership.user.has(status=UserStatus.ACTIVE),
            )
            .limit(1)
        )
        if curator_id is None:
            problems["curator_user_id"] = (
                "Выбранный сотрудник не найден среди активных кураторов организации."
            )

    started_at = _parse_date(data.started_at, "started_at", problems)
    if started_at is None and "started_at" not in problems:
        problems["started_at"] = "Укажите дату начала назначения."
    ended_at = _parse_date(data.ended_at, "ended_at", problems)
    if started_at and ended_at and ended_at < started_at:
        problems["ended_at"] = "Дата окончания не может быть раньше даты начала."

    if problems or curator_id is None or started_at is None:
        raise FieldErrors(problems)

    if ended_at is None and current is not None:
        if not data.replace_current:
            raise ServiceError(
                "У группы уже есть действующий основной куратор. "
                "Завершите текущее назначение или отметьте замену."
            )
        if current.curator_user_id == curator_id:
            raise ServiceError("Этот сотрудник уже назначен действующим основным куратором группы.")
        if started_at < current.started_at:
            raise FieldErrors(
                {
                    "started_at": (
                        "Дата назначения нового куратора не может быть раньше "
                        f"начала текущего ({current.started_at.isoformat()})."
                    )
                }
            )

    # Проверяем отсутствие пересечений с историческими записями основного куратора.
    for existing in group.curator_assignments:
        if not existing.is_primary:
            continue
        if current is not None and data.replace_current and existing.id == current.id:
            continue
        if _intervals_overlap(existing.started_at, existing.ended_at, started_at, ended_at):
            raise ServiceError(
                "Даты назначения пересекаются с предыдущим основным куратором группы."
            )

    if ended_at is None and current is not None and data.replace_current:
        prev_before = audit.snapshot(current)
        current.ended_at = (
            started_at - timedelta(days=1) if started_at > current.started_at else started_at
        )
        ctx.session.flush()
        audit.record(
            ctx,
            "group.curator_ended",
            entity=current,
            before=prev_before,
            after=audit.snapshot(current),
            message=f"Замена основного куратора группы «{group.name}»",
        )

    assignment = GroupCuratorAssignment(
        organization_id=group.organization_id,
        group_id=group.id,
        curator_user_id=curator_id,
        is_primary=True,
        started_at=started_at,
        ended_at=ended_at,
        reason=optional_text(data.reason, max_length=300),
        assigned_by_user_id=ctx.user_id,
    )
    try:
        with ctx.session.begin_nested():
            ctx.session.add(assignment)
            ctx.session.flush()
    except IntegrityError as exc:
        if is_unique_violation(exc):
            raise ServiceError(
                "Нельзя назначить двух действующих основных кураторов одновременно."
            ) from None
        raise
    audit.record(
        ctx,
        "group.curator_assigned",
        entity=assignment,
        after=audit.snapshot(assignment),
        message=f"Назначение куратора для группы «{group.name}»",
    )
    return assignment


def end_curator_assignment(
    ctx: ServiceContext,
    group_id: int,
    assignment_id: int,
    *,
    ended_at: date | str | None = None,
    reason: str | None = None,
) -> GroupCuratorAssignment:
    """Завершает действующее назначение куратора без удаления записи истории."""
    group = _load_org_group(ctx, group_id)
    current = active_primary_assignment(group)
    require_curator_assignment(
        ctx,
        organization_id=group.organization_id,
        group_id=group.id,
        division_id=group.division_id,
        curator_user_id=current.curator_user_id if current is not None else None,
        assigned_group_ids=active_group_ids_for_context(ctx),
    )

    assignment = next((a for a in group.curator_assignments if a.id == assignment_id), None)
    if assignment is None:
        raise NotFound("Запись о назначении куратора не найдена.")
    if assignment.ended_at is not None:
        raise ServiceError("Это назначение уже завершено.")

    errors: dict[str, str] = {}
    end_date = _parse_date(ended_at, "ended_at", errors)
    if errors:
        raise FieldErrors(errors)
    resolved_end = date.today() if end_date is None else end_date
    if resolved_end < assignment.started_at:
        raise FieldErrors(
            {"ended_at": "Дата окончания не может быть раньше даты начала назначения."}
        )

    before = audit.snapshot(assignment)
    assignment.ended_at = resolved_end
    if cleaned := optional_text(reason, max_length=300):
        assignment.reason = cleaned
    ctx.session.flush()
    audit.record(
        ctx,
        "group.curator_ended",
        entity=assignment,
        before=before,
        after=audit.snapshot(assignment),
        message=f"Завершение назначения куратора группы «{group.name}»",
    )
    return assignment
