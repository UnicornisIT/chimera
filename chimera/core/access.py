"""Объектные разрешения (fail-closed) для групп, подразделений и карточек студентов.

Модуль не зависит от `models`, `services` и `web` и задаёт единый контракт
области доступа для текущих и последующих этапов (группы, студенты, документы).
"""

from __future__ import annotations

from collections.abc import Collection
from dataclasses import dataclass
from enum import StrEnum

from chimera.core.context import PermissionDenied, ServiceContext
from chimera.core.permissions import SENSITIVE_FORBIDDEN_ROLES, Permission, WorkspaceMode


class ObjectScopeKind(StrEnum):
    NONE = "none"
    OWN_GROUPS = "own_groups"
    DIVISION = "division"
    ORGANIZATION = "organization"


@dataclass(frozen=True, slots=True)
class AccessScope:
    """Вычисленная область объектного доступа в пределах текущей организации."""

    organization_id: int
    kind: ObjectScopeKind
    owner_user_id: int | None = None
    division_id: int | None = None
    assigned_group_ids: frozenset[int] = frozenset()


def resolve_object_scope(
    ctx: ServiceContext,
    *,
    assigned_group_ids: Collection[int] = (),
) -> AccessScope:
    """Определяет допустимую область доступа строго по правам и контексту (fail-closed)."""
    organization_id = ctx.require_organization()
    if ctx.can(Permission.GROUPS_VIEW_ALL) and ctx.workspace_mode is WorkspaceMode.ADMIN:
        return AccessScope(organization_id=organization_id, kind=ObjectScopeKind.ORGANIZATION)
    if ctx.can(Permission.GROUPS_VIEW_DIVISION):
        if ctx.division_id is None:
            return AccessScope(organization_id=organization_id, kind=ObjectScopeKind.NONE)
        return AccessScope(
            organization_id=organization_id,
            kind=ObjectScopeKind.DIVISION,
            division_id=ctx.division_id,
        )
    if ctx.can(Permission.GROUPS_VIEW_OWN):
        owner_id = ctx.effective_subject_user_id
        if owner_id is None:
            return AccessScope(organization_id=organization_id, kind=ObjectScopeKind.NONE)
        return AccessScope(
            organization_id=organization_id,
            kind=ObjectScopeKind.OWN_GROUPS,
            owner_user_id=owner_id,
            assigned_group_ids=frozenset(assigned_group_ids),
        )
    return AccessScope(organization_id=organization_id, kind=ObjectScopeKind.NONE)


def can_access_group(
    ctx: ServiceContext,
    *,
    organization_id: int,
    group_id: int,
    division_id: int | None = None,
    curator_user_id: int | None = None,
    assigned_group_ids: Collection[int] = (),
) -> bool:
    """Проверяет доступ к конкретной учебной группе с учётом организации и режима."""
    scope = resolve_object_scope(ctx, assigned_group_ids=assigned_group_ids)
    if organization_id != scope.organization_id:
        return False
    if scope.kind is ObjectScopeKind.ORGANIZATION:
        return True
    if scope.kind is ObjectScopeKind.DIVISION:
        return division_id is not None and division_id == scope.division_id
    if scope.kind is ObjectScopeKind.OWN_GROUPS:
        return group_id in scope.assigned_group_ids and (
            curator_user_id is None or curator_user_id == scope.owner_user_id
        )
    return False


def require_group_access(
    ctx: ServiceContext,
    *,
    organization_id: int,
    group_id: int,
    division_id: int | None = None,
    curator_user_id: int | None = None,
    assigned_group_ids: Collection[int] = (),
) -> None:
    """Отклоняет обращение к чужой или недоступной учебной группе."""
    if not can_access_group(
        ctx,
        organization_id=organization_id,
        group_id=group_id,
        division_id=division_id,
        curator_user_id=curator_user_id,
        assigned_group_ids=assigned_group_ids,
    ):
        raise PermissionDenied("Доступ к этой учебной группе запрещён.")


def can_create_group(
    ctx: ServiceContext,
    *,
    organization_id: int,
    division_id: int | None = None,
) -> bool:
    """Проверяет право создания группы в указанной организации и подразделении."""
    if not ctx.can(Permission.GROUPS_CREATE):
        return False
    if organization_id != ctx.require_organization():
        return False
    if ctx.can(Permission.GROUPS_VIEW_ALL) and ctx.workspace_mode is WorkspaceMode.ADMIN:
        return True
    return ctx.division_id is not None and division_id == ctx.division_id


def require_group_create(
    ctx: ServiceContext,
    *,
    organization_id: int,
    division_id: int | None = None,
) -> None:
    """Отклоняет создание учебной группы вне разрешённой области."""
    if not can_create_group(ctx, organization_id=organization_id, division_id=division_id):
        raise PermissionDenied(
            "Недостаточно прав для создания учебной группы в этом подразделении."
        )


def can_manage_group(
    ctx: ServiceContext,
    *,
    organization_id: int,
    group_id: int,
    division_id: int | None = None,
    curator_user_id: int | None = None,
    assigned_group_ids: Collection[int] = (),
) -> bool:
    """Проверяет право редактирования конкретной учебной группы."""
    return ctx.can(Permission.GROUPS_EDIT) and can_access_group(
        ctx,
        organization_id=organization_id,
        group_id=group_id,
        division_id=division_id,
        curator_user_id=curator_user_id,
        assigned_group_ids=assigned_group_ids,
    )


def require_group_manage(
    ctx: ServiceContext,
    *,
    organization_id: int,
    group_id: int,
    division_id: int | None = None,
    curator_user_id: int | None = None,
    assigned_group_ids: Collection[int] = (),
) -> None:
    """Отклоняет редактирование учебной группы вне разрешённой области."""
    if not can_manage_group(
        ctx,
        organization_id=organization_id,
        group_id=group_id,
        division_id=division_id,
        curator_user_id=curator_user_id,
        assigned_group_ids=assigned_group_ids,
    ):
        raise PermissionDenied("Недостаточно прав для редактирования этой учебной группы.")


def can_assign_curator(
    ctx: ServiceContext,
    *,
    organization_id: int,
    group_id: int,
    division_id: int | None = None,
    curator_user_id: int | None = None,
    assigned_group_ids: Collection[int] = (),
) -> bool:
    """Проверяет право назначения куратора для конкретной учебной группы."""
    return ctx.can(Permission.GROUPS_ASSIGN_CURATOR) and can_access_group(
        ctx,
        organization_id=organization_id,
        group_id=group_id,
        division_id=division_id,
        curator_user_id=curator_user_id,
        assigned_group_ids=assigned_group_ids,
    )


def require_curator_assignment(
    ctx: ServiceContext,
    *,
    organization_id: int,
    group_id: int,
    division_id: int | None = None,
    curator_user_id: int | None = None,
    assigned_group_ids: Collection[int] = (),
) -> None:
    """Отклоняет назначение куратора вне разрешённой области."""
    if not can_assign_curator(
        ctx,
        organization_id=organization_id,
        group_id=group_id,
        division_id=division_id,
        curator_user_id=curator_user_id,
        assigned_group_ids=assigned_group_ids,
    ):
        raise PermissionDenied("Недостаточно прав для назначения куратора этой группы.")


def can_manage_program(ctx: ServiceContext, *, organization_id: int) -> bool:
    """Проверяет право управления образовательными программами организации."""
    return ctx.can(Permission.PROGRAMS_MANAGE) and organization_id == ctx.require_organization()


def require_program_manage(ctx: ServiceContext, *, organization_id: int) -> None:
    """Отклоняет управление программами без права или в чужой организации."""
    if not can_manage_program(ctx, organization_id=organization_id):
        raise PermissionDenied("Недостаточно прав для управления образовательными программами.")


def can_edit_student_in_group(
    ctx: ServiceContext,
    *,
    organization_id: int,
    group_id: int,
    division_id: int | None = None,
    curator_user_id: int | None = None,
    assigned_group_ids: Collection[int] = (),
) -> bool:
    """Проверяет одновременно ролевое и объектное право редактирования карточки."""
    return ctx.can(Permission.STUDENTS_EDIT) and can_access_group(
        ctx,
        organization_id=organization_id,
        group_id=group_id,
        division_id=division_id,
        curator_user_id=curator_user_id,
        assigned_group_ids=assigned_group_ids,
    )


def require_student_edit(
    ctx: ServiceContext,
    *,
    organization_id: int,
    group_id: int,
    division_id: int | None = None,
    curator_user_id: int | None = None,
    assigned_group_ids: Collection[int] = (),
) -> None:
    """Отклоняет редактирование карточки студента вне разрешённой области."""
    if not can_edit_student_in_group(
        ctx,
        organization_id=organization_id,
        group_id=group_id,
        division_id=division_id,
        curator_user_id=curator_user_id,
        assigned_group_ids=assigned_group_ids,
    ):
        raise PermissionDenied(
            "Недостаточно прав для редактирования карточки студента в этой группе."
        )


def can_view_sensitive_student_data(
    ctx: ServiceContext,
    *,
    organization_id: int,
    group_id: int,
    division_id: int | None = None,
    curator_user_id: int | None = None,
    assigned_group_ids: Collection[int] = (),
) -> bool:
    """Проверяет право просмотра чувствительных полей карточки (запрещено старосте/наблюдателю)."""
    if ctx.role in SENSITIVE_FORBIDDEN_ROLES:
        return False
    return ctx.can(Permission.STUDENTS_SENSITIVE_VIEW) and can_access_group(
        ctx,
        organization_id=organization_id,
        group_id=group_id,
        division_id=division_id,
        curator_user_id=curator_user_id,
        assigned_group_ids=assigned_group_ids,
    )


def require_sensitive_student_view(
    ctx: ServiceContext,
    *,
    organization_id: int,
    group_id: int,
    division_id: int | None = None,
    curator_user_id: int | None = None,
    assigned_group_ids: Collection[int] = (),
) -> None:
    """Отклоняет просмотр чувствительных полей карточки студента."""
    if not can_view_sensitive_student_data(
        ctx,
        organization_id=organization_id,
        group_id=group_id,
        division_id=division_id,
        curator_user_id=curator_user_id,
        assigned_group_ids=assigned_group_ids,
    ):
        raise PermissionDenied("Доступ к чувствительным полям карточки запрещён.")


def can_edit_sensitive_student_data(
    ctx: ServiceContext,
    *,
    organization_id: int,
    group_id: int,
    division_id: int | None = None,
    curator_user_id: int | None = None,
    assigned_group_ids: Collection[int] = (),
) -> bool:
    """Проверяет право редактирования чувствительных полей карточки."""
    if ctx.role in SENSITIVE_FORBIDDEN_ROLES:
        return False
    return (
        ctx.can(Permission.STUDENTS_SENSITIVE_EDIT)
        and ctx.can(Permission.STUDENTS_EDIT)
        and can_access_group(
            ctx,
            organization_id=organization_id,
            group_id=group_id,
            division_id=division_id,
            curator_user_id=curator_user_id,
            assigned_group_ids=assigned_group_ids,
        )
    )


def require_sensitive_student_edit(
    ctx: ServiceContext,
    *,
    organization_id: int,
    group_id: int,
    division_id: int | None = None,
    curator_user_id: int | None = None,
    assigned_group_ids: Collection[int] = (),
) -> None:
    """Отклоняет редактирование чувствительных полей карточки студента."""
    if not can_edit_sensitive_student_data(
        ctx,
        organization_id=organization_id,
        group_id=group_id,
        division_id=division_id,
        curator_user_id=curator_user_id,
        assigned_group_ids=assigned_group_ids,
    ):
        raise PermissionDenied("Недостаточно прав для изменения чувствительных полей карточки.")
