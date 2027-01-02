"""Объектные разрешения (fail-closed) для групп, подразделений и карточек студентов.

Модуль не зависит от `models`, `services` и `web` и задаёт единый контракт
области доступа для текущих и последующих этапов (группы, студенты, документы).
"""

from __future__ import annotations

from collections.abc import Collection
from dataclasses import dataclass
from enum import StrEnum

from chimera.core.context import PermissionDenied, ServiceContext
from chimera.core.permissions import Permission, Role, WorkspaceMode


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
    """Определяет допустимую область доступа для текущего контекста вызова."""
    organization_id = ctx.require_organization()
    if ctx.role is Role.ADMIN and ctx.workspace_mode is WorkspaceMode.ADMIN:
        return AccessScope(organization_id=organization_id, kind=ObjectScopeKind.ORGANIZATION)
    if ctx.role is Role.HEAD:
        if ctx.division_id is None:
            return AccessScope(organization_id=organization_id, kind=ObjectScopeKind.NONE)
        return AccessScope(
            organization_id=organization_id,
            kind=ObjectScopeKind.DIVISION,
            division_id=ctx.division_id,
        )
    if ctx.role in {Role.CURATOR, Role.STAROSTA}:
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
