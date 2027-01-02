"""Переключение собственного рабочего места администратора и куратора."""

from __future__ import annotations

from dataclasses import dataclass

from chimera.core import audit
from chimera.core.context import PermissionDenied, ServiceContext, ServiceError
from chimera.core.permissions import Role, WorkspaceMode


@dataclass(frozen=True, slots=True)
class OwnCuratorSummary:
    """Сводка собственных закреплённых групп текущего пользователя."""

    assigned_group_ids: tuple[int, ...] = ()
    groups_module_available: bool = False

    @property
    def assigned_count(self) -> int:
        return len(self.assigned_group_ids)

    @property
    def has_assigned_groups(self) -> bool:
        return bool(self.assigned_group_ids)


def own_curator_summary(ctx: ServiceContext) -> OwnCuratorSummary:
    """Возвращает закреплённые учебные группы текущего пользователя."""
    from sqlalchemy import select

    from chimera.models import GroupCuratorAssignment

    if ctx.organization_id is None:
        return OwnCuratorSummary(assigned_group_ids=(), groups_module_available=True)
    subject_id = ctx.effective_subject_user_id
    if subject_id is None:
        return OwnCuratorSummary(assigned_group_ids=(), groups_module_available=True)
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
    return OwnCuratorSummary(assigned_group_ids=tuple(rows), groups_module_available=True)


def can_enter_own_curator_workspace(
    ctx: ServiceContext,
    summary: OwnCuratorSummary | None = None,
) -> bool:
    """Проверяет возможность входа администратора в собственное место куратора."""
    if (
        ctx.organization_id is None
        or ctx.user_id is None
        or ctx.real_role is not Role.ADMIN
        or ctx.is_acting
    ):
        return False
    resolved = own_curator_summary(ctx) if summary is None else summary
    if resolved.groups_module_available:
        return resolved.has_assigned_groups
    return True


def enter_own_curator(
    ctx: ServiceContext,
    summary: OwnCuratorSummary | None = None,
) -> OwnCuratorSummary:
    """Переводит администратора в собственное рабочее место куратора с аудитом."""
    if ctx.real_role is not Role.ADMIN:
        raise PermissionDenied("Переключение рабочего места доступно только администратору.")
    if ctx.is_acting:
        raise ServiceError("Сначала выйдите из режима «работать как».")
    resolved = own_curator_summary(ctx) if summary is None else summary
    if not can_enter_own_curator_workspace(ctx, resolved):
        raise PermissionDenied(
            "У вас нет закреплённых учебных групп для перехода в рабочее место куратора."
        )
    if not ctx.is_own_curator_mode:
        audit.record(
            ctx,
            "workspace.curator_entered",
            entity_type="User",
            entity_id=ctx.user_id,
            changes={"workspace_mode": WorkspaceMode.OWN_CURATOR.value},
            message="Собственное рабочее место куратора",
        )
    return resolved


def exit_own_curator(ctx: ServiceContext) -> None:
    """Возвращает администратора из собственного места куратора в панель управления."""
    if ctx.real_role is not Role.ADMIN:
        raise PermissionDenied("Возврат в панель администратора доступен только администратору.")
    if ctx.is_acting:
        raise ServiceError(
            "Для выхода из режима «работать как» используйте кнопку возврата на верхней плашке."
        )
    if ctx.is_own_curator_mode:
        audit.record(
            ctx,
            "workspace.curator_exited",
            entity_type="User",
            entity_id=ctx.user_id,
            changes={"workspace_mode": WorkspaceMode.ADMIN.value},
            message="Возврат в панель администратора",
        )
