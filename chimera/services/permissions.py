"""Управление гибкими разрешениями для ролей и сотрудников внутри организации."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session, joinedload

from chimera.core import audit
from chimera.core.access import AccessScope, require_program_manage, resolve_object_scope
from chimera.core.context import NotFound, PermissionDenied, ServiceContext, ServiceError
from chimera.core.permissions import (
    DELEGABLE_ROLES,
    GROUP_MANAGEMENT_PERMISSIONS,
    MANAGEABLE_PERMISSION_SPECS,
    ROLE_PERMISSIONS,
    Permission,
    Role,
    apply_permission_overrides,
    is_permission_configurable_for_role,
    parse_manageable_permission,
)
from chimera.core.tenancy import unscoped
from chimera.models import Membership, MembershipPermission, OrgRolePermission, UserStatus


class OverrideMode(StrEnum):
    INHERIT = "inherit"
    GRANT = "grant"
    DENY = "deny"


@dataclass(frozen=True, slots=True)
class RoleMatrixView:
    roles: tuple[Role, ...]
    grants: dict[Role, dict[Permission, bool]]
    overrides: dict[Role, dict[Permission, bool]]


@dataclass(frozen=True, slots=True)
class MemberPermissionSummary:
    membership: Membership
    override_modes: dict[Permission, OverrideMode]
    effective_permissions: frozenset[Permission]
    is_self: bool

    @property
    def overrides_count(self) -> int:
        return sum(1 for mode in self.override_modes.values() if mode is not OverrideMode.INHERIT)


@dataclass(frozen=True, slots=True)
class MemberPermissionView:
    membership: Membership
    role_grants: dict[Permission, bool]
    override_modes: dict[Permission, OverrideMode]
    effective_permissions: frozenset[Permission]
    is_configurable: bool
    is_self: bool


@dataclass(frozen=True, slots=True)
class GroupManagementAccess:
    scope: AccessScope
    can_create: bool
    can_edit: bool
    can_assign_curator: bool


def _load_role_overrides(
    session: Session,
    organization_id: int,
    role: Role,
) -> dict[Permission, bool]:
    rows = session.scalars(
        unscoped(
            select(OrgRolePermission).where(
                OrgRolePermission.organization_id == organization_id,
                OrgRolePermission.role == role,
            )
        )
    )
    overrides: dict[Permission, bool] = {}
    for row in rows:
        perm = parse_manageable_permission(row.permission)
        if perm is not None and is_permission_configurable_for_role(perm, role):
            overrides[perm] = bool(row.is_granted)
    return overrides


def _load_member_overrides(
    session: Session,
    organization_id: int,
    membership_id: int,
    role: Role,
) -> dict[Permission, bool]:
    rows = session.scalars(
        unscoped(
            select(MembershipPermission).where(
                MembershipPermission.organization_id == organization_id,
                MembershipPermission.membership_id == membership_id,
            )
        )
    )
    overrides: dict[Permission, bool] = {}
    for row in rows:
        perm = parse_manageable_permission(row.permission)
        if perm is not None and is_permission_configurable_for_role(perm, role):
            overrides[perm] = bool(row.is_granted)
    return overrides


def resolve_effective_permissions(
    session: Session,
    *,
    organization_id: int,
    role: Role,
    membership_id: int | None = None,
) -> frozenset[Permission]:
    """Вычисляет итоговые права участника в организации (fail-closed)."""
    role_overrides = _load_role_overrides(session, organization_id, role)
    member_overrides = (
        _load_member_overrides(session, organization_id, membership_id, role)
        if membership_id is not None
        else {}
    )
    return apply_permission_overrides(
        role,
        role_overrides=role_overrides,
        member_overrides=member_overrides,
    )


def _require_manageable_permission(raw: str | Permission) -> Permission:
    if isinstance(raw, Permission):
        perm = parse_manageable_permission(raw.value)
    else:
        perm = parse_manageable_permission(raw)
    if perm is None:
        raise PermissionDenied("Это разрешение не допускает делегирования.")
    return perm


def _require_delegable_role(raw: str | Role) -> Role:
    try:
        role = raw if isinstance(raw, Role) else Role(raw)
    except ValueError as exc:
        raise PermissionDenied("Указана недопустимая роль для настройки разрешений.") from exc
    if role not in DELEGABLE_ROLES:
        raise PermissionDenied("Настройка управляемых разрешений для этой роли запрещена.")
    return role


def get_role_matrix(ctx: ServiceContext) -> RoleMatrixView:
    """Возвращает матрицу управляемых разрешений по делегируемым ролям организации."""
    ctx.require(Permission.PERMISSIONS_MANAGE)
    org_id = ctx.require_organization()
    grants: dict[Role, dict[Permission, bool]] = {}
    overrides: dict[Role, dict[Permission, bool]] = {}
    for role in DELEGABLE_ROLES:
        role_overrides = _load_role_overrides(ctx.session, org_id, role)
        overrides[role] = role_overrides
        effective = apply_permission_overrides(role, role_overrides=role_overrides)
        grants[role] = {
            spec.permission: spec.permission in effective for spec in MANAGEABLE_PERMISSION_SPECS
        }
    return RoleMatrixView(roles=DELEGABLE_ROLES, grants=grants, overrides=overrides)


def update_role_permissions(
    ctx: ServiceContext,
    grants: Mapping[tuple[str | Role, str | Permission], bool],
) -> dict[str, dict[str, bool]]:
    """Обновляет политику управляемых разрешений для делегируемых ролей организации."""
    ctx.require(Permission.PERMISSIONS_MANAGE)
    org_id = ctx.require_organization()

    validated: dict[tuple[Role, Permission], bool] = {}
    for (raw_role, raw_perm), raw_value in grants.items():
        role = _require_delegable_role(raw_role)
        perm = _require_manageable_permission(raw_perm)
        if not is_permission_configurable_for_role(perm, role):
            raise PermissionDenied("Переопределение этого разрешения для данной роли запрещено.")
        if raw_value and not ctx.can(perm):
            raise PermissionDenied("Нельзя выдать разрешение, которого нет у вас.")
        validated[(role, perm)] = bool(raw_value)

    existing_rows = {
        (row.role, row.permission): row
        for row in ctx.session.scalars(
            select(OrgRolePermission).where(OrgRolePermission.organization_id == org_id)
        )
    }

    changes: dict[str, dict[str, bool]] = {}
    for (role, perm), desired in validated.items():
        default_granted = perm in ROLE_PERMISSIONS[role]
        key = (role, perm.value)
        existing = existing_rows.get(key)
        previous = default_granted if existing is None else bool(existing.is_granted)
        if previous != desired:
            changes[f"{role.value}:{perm.value}"] = {"old": previous, "new": desired}
        if desired == default_granted:
            if existing is not None:
                ctx.session.delete(existing)
        elif existing is None:
            ctx.session.add(
                OrgRolePermission(
                    organization_id=org_id,
                    role=role,
                    permission=perm.value,
                    is_granted=desired,
                    granted_by_user_id=ctx.user_id,
                )
            )
        else:
            existing.is_granted = desired
            existing.granted_by_user_id = ctx.user_id

    ctx.session.flush()
    if changes:
        audit.record(
            ctx,
            "permissions.role_updated",
            entity_type="Organization",
            entity_id=org_id,
            changes=changes,
            message="Обновлена матрица управляемых разрешений ролей",
        )
    return changes


def _get_org_membership(ctx: ServiceContext, membership_id: int) -> Membership:
    membership = ctx.session.scalar(
        select(Membership)
        .options(joinedload(Membership.user), joinedload(Membership.division))
        .where(Membership.id == membership_id)
    )
    if membership is None:
        raise NotFound("Сотрудник не найден в текущей организации.")
    return membership


def _modes_from_overrides(overrides: Mapping[Permission, bool]) -> dict[Permission, OverrideMode]:
    modes: dict[Permission, OverrideMode] = {}
    for spec in MANAGEABLE_PERMISSION_SPECS:
        if spec.permission not in overrides:
            modes[spec.permission] = OverrideMode.INHERIT
        elif overrides[spec.permission]:
            modes[spec.permission] = OverrideMode.GRANT
        else:
            modes[spec.permission] = OverrideMode.DENY
    return modes


def list_configurable_members(ctx: ServiceContext) -> list[MemberPermissionSummary]:
    """Возвращает активных сотрудников с настраиваемыми ролями в текущей организации."""
    ctx.require(Permission.PERMISSIONS_MANAGE)
    org_id = ctx.require_organization()
    memberships = list(
        ctx.session.scalars(
            select(Membership)
            .join(Membership.user)
            .options(joinedload(Membership.user), joinedload(Membership.division))
            .where(
                Membership.organization_id == org_id,
                Membership.role.in_(DELEGABLE_ROLES),
                Membership.is_active.is_(True),
                Membership.user.has(status=UserStatus.ACTIVE),
            )
            .order_by(Membership.role, Membership.id)
        ).unique()
    )
    summaries: list[MemberPermissionSummary] = []
    for membership in memberships:
        role_overrides = _load_role_overrides(ctx.session, org_id, membership.role)
        member_overrides = _load_member_overrides(
            ctx.session, org_id, membership.id, membership.role
        )
        effective = apply_permission_overrides(
            membership.role,
            role_overrides=role_overrides,
            member_overrides=member_overrides,
        )
        summaries.append(
            MemberPermissionSummary(
                membership=membership,
                override_modes=_modes_from_overrides(member_overrides),
                effective_permissions=effective,
                is_self=membership.user_id == ctx.user_id,
            )
        )
    return summaries


def get_member_permissions(ctx: ServiceContext, membership_id: int) -> MemberPermissionView:
    """Возвращает политику и индивидуальные переопределения разрешений сотрудника."""
    ctx.require(Permission.PERMISSIONS_MANAGE)
    org_id = ctx.require_organization()
    membership = _get_org_membership(ctx, membership_id)
    role_overrides = _load_role_overrides(ctx.session, org_id, membership.role)
    role_effective = apply_permission_overrides(membership.role, role_overrides=role_overrides)
    role_grants = {
        spec.permission: spec.permission in role_effective for spec in MANAGEABLE_PERMISSION_SPECS
    }
    member_overrides = _load_member_overrides(ctx.session, org_id, membership.id, membership.role)
    effective = apply_permission_overrides(
        membership.role,
        role_overrides=role_overrides,
        member_overrides=member_overrides,
    )
    is_self = membership.user_id == ctx.user_id
    is_configurable = membership.role in DELEGABLE_ROLES and not is_self
    return MemberPermissionView(
        membership=membership,
        role_grants=role_grants,
        override_modes=_modes_from_overrides(member_overrides),
        effective_permissions=effective,
        is_configurable=is_configurable,
        is_self=is_self,
    )


def update_member_permissions(
    ctx: ServiceContext,
    membership_id: int,
    modes: Mapping[str | Permission, str | OverrideMode],
) -> dict[str, dict[str, str]]:
    """Обновляет индивидуальные переопределения управляемых разрешений сотрудника."""
    ctx.require(Permission.PERMISSIONS_MANAGE)
    org_id = ctx.require_organization()
    membership = _get_org_membership(ctx, membership_id)

    if membership.user_id == ctx.user_id:
        raise PermissionDenied("Нельзя изменять собственную матрицу разрешений.")
    if membership.role not in DELEGABLE_ROLES:
        raise PermissionDenied("Индивидуальная настройка разрешений для этой роли запрещена.")

    validated: dict[Permission, OverrideMode] = {}
    for raw_perm, raw_mode in modes.items():
        perm = _require_manageable_permission(raw_perm)
        if not is_permission_configurable_for_role(perm, membership.role):
            raise PermissionDenied("Переопределение этого разрешения для данной роли запрещено.")
        try:
            mode = raw_mode if isinstance(raw_mode, OverrideMode) else OverrideMode(raw_mode)
        except ValueError as exc:
            raise ServiceError("Указан недопустимый режим разрешения.") from exc
        if mode is OverrideMode.GRANT and not ctx.can(perm):
            raise PermissionDenied("Нельзя выдать разрешение, которого нет у вас.")
        validated[perm] = mode

    existing_rows = {
        row.permission: row
        for row in ctx.session.scalars(
            select(MembershipPermission).where(
                MembershipPermission.organization_id == org_id,
                MembershipPermission.membership_id == membership.id,
            )
        )
    }

    changes: dict[str, dict[str, str]] = {}
    for perm, mode in validated.items():
        existing = existing_rows.get(perm.value)
        if existing is None:
            previous = OverrideMode.INHERIT
        else:
            previous = OverrideMode.GRANT if existing.is_granted else OverrideMode.DENY
        if previous is not mode:
            changes[perm.value] = {"old": previous.value, "new": mode.value}
        if mode is OverrideMode.INHERIT:
            if existing is not None:
                ctx.session.delete(existing)
        else:
            granted = mode is OverrideMode.GRANT
            if existing is None:
                ctx.session.add(
                    MembershipPermission(
                        organization_id=org_id,
                        membership_id=membership.id,
                        permission=perm.value,
                        is_granted=granted,
                        granted_by_user_id=ctx.user_id,
                    )
                )
            else:
                existing.is_granted = granted
                existing.granted_by_user_id = ctx.user_id

    ctx.session.flush()
    if changes:
        audit.record(
            ctx,
            "permissions.member_updated",
            entity=membership,
            changes=changes,
            message=f"Обновлены индивидуальные разрешения: {membership.user.full_name}",
        )
    return changes


def group_management_access(ctx: ServiceContext) -> GroupManagementAccess:
    """Проверяет доступ к разделу управления учебными группами и вычисляет его область."""
    ctx.require_any(*GROUP_MANAGEMENT_PERMISSIONS)
    scope = resolve_object_scope(ctx)
    return GroupManagementAccess(
        scope=scope,
        can_create=ctx.can(Permission.GROUPS_CREATE),
        can_edit=ctx.can(Permission.GROUPS_EDIT),
        can_assign_curator=ctx.can(Permission.GROUPS_ASSIGN_CURATOR),
    )


def program_management_access(ctx: ServiceContext) -> dict[str, Any]:
    """Проверяет доступ к разделу управления образовательными программами."""
    org_id = ctx.require_organization()
    require_program_manage(ctx, organization_id=org_id)
    return {"organization_id": org_id}
