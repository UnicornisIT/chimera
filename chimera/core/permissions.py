"""Роли и разрешения. Единственное место, где роль сопоставляется с правами."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
from types import MappingProxyType


class Role(StrEnum):
    ADMIN = "admin"
    HEAD = "head"
    CURATOR = "curator"
    STAROSTA = "starosta"
    VIEWER = "viewer"


class WorkspaceMode(StrEnum):
    """Режим рабочего пространства текущей учётной записи."""

    STANDARD = "standard"
    ADMIN = "admin"
    OWN_CURATOR = "own_curator"
    ACT_AS = "act_as"


ROLE_LABELS = MappingProxyType(
    {
        Role.ADMIN: "Администратор",
        Role.HEAD: "Руководитель подразделения",
        Role.CURATOR: "Куратор",
        Role.STAROSTA: "Староста",
        Role.VIEWER: "Наблюдатель",
    }
)

ROLE_DESCRIPTIONS = MappingProxyType(
    {
        Role.ADMIN: "Настраивает организацию, пользователей и роли, видит журнал аудита.",
        Role.HEAD: "Зав. кафедрой или зам. декана по воспитательной работе: видит все группы "
        "своего подразделения и ставит поручения.",
        Role.CURATOR: "Работает только со своими текущими группами.",
        Role.STAROSTA: "Отмечает дежурства и другие события по своей группе.",
        Role.VIEWER: "Только просмотр разрешённых разделов.",
    }
)

# Роли, в режим которых может перейти администратор.
ACTABLE_ROLES = (Role.HEAD, Role.CURATOR, Role.STAROSTA)


class Permission(StrEnum):
    DASHBOARD_VIEW = "dashboard.view"
    PROFILE_EDIT = "profile.edit"
    ORG_MANAGE = "org.manage"
    USERS_MANAGE = "users.manage"
    PERMISSIONS_MANAGE = "permissions.manage"
    REQUESTS_APPROVE = "requests.approve"
    AUDIT_VIEW = "audit.view"
    ROLE_ACT_AS = "role.act_as"
    GROUPS_VIEW_ALL = "groups.view_all"
    GROUPS_VIEW_DIVISION = "groups.view_division"
    GROUPS_VIEW_OWN = "groups.view_own"
    GROUPS_CREATE = "groups.create"
    GROUPS_EDIT = "groups.edit"
    GROUPS_ASSIGN_CURATOR = "groups.assign_curator"
    PROGRAMS_VIEW = "programs.view"
    PROGRAMS_MANAGE = "programs.manage"
    STUDENTS_EDIT = "students.edit"
    STUDENTS_SENSITIVE_VIEW = "students.sensitive.view"
    STUDENTS_SENSITIVE_EDIT = "students.sensitive.edit"
    DOCUMENTS_GENERATE = "documents.generate"
    ASSIGNMENTS_CREATE = "assignments.create"
    ASSIGNMENTS_VIEW = "assignments.view"
    DUTY_MARK = "duty.mark"
    REFERENCES_VIEW = "references.view"
    REFERENCES_MANAGE = "references.manage"


class SystemPermission(StrEnum):
    """Права системного администратора (не привязаны к организации)."""

    ORGANIZATIONS_CREATE = "system.organizations.create"
    BACKUPS_MANAGE = "system.backups.manage"
    DIAGNOSTICS_VIEW = "system.diagnostics.view"


P = Permission

SENSITIVE_PERMISSIONS: frozenset[Permission] = frozenset(
    {P.STUDENTS_SENSITIVE_VIEW, P.STUDENTS_SENSITIVE_EDIT}
)
SENSITIVE_FORBIDDEN_ROLES: frozenset[Role] = frozenset({Role.STAROSTA, Role.VIEWER})
GROUP_MANAGEMENT_PERMISSIONS: frozenset[Permission] = frozenset(
    {P.GROUPS_CREATE, P.GROUPS_EDIT, P.GROUPS_ASSIGN_CURATOR}
)
DELEGABLE_ROLES: tuple[Role, ...] = (Role.HEAD, Role.CURATOR)


@dataclass(frozen=True, slots=True)
class PermissionPolicySpec:
    """Описание управляемого разрешения, которое администратор организации может делегировать."""

    permission: Permission
    title: str
    description: str
    category: str
    configurable_roles: frozenset[Role]


MANAGEABLE_PERMISSION_SPECS: tuple[PermissionPolicySpec, ...] = (
    PermissionPolicySpec(
        permission=P.GROUPS_CREATE,
        title="Создание учебных групп",
        description="Разрешает создавать новые учебные группы в пределах допустимой области.",
        category="Учебные группы",
        configurable_roles=frozenset(DELEGABLE_ROLES),
    ),
    PermissionPolicySpec(
        permission=P.GROUPS_EDIT,
        title="Редактирование учебных групп",
        description="Разрешает изменять параметры учебных групп в пределах допустимой области.",
        category="Учебные группы",
        configurable_roles=frozenset(DELEGABLE_ROLES),
    ),
    PermissionPolicySpec(
        permission=P.GROUPS_ASSIGN_CURATOR,
        title="Назначение кураторов групп",
        description="Разрешает назначать и менять основного куратора для доступных групп.",
        category="Назначения",
        configurable_roles=frozenset(DELEGABLE_ROLES),
    ),
    PermissionPolicySpec(
        permission=P.PROGRAMS_MANAGE,
        title="Управление программами и специальностями",
        description="Разрешает создавать и обновлять образовательные программы организации.",
        category="Программы",
        configurable_roles=frozenset(DELEGABLE_ROLES),
    ),
)

MANAGEABLE_SPECS_BY_PERMISSION: MappingProxyType[Permission, PermissionPolicySpec] = (
    MappingProxyType({spec.permission: spec for spec in MANAGEABLE_PERMISSION_SPECS})
)
MANAGEABLE_PERMISSIONS: frozenset[Permission] = frozenset(MANAGEABLE_SPECS_BY_PERMISSION)

_BASE = frozenset({P.DASHBOARD_VIEW, P.PROFILE_EDIT})

ROLE_PERMISSIONS: MappingProxyType[Role, frozenset[Permission]] = MappingProxyType(
    {
        Role.ADMIN: _BASE
        | {
            P.ORG_MANAGE,
            P.USERS_MANAGE,
            P.PERMISSIONS_MANAGE,
            P.REQUESTS_APPROVE,
            P.AUDIT_VIEW,
            P.ROLE_ACT_AS,
            P.GROUPS_VIEW_ALL,
            P.GROUPS_CREATE,
            P.GROUPS_EDIT,
            P.GROUPS_ASSIGN_CURATOR,
            P.PROGRAMS_VIEW,
            P.PROGRAMS_MANAGE,
            P.STUDENTS_SENSITIVE_VIEW,
            P.ASSIGNMENTS_VIEW,
            P.REFERENCES_VIEW,
            P.REFERENCES_MANAGE,
        },
        Role.HEAD: _BASE
        | {
            P.GROUPS_VIEW_DIVISION,
            P.PROGRAMS_VIEW,
            P.STUDENTS_SENSITIVE_VIEW,
            P.ASSIGNMENTS_CREATE,
            P.ASSIGNMENTS_VIEW,
            P.DOCUMENTS_GENERATE,
            P.REFERENCES_VIEW,
        },
        Role.CURATOR: _BASE
        | {
            P.GROUPS_VIEW_OWN,
            P.PROGRAMS_VIEW,
            P.STUDENTS_EDIT,
            P.STUDENTS_SENSITIVE_VIEW,
            P.STUDENTS_SENSITIVE_EDIT,
            P.DOCUMENTS_GENERATE,
            P.ASSIGNMENTS_VIEW,
            P.REFERENCES_VIEW,
        },
        Role.STAROSTA: _BASE | {P.GROUPS_VIEW_OWN, P.DUTY_MARK},
        Role.VIEWER: _BASE | {P.PROGRAMS_VIEW, P.REFERENCES_VIEW},
    }
)


def is_permission_manageable(permission: Permission) -> bool:
    """Возвращает True, если разрешение входит в белый список делегируемых."""
    return permission in MANAGEABLE_PERMISSIONS


def is_permission_configurable_for_role(permission: Permission, role: Role) -> bool:
    """Проверяет, допустимо ли переопределять разрешение для указанной роли."""
    spec = MANAGEABLE_SPECS_BY_PERMISSION.get(permission)
    return spec is not None and role in spec.configurable_roles


def parse_manageable_permission(raw: str) -> Permission | None:
    """Разбирает строку в управляемое Permission; системные и неизвестные отклоняются."""
    try:
        permission = Permission(raw)
    except ValueError:
        return None
    if not is_permission_manageable(permission):
        return None
    return permission


def apply_permission_overrides(
    role: Role | None,
    *,
    role_overrides: Mapping[Permission, bool] = MappingProxyType({}),
    member_overrides: Mapping[Permission, bool] = MappingProxyType({}),
) -> frozenset[Permission]:
    """Вычисляет итоговый набор прав роли с учётом переопределений и защитных ограничений."""
    if role is None:
        return frozenset()
    effective = set(ROLE_PERMISSIONS[role])
    for source in (role_overrides, member_overrides):
        for permission, granted in source.items():
            if not is_permission_configurable_for_role(permission, role):
                continue
            if granted:
                effective.add(permission)
            else:
                effective.discard(permission)
    if role in SENSITIVE_FORBIDDEN_ROLES:
        effective.difference_update(SENSITIVE_PERMISSIONS)
    return frozenset(effective)


def permissions_for(role: Role | None) -> frozenset[Permission]:
    if role is None:
        return frozenset()
    return ROLE_PERMISSIONS[role]


def has_permission(role: Role | None, permission: Permission) -> bool:
    return permission in permissions_for(role)
