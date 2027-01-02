"""Контекст вызова сервиса: кто действует, в какой организации и в какой роли."""

from __future__ import annotations

from dataclasses import dataclass, field

from sqlalchemy.orm import Session

from chimera.core.permissions import (
    SENSITIVE_FORBIDDEN_ROLES,
    SENSITIVE_PERMISSIONS,
    Permission,
    Role,
    SystemPermission,
    WorkspaceMode,
    permissions_for,
)


class PermissionDenied(PermissionError):
    """Действие запрещено для текущей роли."""


class NotFound(LookupError):
    """Запись не найдена (или недоступна в текущей организации)."""


class ServiceError(ValueError):
    """Ошибка бизнес-правила; текст показывается пользователю."""


class FieldErrors(ServiceError):
    """Ошибки ввода с привязкой к именам полей формы."""

    def __init__(self, errors: dict[str, str]) -> None:
        self.errors = errors
        super().__init__(" ".join(errors.values()))


@dataclass(frozen=True, slots=True)
class ServiceContext:
    session: Session
    user_id: int | None = None
    username: str | None = None
    organization_id: int | None = None
    role: Role | None = None
    """Действующая роль (с учётом режима «работать как»)."""
    real_role: Role | None = None
    """Роль пользователя в организации без учёта режима «работать как»."""
    is_superadmin: bool = False
    division_id: int | None = None
    acting_as_user_id: int | None = None
    workspace_mode: WorkspaceMode = WorkspaceMode.STANDARD
    ip: str | None = None
    permissions: frozenset[Permission] = field(default=frozenset())

    @classmethod
    def build(
        cls,
        session: Session,
        *,
        role: Role | None,
        real_role: Role | None = None,
        workspace_mode: WorkspaceMode | None = None,
        permissions: frozenset[Permission] | None = None,
        **kwargs: object,
    ) -> ServiceContext:
        effective_real_role = real_role if real_role is not None else role
        if workspace_mode is None:
            if role is not None and effective_real_role is not None and role != effective_real_role:
                resolved_mode = WorkspaceMode.ACT_AS
            elif role is Role.ADMIN:
                resolved_mode = WorkspaceMode.ADMIN
            else:
                resolved_mode = WorkspaceMode.STANDARD
        else:
            resolved_mode = workspace_mode
        resolved_permissions = permissions_for(role) if permissions is None else permissions
        if role in SENSITIVE_FORBIDDEN_ROLES:
            resolved_permissions = resolved_permissions.difference(SENSITIVE_PERMISSIONS)
        return cls(
            session=session,
            role=role,
            real_role=effective_real_role,
            workspace_mode=resolved_mode,
            permissions=resolved_permissions,
            **kwargs,  # type: ignore[arg-type]
        )

    @classmethod
    def system(cls, session: Session, organization_id: int | None = None) -> ServiceContext:
        """Контекст служебных операций (миграции, начальная настройка, CLI)."""
        return cls(session=session, organization_id=organization_id, username="system")

    @property
    def is_acting(self) -> bool:
        return self.workspace_mode is WorkspaceMode.ACT_AS

    @property
    def is_own_curator_mode(self) -> bool:
        return self.workspace_mode is WorkspaceMode.OWN_CURATOR

    @property
    def effective_subject_user_id(self) -> int | None:
        return self.acting_as_user_id if self.is_acting else self.user_id

    def can(self, permission: Permission) -> bool:
        return permission in self.permissions

    def can_any(self, *permissions: Permission) -> bool:
        return any(permission in self.permissions for permission in permissions)

    def require(self, permission: Permission) -> None:
        if not self.can(permission):
            raise PermissionDenied(f"Недостаточно прав: {permission.value}")

    def require_any(self, *permissions: Permission) -> None:
        if not self.can_any(*permissions):
            joined = ", ".join(permission.value for permission in permissions)
            raise PermissionDenied(f"Недостаточно прав: требуется одно из {joined}")

    def can_system(self, permission: SystemPermission) -> bool:
        del permission  # все системные права пока принадлежат суперадмину
        return self.is_superadmin and not self.is_acting and not self.is_own_curator_mode

    def require_system(self, permission: SystemPermission) -> None:
        if not self.can_system(permission):
            raise PermissionDenied(f"Недостаточно прав: {permission.value}")

    def require_organization(self) -> int:
        if self.organization_id is None:
            raise PermissionDenied("Не выбрана организация")
        return self.organization_id
