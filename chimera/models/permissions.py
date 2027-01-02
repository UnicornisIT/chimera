"""Переопределения управляемых разрешений для ролей и участников организации."""

from __future__ import annotations

from sqlalchemy import Boolean, ForeignKey, Integer, String, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship

from chimera.core.db import Base, TimestampMixin, enum_column
from chimera.core.permissions import Role
from chimera.core.tenancy import OrgScoped
from chimera.models.user import Membership


class OrgRolePermission(OrgScoped, TimestampMixin, Base):
    """Политика управляемого разрешения для роли внутри конкретной организации."""

    __tablename__ = "org_role_permissions"
    __table_args__ = (UniqueConstraint("organization_id", "role", "permission"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    role: Mapped[Role] = mapped_column(enum_column(Role, "org_role_permission_role"))
    permission: Mapped[str] = mapped_column(String(64))
    is_granted: Mapped[bool] = mapped_column(Boolean, default=True)
    granted_by_user_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), index=True
    )

    def __repr__(self) -> str:
        state = "grant" if self.is_granted else "deny"
        return (
            f"<OrgRolePermission org={self.organization_id} "
            f"{self.role.value} {self.permission}={state}>"
        )


class MembershipPermission(OrgScoped, TimestampMixin, Base):
    """Индивидуальное переопределение управляемого разрешения для участника организации."""

    __tablename__ = "membership_permissions"
    __table_args__ = (UniqueConstraint("membership_id", "permission"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    membership_id: Mapped[int] = mapped_column(
        ForeignKey("memberships.id", ondelete="CASCADE"), index=True
    )
    permission: Mapped[str] = mapped_column(String(64))
    is_granted: Mapped[bool] = mapped_column(Boolean, default=True)
    granted_by_user_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), index=True
    )

    membership: Mapped[Membership] = relationship()

    def __repr__(self) -> str:
        state = "grant" if self.is_granted else "deny"
        return f"<MembershipPermission m={self.membership_id} {self.permission}={state}>"


__all__ = ["MembershipPermission", "OrgRolePermission"]
