"""ORM-модели по доменам. Импорт пакета регистрирует все таблицы в `Base.metadata`."""

from chimera.core.audit import AuditLog
from chimera.models.organization import Division, DivisionKind, Organization
from chimera.models.permissions import MembershipPermission, OrgRolePermission
from chimera.models.references import (
    AcademicPeriod,
    AcademicPeriodKind,
    AcademicProgram,
    AcademicYear,
    ReferenceItem,
    ReferenceKind,
)
from chimera.models.user import (
    AccessRequest,
    AccessRequestStatus,
    LoginAttempt,
    Membership,
    User,
    UserIdentity,
    UserStatus,
)

__all__ = [
    "AcademicPeriod",
    "AcademicPeriodKind",
    "AcademicProgram",
    "AcademicYear",
    "AccessRequest",
    "AccessRequestStatus",
    "AuditLog",
    "Division",
    "DivisionKind",
    "LoginAttempt",
    "Membership",
    "MembershipPermission",
    "OrgRolePermission",
    "Organization",
    "ReferenceItem",
    "ReferenceKind",
    "User",
    "UserIdentity",
    "UserStatus",
]
