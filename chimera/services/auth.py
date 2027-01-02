"""Вход, пароли, саморегистрация и начальная настройка администратора."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import timedelta

from sqlalchemy import delete, func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from chimera.core import audit
from chimera.core.config import AppMode, Settings
from chimera.core.context import FieldErrors, ServiceContext, ServiceError
from chimera.core.db import is_unique_violation, utcnow
from chimera.core.permissions import Role
from chimera.core.security import (
    BREAK_GLASS_PASSWORD_MIN_LENGTH,
    hash_password,
    is_oidc_only_password,
    password_problems,
    verify_password,
)
from chimera.core.tenancy import bind_organization, unscoped
from chimera.core.terms import OrgType
from chimera.core.validation import (
    clean_text,
    email_problem,
    normalize_email,
    normalize_username,
    optional_text,
    username_problem,
)
from chimera.models import (
    AccessRequest,
    LoginAttempt,
    Membership,
    Organization,
    User,
    UserStatus,
)

# Заранее посчитанный хэш: проверка несуществующего логина занимает то же время.
_DUMMY_HASH = hash_password("chimera-timing-equaliser")


class LoginThrottled(ServiceError):
    pass


class AuthenticationFailed(ServiceError):
    pass


@dataclass(frozen=True, slots=True)
class LoginPolicy:
    max_attempts: int
    window_seconds: int

    @classmethod
    def from_settings(cls, settings: Settings) -> LoginPolicy:
        return cls(settings.login_max_attempts, settings.login_window_seconds)


def _recent_failures(session: Session, username: str, ip: str | None, window: int) -> int:
    since = utcnow() - timedelta(seconds=window)
    by_user = session.scalar(
        select(func.count(LoginAttempt.id)).where(
            LoginAttempt.username == username, LoginAttempt.created_at >= since
        )
    )
    by_ip = 0
    if ip:
        by_ip = (
            session.scalar(
                select(func.count(LoginAttempt.id)).where(
                    LoginAttempt.ip == ip, LoginAttempt.created_at >= since
                )
            )
            or 0
        ) // 3  # с одного адреса допускается больше попыток (общий NAT)
    return max(by_user or 0, by_ip)


def authenticate(
    session: Session,
    username: str,
    password: str,
    *,
    ip: str | None,
    policy: LoginPolicy,
) -> User:
    """Проверяет логин и пароль.

    Неудачная попытка тоже пишется в БД, поэтому вызывающий код фиксирует
    транзакцию (commit) и при ошибке входа.
    """
    login = normalize_username(username)
    if _recent_failures(session, login, ip, policy.window_seconds) >= policy.max_attempts:
        raise LoginThrottled("Слишком много неудачных попыток. Повторите вход позже.")

    user = session.scalar(select(User).where(User.username == login))
    valid = verify_password(user.password_hash if user else _DUMMY_HASH, password)
    if user is None or not valid:
        session.add(LoginAttempt(username=login, ip=ip))
        audit.record(
            ServiceContext(session=session, username=login, ip=ip),
            "auth.login_failed",
            entity_type="User",
            entity_id=user.id if user else None,
        )
        raise AuthenticationFailed("Неверный логин или пароль.")
    if user.status is UserStatus.PENDING:
        raise AuthenticationFailed("Заявка на регистрацию ещё не одобрена администратором.")
    if user.status is not UserStatus.ACTIVE:
        raise AuthenticationFailed("Учётная запись отключена. Обратитесь к администратору.")

    session.execute(delete(LoginAttempt).where(LoginAttempt.username == login))
    user.last_login_at = utcnow()
    audit.record(
        ServiceContext(session=session, user_id=user.id, username=user.username, ip=ip),
        "auth.login",
        entity=user,
    )
    return user


def revoke_user_sessions(user: User) -> None:
    """Немедленно делает недействительными все активные сессии пользователя."""
    user.session_version = (user.session_version or 1) + 1


def authenticate_break_glass(
    session: Session,
    username: str,
    password: str,
    *,
    ip: str | None,
    settings: Settings,
) -> User:
    """Аварийный локальный вход для суперадминистраторов из белого списка Break-Glass."""
    if settings.mode is not AppMode.SERVER or not settings.break_glass_enabled:
        raise AuthenticationFailed("Аварийный вход отключён.")
    login = normalize_username(username)
    policy = LoginPolicy.from_settings(settings)
    if _recent_failures(session, login, ip, policy.window_seconds) >= policy.max_attempts:
        raise LoginThrottled("Слишком много неудачных попыток. Повторите вход позже.")

    allowed = login in settings.break_glass_allowed_usernames
    user = session.scalar(select(User).where(User.username == login)) if allowed else None
    password_ok = (
        user is not None
        and user.is_superadmin
        and user.status is UserStatus.ACTIVE
        and not is_oidc_only_password(user.password_hash)
        and len(password) >= BREAK_GLASS_PASSWORD_MIN_LENGTH
        and verify_password(user.password_hash, password)
    )
    if not password_ok or user is None:
        # Выравниваем время проверки при несуществующем/запрещённом логине.
        if user is None:
            verify_password(_DUMMY_HASH, password)
        session.add(LoginAttempt(username=login, ip=ip, note="break_glass"))
        audit.record(
            ServiceContext(session=session, username=login, ip=ip),
            "auth.break_glass_failed",
            entity_type="User",
            entity_id=user.id if user else None,
        )
        raise AuthenticationFailed("Аварийный вход отклонён. Проверьте логин и пароль.")

    session.execute(delete(LoginAttempt).where(LoginAttempt.username == login))
    user.last_login_at = utcnow()
    audit.record(
        ServiceContext(session=session, user_id=user.id, username=user.username, ip=ip),
        "auth.break_glass_login",
        entity=user,
    )
    return user


def change_password(ctx: ServiceContext, user: User, current: str, new: str) -> None:
    if is_oidc_only_password(user.password_hash):
        raise FieldErrors(
            {"current_password": "Для этой учётной записи пароль управляется через единый вход."}
        )
    if not verify_password(user.password_hash, current):
        raise FieldErrors({"current_password": "Текущий пароль указан неверно."})
    if current == new:
        raise FieldErrors({"new_password": "Новый пароль должен отличаться от текущего."})
    set_password(ctx, user, new, must_change=False, action="auth.password_changed")


def set_password(
    ctx: ServiceContext,
    user: User,
    new: str,
    *,
    must_change: bool,
    action: str = "user.password_reset",
) -> None:
    problems = password_problems(new, username=user.username)
    if problems:
        field = "password" if must_change else "new_password"
        raise FieldErrors({field: " ".join(problems)})
    before = audit.snapshot(user)
    user.password_hash = hash_password(new)
    user.must_change_password = must_change
    user.password_changed_at = utcnow()
    revoke_user_sessions(user)
    audit.record(ctx, action, entity=user, before=before, after=audit.snapshot(user))


def _org_ids_open_for_registration(session: Session) -> set[int]:
    return set(session.scalars(select(Organization.id).where(Organization.is_active.is_(True))))


def register(
    session: Session,
    *,
    username: str,
    full_name: str,
    email: str | None,
    password: str,
    organization_id: int,
    comment: str | None,
    ip: str | None,
) -> User:
    """Саморегистрация: пользователь без роли и заявка, которую одобряет администратор."""
    login = normalize_username(username)
    problems: dict[str, str] = {}
    if issue := username_problem(login):
        problems["username"] = issue
    name = clean_text(full_name, max_length=300)
    if not name:
        problems["full_name"] = "Укажите ФИО."
    mail = normalize_email(email)
    if (problem := email_problem(mail)) is not None:
        problems["email"] = problem
    if password_issues := password_problems(password, username=login):
        problems["password"] = " ".join(password_issues)
    if organization_id not in _org_ids_open_for_registration(session):
        problems["organization_id"] = "Выберите организацию из списка."
    if session.scalar(select(User.id).where(User.username == login)) is not None:
        problems["username"] = "Такой логин уже занят."
    if problems:
        raise FieldErrors(problems)

    user = User(
        username=login,
        full_name=name,
        email=mail,
        password_hash=hash_password(password),
        status=UserStatus.PENDING,
    )
    try:
        with session.begin_nested():
            session.add(user)
            session.flush()
    except IntegrityError as exc:
        if is_unique_violation(exc):
            raise FieldErrors({"username": "Такой логин уже занят."}) from None
        raise
    bind_organization(session, organization_id)
    request = AccessRequest(
        user_id=user.id, organization_id=organization_id, comment=optional_text(comment)
    )
    session.add(request)
    session.flush()
    ctx = ServiceContext(
        session=session,
        user_id=user.id,
        username=user.username,
        organization_id=organization_id,
        ip=ip,
    )
    audit.record(ctx, "auth.registration_requested", entity=request)
    return user


def registration_organizations(session: Session) -> list[Organization]:
    return list(
        session.scalars(
            select(Organization)
            .where(Organization.is_active.is_(True))
            .order_by(Organization.short_name)
        )
    )


def user_memberships(session: Session, user: User) -> list[Membership]:
    """Активные членства пользователя во всех организациях (для переключателя)."""
    stmt = (
        select(Membership)
        .join(Organization, Organization.id == Membership.organization_id)
        .where(
            Membership.user_id == user.id,
            Membership.is_active.is_(True),
            Organization.is_active.is_(True),
        )
        .order_by(Organization.short_name)
    )
    return list(session.scalars(unscoped(stmt)))


def available_organizations(session: Session, user: User) -> list[Organization]:
    if user.is_superadmin:
        return list(session.scalars(select(Organization).order_by(Organization.short_name)))
    return [m.organization for m in user_memberships(session, user)]


@dataclass(frozen=True, slots=True)
class OrgAccess:
    organization: Organization
    role: Role
    division_id: int | None
    membership_id: int | None = None


def resolve_access(session: Session, user: User, organization_id: int | None) -> OrgAccess | None:
    """Роль пользователя в организации. Суперадмин — администратор любой организации."""
    if organization_id is None:
        return None
    organization = session.get(Organization, organization_id)
    if organization is None:
        return None
    membership = session.scalar(
        unscoped(
            select(Membership).where(
                Membership.user_id == user.id,
                Membership.organization_id == organization_id,
                Membership.is_active.is_(True),
            )
        )
    )
    if user.is_superadmin:
        division_id = membership.division_id if membership else None
        membership_id = membership.id if membership else None
        return OrgAccess(organization, Role.ADMIN, division_id, membership_id)
    if membership is None or not organization.is_active:
        return None
    return OrgAccess(organization, membership.role, membership.division_id, membership.id)


def has_users(session: Session) -> bool:
    return session.scalar(select(User.id).limit(1)) is not None


INITIAL_ADMIN_CREATED = "system.initial_admin_created"


def local_setup_needed(session: Session) -> bool:
    if has_users(session):
        return False
    # Запись создаётся в той же транзакции и переживает удаление учётной записи.
    return (
        session.scalar(
            select(audit.AuditLog.id).where(audit.AuditLog.action == INITIAL_ADMIN_CREATED).limit(1)
        )
        is None
    )


def ensure_initial_admin(
    session: Session, settings: Settings, *, chosen_password: str | None = None
) -> User | None:
    """Создаёт первую организацию и администратора, если пользователей ещё нет."""
    if settings.is_sqlite:
        if not local_setup_needed(session):
            return None
    elif has_users(session):
        return None
    if chosen_password is None:
        if not settings.admin_default_password:
            return None
        password = settings.admin_default_password
    else:
        password = chosen_password
    problems = password_problems(password)
    if problems:
        prefix = "ADMIN_DEFAULT_PASSWORD: " if chosen_password is None else ""
        raise ServiceError(prefix + " ".join(problems))

    organization = session.scalar(select(Organization).order_by(Organization.id))
    if organization is None:
        organization = Organization(
            name=settings.default_organization_name,
            short_name=settings.default_organization_name[:150],
            org_type=OrgType(settings.default_organization_type),
        )
        session.add(organization)
        session.flush()
    admin = User(
        username=normalize_username(settings.admin_default_username),
        full_name="Администратор",
        password_hash=hash_password(password),
        is_superadmin=True,
        must_change_password=chosen_password is None,
    )
    session.add(admin)
    session.flush()
    bind_organization(session, organization.id)
    session.add(Membership(user_id=admin.id, organization_id=organization.id, role=Role.ADMIN))
    ctx = ServiceContext.system(session, organization.id)
    audit.record(ctx, INITIAL_ADMIN_CREATED, entity=admin)
    session.flush()
    return admin
