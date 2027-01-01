"""Пользователи организации, их роли и заявки на доступ."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, cast

from sqlalchemy import CursorResult, Select, or_, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import joinedload

from chimera.core import audit
from chimera.core.context import (
    FieldErrors,
    NotFound,
    PermissionDenied,
    ServiceContext,
    ServiceError,
)
from chimera.core.db import is_unique_violation, utcnow
from chimera.core.permissions import Permission, Role
from chimera.core.security import OIDC_ONLY_PASSWORD_HASH, hash_password, password_problems
from chimera.core.tenancy import unscoped
from chimera.core.validation import (
    clean_text,
    email_problem,
    normalize_email,
    normalize_username,
    username_problem,
)
from chimera.models import (
    AccessRequest,
    AccessRequestStatus,
    Division,
    Membership,
    User,
    UserStatus,
)
from chimera.services.listing import Page, contains_text, paginate

DIVISION_ROLES = frozenset({Role.HEAD, Role.CURATOR})


def list_members(
    ctx: ServiceContext, *, query: str | None = None, role: Role | None = None
) -> list[Membership]:
    return list(ctx.session.scalars(_member_query(ctx, query, role)))


def search_members(
    ctx: ServiceContext, *, query: str | None, role: Role | None, page: int
) -> Page[Membership]:
    return paginate(ctx.session, _member_query(ctx, query, role), page)


def _member_query(ctx: ServiceContext, query: str | None, role: Role | None) -> Select[Any]:
    ctx.require(Permission.USERS_MANAGE)
    stmt = (
        select(Membership)
        .join(User, User.id == Membership.user_id)
        .options(joinedload(Membership.user), joinedload(Membership.division))
        .where(Membership.organization_id == ctx.require_organization())
        .order_by(User.full_name, Membership.id)
    )
    if role is not None:
        stmt = stmt.where(Membership.role == role)
    if query and (text := clean_text(query, max_length=100)):
        stmt = stmt.where(
            or_(
                contains_text(ctx.session, User.username, text),
                contains_text(ctx.session, User.full_name, text),
                contains_text(ctx.session, User.email, text),
            )
        )
    return stmt


def members_with_role(ctx: ServiceContext, role: Role) -> list[Membership]:
    """Активные участники с ролью — для выбора в режиме «работать как»."""
    stmt = (
        select(Membership)
        .join(User, User.id == Membership.user_id)
        .options(joinedload(Membership.user))
        .where(
            Membership.role == role,
            Membership.is_active.is_(True),
            User.status == UserStatus.ACTIVE,
        )
        .order_by(User.full_name)
    )
    return list(ctx.session.scalars(stmt).unique())


def get_membership(ctx: ServiceContext, membership_id: int) -> Membership:
    ctx.require(Permission.USERS_MANAGE)
    membership = ctx.session.scalar(
        select(Membership)
        .options(joinedload(Membership.user))
        .where(Membership.id == membership_id)
    )
    if membership is None:
        raise NotFound("Пользователь не найден в организации")
    return membership


def _division_for(ctx: ServiceContext, role: Role, division_id: int | None) -> int | None:
    if role not in DIVISION_ROLES or not division_id:
        return None
    division = ctx.session.scalar(select(Division.id).where(Division.id == division_id))
    if division is None:
        raise FieldErrors({"division_id": "Подразделение не найдено."})
    return division


@dataclass(slots=True)
class NewUserData:
    username: str
    full_name: str
    email: str | None
    password: str
    role: str
    division_id: int | None = None
    oidc_only: bool = False


def _parse_role(raw: str) -> Role:
    try:
        return Role(raw)
    except ValueError as exc:
        raise FieldErrors({"role": "Выберите роль."}) from exc


def create_member(ctx: ServiceContext, data: NewUserData) -> Membership:
    """Создаёт пользователя или добавляет существующего (по логину) в организацию."""
    ctx.require(Permission.USERS_MANAGE)
    org_id = ctx.require_organization()
    role = _parse_role(data.role)
    login = normalize_username(data.username)
    if (problem := username_problem(login)) is not None:
        raise FieldErrors({"username": problem})

    user = ctx.session.scalar(select(User).where(User.username == login))
    if user is None:
        problems: dict[str, str] = {}
        full_name = clean_text(data.full_name, max_length=300)
        if not full_name:
            problems["full_name"] = "Укажите ФИО."
        email = normalize_email(data.email)
        if (email_issue := email_problem(email)) is not None:
            problems["email"] = email_issue
        if not data.oidc_only and (
            password_issues := password_problems(data.password, username=login)
        ):
            problems["password"] = " ".join(password_issues)
        if problems:
            raise FieldErrors(problems)
        user = User(
            username=login,
            full_name=full_name,
            email=email,
            password_hash=OIDC_ONLY_PASSWORD_HASH
            if data.oidc_only
            else hash_password(data.password),
            must_change_password=not data.oidc_only,
        )
        try:
            with ctx.session.begin_nested():
                ctx.session.add(user)
                ctx.session.flush()
        except IntegrityError as exc:
            if is_unique_violation(exc):
                raise FieldErrors({"username": "Такой логин уже занят."}) from None
            raise
        audit.record(ctx, "user.created", entity=user, after=audit.snapshot(user))
    elif ctx.session.scalar(select(Membership.id).where(Membership.user_id == user.id)) is not None:
        raise FieldErrors({"username": "Пользователь уже состоит в этой организации."})

    membership = Membership(
        user_id=user.id,
        organization_id=org_id,
        role=role,
        division_id=_division_for(ctx, role, data.division_id),
    )
    try:
        with ctx.session.begin_nested():
            ctx.session.add(membership)
            ctx.session.flush()
    except IntegrityError as exc:
        if is_unique_violation(exc):
            raise FieldErrors(
                {"username": "Пользователь уже состоит в этой организации."}
            ) from None
        raise
    audit.record(ctx, "membership.created", entity=membership, after=audit.snapshot(membership))
    return membership


@dataclass(slots=True)
class MembershipData:
    role: str
    division_id: int | None
    is_active: bool
    full_name: str
    email: str | None


def can_manage_account(ctx: ServiceContext, membership: Membership) -> bool:
    if ctx.is_superadmin and not ctx.is_acting:
        return True
    # Пароль и контактные данные общие для всех членств, включая отключённые.
    if membership.user.is_superadmin:
        return False
    other_membership = unscoped(
        select(Membership.id).where(
            Membership.user_id == membership.user_id,
            Membership.organization_id != membership.organization_id,
        )
    )
    return ctx.session.scalar(other_membership.limit(1)) is None


def update_member(ctx: ServiceContext, membership_id: int, data: MembershipData) -> Membership:
    membership = get_membership(ctx, membership_id)
    role = _parse_role(data.role)
    is_self = membership.user_id == ctx.user_id
    if is_self and (role is not Role.ADMIN or not data.is_active) and not ctx.is_superadmin:
        raise ServiceError("Нельзя снять с себя роль администратора или отключить себя.")

    user = membership.user
    full_name = clean_text(data.full_name, max_length=300)
    email = normalize_email(data.email)
    if not full_name:
        raise FieldErrors({"full_name": "Укажите ФИО."})
    if (problem := email_problem(email)) is not None:
        raise FieldErrors({"email": problem})

    if (full_name, email) != (user.full_name, user.email):
        if not can_manage_account(ctx, membership):
            raise PermissionDenied("Изменение общих данных учётной записи недоступно.")
        user_before = audit.snapshot(user)
        user.full_name = full_name
        user.email = email
        audit.record(
            ctx, "user.updated", entity=user, changes=audit.diff(user_before, audit.snapshot(user))
        )

    before = audit.snapshot(membership)
    was_active = membership.is_active
    membership.role = role
    membership.division_id = _division_for(ctx, role, data.division_id)
    membership.is_active = bool(data.is_active)
    if was_active and not membership.is_active:
        from chimera.services.auth import revoke_user_sessions

        revoke_user_sessions(user)
    ctx.session.flush()
    changes = audit.diff(before, audit.snapshot(membership))
    if changes:
        audit.record(ctx, "membership.updated", entity=membership, changes=changes)
    return membership


def set_user_status(ctx: ServiceContext, membership_id: int, *, active: bool) -> User:
    from chimera.services.auth import revoke_user_sessions

    membership = get_membership(ctx, membership_id)
    if not can_manage_account(ctx, membership):
        raise PermissionDenied("Изменение статуса этой учётной записи недоступно.")
    user = membership.user
    if not active and user.id == ctx.user_id:
        raise ServiceError("Нельзя отключить собственную учётную запись.")
    before = audit.snapshot(user)
    user.status = UserStatus.ACTIVE if active else UserStatus.DISABLED
    if not active:
        revoke_user_sessions(user)
    ctx.session.flush()
    audit.record(
        ctx,
        "user.enabled" if active else "user.disabled",
        entity=user,
        before=before,
        after=audit.snapshot(user),
    )
    return user


def reset_password(ctx: ServiceContext, membership_id: int, new_password: str) -> None:
    from chimera.services.auth import set_password

    membership = get_membership(ctx, membership_id)
    if not can_manage_account(ctx, membership):
        raise PermissionDenied("Сброс пароля этой учётной записи недоступен.")
    set_password(ctx, membership.user, new_password, must_change=True)


# --- Заявки ------------------------------------------------------------------------


def list_requests(
    ctx: ServiceContext, *, status: AccessRequestStatus | None = AccessRequestStatus.PENDING
) -> list[AccessRequest]:
    ctx.require(Permission.REQUESTS_APPROVE)
    stmt = (
        select(AccessRequest)
        .options(joinedload(AccessRequest.user))
        .order_by(AccessRequest.created_at.desc())
    )
    if status is not None:
        stmt = stmt.where(AccessRequest.status == status)
    return list(ctx.session.scalars(stmt).unique())


def count_pending_requests(ctx: ServiceContext) -> int:
    if not ctx.can(Permission.REQUESTS_APPROVE):
        return 0
    return len(list_requests(ctx))


def _get_pending_request(ctx: ServiceContext, request_id: int) -> AccessRequest:
    ctx.require(Permission.REQUESTS_APPROVE)
    request = ctx.session.scalar(
        select(AccessRequest)
        .options(joinedload(AccessRequest.user))
        .where(AccessRequest.id == request_id)
    )
    if request is None:
        raise NotFound("Заявка не найдена")
    if request.status is not AccessRequestStatus.PENDING:
        raise ServiceError("Заявка уже рассмотрена.")
    return request


def _transition_pending_request(
    ctx: ServiceContext, request: AccessRequest, new_status: AccessRequestStatus
) -> None:
    decided_at = utcnow()
    result = cast(
        CursorResult[Any],
        ctx.session.execute(
            update(AccessRequest)
            .where(
                AccessRequest.id == request.id,
                AccessRequest.status == AccessRequestStatus.PENDING,
            )
            .values(status=new_status, decided_by_id=ctx.user_id, decided_at=decided_at)
        ),
    )
    if result.rowcount != 1:
        raise ServiceError("Заявка уже рассмотрена.")
    request.status = new_status
    request.decided_by_id = ctx.user_id
    request.decided_at = decided_at


def approve_request(
    ctx: ServiceContext, request_id: int, role: str, division_id: int | None = None
) -> Membership:
    request = _get_pending_request(ctx, request_id)
    parsed_role = _parse_role(role)
    _transition_pending_request(ctx, request, AccessRequestStatus.APPROVED)
    user = request.user
    user_before = audit.snapshot(user)
    if user.status in {UserStatus.PENDING, UserStatus.REJECTED}:
        user.status = UserStatus.ACTIVE
    membership = Membership(
        user_id=user.id,
        organization_id=ctx.require_organization(),
        role=parsed_role,
        division_id=_division_for(ctx, parsed_role, division_id),
    )
    try:
        with ctx.session.begin_nested():
            ctx.session.add(membership)
            ctx.session.flush()
    except IntegrityError as exc:
        if is_unique_violation(exc):
            raise ServiceError("Пользователь уже состоит в этой организации.") from None
        raise
    audit.record(ctx, "request.approved", entity=request, message=f"Роль: {parsed_role.value}")
    audit.record(ctx, "user.updated", entity=user, before=user_before, after=audit.snapshot(user))
    audit.record(ctx, "membership.created", entity=membership, after=audit.snapshot(membership))
    return membership


def reject_request(ctx: ServiceContext, request_id: int) -> AccessRequest:
    request = _get_pending_request(ctx, request_id)
    _transition_pending_request(ctx, request, AccessRequestStatus.REJECTED)
    user = request.user
    other_open = ctx.session.scalar(
        unscoped(
            select(AccessRequest.id).where(
                AccessRequest.user_id == user.id,
                AccessRequest.status == AccessRequestStatus.PENDING,
                AccessRequest.id != request.id,
            )
        )
    )
    has_membership = ctx.session.scalar(
        unscoped(select(Membership.id).where(Membership.user_id == user.id))
    )
    if user.status is UserStatus.PENDING and other_open is None and has_membership is None:
        user.status = UserStatus.REJECTED
    ctx.session.flush()
    audit.record(ctx, "request.rejected", entity=request)
    return request
