"""Аутентификация и управление привязками внешних идентичностей OIDC (issuer, sub)."""

from __future__ import annotations

from urllib.parse import urlsplit

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from chimera.core import audit
from chimera.core.context import (
    FieldErrors,
    NotFound,
    PermissionDenied,
    ServiceContext,
    ServiceError,
)
from chimera.core.db import is_unique_violation, utcnow
from chimera.core.permissions import Permission
from chimera.core.validation import clean_text, normalize_email
from chimera.models import User, UserIdentity, UserStatus
from chimera.services import auth as auth_service
from chimera.services import users as users_service
from chimera.services.oidc_client import MAX_SUBJECT_LENGTH, OidcClaims


class OidcUnlinkedError(ServiceError):
    """Успешный вход в IdP, но внешняя идентичность не привязана к локальному пользователю."""


class OidcAccessDeniedError(ServiceError):
    """Привязанный пользователь отключён или не имеет активного доступа к организациям."""


def _validate_issuer_value(raw: str) -> str:
    value = raw.strip()
    if (
        not value
        or len(value) > 512
        or value.endswith("/")
        or any(ord(ch) < 32 or ch.isspace() for ch in value)
        or "*" in value
    ):
        raise FieldErrors(
            {"issuer": "Укажите канонический HTTPS URL issuer без завершающего слэша."}
        )
    parts = urlsplit(value)
    if (
        parts.scheme.lower() != "https"
        or not parts.hostname
        or parts.username is not None
        or parts.password is not None
        or parts.query
        or parts.fragment
    ):
        raise FieldErrors(
            {"issuer": "Укажите канонический HTTPS URL issuer без параметров и учётных данных."}
        )
    return value


def _validate_subject_value(raw: str) -> str:
    value = raw.strip()
    if not value or len(value) > MAX_SUBJECT_LENGTH or any(ord(ch) < 32 for ch in value):
        raise FieldErrors({"subject": "Укажите непустой идентификатор sub длиной до 255 символов."})
    return value


def authenticate_oidc(
    session: Session,
    claims: OidcClaims,
    *,
    ip: str | None,
) -> User:
    """Выполняет вход строго по паре (issuer, sub) без автопривязки по username/email."""
    identity = session.scalar(
        select(UserIdentity).where(
            UserIdentity.issuer == claims.issuer,
            UserIdentity.subject == claims.subject,
        )
    )
    if identity is None:
        audit.record(
            ServiceContext(session=session, ip=ip),
            "auth.oidc_unlinked",
            entity_type="UserIdentity",
            message=f"issuer={claims.issuer}",
        )
        raise OidcUnlinkedError(
            "Учётная запись единого входа не привязана к пользователю Chimera. "
            "Обратитесь к администратору организации."
        )

    user = session.get(User, identity.user_id)
    if user is None or user.status is not UserStatus.ACTIVE:
        audit.record(
            ServiceContext(
                session=session,
                user_id=user.id if user else None,
                username=user.username if user else None,
                ip=ip,
            ),
            "auth.oidc_denied",
            entity_type="User",
            entity_id=user.id if user else identity.user_id,
            message="user_inactive",
        )
        raise OidcAccessDeniedError(
            "Учётная запись отключена или ожидает подтверждения. Обратитесь к администратору."
        )

    if not auth_service.available_organizations(session, user):
        audit.record(
            ServiceContext(session=session, user_id=user.id, username=user.username, ip=ip),
            "auth.oidc_denied",
            entity=user,
            message="no_active_membership",
        )
        raise OidcAccessDeniedError(
            "Для учётной записи нет активного доступа к организациям. Обратитесь к администратору."
        )

    now = utcnow()
    identity.last_login_at = now
    if claims.preferred_username:
        identity.preferred_username = clean_text(claims.preferred_username, max_length=150) or None
    user.last_login_at = now
    audit.record(
        ServiceContext(session=session, user_id=user.id, username=user.username, ip=ip),
        "auth.oidc_login",
        entity=user,
        message=f"issuer={claims.issuer}",
    )
    return user


def list_identities(ctx: ServiceContext, membership_id: int) -> list[UserIdentity]:
    membership = users_service.get_membership(ctx, membership_id)
    return list(
        ctx.session.scalars(
            select(UserIdentity)
            .where(UserIdentity.user_id == membership.user_id)
            .order_by(UserIdentity.linked_at.desc(), UserIdentity.id.desc())
        )
    )


def link_identity(
    ctx: ServiceContext,
    membership_id: int,
    *,
    issuer: str,
    subject: str,
    preferred_username: str | None = None,
    email_at_link: str | None = None,
) -> UserIdentity:
    ctx.require(Permission.USERS_MANAGE)
    membership = users_service.get_membership(ctx, membership_id)
    if not users_service.can_manage_account(ctx, membership):
        raise PermissionDenied("Управление привязками этой учётной записи недоступно.")

    clean_issuer = _validate_issuer_value(issuer)
    clean_subject = _validate_subject_value(subject)
    clean_preferred = (
        clean_text(preferred_username, max_length=150) or None if preferred_username else None
    )
    clean_email = normalize_email(email_at_link) if email_at_link else None

    existing_same_pair = ctx.session.scalar(
        select(UserIdentity).where(
            UserIdentity.issuer == clean_issuer,
            UserIdentity.subject == clean_subject,
        )
    )
    if existing_same_pair is not None:
        if existing_same_pair.user_id == membership.user_id:
            raise ServiceError("Эта внешняя учётная запись уже привязана к пользователю.")
        raise ServiceError(
            "Эта внешняя учётная запись уже привязана к другому пользователю Chimera."
        )

    existing_for_user = ctx.session.scalar(
        select(UserIdentity).where(
            UserIdentity.user_id == membership.user_id,
            UserIdentity.issuer == clean_issuer,
        )
    )
    if existing_for_user is not None:
        raise ServiceError(
            "У пользователя уже есть привязка для этого поставщика входа. "
            "Сначала отвяжите существующую запись."
        )

    identity = UserIdentity(
        user_id=membership.user_id,
        issuer=clean_issuer,
        subject=clean_subject,
        preferred_username=clean_preferred,
        email_at_link=clean_email,
        linked_by_user_id=ctx.user_id,
    )
    try:
        with ctx.session.begin_nested():
            ctx.session.add(identity)
            ctx.session.flush()
    except IntegrityError as exc:
        if is_unique_violation(exc):
            raise ServiceError(
                "Не удалось привязать внешнюю учётную запись: конфликт уникальности."
            ) from None
        raise

    audit.record(
        ctx,
        "auth.oidc_linked",
        entity=identity,
        message=f"user_id={membership.user_id}; issuer={clean_issuer}",
    )
    return identity


def unlink_identity(ctx: ServiceContext, membership_id: int, identity_id: int) -> None:
    ctx.require(Permission.USERS_MANAGE)
    membership = users_service.get_membership(ctx, membership_id)
    if not users_service.can_manage_account(ctx, membership):
        raise PermissionDenied("Управление привязками этой учётной записи недоступно.")

    identity = ctx.session.scalar(
        select(UserIdentity).where(
            UserIdentity.id == identity_id,
            UserIdentity.user_id == membership.user_id,
        )
    )
    if identity is None:
        raise NotFound("Привязка внешней учётной записи не найдена.")

    issuer = identity.issuer
    user = membership.user
    ctx.session.delete(identity)
    auth_service.revoke_user_sessions(user)
    ctx.session.flush()
    audit.record(
        ctx,
        "auth.oidc_unlinked_by_admin",
        entity_type="UserIdentity",
        entity_id=identity_id,
        message=f"user_id={user.id}; issuer={issuer}",
    )


def handle_backchannel_logout(
    session: Session,
    *,
    issuer: str,
    subject: str,
    ip: str | None,
) -> bool:
    """Инкрементирует session_version пользователя при валидном OIDC Back-Channel Logout."""
    identity = session.scalar(
        select(UserIdentity).where(
            UserIdentity.issuer == issuer,
            UserIdentity.subject == subject,
        )
    )
    if identity is None:
        return False
    user = session.get(User, identity.user_id)
    if user is None:
        return False
    auth_service.revoke_user_sessions(user)
    audit.record(
        ServiceContext(session=session, user_id=user.id, username=user.username, ip=ip),
        "auth.oidc_backchannel_logout",
        entity=user,
        message=f"issuer={issuer}",
    )
    return True
