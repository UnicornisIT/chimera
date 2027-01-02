"""Вход, OIDC SSO, аварийный вход (Break-Glass), выход, регистрация, пароль и профиль."""

from __future__ import annotations

import hmac
import time
from typing import Any, cast
from urllib.parse import urlsplit

from flask import (
    Blueprint,
    abort,
    current_app,
    flash,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)

from chimera.core import audit
from chimera.core.config import AppMode, OidcAuthMode, Settings
from chimera.core.context import FieldErrors, ServiceError
from chimera.core.security import PASSWORD_MIN_LENGTH, is_oidc_only_password
from chimera.models import User
from chimera.services import auth as auth_service
from chimera.services import oidc as oidc_service
from chimera.services.oidc_client import (
    OidcClient,
    OidcError,
    OidcUnavailableError,
    idp_origin_from_issuer,
)
from chimera.web.context import (
    SESSION_AUTH_METHOD,
    SESSION_OIDC_FLOW,
    client_ip,
    ctx,
    db,
    default_home_url,
    form_int,
    login_required,
    login_user,
    refresh_auth_version,
    require_user,
    state,
)

bp = Blueprint("auth", __name__)


def _settings() -> Settings:
    return cast(Settings, current_app.extensions["chimera.settings"])


def _oidc_client() -> OidcClient | None:
    return cast(OidcClient | None, current_app.extensions.get("chimera.oidc"))


def _safe_next(target: str | None) -> str | None:
    if not target:
        return None
    parts = urlsplit(target)
    if parts.scheme or parts.netloc or not target.startswith("/") or target.startswith("//"):
        return None
    return target


def _post_login_redirect(user: User, next_target: str | None) -> Any:
    if next_target and next_target != "/":
        return redirect(next_target)
    return redirect(default_home_url(user))


@bp.get("/auth/oidc/metadata")
def oidc_metadata() -> Any:
    settings = _settings()
    return (
        jsonify(
            {
                "auth_mode": settings.oidc_auth_mode.value,
                "oidc_enabled": settings.oidc_enabled,
                "idp_origin": (
                    idp_origin_from_issuer(settings.oidc_issuer) if settings.oidc_enabled else None
                ),
            }
        ),
        200,
    )


@bp.route("/login", methods=["GET", "POST"])
def login() -> Any:
    if state().user is not None:
        return redirect(default_home_url())
    settings = _settings()
    next_target = _safe_next(request.args.get("next"))
    oidc_required = settings.oidc_enabled and settings.oidc_auth_mode is OidcAuthMode.OIDC_REQUIRED
    username = request.form.get("username", "")
    if request.method == "POST":
        if oidc_required:
            audit.record(
                ctx(),
                "auth.login_blocked_oidc_required",
                entity_type="User",
            )
            db().commit()
            flash(
                "Вход по локальному паролю отключён. Используйте единый вход (SSO).",
                "error",
            )
            return render_template("auth/login.html", username="", next_target=next_target), 403
        session_db = db()
        try:
            user = auth_service.authenticate(
                session_db,
                username,
                request.form.get("password", ""),
                ip=client_ip(),
                policy=auth_service.LoginPolicy.from_settings(settings),
            )
        except ServiceError as exc:
            session_db.commit()  # неудачная попытка учитывается в ограничении
            flash(str(exc), "error")
        else:
            session_db.commit()
            login_user(user, auth_method="local")
            if user.must_change_password:
                return redirect(url_for("auth.change_password"))
            return _post_login_redirect(user, next_target)
    return render_template("auth/login.html", username=username, next_target=next_target)


@bp.get("/auth/oidc/login")
def oidc_login() -> Any:
    oidc_client = _oidc_client()
    if oidc_client is None:
        abort(404)
    if state().user is not None:
        return redirect(default_home_url())
    next_target = _safe_next(request.args.get("next"))
    try:
        auth_req = oidc_client.create_authorization_request()
    except OidcError:
        current_app.extensions["chimera.diagnostics"].record(
            "WARNING", "oidc", "Не удалось обратиться к IdP при начале входа."
        )
        flash(
            "Служба единого входа временно недоступна. Повторите попытку позже "
            "или обратитесь к администратору.",
            "error",
        )
        return redirect(url_for("auth.login"))
    session[SESSION_OIDC_FLOW] = {
        "state": auth_req.state,
        "nonce": auth_req.nonce,
        "code_verifier": auth_req.code_verifier,
        "created_at": auth_req.created_at,
        "next": next_target,
    }
    return redirect(auth_req.authorization_url, code=302)


def _fail_oidc_callback(message: str, *, reason: str) -> Any:
    audit.record(ctx(), "auth.oidc_failed", entity_type="UserIdentity", message=reason)
    db().commit()
    flash(message, "error")
    return redirect(url_for("auth.login"))


@bp.get("/auth/oidc/callback")
def oidc_callback() -> Any:
    settings = _settings()
    oidc_client = _oidc_client()
    if oidc_client is None:
        abort(404)
    # Одноразовый контекст state/nonce/PKCE удаляется немедленно при любом исходе.
    flow = session.pop(SESSION_OIDC_FLOW, None)
    if request.args.get("error"):
        return _fail_oidc_callback(
            "Вход через службу единого входа отменён или отклонён.",
            reason="idp_error",
        )
    if not isinstance(flow, dict):
        return _fail_oidc_callback(
            "Сессия единого входа устарела или недействительна. Повторите вход.",
            reason="missing_flow",
        )
    expected_state = flow.get("state")
    expected_nonce = flow.get("nonce")
    code_verifier = flow.get("code_verifier")
    created_at = flow.get("created_at")
    submitted_state = request.args.get("state", "")
    code = request.args.get("code", "")
    if (
        not isinstance(expected_state, str)
        or not isinstance(expected_nonce, str)
        or not isinstance(code_verifier, str)
        or isinstance(created_at, bool)
        or not isinstance(created_at, (int, float))
        or not expected_state
        or not submitted_state
        or not hmac.compare_digest(expected_state, submitted_state)
    ):
        return _fail_oidc_callback(
            "Не удалось подтвердить запрос единого входа. Повторите попытку.",
            reason="invalid_state",
        )
    age = time.time() - float(created_at)
    if age < 0 or age > settings.oidc_state_ttl_seconds:
        return _fail_oidc_callback(
            "Время ожидания входа истекло. Повторите попытку.",
            reason="expired_flow",
        )
    if not code:
        return _fail_oidc_callback(
            "Не получен код авторизации от службы единого входа.",
            reason="missing_code",
        )

    try:
        claims = oidc_client.exchange_code_and_validate(
            code=code,
            code_verifier=code_verifier,
            expected_nonce=expected_nonce,
        )
    except OidcUnavailableError:
        current_app.extensions["chimera.diagnostics"].record(
            "WARNING", "oidc", "Не удалось связаться с IdP при обмене кода авторизации."
        )
        return _fail_oidc_callback(
            "Служба единого входа временно недоступна. Повторите попытку позже "
            "или обратитесь к администратору.",
            reason="idp_unavailable",
        )
    except OidcError:
        return _fail_oidc_callback(
            "Не удалось проверить ответ службы единого входа. Повторите попытку.",
            reason="token_invalid",
        )

    session_db = db()
    try:
        user = oidc_service.authenticate_oidc(session_db, claims, ip=client_ip())
    except ServiceError as exc:
        session_db.commit()
        flash(str(exc), "error")
        return redirect(url_for("auth.login"))

    session_db.commit()
    login_user(user, auth_method="oidc")
    next_target = _safe_next(flow.get("next") if isinstance(flow.get("next"), str) else None)
    return _post_login_redirect(user, next_target)


@bp.post("/auth/oidc/backchannel-logout")
def oidc_backchannel_logout() -> Any:
    settings = _settings()
    oidc_client = _oidc_client()
    if oidc_client is None or not settings.oidc_backchannel_logout_enabled:
        abort(404)
    logout_token = request.form.get("logout_token", "").strip()
    if not logout_token:
        return jsonify({"error": "invalid_request"}), 400
    try:
        claims = oidc_client.validate_logout_token(logout_token)
    except OidcError:
        audit.record(
            ctx(),
            "auth.oidc_failed",
            entity_type="UserIdentity",
            message="backchannel_invalid",
        )
        db().commit()
        return jsonify({"error": "invalid_request"}), 400
    oidc_service.handle_backchannel_logout(
        db(),
        issuer=claims.issuer,
        subject=claims.subject,
        ip=client_ip(),
    )
    db().commit()
    return jsonify({"status": "ok"}), 200


@bp.route("/auth/emergency-login", methods=["GET", "POST"])
def emergency_login() -> Any:
    settings = _settings()
    if settings.mode is not AppMode.SERVER or not settings.break_glass_enabled:
        abort(404)
    if state().user is not None:
        return redirect(default_home_url())
    username = request.form.get("username", "")
    if request.method == "POST":
        session_db = db()
        try:
            user = auth_service.authenticate_break_glass(
                session_db,
                username,
                request.form.get("password", ""),
                ip=client_ip(),
                settings=settings,
            )
        except ServiceError as exc:
            session_db.commit()
            flash(str(exc), "error")
        else:
            session_db.commit()
            login_user(user, auth_method="break_glass")
            flash("Выполнен аварийный вход администратора.", "warning")
            return _post_login_redirect(user, None)
    return render_template("auth/emergency_login.html", username=username)


@bp.post("/logout")
def logout() -> Any:
    current = ctx()
    auth_method = session.get(SESSION_AUTH_METHOD)
    if current.user_id is not None:
        audit.record(current, "auth.logout", entity_type="User", entity_id=current.user_id)
        db().commit()
    session.clear()
    oidc_client = _oidc_client()
    if auth_method == "oidc" and oidc_client is not None:
        logout_url = oidc_client.build_logout_url()
        if logout_url:
            return redirect(logout_url, code=302)
    flash("Вы вышли из системы.", "success")
    return redirect(url_for("auth.login"))


@bp.route("/register", methods=["GET", "POST"])
def register() -> Any:
    settings = _settings()
    if settings.oidc_enabled and settings.oidc_auth_mode is OidcAuthMode.OIDC_REQUIRED:
        abort(
            403,
            description=(
                "Самостоятельная регистрация отключена при едином входе. "
                "Обратитесь к администратору организации."
            ),
        )
    if state().user is not None:
        return redirect(default_home_url())
    session_db = db()
    organizations = auth_service.registration_organizations(session_db)
    form = request.form
    errors: dict[str, str] = {}
    if request.method == "POST":
        if form.get("password") != form.get("password_confirm"):
            errors = {"password_confirm": "Пароли не совпадают."}
        else:
            try:
                auth_service.register(
                    session_db,
                    username=form.get("username", ""),
                    full_name=form.get("full_name", ""),
                    email=form.get("email"),
                    password=form.get("password", ""),
                    organization_id=form_int("organization_id") or 0,
                    comment=form.get("comment"),
                    ip=client_ip(),
                )
            except FieldErrors as exc:
                session_db.rollback()
                errors = exc.errors
            else:
                session_db.commit()
                flash("Заявка отправлена. Войти можно после одобрения администратором.", "success")
                return redirect(url_for("auth.login"))
    return render_template(
        "auth/register.html",
        organizations=organizations,
        form=form,
        password_min_length=PASSWORD_MIN_LENGTH,
        errors=errors,
    )


@bp.route("/password", methods=["GET", "POST"])
def change_password() -> Any:
    user = state().user
    if user is None:
        return redirect(url_for("auth.login"))
    oidc_only = is_oidc_only_password(user.password_hash)
    if oidc_only:
        if request.method == "POST":
            abort(403, description="Для этой учётной записи пароль управляется через единый вход.")
        return render_template(
            "auth/change_password.html",
            forced=False,
            oidc_only=True,
            password_min_length=PASSWORD_MIN_LENGTH,
            errors={},
        )
    errors: dict[str, str] = {}
    if request.method == "POST":
        new = request.form.get("new_password", "")
        if new != request.form.get("new_password_confirm", ""):
            errors = {"new_password_confirm": "Новые пароли не совпадают."}
        else:
            try:
                auth_service.change_password(
                    ctx(), user, request.form.get("current_password", ""), new
                )
            except FieldErrors as exc:
                db().rollback()
                errors = exc.errors
            else:
                db().commit()
                refresh_auth_version(user)
                flash("Пароль изменён.", "success")
                return redirect(default_home_url(user))
    return render_template(
        "auth/change_password.html",
        forced=user.must_change_password,
        oidc_only=False,
        password_min_length=PASSWORD_MIN_LENGTH,
        errors=errors,
    )


@bp.get("/profile")
@login_required
def profile() -> Any:
    user = require_user()
    memberships = auth_service.user_memberships(db(), user)
    return render_template("auth/profile.html", user=user, memberships=memberships)
