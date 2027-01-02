"""Воспроизводимая проверка сквозного SSO между Manticore, Chimera и Keycloak (Этап 23).

Скрипт работает строго по HTTPS с явным доверенным CA (отключение TLS запрещено)
и никогда не выводит секреты, пароли или токены.
"""

from __future__ import annotations

import argparse
import html as html_lib
import json
import os
import re
import socket
import sys
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urljoin, urlsplit

import requests


@dataclass(frozen=True, slots=True)
class ScenarioResult:
    scenario: str
    status: str
    detail: str


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="python -m scripts.verify_sso_e2e",
        description="Сквозная проверка SSO Manticore <-> Chimera через Keycloak 26.2.",
    )
    parser.add_argument("--idp-url", required=True, help="HTTPS URL базового адреса IdP")
    parser.add_argument("--chimera-url", required=True, help="HTTPS URL Chimera Server")
    parser.add_argument("--manticore-url", required=True, help="HTTPS URL Manticore Server")
    parser.add_argument("--realm", default="chimera-test", help="Имя realm Keycloak")
    parser.add_argument("--ca-bundle", required=True, type=Path, help="PEM-файл доверенного CA")
    parser.add_argument("--user-env", default="SSO_E2E_USER", help="Имя env с логином сотрудника")
    parser.add_argument("--pass-env", default="SSO_E2E_PASS", help="Имя env с паролем сотрудника")
    parser.add_argument(
        "--admin-token-env",
        default="SSO_E2E_KC_ADMIN_TOKEN",
        help="Имя env с токеном администратора Keycloak (для проверки блокировки/BCL)",
    )
    parser.add_argument("--user-sub", required=True, help="UUID sub тестового пользователя в IdP")
    parser.add_argument(
        "--chimera-org-a",
        required=True,
        type=int,
        help="ID первой организации пользователя в Chimera",
    )
    parser.add_argument(
        "--chimera-org-b",
        required=True,
        type=int,
        help="ID второй организации пользователя в Chimera",
    )
    parser.add_argument("--chimera-org-a-label", required=True, help="Краткое название орг. A")
    parser.add_argument("--chimera-org-b-label", required=True, help="Краткое название орг. B")
    parser.add_argument(
        "--resolve-loopback", action="store_true", help="Направить хосты на 127.0.0.1"
    )
    parser.add_argument(
        "--json-out", type=Path, default=None, help="Путь для сохранения JSON-отчёта"
    )
    return parser.parse_args(argv)


def _require_https(url: str, name: str) -> str:
    clean = url.strip().rstrip("/")
    parsed = urlsplit(clean)
    if parsed.scheme.lower() != "https" or not parsed.hostname:
        raise ValueError(f"{name} должен использовать схему https://.")
    return clean


def _install_loopback_hosts(hosts: set[str]) -> None:
    orig_getaddrinfo = socket.getaddrinfo

    def _patched(host: Any, port: Any, *args: Any, **kwargs: Any) -> Any:
        if isinstance(host, str) and host.lower() in hosts:
            return orig_getaddrinfo("127.0.0.1", port, *args, **kwargs)
        return orig_getaddrinfo(host, port, *args, **kwargs)

    socket.getaddrinfo = _patched


def _extract_csrf(page_html: str) -> str:
    match = re.search(r'name="csrf_token"\s+value="([^"]+)"', page_html)
    if not match:
        raise RuntimeError("CSRF-токен не найден в HTML-форме.")
    return html_lib.unescape(match.group(1))


def _submit_keycloak_login(
    session: requests.Session,
    auth_response: requests.Response,
    *,
    username: str,
    password: str,
) -> requests.Response:
    match = re.search(r'<form[^>]+action="([^"]+)"', auth_response.text)
    if not match:
        raise RuntimeError("Форма входа Keycloak не найдена.")
    action_url = html_lib.unescape(match.group(1))
    if not action_url.startswith("http"):
        action_url = urljoin(auth_response.url, action_url)
    return session.post(
        action_url,
        data={"username": username, "password": password, "credentialId": ""},
        allow_redirects=False,
        timeout=15,
    )


def _follow_oidc_login(
    session: requests.Session,
    app_url: str,
    *,
    username: str,
    password: str,
    expect_password_prompt: bool,
) -> tuple[bool, list[str]]:
    start = session.get(f"{app_url}/auth/oidc/login", allow_redirects=False, timeout=15)
    if start.status_code != 302:
        raise RuntimeError(f"{app_url}/auth/oidc/login вернул {start.status_code}")

    idp_resp = session.get(start.headers["Location"], allow_redirects=False, timeout=15)
    prompted = False
    if idp_resp.status_code == 200:
        prompted = True
        if not expect_password_prompt:
            raise RuntimeError(f"IdP неожиданно запросил пароль повторно при входе в {app_url}.")
        after_post = _submit_keycloak_login(session, idp_resp, username=username, password=password)
        if after_post.status_code != 302:
            raise RuntimeError(f"POST в Keycloak вернул {after_post.status_code}")
        callback_url = after_post.headers["Location"]
    elif idp_resp.status_code == 302:
        callback_url = idp_resp.headers["Location"]
    else:
        raise RuntimeError(f"IdP authorize вернул {idp_resp.status_code}")

    if not callback_url.startswith(f"{app_url}/auth/oidc/callback"):
        raise RuntimeError(f"Неожиданный callback URL: {urlsplit(callback_url).path}")

    cb = session.get(callback_url, allow_redirects=False, timeout=15)
    set_cookies = [v for k, v in cb.headers.items() if k.lower() == "set-cookie"]
    if cb.status_code not in (302, 303):
        raise RuntimeError(f"{app_url}/auth/oidc/callback вернул {cb.status_code}")
    return prompted, set_cookies


def _cookie_flags_ok(headers: list[str], name: str) -> bool:
    matching = [h for h in headers if h.startswith(f"{name}=")]
    if not matching:
        return False
    return all(
        "httponly" in h.lower()
        and "secure" in h.lower()
        and "samesite=lax" in h.lower()
        and "domain=" not in h.lower()
        for h in matching
    )


def _rp_logout(session: requests.Session, app_url: str, csrf_token: str) -> None:
    out = session.post(
        f"{app_url}/logout",
        data={"csrf_token": csrf_token},
        allow_redirects=False,
        timeout=15,
    )
    if out.status_code != 302:
        raise RuntimeError(f"POST {app_url}/logout вернул {out.status_code}")
    kc_url = out.headers["Location"]
    kc_resp = session.get(kc_url, allow_redirects=False, timeout=15)
    if kc_resp.status_code == 200:
        form_match = re.search(r'<form[^>]+action="([^"]+)"[^>]*>(.*?)</form>', kc_resp.text, re.S)
        if not form_match:
            raise RuntimeError("Форма подтверждения выхода Keycloak не найдена.")
        confirm_url = html_lib.unescape(form_match.group(1))
        if not confirm_url.startswith("http"):
            confirm_url = urljoin(kc_url, confirm_url)
        hidden = {
            k: html_lib.unescape(v)
            for k, v in re.findall(
                r'<input[^>]+type="hidden"[^>]+name="([^"]+)"[^>]+value="([^"]*)"',
                form_match.group(2),
            )
        }
        hidden["confirmLogout"] = "Yes"
        kc_resp = session.post(confirm_url, data=hidden, allow_redirects=False, timeout=15)
    expected = f"{app_url}/login?logged_out=1"
    if kc_resp.status_code != 302 or kc_resp.headers.get("Location") != expected:
        loc = kc_resp.headers.get("Location")
        raise RuntimeError(f"Неожиданный ответ RP-Initiated Logout: {kc_resp.status_code} {loc}")
    after = session.get(expected, timeout=15)
    if after.status_code != 200 or "Вы вышли из системы." not in after.text:
        raise RuntimeError("Страница /login?logged_out=1 не отобразила подтверждение выхода.")


def _kc_disable_and_logout(
    idp_url: str,
    realm: str,
    admin_token: str,
    user_sub: str,
    ca_bundle: str,
) -> None:
    headers = {"Authorization": f"Bearer {admin_token}", "Content-Type": "application/json"}
    upd = requests.put(
        f"{idp_url}/admin/realms/{realm}/users/{user_sub}",
        headers=headers,
        json={"enabled": False},
        verify=ca_bundle,
        timeout=15,
    )
    if upd.status_code not in (200, 204):
        raise RuntimeError(f"Не удалось отключить пользователя в IdP: {upd.status_code}")
    out = requests.post(
        f"{idp_url}/admin/realms/{realm}/users/{user_sub}/logout",
        headers={"Authorization": f"Bearer {admin_token}"},
        verify=ca_bundle,
        timeout=15,
    )
    if out.status_code not in (200, 204):
        raise RuntimeError(f"Не удалось завершить сессии пользователя в IdP: {out.status_code}")


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)
    idp_url = _require_https(args.idp_url, "--idp-url")
    chimera_url = _require_https(args.chimera_url, "--chimera-url")
    manticore_url = _require_https(args.manticore_url, "--manticore-url")
    ca_path: Path = args.ca_bundle
    if not ca_path.is_file():
        print("Файл сертификатов CA не найден.", file=sys.stderr)
        return 2

    username = os.environ.get(args.user_env, "")
    password = os.environ.get(args.pass_env, "")
    admin_token = os.environ.get(args.admin_token_env, "")
    if not username or not password or not admin_token:
        print("Не заданы переменные окружения с учётными данными E2E.", file=sys.stderr)
        return 2

    if args.resolve_loopback:
        hosts = {
            (urlsplit(u).hostname or "").lower()
            for u in (idp_url, chimera_url, manticore_url)
            if urlsplit(u).hostname
        }
        _install_loopback_hosts(hosts)

    ca_str = str(ca_path)
    results: list[ScenarioResult] = []
    browser = requests.Session()
    browser.verify = ca_str

    # S1: Единый вход в Manticore -> Chimera без повторного ввода пароля.
    mc_prompted, mc_cookies = _follow_oidc_login(
        browser, manticore_url, username=username, password=password, expect_password_prompt=True
    )
    ch_prompted, ch_cookies = _follow_oidc_login(
        browser, chimera_url, username=username, password=password, expect_password_prompt=False
    )
    if not mc_prompted or ch_prompted:
        raise RuntimeError("Нарушен сценарий единого входа без повторного ввода пароля.")
    if not _cookie_flags_ok(mc_cookies, "manticore_session") or not _cookie_flags_ok(
        ch_cookies, "chimera_session"
    ):
        raise RuntimeError("Флаги изоляции cookie не соответствуют контракту.")
    mc_page = browser.get(f"{manticore_url}/abiturients", allow_redirects=False, timeout=15)
    ch_page = browser.get(f"{chimera_url}/", allow_redirects=False, timeout=15)
    if mc_page.status_code != 200 or ch_page.status_code != 200:
        raise RuntimeError(
            f"Доступ после SSO нарушен: mc={mc_page.status_code} ch={ch_page.status_code}"
        )
    results.append(
        ScenarioResult(
            "S1_SSO_SINGLE_SIGN_ON",
            "PASS",
            "Manticore запросил пароль в IdP, Chimera вошла автоматически без повторного ввода.",
        )
    )

    # S2: Повторный вход в Chimera после очистки локальной cookie при активной сессии IdP.
    ch_host = urlsplit(chimera_url).hostname or ""
    saved_mc_val = browser.cookies.get("manticore_session", domain=urlsplit(manticore_url).hostname)
    browser.cookies.set("chimera_session", None, domain=ch_host)
    re_prompted, _ = _follow_oidc_login(
        browser, chimera_url, username=username, password=password, expect_password_prompt=False
    )
    if (
        re_prompted
        or browser.get(f"{chimera_url}/", allow_redirects=False, timeout=15).status_code != 200
    ):
        raise RuntimeError("Повторный вход в Chimera при активной сессии IdP не сработал.")
    results.append(
        ScenarioResult(
            "S2_RELOGIN_ACTIVE_IDP",
            "PASS",
            "После сброса локальной cookie повторный вход прошёл без пароля.",
        )
    )

    # S3: Раздельные права, переключение организаций Chimera и отсутствие перетекания cookie.
    ch_home_a = browser.get(f"{chimera_url}/", timeout=15)
    csrf_a = _extract_csrf(ch_home_a.text)
    sw_b = browser.post(
        f"{chimera_url}/organization/switch",
        data={"organization_id": str(args.chimera_org_b), "csrf_token": csrf_a},
        allow_redirects=False,
        timeout=15,
    )
    if sw_b.status_code != 302:
        raise RuntimeError(f"Переключение на организацию B вернуло {sw_b.status_code}")
    ch_home_b = browser.get(f"{chimera_url}/", timeout=15)
    if args.chimera_org_b_label not in ch_home_b.text:
        raise RuntimeError("После переключения не отображается организация B.")
    # Возврат на организацию A.
    csrf_b = _extract_csrf(ch_home_b.text)
    browser.post(
        f"{chimera_url}/organization/switch",
        data={"organization_id": str(args.chimera_org_a), "csrf_token": csrf_b},
        allow_redirects=False,
        timeout=15,
    )
    # Проверка отсутствия перетекания cookie между приложениями.
    cross = requests.Session()
    cross.verify = ca_str
    if saved_mc_val:
        cross.cookies.set("manticore_session", saved_mc_val, domain=ch_host)
    cross_ch = cross.get(f"{chimera_url}/", allow_redirects=False, timeout=15)
    if cross_ch.status_code != 302:
        raise RuntimeError("Cookie Manticore неожиданно дала доступ к Chimera.")
    results.append(
        ScenarioResult(
            "S3_ORG_SWITCH_AND_COOKIE_ISOLATION",
            "PASS",
            "Переключение организаций Chimera работает; "
            "cookie manticore_session и chimera_session изолированы.",
        )
    )

    # S6: RP-Initiated Logout завершает сессию IdP (следующий вход снова требует пароль).
    ch_csrf = _extract_csrf(browser.get(f"{chimera_url}/", timeout=15).text)
    _rp_logout(browser, chimera_url, ch_csrf)
    fresh_mc_prompted, _ = _follow_oidc_login(
        browser, manticore_url, username=username, password=password, expect_password_prompt=True
    )
    if not fresh_mc_prompted:
        raise RuntimeError("После RP-Initiated Logout IdP не завершил сессию SSO.")
    _follow_oidc_login(
        browser, chimera_url, username=username, password=password, expect_password_prompt=False
    )
    results.append(
        ScenarioResult(
            "S6_RP_INITIATED_LOGOUT",
            "PASS",
            "POST /logout + RP-Initiated Logout завершил сессию приложения и IdP "
            "(/login?logged_out=1).",
        )
    )

    # S5: Блокировка пользователя в IdP + реальный Back-Channel Logout push в оба приложения.
    _kc_disable_and_logout(idp_url, args.realm, admin_token, args.user_sub, ca_str)
    revoked_both = False
    for _ in range(30):
        mc_chk = browser.get(f"{manticore_url}/abiturients", allow_redirects=False, timeout=15)
        ch_chk = browser.get(f"{chimera_url}/", allow_redirects=False, timeout=15)
        if mc_chk.status_code == 302 and ch_chk.status_code == 302:
            revoked_both = True
            break
        time.sleep(0.5)
    if not revoked_both:
        raise RuntimeError("Back-Channel Logout не завершил активные сессии в обоих приложениях.")
    # Заблокированный пользователь не может получить новую сессию.
    start_blocked = browser.get(f"{chimera_url}/auth/oidc/login", allow_redirects=False, timeout=15)
    form_blocked = browser.get(start_blocked.headers["Location"], allow_redirects=False, timeout=15)
    if form_blocked.status_code == 200:
        post_blocked = _submit_keycloak_login(
            browser, form_blocked, username=username, password=password
        )
        if post_blocked.status_code == 302 and "/auth/oidc/callback" in post_blocked.headers.get(
            "Location", ""
        ):
            raise RuntimeError("Заблокированный в IdP пользователь смог получить код авторизации.")
    results.append(
        ScenarioResult(
            "S5_IDP_DISABLE_AND_BACKCHANNEL_LOGOUT",
            "PASS",
            "Блокировка в IdP + Back-Channel Logout оборвали обе сессии и запретили новый вход.",
        )
    )

    print("SSO_E2E_RESULTS:")
    for item in results:
        print(f"  {item.scenario}: {item.status} — {item.detail}")
    if args.json_out is not None:
        args.json_out.write_text(
            json.dumps([asdict(r) for r in results], ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
    print("STAGE23_VERIFY_SSO_E2E_OK=1")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
