# Этап 23 · Сквозной SSO Manticore ↔ Chimera

Ветка `stage-23-sso-end-to-end`, база `ff1a136` (`main` в `UnicornisIT/chimera`).
Второй репозиторий `UnicornisIT/manticore` **не изменялся** (чистая ветка `main`,
коммит `85c3b2d`, SQLite-схема `v7`, версия `0.1.6`).
Новые предметные функции, общие таблицы БД, миграция паролей и секреты в Git не
добавлялись. Миграции БД на Этапе 23 не требовались (Chimera Alembic `0002`,
Manticore SQLite `v7`). Push, создание PR и merge в `main` не выполнялись.

## Что сделано

1. **Автотесты сквозного контракта ([tests/test_sso_end_to_end.py](../../../tests/test_sso_end_to_end.py))** — 4 теста:
   - `test_multiorg_switch_role_revocation_and_cookie_isolation` (`REQ-23-02`):
     отклонение чужой cookie `manticore_session`, переключение организаций через
     `POST /organization/switch` с CSRF, проверка флагов изоляции
     `chimera_session` (`HttpOnly`, `Secure`, `SameSite=Lax`, без `Domain`),
     независимое отключение членства в одной организации (`403` на переключение)
     и немедленный отзыв сессии при инкременте `users.session_version`, запись
     `organization.switched` в `audit_log`.
   - `test_windows_remote_tls_policy_and_no_local_sqlite` (`REQ-23-04`):
     живая проверка TLS 1.2+ через `probe_https_server()` и
     `fetch_server_oidc_origin()`, отказ на недоверенный CA без обхода TLS,
     allowlist доверенного HTTPS origin IdP в `NavigationPolicy`, запуск
     `DesktopController` в режиме Server/Remote без создания локальных файлов
     SQLite (`*.db`, `*.sqlite*`).
   - `test_desktop_local_starts_and_authenticates_with_idp_down` (`REQ-23-05`):
     запуск автономного `CHIMERA_MODE=desktop-local` с недоступным портом IdP,
     полный запрет сетевых вызовов `requests.Session.get/post`, успешный вход по
     локальному паролю в SQLite.
   - `test_webview_before_load_enforces_policy_without_evaluate_js`:
     регрессионный тест разделения обработчиков `before_load` (без вызова
     `evaluate_js` на UI-потоке WinForms) и `loaded` (внедрение
     `desktop-nav-guard.js` и `desktop-updater.js` только на `app_origin`).
2. **Воспроизводимый CLI-инструмент живого E2E ([scripts/verify_sso_e2e.py](../../../scripts/verify_sso_e2e.py))**:
   - Строго HTTPS с явным `--ca-bundle` (отключение TLS запрещено), без вывода
     секретов, паролей и токенов.
   - Проверяет `S1_SSO_SINGLE_SIGN_ON`, `S2_RELOGIN_ACTIVE_IDP`,
     `S3_ORG_SWITCH_AND_COOKIE_ISOLATION`, `S6_RP_INITIATED_LOGOUT` (с поддержкой
     формы подтверждения выхода Keycloak 26.2 при отсутствии `id_token_hint`) и
     `S5_IDP_DISABLE_AND_BACKCHANNEL_LOGOUT`.
   - Поддерживает `--resolve-loopback` и `--json-out`.
3. **Исправленный реальный дефект WebView2 в [chimera/desktop/window.py](../../../chimera/desktop/window.py)**:
   - В ходе самостоятельной живой приёмки `dist\Chimera.exe` + Microsoft Edge
     WebView2 выявлена взаимная блокировка UI-потока: `on_page_loaded` (содержащий
     `window.evaluate_js(...)`) был подписан на синхронное событие `before_load`
     (`Event(self, True)` в `pywebview`), из-за чего `EdgeChrome.evaluate_js()`
     блокировал UI-поток WinForms и не давал нажать кнопку SSO на странице
     `/login`.
   - Выполнено точечное исправление: выделены `_enforce_navigation_policy()` и
     `on_before_load()` (без `evaluate_js`, безопасно для UI-потока WinForms),
     а внедрение `desktop-nav-guard.js` и `desktop-updater.js` оставлено только
     в фоновом `on_page_loaded()` (`events.loaded`).
   - Пересобран `dist\Chimera.exe` и установщик `Chimera-Setup-0.1.0.exe`;
     после исправления живой OIDC-вход в `Chimera.exe` + Edge WebView2 прошёл
     успешно.
4. **Документация**:
   - Обновлён [docs/sso-end-to-end.md](../../sso-end-to-end.md) с описанием
     границ, инструкцией запуска, таблицей `S1`–`S8`, исправленного дефекта
     WebView2, ограничений, чеклиста приёмки и плана отката.
   - Обновлены перекрёстные ссылки в
     [docs/project-structure.md](../../project-structure.md) и
     [docs/deployment.md](../../deployment.md).

## Выполненные проверки (PASS / FAIL)

| Проверка | Команда / среда | Статус | Фактический результат |
|---|---|---|---|
| Целевые автотесты (SSO, OIDC, Desktop Remote) | `.\.venv\Scripts\pytest.exe -q tests/test_sso_end_to_end.py tests/test_oidc.py tests/test_desktop_remote_client.py` | **PASS** | `24 passed, 1 warning in 44.47s` |
| Проверка DEV-стендов PostgreSQL 16 | `$env:CHIMERA_STAGE02_TEST_POSTGRES='1'; .\.venv\Scripts\pytest.exe -q tests/test_dev_test_env.py` | **PASS** | `11 passed, 1 warning in 52.45s` (`0 skipped`) |
| Полный регрессионный прогон с PostgreSQL 16 (после исправления `window.py`) | `$env:CHIMERA_STAGE02_TEST_POSTGRES='1'; .\.venv\Scripts\pytest.exe --chimera-postgres -q` | **PASS** | **`568 passed, 1 warning in 1243.17s (0:20:43)`** (`0 skipped`, `0 failed`) |
| Пересборка Windows EXE и установщика | `.\build_windows_desktop.ps1 -SkipDependencies` | **PASS** | `PACKAGED BUILD INFO: PASS` (`version=0.1.0, head=0002, commit=07a22ea381fe4878b764ed624ca141fd6f77f5d5`), `PACKAGED SMOKE TEST: PASS`, `INSTALLER PE & CHECKSUM: PASS` (`Chimera-Setup-0.1.0.exe`, `37801176` байт, `sha256=5c16f8665a534597277ca7270e4a6bb86bb799c58b5f1c003ef1144a41f6ee5c`) |
| Offline smoke-тест пересобранного `dist\Chimera.exe` с недоступным IdP | `Start-Process dist\Chimera.exe -ArgumentList @('--smoke-test-dir', ..., '--smoke-result-file', ...)` с `OIDC_ISSUER=https://127.0.0.1:18443/realms/offline` | **PASS** | `EXE_EXIT=0`, `ok: true`, `first_run_http_status: 200`, `reopen_http_status: 200`, `backend_stopped_port_closed: true`, `future_revision_rejected: true`, `future_db_unchanged: true`, `diagnostics_redacted: true` |
| Живой `dist\Chimera.exe` + **Edge WebView2** (негативный TLS) | Проверка против самоподписанного сертификата без `SSL_CERT_FILE` | **PASS** | `WEBVIEW2_UNTRUSTED_CA_BLOCKED_PASS=1` (`url=http://127.0.0.1:59595/connection_error.html`) |
| Живой `dist\Chimera.exe` + **Edge WebView2** (позитивный OIDC SSO) | `run_stage23_acceptance.sh` против Keycloak 26.2.5 + Chimera PostgreSQL 16 (`https://localhost:18446`) | **PASS** | `WEBVIEW2_CHIMERA_EXE_SSO_PASS=1` (`home_url=https://localhost:18446/`, клик по кнопке SSO → Keycloak → возврат на `/`, `ТК-23`, `chimera_session` `HttpOnly`/`Secure`, ноль локальных `chimera.db`) |
| Полная 4-пунктовая приёмка в одном профиле **Windows Chrome** | `verify_stage23_acceptance.py browser-full` против живых Manticore + Chimera + Keycloak 26.2.5 | **PASS** | `BROWSER_FULL_SSO_AND_DISTINCT_ROLES_PASS=1` (`operator` без `/audit_logs`, `curator` без `/admin/`, раздельные cookie), `BROWSER_FULL_4ITEM_INDEPENDENT_REVOKE_PASS=1`, `BROWSER_FULL_4ITEM_BLOCKED_USER_PASS=1` (`LOGIN_ERROR error="user_disabled"`) |
| Аудит Back-Channel Logout в обеих БД | Проверка `audit_logs` (Manticore) и `audit_log` (Chimera) | **PASS** | `ACC_MANTICORE_BCL_AUDIT_COUNT=1`, `ACC_CHIMERA_BCL_AUDIT_COUNT=1` (и `3`/`3` в предыдущем прогоне `verify_sso_e2e.py`) |
| Живой сквозной CLI-стенд (`S1`–`S8`) | `run_stage23_live_sso_e2e.sh` (`scripts/verify_sso_e2e.py`, exit code `0`) | **PASS** | `STAGE23_VERIFY_SSO_E2E_OK=1`, `S4_INDEPENDENT_REVOCATION_PASS=1`, `CHROME_REAL_BROWSER_SSO_PASS=1`, `S7_WINDOWS_REMOTE_LIVE_TLS_PASS=1`, `S8_SERVER_HEALTHZ_AND_FAILCLOSED_PASS=1`, `STAGE23_FULL_LIVE_SSO_E2E_OK=1` |
| Форматирование кода | `.\.venv\Scripts\ruff.exe format --check .` | **PASS** | `157 files already formatted` |
| Линтер | `.\.venv\Scripts\ruff.exe check .` | **PASS** | `All checks passed!` |
| Типизация (Windows) | `.\.venv\Scripts\mypy.exe` | **PASS** | `Success: no issues found in 76 source files` |
| Типизация (Linux) | `.\.venv\Scripts\mypy.exe --platform linux --no-incremental` | **PASS** | `Success: no issues found in 76 source files` |
| Неизменность `manticore` | `git -C ..\manticore status --short --branch` | **PASS** | чисто (`## main...origin/main`, коммит `85c3b2d`) |

> Примечание: в `pytest` присутствует прежнее предупреждение
> `AuthlibDeprecationWarning: authlib.jose module is deprecated, please use joserfc instead`
> (остаётся совместимым до `Authlib 2.0.0`, ограничено `Authlib>=1.6,<2.0`).

> Примечание о запуске `run_stage23_acceptance.sh`: в одном прогоне после
> пересборки `Check A1` не успел дождаться первого холодного старта PyInstaller
> (`40` с на CDP-порт), поэтому `A1` был сразу же перепроверен отдельно на
> пересобранном `dist\Chimera.exe` с чистым результатом
> `WEBVIEW2_UNTRUSTED_CA_BLOCKED_PASS=1` (`1m24s`).

## Невыполненные проверки (NOT TESTED)

- **NOT TESTED:** Развёртывание корневого сертификата внутреннего CA через
  доменный GPO/`certlm.msc` и корпоративный DNS на отдельной физической
  Windows-машине в LAN (локально полностью проверены: пересобранный
  `dist\Chimera.exe` + Microsoft Edge WebView2 для обоих сценариев — отказ на
  недоверенный CA и живой OIDC-вход через Keycloak 26.2 без локальной SQLite,
  полный 4-пунктовый прогон в Chrome CDP, CLI `verify_sso_e2e.py` и offline
  smoke-тест).

## Обнаруженные ограничения и нюансы

1. **Keycloak 26.2 RP-Initiated Logout без `id_token_hint`:** возвращает HTML-форму
   подтверждения выхода (`200`, `confirmLogout=Yes`), чтобы не помещать токен в
   URL; `scripts/verify_sso_e2e.py` обрабатывает этот шаг явно.
2. **Доверие сертификатам для Back-Channel Logout:** Keycloak должен доверять
   TLS-сертификатам обоих приложений (`KC_TRUSTSTORE_PATHS`) и достигать их
   маршрутов `/auth/oidc/backchannel-logout`.
3. **Системный прокси на Windows:** если на клиентской машине активен системный
   HTTP/HTTPS-прокси, внутренние домены серверов Chimera/Manticore/IdP должны
   быть добавлены в исключения прокси / `NO_PROXY`, иначе `probe_https_server`
   отклонит подключение с ошибкой проверки TLS.
4. **TTL административного токена Keycloak (`admin-cli`):** по умолчанию 60 с;
   получать `SSO_E2E_KC_ADMIN_TOKEN` следует непосредственно перед запуском
   `scripts/verify_sso_e2e.py`.
5. **Устаревающее предупреждение `authlib.jose`:** плановый переход на `joserfc`
   вынесен за рамки Этапа 23.

## Чеклист приёмки

- [x] В одном браузере (Chrome CDP) сотрудник проходит общий вход в обе системы без второго ввода пароля при действующей сессии IdP.
- [x] Права в Chimera (`curator`, запрет `/admin/`) и Manticore (`operator`, запрет `/audit_logs`) различаются корректно.
- [x] Заблокированный тестовый пользователь теряет активные сессии (BCL) и не может получить новую сессию.
- [x] Отзыв локальной роли ограничивает доступ только в соответствующем приложении.
- [x] Windows Remote (`dist\Chimera.exe`, Edge WebView2) отклоняет недоверенный CA, проходит живой OIDC-вход по HTTPS без обхода TLS и не создаёт локальную `chimera.db`.
- [x] Windows Local (`desktop-local` и offline `dist\Chimera.exe --smoke-test-dir`) запускается и работает при отключённом IdP.
- [ ] Проверка в корпоративной LAN с GPO/`certlm.msc` CA и доменным DNS на отдельной физической рабочей станции.

## Изменённые и добавленные файлы (включая исправление WebView2)

- Добавлены:
  - `tests/test_sso_end_to_end.py`
  - `scripts/verify_sso_e2e.py`
  - `docs/sso-end-to-end.md`
  - `docs/planning/stage-23/REPORT.md`
- Изменены:
  - `chimera/desktop/window.py` (устранение deadlock `before_load` на UI-потоке WebView2)
  - `docs/project-structure.md`
  - `docs/deployment.md`

## Риски и план отката

- **Риски:**
  - Ненастроенный `KC_TRUSTSTORE_PATHS` или недоступность Back-Channel Logout
    приведёт к отложенному завершению сессий при блокировке в IdP.
  - Активный системный прокси на Windows без исключений для LAN-доменов блокирует
    строгое HTTPS-подключение клиента.
  - При переходе на пилотную сеть потребуется однократно проверить доверие CA,
    развёрнутого через GPO/`certlm.msc`, и корпоративный DNS на целевой машине.
- **План отката:**
  - Откатить коммиты Этапа 23 (`git revert <commits>`) — схемы БД и репозиторий
    Manticore не затронуты.
  - Для оперативного возврата на локальный вход без потери данных:
    `OIDC_AUTH_MODE=local` в Chimera и `MANTICORE_AUTH_MODE=local` в Manticore,
    `BREAK_GLASS_ENABLED=false`, перезапуск сервисов.
