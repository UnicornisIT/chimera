# Этап 21 · OIDC-вход в серверную Chimera

Ветка `stage-21-chimera-oidc`, база `1afbc9b` (`main` после merge PR #37 / Этапа 20).
Автономный режим `CHIMERA_MODE=desktop-local` **полностью изолирован** от OIDC (ноль запросов к IdP, ноль обязательных `OIDC_*` переменных, вход по локальному паролю без изменений).
Шаблоны тестового IdP (`deploy/idp/`), существующие `deploy/docker-compose*.yml`, `.github/workflows/ci.yml` и репозиторий `UnicornisIT/manticore` **не изменялись**.
Секреты, пароли, токены, приватные ключи и реальные БД в репозиторий не добавлялись.
Push и merge в `main` не выполнялись.

## Что реализовано

1. **Зависимости и lock-файлы (`REQ-21-01`)**:
   - В `pyproject.toml` и `requirements.txt` добавлены `Authlib>=1.6,<2.0` и `requests>=2.32,<3.0`.
   - Обновлены `requirements-prod.lock` и `requirements-desktop.lock` (`authlib==1.10.0`, `joserfc==1.8.0`, `requests==2.34.2`, `certifi==2026.11.20`, `charset-normalizer==3.5.3`, `idna==3.22`, `urllib3==2.8.1`).
   - Проверены оба lock-файла через `pip-audit` (новых уязвимостей нет).

2. **Конфигурация, безопасность и редактирование журналов (`REQ-21-03`, `REQ-21-04`, `REQ-21-12`)**:
   - `chimera/core/config.py`: добавлен `OidcAuthMode` (`local | hybrid | oidc_required`), поля `OIDC_*` и `BREAK_GLASS_*` в `Settings`, fail-fast валидация HTTPS/секретов/таймаутов/CA при `hybrid` и `oidc_required`, полный отказ от `OIDC_AUTH_MODE != local` и `BREAK_GLASS_ENABLED=true` в `desktop-local`.
   - `chimera/core/security.py`: добавлены `OIDC_ONLY_PASSWORD_HASH = "!oidc-only"`, `BREAK_GLASS_PASSWORD_MIN_LENGTH = 16`, `is_oidc_only_password()`; `verify_password()` безусловно отклоняет маркеры, начинающиеся с `!`.
   - `chimera/core/redaction.py`: добавлено маскирование `oidc_client_secret`, `client_secret`, `id_token`, `access_token`, `refresh_token`, `logout_token`, `code_verifier`.

3. **Модели и переносимая миграция Alembic `0002` (`REQ-21-02`)**:
   - `chimera/models/user.py` и `chimera/models/__init__.py`: добавлен столбец `users.session_version` (по умолчанию `1`) и таблица `user_identities` (`UNIQUE(issuer, subject)`, `UNIQUE(user_id, issuer)`, `ON DELETE CASCADE` на `user_id`, `ON DELETE SET NULL` на `linked_by_user_id`).
   - `chimera/migrations/versions/20270101_0002_oidc_identities.py`: переносимая миграция для SQLite и PostgreSQL 16 (через `batch_alter_table`).
   - Обновлены списки обязательных ресурсов в `chimera/core/migrations.py`, `chimera/desktop/runtime.py`, `scripts/check_installed_migrations.py` и паритетные тесты `tests/test_database_parity.py`.

4. **OIDC-клиент и сервисы (`REQ-21-01`, `REQ-21-05`–`REQ-21-10`, `REQ-21-12`, `REQ-21-13`)**:
   - `chimera/services/oidc_client.py`: OIDC Discovery с кэшированием, `Authorization Code + PKCE S256`, проверка JWKS с обновлением при новом `kid`, строгий белый список алгоритмов (`RS256`, `ES256`, `PS256`; отказ на `none` и `HS*`), проверка `iss`/`aud`/`azp`/`exp`/`nbf`/`iat` (±60 с), `nonce` через `hmac.compare_digest`, валидация `sub` (≤ 255), запрет `verify=False`, поддержка `OIDC_CA_BUNDLE`, валидация `logout_token` (Back-Channel Logout), формирование `RP-Initiated Logout` URL (`post_logout_redirect_uri` по умолчанию `/login?logged_out=1`) и проверка доступности IdP для `/admin/diagnostics`.
   - `chimera/services/oidc.py`: вход строго по `(issuer, sub)` без автопривязки по `username`/`email`, fail-closed при отсутствии привязки (`auth.oidc_unlinked`), отключении пользователя или отсутствии активных `Membership` (`auth.oidc_denied`), административное связывание/отвязка с проверкой `can_manage_account` и защитой от конфликтов `MIG-11`, обработчик `Back-Channel Logout`.
   - `chimera/services/auth.py` и `chimera/services/users.py`: `revoke_user_sessions()`, `authenticate_break_glass()` (только суперадминистраторы из белого списка, пароль ≥ 16 символов, ограничение попыток, аудит `auth.break_glass_login`), `set_user_status()`, опция `oidc_only` при создании пользователя, отзыв сессий при деактивации `Membership` и смене пароля.
   - `chimera/services/diagnostics.py`: добавлены статус OIDC и флаг Break-Glass в снимок и текстовый отчёт диагностики (без секретов и токенов).

5. **Веб-слой, шаблоны и CSS (`REQ-21-05`, `REQ-21-09`–`REQ-21-13`)**:
   - `chimera/web/context.py` и `chimera/web/__init__.py`: `user.session_version` включён в `SESSION_AUTH_VERSION`, добавлен `SESSION_AUTH_METHOD`, экземпляр `OidcClient` в `app.extensions["chimera.oidc"]`, исключение `auth.oidc_backchannel_logout` из cookie-CSRF (аутентификация по подписанному JWT), быстрый read-only `auth.oidc_metadata`.
   - `chimera/web/auth.py`: маршруты `/auth/oidc/metadata`, `/auth/oidc/login`, `/auth/oidc/callback` (одноразовое удаление `oidc_flow`), `/auth/oidc/backchannel-logout`, `/auth/emergency-login` (`404` по умолчанию), блокировка `POST /login` и `/register` при `oidc_required`, `POST /logout` → `302 GET end_session_endpoint` без ослабления CSP `form-action 'self'`.
   - `chimera/web/admin/users.py` и `chimera/web/admin/system.py`: управление статусом учётной записи и привязками `(issuer, sub)` в `/admin/users/<id>`, вывод статуса IdP в `/admin/diagnostics`.
   - Шаблоны и стили (`login.html`, `emergency_login.html`, `change_password.html`, `base.html`, `profile.html`, `user_edit.html`, `user_new.html`, `diagnostics.html`, `login.css`, `chimera.css`): без inline-скриптов, inline-стилей и обработчиков событий.

6. **Windows Desktop Remote (`REQ-21-14`)**:
   - `chimera/desktop/navigation.py`: ограниченный allowlist `idp_origin` (только HTTPS при HTTPS `app_origin`; очищается в локальном loopback-режиме).
   - `chimera/desktop/config.py`: `fetch_server_oidc_origin()` по строгому TLS 1.2+ (`CERT_REQUIRED`, `check_hostname=True`).
   - `chimera/desktop/window.py`: автоматическая настройка `idp_origin` для Remote и пропуск инъекции `desktop-updater.js` на страницах IdP.

7. **Валидатор, документация и тесты**:
   - Обновлены `scripts/check_server_deploy.py` (`OIDC_CA_BUNDLE`), `.env.example`, `docs/security.md`, `docs/deployment.md`, `docs/project-structure.md`.
   - Создана документация `docs/oidc-server-chimera.md` с настройкой, Break-Glass и планом отката миграции `0002`.
   - Добавлен набор `tests/test_oidc.py` (13 тестов, покрывающих `REQ-21-01`–`REQ-21-14`).

## Исправление, выявленное при живом тесте с Keycloak 26.2

- На первом живом прогоне `RP-Initiated Logout` Keycloak 26.2 вернул HTTP `400`, так как шаблон Этапа 20 (`deploy/idp/realm-chimera-test.template.json`) регистрирует точный `post.logout.redirect.uris` вида `https://<CHIMERA_SERVER_NAME>/login?logged_out=1`, а `_validate_https_url()` отклонял query-параметры и `_default_post_logout_uri()` формировал `/login` без `?logged_out=1`.
- Исправлено без изменения `deploy/idp/`: добавлен параметр `allow_query=True` только для `OIDC_POST_LOGOUT_REDIRECT_URI` (для `OIDC_ISSUER` и `OIDC_REDIRECT_URI` query по-прежнему запрещён), `_default_post_logout_uri()` приведён к `/login?logged_out=1`, на `login.html` добавлен безопасный баннер «Вы вышли из системы.» при `?logged_out=1`.

## Выполненные проверки (PASS / FAIL)

| Проверка | Статус | Детали |
|---|---|---|
| `pip-audit` (`requirements-prod.lock`) | **PASS** | `PROD_AUDIT=0` (уязвимостей не найдено) |
| `pip-audit` (`requirements-desktop.lock`, `--ignore-vuln CVE-2026-137940`) | **PASS** | `DESK_AUDIT=0` (новых уязвимостей не найдено, прежнее временное исключение `pillow`) |
| `.venv\Scripts\ruff.exe format --check .` | **PASS** | 152 files already formatted |
| `.venv\Scripts\ruff.exe check .` | **PASS** | All checks passed! |
| `.venv\Scripts\mypy.exe` | **PASS** | Success: no issues found in 75 source files |
| `.venv\Scripts\mypy.exe --platform linux --no-incremental` | **PASS** | Success: no issues found in 75 source files |
| `sync_app_metadata.py --check`, `scripts/check_forbidden_files.py`, `git diff --check` | **PASS** | `META=0 FORBIDDEN=0 DIFF=0` |
| Проверка отсутствия посторонней атрибуции | **PASS** | `ATTRIBUTION_HITS=0` (повторно проверено для `REPORT.md`) |
| `git -C ..\manticore status --short` | **PASS** | чисто (`MANTICORE_STAT=0`) |
| Roundtrip миграции Alembic `0002` на SQLite | **PASS** | `upgrade head` → `alembic check` (No new upgrade operations) → `downgrade 0001` → `upgrade head` |
| `pytest --chimera-postgres -q` (локальный PostgreSQL 16.16, **после** правки `post_logout_redirect_uri` и нового HTTPS-теста) | **PASS** | `563 passed, 1 skipped` (`CHIMERA_STAGE02_TEST_POSTGRES=1`) in 796.13s |
| Живой локальный HTTPS-тест Desktop Remote (`test_desktop_remote_live_https_metadata_and_navigation_policy`) | **PASS** | Реальный TLS 1.2+ к `/auth/oidc/metadata`, `probe_https_server`, `fetch_server_oidc_origin`, отказ на недоверенный CA без обхода TLS, allowlist `idp_origin` в `NavigationPolicy` |
| Сборка Windows EXE и установщика (`.\build_windows_desktop.ps1` с `authlib`/`joserfc`/`requests`) | **PASS** | `dist\Chimera.exe` (`head=0002`, `commit=e9e48f3`, `PACKAGED SMOKE TEST: PASS`, `resources ok`, `missing: []`), `dist\installer\Chimera-Setup-0.1.0.exe` (`37802931` байт, `INSTALLER PE & CHECKSUM: PASS`, `SHA256SUMS.txt` и `desktop-update.json` проверены) |
| Живой E2E в **WSL 2 Ubuntu 24.04 + Docker Engine** против Keycloak 26.2 (`smoke-chimera-oidc.sh`) | **PASS** (5/5) | 1) отклонён подменённый `state`; 2) реальный вход привязанного пользователя через Keycloak 26.2 (`PKCE S256` + `JWKS RS256` + `(issuer, sub)`) и изоляция организаций; 3) `RP-Initiated Logout` (HTTP `200`, `client_id=chimera-server`, `logged_out=1`); 4) непривязанный пользователь с совпадающими `username` и `email` — fail-closed; 5) отключённый пользователь — fail-closed; контейнеры, тома и `/tmp/chimera-oidc-e2e` очищены |

> Примечание по предупреждению: `authlib.jose` в `Authlib 1.10.0` выводит `AuthlibDeprecationWarning` (остаётся совместимым до `2.0.0`, ограничено `Authlib>=1.6,<2.0`). Переход на `joserfc` возможен отдельной задачей.

## Невыполненные проверки (NOT TESTED)

- **NOT TESTED:** Интерактивный вход через Windows EXE (WebView2 GUI) с отдельного физического Windows-клиента в корпоративной LAN через доменный DNS и корневой сертификат внутреннего CA, развёрнутый через GPO/`certlm.msc` (локально выполнены: сборка + smoke-тест `Chimera.exe` и `Chimera-Setup-0.1.0.exe`, живой локальный HTTPS-тест `probe_https_server` + `fetch_server_oidc_origin` + `NavigationPolicy` и живой E2E с Keycloak 26.2).
- **NOT TESTED:** Сквозной SSO Manticore ↔ Chimera (вне рамок Этапа 21: выполняется на Этапах 22–23; репозиторий `..\manticore` не изменялся).

## Чеклист ручной приёмки

- [ ] Тестовый пользователь входит в Chimera через IdP.
- [ ] После входа видит только разрешённую тестовую организацию.
- [ ] Чужой аккаунт и отключённый пользователь не получают доступа.
- [ ] Подменённый/просроченный callback блокируется; logout завершает сессию Chimera.
- [ ] Существующие тестовые роли/аудит работают как до изменения.

## Добавленные и изменённые файлы

- Добавлены:
  - `chimera/migrations/versions/20270101_0002_oidc_identities.py`
  - `chimera/services/oidc_client.py`
  - `chimera/services/oidc.py`
  - `chimera/templates/auth/emergency_login.html`
  - `docs/oidc-server-chimera.md`
  - `docs/planning/stage-21/REPORT.md`
  - `tests/test_oidc.py`
- Изменены:
  - `pyproject.toml`, `requirements.txt`, `requirements-prod.lock`, `requirements-desktop.lock`, `.env.example`
  - `chimera/core/config.py`, `chimera/core/redaction.py`, `chimera/core/security.py`, `chimera/core/migrations.py`
  - `chimera/models/user.py`, `chimera/models/__init__.py`
  - `chimera/services/auth.py`, `chimera/services/users.py`, `chimera/services/diagnostics.py`
  - `chimera/web/__init__.py`, `chimera/web/context.py`, `chimera/web/auth.py`, `chimera/web/admin/users.py`, `chimera/web/admin/system.py`
  - `chimera/desktop/navigation.py`, `chimera/desktop/config.py`, `chimera/desktop/window.py`, `chimera/desktop/runtime.py`
  - `chimera/templates/base.html`, `chimera/templates/auth/login.html`, `chimera/templates/auth/change_password.html`, `chimera/templates/auth/profile.html`, `chimera/templates/admin/user_edit.html`, `chimera/templates/admin/user_new.html`, `chimera/templates/admin/diagnostics.html`
  - `chimera/static/css/pages/login.css`, `chimera/static/css/chimera.css`
  - `scripts/check_server_deploy.py`, `scripts/check_installed_migrations.py`
  - `tests/test_database_parity.py`
  - `docs/security.md`, `docs/deployment.md`, `docs/project-structure.md`

## Риски и план отката

- **Основные риски:**
  - `Authlib 1.10.0` помечает `authlib.jose` как deprecated (совместим до `2.0.0`, закрыто ограничением `<2.0`).
  - Интерактивный вход через WebView2 на физической Windows-машине с корпоративным DNS/GPO CA потребуется проверить при развёртывании пилотного стенда.
- **План отката:**
  - **Быстрый (рекомендуемый):** задать `OIDC_AUTH_MODE=local`, `BREAK_GLASS_ENABLED=false` в `.env` и перезапустить сервис; данные `user_identities`, организации и аудит сохраняются.
  - **Полный откат БД:** после создания резервной копии и остановки приложения выполнить `alembic downgrade 0001`.
