# Этап 19 · ADR единого входа SSO: только серверная Chimera и Manticore

Ветка `stage-19-oidc-sso-adr`, база `07eaed6` (`main` после merge PR #31–#35 и Dependabot #12/#21).
Работающая авторизация Chimera и Manticore **не изменялась**.
Миграция Alembic `0001` **не изменялась**. Боевая миграция учётных записей **не выполнялась**.
Соседний репозиторий `UnicornisIT/manticore` (`71f8c8e`, версия `0.1.5`, схема SQLite `v6`) использовался исключительно в режиме чтения и **не изменялся**.
Push и merge в `main` не выполнялись.

## Что подготовлено

1. **Архитектурное решение [docs/adr/ADR-0002-oidc-sso-server-manticore.md](../../adr/ADR-0002-oidc-sso-server-manticore.md)** (статус: *Принято — реализация запланирована на Этапы 20–23*):
   - Строгая матрица границ применимости для 4 режимов: **Chimera Server** (общий OIDC SSO), **Chimera Desktop Local** (полностью автономная локальная SQLite на `127.0.0.1`, без IdP), **Manticore Server** (независимый OIDC-клиент того же IdP) и **Manticore Desktop Local / offline fallback** (без общего SSO до отдельного решения).
   - Фактический аудит действующей авторизации обоих приложений по проверенным исходникам (`app.py`, `routes/auth.py`, `routes/admin.py`, `config.py`, `db/migrations.py`, `db_safety.py`, `desktop/windows_client.py` в Manticore; `chimera/models/user.py`, `chimera/services/auth.py`, `chimera/services/users.py`, `chimera/web/auth.py`, `chimera/web/context.py`, `chimera/web/__init__.py`, `chimera/core/security.py`, `chimera/desktop/navigation.py` в Chimera) с фиксацией конкретных пробелов для Этапов 21 и 22.
   - Сравнение IdP для локальной сети и обоснование рекомендации **Keycloak 26.x (Quarkus)** с отдельной БД PostgreSQL 16 (и защитой от vendor lock-in через стандартный OIDC Discovery).
   - Контракт `(issuer, sub)` (строгий запрет автопривязки по `username`/`email`), схема целевых таблиц привязки (`user_identities` в Chimera и `oidc_identities` в Manticore), правила полной валидации `id_token` (`JWKS`, `RS256`/`ES256`/`PS256`, `iss`, `aud`, `azp`, `exp`/`nbf`/`iat` ±60 с, `nonce`, `sub`).
   - Проект flow **Authorization Code + PKCE (`S256`)** с одноразовыми `state`/`nonce` (TTL ≤ 600 с), строгими HTTPS `redirect_uri`, раздельными cookies (`chimera_session` vs `manticore_session`, `HttpOnly`, `Secure`, `SameSite=Lax`, без общего `Domain`), рекомендуемой библиотекой `Authlib >=1.6,<2.0`, учётом CSP `form-action 'self'` и политикой `NavigationPolicy` для Windows Desktop Remote (WebView2).
   - Разделение ролей приложений, отказ fail-closed для несвязанных аккаунтов, безопасный `POST /logout` + RP-Initiated Logout, немедленный отзыв доступа (`session_version` и рекомендация Back-Channel Logout).
   - Поведение при отказе IdP, строгая политика аварийного входа (**Break-Glass** выключен по умолчанию), план резервного копирования и DR с сохранением `sub` в `pg_dump -Fc keycloak`.
   - Зафиксированы 5 утверждённых решений по итогам приёмки ADR (Keycloak 26.x, тестовые DNS/CA, окно `hybrid` 2–4 недели, хранение Break-Glass у системного администратора учреждения, сохранение локального режима Manticore Desktop без общего SSO).

2. **Матрица миграции [docs/planning/stage-19/MIGRATION_MATRIX.md](MIGRATION_MATRIX.md)**:
   - Сопоставление схем `users` в Manticore SQLite (`v6`, без `email`) и Chimera PostgreSQL (`0001`, nullable неуникальный `email`, `memberships`).
   - 12 сценариев и конфликтов (`MIG-01`..`MIG-12`), включая совпадение/различие логинов, отсутствие и дубли `email`, неактивные и служебные аккаунты (`admin`, `vaanedain`), отсутствие роли и коллизии `sub`.
   - Поэтапная процедура безопасного перехода (`local` → инвентаризация → создание аккаунтов в IdP без переноса паролей → `hybrid` → `oidc_required`) и план отката.

3. **Проверяемые требования [docs/planning/stage-19/STAGE_20_22_REQUIREMENTS.md](STAGE_20_22_REQUIREMENTS.md)**:
   - `REQ-20-01`..`REQ-20-09` (изолированный тестовый IdP, Этап 20);
   - `REQ-21-01`..`REQ-21-14` (OIDC-вход в серверную Chimera, Этап 21);
   - `REQ-22-01`..`REQ-22-14` (OIDC-вход в Manticore отдельным PR без утраты SQLite, Этап 22);
   - `REQ-23-01`..`REQ-23-05` (критерии сквозной приёмки SSO, Этап 23).

4. **Перекрёстные ссылки**:
   - Обновлены `docs/project-structure.md` и `docs/security.md` (зафиксирован принятый статус ADR-0002; текущая авторизация на Этапе 19 не менялась).

## Выполненные проверки (PASS / FAIL)

| Команда / проверка | Статус | Детали |
|---|---|---|
| Проверка отсутствия атрибуции инструментов разработки в изменённых и новых файлах | **PASS** | `ATTRIBUTION_HITS=0` (повторно проверяется и для `REPORT.md`) |
| `.venv\Scripts\ruff.exe format --check .` | **PASS** | 142 files already formatted |
| `.venv\Scripts\ruff.exe check .` | **PASS** | All checks passed! |
| `.venv\Scripts\mypy.exe` | **PASS** | Success: no issues found in 71 source files |
| `.venv\Scripts\mypy.exe --platform linux` | **PASS** | Success: no issues found in 71 source files |
| `.venv\Scripts\python.exe sync_app_metadata.py --check` | **PASS** | `META_CHK=0` |
| `.venv\Scripts\python.exe scripts/check_forbidden_files.py <git ls-files>` | **PASS** | `exit 0` |
| `git diff --check` | **PASS** | `DIFF_CHK=0` |
| `git -C ..\manticore status --short` | **PASS** | чисто (`MANTICORE_STAT=0`) |
| `.venv\Scripts\pytest.exe -q` (в песочнице) | **PASS** (кроме 7 NTFS-тестов песочницы) | 527 passed, 8 skipped (3 PostgreSQL 16 + 5 Windows junction), 7 failed только в NTFS/junction/ACL тестах (`test_dev_test_env.py` — 4, `test_local_profile.py` — 3) |
| Отдельный прогон 7 NTFS/ACL тестов вне песочницы (`tests/test_dev_test_env.py`, `tests/test_local_profile.py`) | **PASS** | 7 passed, 44 deselected in 27.03s |
| `.venv\Scripts\pytest.exe --chimera-postgres -q` (локальный PostgreSQL 16.16) | **PASS** | 541 passed, 1 skipped (`CHIMERA_STAGE02_TEST_POSTGRES=1`) in 676.34s |
| `CHIMERA_STAGE02_TEST_POSTGRES=1 .venv\Scripts\pytest.exe -q tests/test_dev_test_env.py` (локальный PostgreSQL 16.16) | **PASS** | 11 passed in 49.17s; порты `55432`/`55439` свободны, `.chimera-test-envs` отсутствует |
| Автоматический аудит согласованности ADR-0002, ссылок и инвариантов | **PASS** | 30/30 checks passed (0 битых ссылок, 0 атрибуции, пустой diff кода и Manticore, 5/5 утверждённых решений, 4/4 пунктов приёмки, чистая Mermaid-диаграмма) |

Итого по всем выполненным локальным тестам: SQLite — **534 passed, 0 failed, 8 skipped**; локальный PostgreSQL 16.16 — **541 passed, 0 failed, 1 skipped** + **11 passed, 0 failed** (`test_dev_test_env.py`, все **542** уникальных теста зелёные).

## Невыполненные проверки (NOT TESTED)

- **NOT TESTED:** Развёртывание и живой E2E-тест Keycloak / HTTPS / OIDC callback / Windows WebView2 Remote (выходят за пределы Этапа 19; запланированы на Этапы 20–23 после утверждения ADR-0002).
- **NOT TESTED:** Регрессионный прогон `pytest` в репозитории `manticore` (код Manticore на Этапе 19 не изменялся; полный регрессионный прогон потребуется на Этапе 22).

## Итог приёмки ADR

Проверка трёх документов (`ADR-0002-oidc-sso-server-manticore.md`, `MIGRATION_MATRIX.md`, `STAGE_20_22_REQUIREMENTS.md`) по чек-листу этапа выполнена по поручению владельца:

- [x] Понятно, где хранится единая учётная запись (IdP, ключ `(issuer, sub)`), а где права Manticore (`users.role`, `approved`) и Chimera (`Membership`, `is_superadmin`).
- [x] Описаны безопасные действия при конфликте логина (`MIG-01`/`MIG-02`/`MIG-03`), отсутствии `email` (`MIG-06`) и общем `email` (`MIG-07`).
- [x] Есть сценарий немедленной блокировки сотрудника (IdP + локальный статус + `session_version`) и поведения при отказе IdP (fail-closed + выключенный по умолчанию Break-Glass; Desktop Local не затронут).
- [x] ADR-0002 принят по итогам приёмки; все 5 базовых решений зафиксированы перед Этапом 20.

Дополнительно подтверждено:
- `git diff 07eaed6 -- chimera/ desktop/ deploy/ tests/` пуст (код и миграции не затрагивались).
- `git -C ..\manticore status --short` пуст (репозиторий Manticore не изменялся).

## Добавленные и изменённые файлы

- Добавлены:
  - `docs/adr/ADR-0002-oidc-sso-server-manticore.md`
  - `docs/planning/stage-19/MIGRATION_MATRIX.md`
  - `docs/planning/stage-19/STAGE_20_22_REQUIREMENTS.md`
  - `docs/planning/stage-19/REPORT.md`
- Изменены:
  - `docs/project-structure.md`
  - `docs/security.md`

## Риски и план отката

- **Основной риск:** на Этапе 20 потребуются боевые/тестовые параметры среды (Linux VM / Docker / внутренний CA) вне Git, а на Этапе 21 — отдельная проверка allowlist доверенного origin IdP в `chimera/desktop/navigation.py::NavigationPolicy` для Windows Remote.
- **Откат:** удаление ветки `stage-19-oidc-sso-adr` или `git revert` коммита этапа. Изменений кода, конфигураций запуска и схемы БД нет (ревизия Alembic остаётся `0001`).
