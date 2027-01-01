# Этап 23 · Сквозной SSO Manticore ↔ Chimera

Ветка `stage-23-sso-end-to-end`, база `ff1a136` (`main` в `UnicornisIT/chimera`).
Второй репозиторий `UnicornisIT/manticore` **не изменялся** (чистая ветка `main`,
коммит `85c3b2d`, SQLite-схема `v7`, версия `0.1.6`).
Новые предметные функции, общие таблицы БД, миграция паролей и секреты в Git не
добавлялись. Миграции БД на Этапе 23 не требовались (Chimera Alembic `0002`,
Manticore SQLite `v7`). Push, создание PR и merge в `main` не выполнялись.

## Что сделано

1. **Автотесты сквозного контракта ([tests/test_sso_end_to_end.py](../../../tests/test_sso_end_to_end.py))** — 3 теста:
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
2. **Воспроизводимый CLI-инструмент живого E2E ([scripts/verify_sso_e2e.py](../../../scripts/verify_sso_e2e.py))**:
   - Строго HTTPS с явным `--ca-bundle` (отключение TLS запрещено), без вывода
     секретов, паролей и токенов.
   - Проверяет `S1_SSO_SINGLE_SIGN_ON`, `S2_RELOGIN_ACTIVE_IDP`,
     `S3_ORG_SWITCH_AND_COOKIE_ISOLATION`, `S6_RP_INITIATED_LOGOUT` (с поддержкой
     формы подтверждения выхода Keycloak 26.2 при отсутствии `id_token_hint`) и
     `S5_IDP_DISABLE_AND_BACKCHANNEL_LOGOUT`.
   - Поддерживает `--resolve-loopback` и `--json-out`.
3. **Документация**:
   - Создан [docs/sso-end-to-end.md](../../sso-end-to-end.md) с описанием границ,
     инструкцией запуска, таблицей `S1`–`S8`, ограничениями, чеклистом ручной
     приёмки и планом отката.
   - Обновлены перекрёстные ссылки в
     [docs/project-structure.md](../../project-structure.md) и
     [docs/deployment.md](../../deployment.md).

## Дефекты в коде приложений

Продуктовых дефектов в коде **Chimera** и **Manticore** при сквозном прогоне не
обнаружено; правки в `manticore` не потребовались.

## Выполненные проверки (PASS / FAIL)

| Проверка | Команда / среда | Статус | Фактический результат |
|---|---|---|---|
| Автотесты Stage 23 | `.\.venv\Scripts\pytest.exe -q tests/test_sso_end_to_end.py` | **PASS** | `3 passed` (11.60s) |
| Полный регрессионный прогон с PostgreSQL 16 | `.\.venv\Scripts\pytest.exe --chimera-postgres -q` | **PASS** | `566 passed, 1 skipped, 1 warning in 577.98s (0:09:37)` (пропущен `test_dev_test_env.py:35`, требующий `CHIMERA_STAGE02_TEST_POSTGRES=1`) |
| Живой сквозной HTTPS-стенд SSO (WSL 2 Docker Compose: Keycloak 26.2.5 + 2× PostgreSQL 16 + 3× Nginx + Chimera Gunicorn + Manticore Gunicorn `85c3b2d`) | `run_stage23_live_sso_e2e.sh` (exit code `0`) | **PASS** | `STAGE23_FULL_LIVE_SSO_E2E_OK=1`, чистый `=== TEARDOWN (0) ===` |
| — `S4` независимый отзыв в Manticore | Внутри живого HTTPS-стенда | **PASS** | `S4_INDEPENDENT_REVOCATION_PASS=1` (Manticore `302`, Chimera остаётся `200`) |
| — Реальный браузер (Windows Chrome CDP, `--no-proxy-server`, SPKI leaf pins) | `verify_browser_sso_cdp.py` против живых HTTPS-серверов | **PASS** | `CHROME_REAL_BROWSER_SSO_PASS=1` (вход в Manticore → вход в Chimera без второго пароля; раздельные `manticore_session` и `chimera_session`, `HttpOnly`, `Secure`, без ведущей точки в `Domain`) |
| — `S7` Windows Remote строгий TLS 1.2+ | Windows Python против живой `https://chimera.sso.test:18445` с `NO_PROXY` | **PASS** | `S7_WINDOWS_REMOTE_LIVE_TLS_PASS=1` (`probe_https_server`, `fetch_server_oidc_origin`, отказ на недоверенный CA, `NavigationPolicy`) |
| — `S1`, `S2`, `S3`, `S6`, `S5+BCL` | `python -m scripts.verify_sso_e2e ...` против живого стека | **PASS** | `STAGE23_VERIFY_SSO_E2E_OK=1` (все 5 сценариев `PASS`) |
| — Аудит Back-Channel Logout в обеих БД | Проверка таблиц `audit_logs` (Manticore) и `audit_log` (Chimera) | **PASS** | `MANTICORE_BCL_AUDIT_COUNT=3`, `CHIMERA_BCL_AUDIT_COUNT=3` |
| — `S8` остановка IdP для серверной Chimera | `docker stop` Keycloak + `idp_nginx` | **PASS** | `S8_SERVER_HEALTHZ_AND_FAILCLOSED_PASS=1` (`/healthz` → `200`, `/auth/oidc/login` → `302`) |
| Форматирование кода | `.\.venv\Scripts\ruff.exe format --check .` | **PASS** | `156 files already formatted` |
| Линтер | `.\.venv\Scripts\ruff.exe check .` | **PASS** | `All checks passed!` |
| Типизация (Windows) | `.\.venv\Scripts\mypy.exe` | **PASS** | `Success: no issues found in 76 source files` |
| Типизация (Linux) | `.\.venv\Scripts\mypy.exe --platform linux --no-incremental` | **PASS** | `Success: no issues found in 76 source files` |
| Метаданные, запрещённые файлы и пробелы | `sync_app_metadata.py --check`, `scripts/check_forbidden_files.py`, `git diff --check` | **PASS** | exit code `0` (повторно проверяется с учётом `REPORT.md` перед коммитом) |
| Неизменность `manticore` | `git -C ..\manticore status --short --branch` | **PASS** | чисто (`## main...origin/main`, коммит `85c3b2d`) |

> Примечание: в `pytest` присутствует прежнее предупреждение
> `AuthlibDeprecationWarning: authlib.jose module is deprecated, please use joserfc instead`
> (остаётся совместимым до `Authlib 2.0.0`, ограничено `Authlib>=1.6,<2.0`).

## Невыполненные проверки (NOT TESTED)

- **NOT TESTED:** Интерактивный пользовательский вход внутри графического окна
  **WebView2** упакованного `Chimera.exe` на отдельном Windows-клиенте в
  корпоративной LAN с корневым сертификатом внутреннего CA, развёрнутым через
  GPO/`certlm.msc` (автоматизированно проверены: реальный Chrome CDP,
  Python-слой Windows Remote `probe_https_server` + `fetch_server_oidc_origin` +
  `NavigationPolicy` + `DesktopController` против живой HTTPS Chimera, а также
  отсутствие создания локальной SQLite).
- **NOT TESTED:** Проверка `test_dev_test_env.py:35` (пропущен без
  `CHIMERA_STAGE02_TEST_POSTGRES=1`; к Этапу 23 не относится).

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

## Инструкция ручной проверки

### Server (Keycloak 26.2 + Chimera + Manticore)

1. Разверните тестовый IdP и оба серверных приложения по HTTPS с общим
   внутренним CA (см. [docs/sso-end-to-end.md](../../sso-end-to-end.md)).
2. Выполните `python -m scripts.verify_sso_e2e ...` со свежим
   `SSO_E2E_KC_ADMIN_TOKEN`.
3. В одном браузере откройте Manticore `/auth/oidc/login`, введите учётные
   данные тестового сотрудника, затем откройте Chimera `/auth/oidc/login` —
   пароль повторно не запрашивается; проверьте раздельные `manticore_session` и
   `chimera_session`.

### Windows Remote (`Chimera.exe` + WebView2)

1. Установите корневой CA стенда в хранилище Windows и добавьте домен сервера в
   исключения системного прокси (если он включён).
2. Выберите режим подключения к серверу и укажите HTTPS-адрес Chimera.
3. Убедитесь, что вход через IdP проходит без ошибок TLS, видны только
   разрешённые организации и локальная SQLite-база в профиле клиента не
   создаётся.

### Windows Local (`desktop-local`, SQLite)

1. Остановите тестовый IdP.
2. Запустите Chimera в локальном автономном режиме (`desktop-local`).
3. Убедитесь, что отображается форма локального пароля, вход выполняется
   успешно и сетевые запросы к IdP отсутствуют.

## Чеклист ручной приёмки

- [ ] В одном браузере сотрудник проходит общий вход в обе системы без второго
  ввода пароля при действующей сессии IdP.
- [ ] Права в Chimera и Manticore различаются корректно.
- [ ] Заблокированный тестовый пользователь не может получить новую сессию.
- [ ] Отзыв локальной роли ограничивает доступ только в соответствующем
  приложении.
- [ ] Windows Remote (`Chimera.exe`, WebView2) проходит вход по HTTPS в
  корпоративной сети без обхода TLS и без локальной SQLite.
- [ ] Windows Local (`desktop-local`) запускается и работает при отключённом
  IdP.

## Изменённые и добавленные файлы

- Добавлены:
  - `tests/test_sso_end_to_end.py`
  - `scripts/verify_sso_e2e.py`
  - `docs/sso-end-to-end.md`
  - `docs/planning/stage-23/REPORT.md`
- Изменены:
  - `docs/project-structure.md`
  - `docs/deployment.md`

## Риски и план отката

- **Риски:**
  - Ненастроенный `KC_TRUSTSTORE_PATHS` или недоступность Back-Channel Logout
    приведёт к отложенному завершению сессий при блокировке в IdP.
  - Активный системный прокси на Windows без исключений для LAN-доменов блокирует
    строгое HTTPS-подключение клиента.
  - Интерактивный сценарий WebView2 в упакованном `Chimera.exe` требует ручного
    подтверждения на целевой рабочей станции.
- **План отката:**
  - Откатить коммит Этапа 23 (`git revert <commit>`) — схемы БД и код обоих
    приложений не затронуты.
  - Для оперативного возврата на локальный вход без потери данных:
    `OIDC_AUTH_MODE=local` в Chimera и `MANTICORE_AUTH_MODE=local` в Manticore,
    `BREAK_GLASS_ENABLED=false`, перезапуск сервисов.
