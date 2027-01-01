# Проверяемые требования для Этапов 20–22 и критерии перехода к Этапу 23

Основание: [ADR-0002](../../adr/ADR-0002-oidc-sso-server-manticore.md) и [MIGRATION_MATRIX.md](MIGRATION_MATRIX.md).
На Этапе 19 ни одно из перечисленных требований не реализуется — документ служит приёмочным контрактом для следующих этапов после утверждения ADR владельцем.

---

## Этап 20 — Изолированный IdP для тестовой сети (`chimera`)

| ID | Требование | Способ проверки |
|---|---|---|
| REQ-20-01 | Конфигурация Compose запускает Keycloak 26.x (Quarkus) с отдельной БД PostgreSQL 16 (`keycloak`) в изолированной внутренней сети (без проброса порта БД `5432` в LAN) | Статическая проверка Compose + `docker inspect` портов на Linux VM |
| REQ-20-02 | Доступ к IdP в тестовой LAN осуществляется строго по HTTPS (TLS 1.2/1.3) с сертификатом внутреннего CA и точным DNS SAN; HTTP не используется для авторизации | `curl` / проверка сертификата с Windows-клиента без отключения TLS |
| REQ-20-03 | Зарегистрированы два отдельных конфиденциальных OIDC-клиента (`chimera-server` и `manticore-server`) с независимыми секретами | Экспорт/проверка realm-шаблона |
| REQ-20-04 | Для обоих клиентов включён обязательный `PKCE S256`, отключены Implicit Flow и Direct Access Grants (password grant) | Проверка настроек клиентов в realm JSON и негативный тест без `code_challenge` |
| REQ-20-05 | Заданы строгие точные `redirect_uri` (`/auth/oidc/callback`) и `post_logout_redirect_uri` по HTTPS без wildcard | Проверка realm JSON + тест отклонения стороннего `redirect_uri` |
| REQ-20-06 | В Git-шаблонах конфигурации отсутствуют пароли, `client_secret`, токены и приватные ключи (подстановка только через `.env` / secrets) | `scripts/check_forbidden_files.py` + `gitleaks` / ручной осмотр шаблонов |
| REQ-20-07 | Описан воспроизводимый runbook создания и немедленной блокировки синтетических тестовых пользователей (включая пользователя без email и пользователя только для одного приложения) | Выполнение runbook на тестовой VM (при отсутствии VM — честный `NOT TESTED`) |
| REQ-20-08 | Зафиксирована процедура резервного копирования и тестового восстановления БД PostgreSQL `keycloak` с подтверждённым **сохранением `sub`** | Сравнение `sub` тестового пользователя до и после restore на тестовом экземпляре |
| REQ-20-09 | При отсутствии локального Docker / Linux VM этап честно фиксирует runtime-проверки как `NOT TESTED`, не имитируя запуск | Сверка отчёта этапа |

---

## Этап 21 — OIDC-вход в серверную Chimera (`chimera`)

| ID | Требование | Способ проверки |
|---|---|---|
| REQ-21-01 | Интеграция выполнена через поддерживаемую библиотеку `Authlib` (`>=1.6,<2.0`) с явной проверкой TLS (`verify=<CA_BUNDLE>`) по стандарту OIDC Discovery | Проверка `pyproject.toml`, конфига и unit-тест запрета `verify=False` |
| REQ-21-02 | Добавлена переносимая Alembic-миграция `0002` (`user_identities` с `UNIQUE(issuer, subject)` и `UNIQUE(user_id, issuer)` + `users.session_version`), работающая и на SQLite, и на PostgreSQL 16 | Roundtrip `upgrade head` / `downgrade` / `upgrade head`, `test_database_parity` |
| REQ-21-03 | `CHIMERA_MODE=desktop-local` полностью изолирован: ноль запросов к IdP, ноль обязательных `OIDC_*` переменных, сохраняется автономный вход по локальному паролю | Автотест запуска Desktop Local при недоступном/отсутствующем IdP |
| REQ-21-04 | Конфигурация `CHIMERA_MODE=server` поддерживает `OIDC_AUTH_MODE=local|hybrid|oidc_required` и валидирует обязательные `OIDC_*` параметры при запуске (fail-fast на старте при неполной настройке) | Unit-тесты `chimera/core/config.py` |
| REQ-21-05 | Реализован Authorization Code + `PKCE S256` с криптостойкими одноразовыми `state` и `nonce` (TTL ≤ 600 с); подменённый, повторно использованный или просроченный `state`/`nonce` отклоняется | Негативные pytest-тесты callback |
| REQ-21-06 | Проверяются подпись JWKS (только `RS256`/`ES256`/`PS256`; отказ на `none`/`HS*`), `iss`, `aud`, `azp` (при множественном `aud`), `exp`/`nbf`/`iat` (±60 с), непустой `sub` | Синтетические JWT-тесты на каждый невалидный claim |
| REQ-21-07 | Связывание идентичности выполняется **строго по `(issuer, sub)`**; автоматическая привязка по `username` или `email` отсутствует | Тест совпадения `username`/`email` без привязки → отказ `auth.oidc_unlinked` |
| REQ-21-08 | Сохраняются собственные `Membership`, роли, org isolation, режим «работать как» и все существующие права Chimera | Регрессионный прогон `tests/test_tenancy.py`, `tests/test_impersonation.py`, `tests/test_admin.py` |
| REQ-21-09 | Несвязанный пользователь, отключённый `User` (`status!=active`) или пользователь без активного `Membership` получает отказ fail-closed с понятным русским сообщением | Автотесты на все три состояния |
| REQ-21-10 | `POST /logout` (с CSRF для авторизованной сессии) очищает локальную сессию и перенаправляет на `end_session_endpoint` IdP; инкремент `users.session_version` немедленно завершает активную сессию на следующем запросе (и при получении валидного Back-Channel Logout при включении) | Автотесты logout, блокировки и отзыва `session_version` |
| REQ-21-11 | CSP сохраняет `form-action 'self'` без ослабления и без inline-скриптов/стилей; OIDC-редиректы выполняются через `302 GET` | `test_security_headers` и `test_templates_have_no_inline_scripts_or_styles` |
| REQ-21-12 | Политика Break-Glass реализована строго по ADR-0002: по умолчанию `BREAK_GLASS_ENABLED=false` (`/auth/emergency-login` → `404`), белый список логинов, пароль ≥ 16 символов, rate limit, событие `auth.break_glass_login` и предупреждающий баннер | Автотесты выключенного и включённого Break-Glass |
| REQ-21-13 | Все события OIDC (`login`, `failed`, `unlinked`, `denied`, `linked`, `unlinked_by_admin`, `logout`, `break_glass_login`) пишутся в `audit_log` **без** `id_token`, `access_token`, `client_secret` и `code` | Автотест проверки содержимого `audit_log` |
| REQ-21-14 | В `chimera/desktop/navigation.py::NavigationPolicy` добавлен ограниченный allowlist доверенного HTTPS origin IdP для Windows Remote (без разрешения произвольных переходов), плюс описан план отката миграции `0002` | Unit-тесты `NavigationPolicy` + документация отката |

---

## Этап 22 — OIDC-вход в Manticore без утраты SQLite (`manticore`, отдельный PR)

| ID | Требование | Способ проверки |
|---|---|---|
| REQ-22-01 | Изменения вносятся **только** в репозиторий `UnicornisIT/manticore` отдельным проверяемым PR без изменения предметных таблиц (`abiturients`, `students`, `groups`, `enrollment_orders`, `enrollment_candidates`, `student_group_transfers`) | `git diff` + тест сохранности синтетических строк до и после миграции |
| REQ-22-02 | Добавлена SQLite-миграция `v7` через `db/migrations.py` и `db_safety.py`: таблица `oidc_identities` (`UNIQUE(issuer, subject)`, `UNIQUE(user_id, issuer)`) и поля `users.is_active`, `users.session_version` | Тесты `tests/test_db_migrations.py` и `tests/test_db_safety.py` |
| REQ-22-03 | Добавлена поддержка `Authlib` (с фиксацией зависимостей в `requirements.txt` / lock-файлах) и явной проверки TLS | `pip-audit` + unit-тест запрета `verify=False` |
| REQ-22-04 | Настроена выделенная cookie `manticore_session` (`HttpOnly`, `SameSite=Lax`, `Secure=True` при HTTPS) и корректная обработка прокси (`ProxyFix` или канонический `MANTICORE_PUBLIC_BASE_URL`) | Автотест заголовка `Set-Cookie` и генерации `redirect_uri` |
| REQ-22-05 | Декоратор `login_required` перепроверяет `approved=1`, `is_active=1` и `session_version` в SQLite **на каждом HTTP-запросе** | Автотест отключения активного пользователя посреди сессии |
| REQ-22-06 | Выход переведён на `POST /logout` с CSRF-токеном и поддержкой RP-Initiated Logout к IdP | Автотесты CSRF на `/logout` и редиректа выхода |
| REQ-22-07 | Введён `MANTICORE_AUTH_MODE=local|hybrid|oidc_required`; при `oidc_required` прямой `POST /login` с паролем блокируется (обход SSO невозможен) | Негативный автотест `POST /login` при `oidc_required` |
| REQ-22-08 | Реализован Authorization Code + `PKCE S256` с одноразовыми `state`/`nonce` и полной валидацией `id_token` (подпись JWKS, `RS256`/`ES256`/`PS256`, `iss`, `aud`, `azp`, `exp`/`nbf`/`iat`, `nonce`, `sub`) | Негативные автотесты каждого невалидного параметра |
| REQ-22-09 | Связывание строго по `(issuer, sub)`; реализован административный сценарий ручного сопоставления и разрешения конфликтов с записью в `audit_logs` | Тесты конфликта логина, отсутствия email и повторного использования `sub` |
| REQ-22-10 | Локальные роли Manticore (`admin|manager|operator|assistant|viewer`) сохраняются независимо и не импортируются из Chimera | Автотест входа с разными ролями |
| REQ-22-11 | Автономный локальный/fallback режим Manticore Desktop (`mode="local"` / `fallback`) остаётся работоспособным и явно документирован как **не являющийся** общим SSO | Регрессионные тесты `tests/test_windows_client.py` |
| REQ-22-12 | Удалён или выведен из кода неиспользуемый декоратор `vaanedain_required` с зашитым логином | Поиск по коду + тест прав |
| REQ-22-13 | Реализован Break-Glass (`BREAK_GLASS_ENABLED=false` по умолчанию) и аудит всех OIDC-событий без токенов/секретов | Автотесты Break-Glass и `audit_logs` |
| REQ-22-14 | Проходят полные регрессионные наборы тестов обеих систем (`manticore` и `chimera`) | Отчёт этапа 22 с PASS/FAIL/NOT TESTED |

---

## Мост к Этапу 23 — Сквозной SSO Manticore ↔ Chimera

| ID | Критерий приёмки E2E |
|---|---|
| REQ-23-01 | Один тестовый сотрудник входит в Manticore и Chimera в одном браузере через общий IdP без повторного ввода пароля при активной сессии IdP |
| REQ-23-02 | Права, организации и роли сотрудника в Chimera и Manticore остаются независимыми; отзыв роли в одном приложении не влияет на другое |
| REQ-23-03 | Блокировка сотрудника в IdP запрещает получение новых сессий в обеих системах; локальная блокировка немедленно завершает активную сессию на следующем запросе |
| REQ-23-04 | Windows Desktop в режиме Remote успешно проходит OIDC-вход по HTTPS без обхода TLS и без создания локальной SQLite |
| REQ-23-05 | Полностью остановленный IdP **не мешает** запуску и работе автономной Chimera Desktop Local (`127.0.0.1` + SQLite) |
