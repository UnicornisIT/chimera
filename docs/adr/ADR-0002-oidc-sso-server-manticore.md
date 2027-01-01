# ADR-0002: Общий вход OpenID Connect (SSO) для серверной Chimera и Manticore

- **Статус:** Принято (реализация тестового IdP — Этап 20; серверная Chimera — Этап 21; Manticore — Этап 22; сквозной SSO — Этап 23)
- **Дата:** 2027-01-01
- **Область:** серверная Chimera (`CHIMERA_MODE=server`), Windows Desktop-клиент в режиме Remote, серверная Manticore (только контур авторизации)
- **Проверенные ревизии анализа:** `UnicornisIT/chimera` (`07eaed6`, ревизия Alembic `0001`), `UnicornisIT/manticore` (`71f8c8e`, версия `0.1.5`, схема SQLite `v6`)
- **Связанные документы:** [MIGRATION_MATRIX.md](../planning/stage-19/MIGRATION_MATRIX.md), [STAGE_20_22_REQUIREMENTS.md](../planning/stage-19/STAGE_20_22_REQUIREMENTS.md), [docs/security.md](../security.md), [docs/roles.md](../roles.md), [docs/server-lan-https.md](../server-lan-https.md), [ADR-0001](ADR-0001-desktop-update-trust.md)

## Контекст

Требуется обеспечить сотрудникам организации единый вход (Single Sign-On, SSO) в **серверную** Chimera и **серверную** Manticore через централизованный поставщик идентификации (Identity Provider, IdP) по протоколу OpenID Connect (OIDC), **без объединения баз данных, переноса хэшей паролей, общих cookie и без изменения работающей авторизации на текущем этапе**.

Настоящий ADR фиксирует архитектурный контракт **до** развёртывания тестового IdP (Этап 20), интеграции в Chimera (Этап 21), интеграции в Manticore (Этап 22) и сквозной проверки SSO (Этап 23).

### Границы применимости (матрица режимов)

| Приложение и режим | Хранилище данных | Тип входа | Зависимость от IdP |
|---|---|---|---|
| **Chimera Server** (`CHIMERA_MODE=server`, PostgreSQL 16, HTTPS в LAN, браузер и Windows Desktop Remote) | PostgreSQL 16 (выделенная БД Chimera) | OIDC SSO (через доверенный HTTPS IdP) | Обязательна для серверного пилота (см. политику отказа и Break-Glass ниже) |
| **Chimera Desktop Local** (`CHIMERA_MODE=desktop-local`, `127.0.0.1`) | Локальная SQLite в профиле пользователя | Автономные локальные учётные записи | **Отсутствует** — полностью работает без сети и без IdP; offline SSO не заявляется |
| **Manticore Server** (HTTPS reverse proxy, браузер и Windows-клиент в `mode="remote"`) | SQLite `baze.db` на сервере Manticore | OIDC SSO (независимый клиент того же IdP) | Обязательна при включённом режиме `oidc_required` |
| **Manticore Desktop Local / offline fallback** (`desktop/windows_client.py`, `mode="local"` / `fallback`) | Локальный или сетевой файл SQLite | Автономные локальные учётные записи | **Отсутствует** — не является общим SSO; сохраняет локальный вход до отдельного решения владельца |

### Жёсткие запреты (инварианты архитектуры)

1. **Никакой общей предметной БД:** файл SQLite Manticore (`baze.db`) не превращается в физический источник таблиц Chimera; PostgreSQL 16 Chimera и SQLite Manticore остаются полностью независимыми.
2. **Никакого переноса паролей:** хэши паролей Werkzeug не копируются и не синхронизируются между Manticore, Chimera и IdP.
3. **Никаких общих сессий и секретов:** у каждого приложения собственный `SECRET_KEY`, собственная cookie на своём origin (`chimera_session` и выделенная `manticore_session`), без общего `Domain` в cookie.
4. **Никакой автоматической выдачи ролей через IdP:** IdP подтверждает только личность (`authentication`); права доступа (`authorization`) хранятся и управляются отдельно в каждом приложении.
5. **Никакого изменения Desktop Local:** автономный режим Chimera (`CHIMERA_MODE=desktop-local`) не перенаправляется в централизованный SSO и не требует доступности сети.

## Фактический анализ действующей авторизации

### 1. Manticore (`71f8c8e`, v0.1.5, SQLite `v6`)

Проверенные файлы: `app.py`, `routes/auth.py`, `routes/admin.py`, `config.py`, `db/migrations.py`, `db_safety.py`, `docs/roles.md`, `docs/security.md`, `desktop/windows_client.py`, `deploy/nginx-https.example.conf`.

- **Схема таблицы `users` (SQLite `baze.db`):** `id` (`INTEGER PK`), `username` (`TEXT UNIQUE`), `password` (`TEXT`, Werkzeug hash), `fio`, `position`, `role` (`admin|manager|operator|assistant|viewer`), `approved` (`INTEGER DEFAULT 0`), `must_change_password` (`INTEGER NOT NULL DEFAULT 0`).
- **Аудит и защита входа:** таблица `login_attempts` (блокировка по IP и логину), `audit_logs`, `CSRF` на POST-запросах (кроме выхода), принудительная смена пароля для начального администратора.
- **Выявленные ограничения и риски (подлежат закрытию на Этапе 22):**
  1. В таблице `users` **отсутствует колонка `email`** и нет хранилища внешней идентичности `(issuer, sub)`.
  2. Нет отдельного флага активности (`is_active`) и счётчика/версии отзыва сессий (`session_version`). Декоратор `login_required` проверяет только наличие `'user' in session` и **не перепроверяет** `approved=1` в БД на каждом запросе (в отличие от `admin_required` и `role_required`).
  3. Используется имя cookie по умолчанию (`session`), а `SESSION_COOKIE_SECURE` по умолчанию `False` (в серверном SSO обязательна выделенная cookie `manticore_session` с `Secure=True`).
  4. Выход `GET /logout` не защищён CSRF; для безопасного RP-Initiated Logout требуется `POST /logout` с CSRF-токеном.
  5. Не подключён `werkzeug.middleware.proxy_fix.ProxyFix` (в `app.py` выполняется ручной разбор `X-Forwarded-Proto` и `X-Forwarded-For`); для точной генерации `redirect_uri` потребуется `ProxyFix` либо явный канонический параметр `MANTICORE_PUBLIC_BASE_URL`.
  6. Присутствует неиспользуемый декоратор `vaanedain_required` с зашитым логином `vaanedain` — опираться на него запрещено; подлежит очистке на Этапе 22.
  7. В `requirements.txt` нет OIDC-библиотеки.

### 2. Chimera (`07eaed6`, Alembic `0001`)

Проверенные файлы: `chimera/models/user.py`, `chimera/services/auth.py`, `chimera/services/users.py`, `chimera/web/auth.py`, `chimera/web/context.py`, `chimera/web/__init__.py`, `chimera/core/security.py`, `chimera/core/permissions.py`, `chimera/core/config.py`, `chimera/desktop/navigation.py`, `pyproject.toml`.

- **Схема таблиц (PostgreSQL 16 в `server` / SQLite в `desktop-local`):**
  - `users`: `id`, `username` (`String(150) UNIQUE`), `full_name`, `email` (`String(320)`, **nullable и неуникален**), `password_hash` (`String(512) NOT NULL`, `info={"sensitive": True}`), `status` (`pending|active|disabled|rejected`), `is_superadmin`, `must_change_password`, `password_changed_at`, `last_login_at`.
  - `memberships` (`OrgScoped`): `user_id`, `organization_id`, `role` (`admin|head|curator|starosta|viewer`), `division_id`, `is_active`; `UNIQUE(user_id, organization_id)`.
  - `access_requests`, `login_attempts`, `audit_log`.
- **Сессия и защита:** cookie `chimera_session`, `HttpOnly`, `SameSite=Lax`, `Secure=True` (обязателен в `server`), `ProxyFix(x_for=1, x_proto=1, x_host=1)`, перепроверка `user.is_active` и `SESSION_AUTH_VERSION` на каждом запросе, `POST /logout` с CSRF (кроме уже истёкшей сессии), `CSP` без `unsafe-inline`.
- **Выявленные технические нюансы (подлежат закрытию на Этапе 21):**
  1. `SESSION_AUTH_VERSION` сейчас вычисляется только из `user.id` и `password_changed_at`. Для OIDC-учёток без локального пароля требуется явный столбец `users.session_version` (инкрементируется при блокировке, смене пароля, отвязке и Back-Channel Logout), а для `password_hash` OIDC-only пользователей — невалидируемый маркер (например, `"!oidc-only"`), безусловно отклоняемый `verify_password()`.
  2. Политика `Content-Security-Policy` содержит `form-action 'self'`. Чтобы не ослаблять CSP, перенаправления на IdP выполняются через `302 GET` (включая `POST /logout` → очистка сессии → `302 GET` на `end_session_endpoint`).
  3. `chimera/desktop/navigation.py::NavigationPolicy` сейчас разрешает в WebView2 только `ui_origin` и `app_origin` (`ALLOW_IN_APP`), блокируя все сторонние узлы. Для работы OIDC SSO внутри Windows Desktop в режиме Remote потребуется явно добавить доверенный HTTPS origin IdP в `NavigationPolicy` (без открытия произвольных ссылок).
  4. В `pyproject.toml` нет OIDC-библиотеки.

## Сравнение и выбор IdP для локальной сети

Целевой контур: ориентировочно 15–100 сотрудников и до ~300 студентов, Linux VM (4 vCPU, 8–12 ГБ RAM, SSD от 100 ГБ, Docker Compose + PostgreSQL 16), внутренняя локальная сеть (LAN) без обязательного доступа в интернет.

| Кандидат | OIDC / PKCE S256 / Logout | UI управления и локализация | Ресурсы RAM | Федерация AD/LDAP | Оценка для контура |
|---|---|---|---|---|---|
| **Keycloak 26.x (Quarkus)** | Сертифицированный OIDC, принудительный PKCE S256, RP-Initiated и Back-Channel Logout | Полноценный веб-интерфейс, русская локаль | ~512 МБ–1 ГБ (JVM) | Встроенная (из коробки) | **Рекомендуемый вариант** |
| Authentik | Да (OIDC, PKCE, Logout) | Полноценный веб-интерфейс | ~1.5–2.5 ГБ (server + worker + Redis + PG) | Встроенная | Тяжелее по памяти и числу компонентов |
| ZITADEL | Да (OIDC, PKCE, Logout) | Веб-интерфейс | ~100–250 МБ (Go) | Ограниченнее | Выше сложность эксплуатации (HTTP/2 gRPC, требования к PG) |
| Authelia | Да (OIDC, PKCE) | Нет встроенного UI каталога пользователей | ~50–100 МБ | Требует внешний AD/LDAP | Не подходит без уже действующего LDAP/AD |
| Dex | Базовый OIDC | Нет собственного каталога пользователей | ~30–60 МБ | Коннекторы | Только брокер, не решает задачу управления аккаунтами |
| Pocket ID / Kanidm | Да | Минимальный / CLI-ориентированный | Низкое | Ограниченная | Pocket ID требует passkeys на всех ПК; Kanidm неудобен без CLI |

### Утверждённое решение

- **Рекомендуемый основной IdP:** **Keycloak 26.x (Quarkus)** в отдельном контейнере с **отдельной базой данных PostgreSQL 16** (`keycloak`), доступный в LAN по HTTPS (например, `https://idp.lan.example`) с сертификатом внутреннего CA.
- **Защита от привязки к вендору (no vendor lock-in):** Chimera и Manticore интегрируются **исключительно** по стандартному протоколу OIDC (`/.well-known/openid-configuration`), без вызовов проприетарных Admin REST API Keycloak. При необходимости IdP может быть заменён на другой совместимый OIDC-провайдер путём смены конфигурации.

## Контракт идентичности `(issuer, sub)` и проверка токенов

### Единственный ключ сопоставления

Авторитетным ключом внешней учётной записи является **неделимая пара `(issuer, sub)`**:

- `issuer` (`iss`) — канонический HTTPS URL realm IdP без завершающего слэша (точное строковое сравнение с `OIDC_ISSUER`).
- `sub` — непрозрачный неизменяемый идентификатор пользователя у данного IdP (чувствителен к регистру, до 255 символов).

Запрашиваемые области (scopes): минимально необходимые `openid profile email`.

Поля `preferred_username`, `email` и `name` используются **только** для отображения и подсказок администратору при ручном сопоставлении. **Автоматическое связывание по `username` или `email` запрещено**, так как в Manticore отсутствует `email`, в Chimera `email` необязателен и неуникален, а логины могут совпадать у разных сотрудников или устаревших аккаунтов.

### Обязательная валидация `id_token`

При каждом обмене кода авторизации на токены клиент обязан проверить:

1. Цифровую подпись JWT по JWKS, загруженному с доверенного HTTPS endpoint IdP (кэширование ключей с безопасным обновлением при встрече нового `kid`).
2. Алгоритм подписи строго из белого списка асимметричных алгоритмов (`RS256`, `ES256`, `PS256`); алгоритмы `none` и симметричные (`HS*`) безусловно отклоняются.
3. Точное совпадение `iss` с настроенным `OIDC_ISSUER`.
4. Наличие собственного `OIDC_CLIENT_ID` в `aud`; если `aud` содержит несколько элементов, дополнительно требуется `azp == OIDC_CLIENT_ID`.
5. Временные метки `exp`, `nbf` (если присутствует) и `iat` с допуском рассинхронизации часов не более **60 секунд**.
6. Совпадение одноразового `nonce` через `hmac.compare_digest` со значением из сессии.
7. Непустой, ограниченный по длине (`<= 255` символов) claim `sub`.

### Целевые таблицы привязки (для Этапов 21–22; на Этапе 19 не создаются)

- **Chimera (будущая ревизия Alembic `0002`, совместимая с PostgreSQL 16 и SQLite):**
  - таблица `user_identities`: `id`, `user_id` (`FK users.id ON DELETE CASCADE`), `issuer` (`String(512)`), `subject` (`String(255)`), `preferred_username` (`String(150)` nullable), `email_at_link` (`String(320)` nullable), `linked_at` (`UTCDateTime`), `linked_by_user_id` (`FK users.id ON DELETE SET NULL` nullable), `last_login_at` (`UTCDateTime` nullable); ограничения `UNIQUE(issuer, subject)` и `UNIQUE(user_id, issuer)`;
  - новое поле `users.session_version` (`Integer NOT NULL DEFAULT 1`).
- **Manticore (будущая миграция SQLite `v7` в `db/migrations.py` и `db_safety.py`, без изменения таблиц абитуриентов/студентов/контингента):**
  - таблица `oidc_identities`: `id`, `user_id` (`INTEGER FK users.id ON DELETE CASCADE`), `issuer` (`TEXT NOT NULL`), `subject` (`TEXT NOT NULL`), `preferred_username` (`TEXT`), `linked_at` (`TEXT NOT NULL`), `linked_by` (`TEXT`), `last_login_at` (`TEXT`); ограничения `UNIQUE(issuer, subject)` и `UNIQUE(user_id, issuer)`;
  - новые поля `users.is_active` (`INTEGER NOT NULL DEFAULT 1`) и `users.session_version` (`INTEGER NOT NULL DEFAULT 1`).

## Проектирование OIDC Flow (Authorization Code + PKCE)

### Параметры клиентов и транспорт

- Два независимых конфиденциальных OIDC-клиента: `chimera-server` и `manticore-server`.
- У каждого клиента собственный `client_secret`, передаваемый только через серверные переменные окружения / `.env` (никогда в Git, браузере, шаблонах или Windows EXE).
- **PKCE с методом `S256` обязателен** даже для конфиденциальных клиентов (защита от перехвата кода авторизации).
- `state` (≥ 256 бит энтропии) и `nonce` (≥ 256 бит энтропии) генерируются через `secrets`, сохраняются в сессии до callback с TTL не более **600 секунд** и удаляются после **однократного** использования (включая ветки ошибок).
- **Строгие точные `redirect_uri`** (только HTTPS, без wildcard и query-параметров):
  - `https://<CHIMERA_SERVER_NAME>/auth/oidc/callback`
  - `https://<MANTICORE_SERVER_NAME>/auth/oidc/callback`
- **Cookie и origin:**
  - `https://idp.lan.example` — сессия IdP (только у IdP);
  - `https://chimera.lan.example` — `chimera_session` (`HttpOnly`, `Secure`, `SameSite=Lax`, без `Domain`);
  - `https://manticore.lan.example` — `manticore_session` (`HttpOnly`, `Secure`, `SameSite=Lax`, без `Domain`).
  - Значение `SameSite=Lax` обязательно: `SameSite=Strict` не отправит cookie с сохранённым `state`/`nonce` при top-level GET-перенаправлении от IdP на `/auth/oidc/callback`.
- **Рекомендуемая библиотека Python:** `Authlib` (`>=1.6,<2.0`) с `requests` и явной проверкой TLS (`verify=<CA_BUNDLE_PATH>`, запрет `verify=False`).

### Последовательность входа и выхода

```mermaid
sequenceDiagram
    actor U as "Сотрудник (браузер / WebView2)"
    participant C as "Chimera Server"
    participant I as "IdP (Keycloak)"
    participant M as "Manticore Server"

    U->>C: GET /auth/oidc/login
    C->>C: Создать state, nonce, PKCE verifier/challenge (TTL 10 мин)
    C-->>U: 302 GET /authorize (code_challenge S256, state, nonce)
    U->>I: Аутентификация в IdP
    I-->>U: 302 GET /auth/oidc/callback?code=...&state=...
    U->>C: GET /auth/oidc/callback (cookie chimera_session)
    C->>C: Сверить и удалить state
    C->>I: POST /token (code, client_secret, code_verifier)
    I-->>C: id_token (JWT)
    C->>C: Проверить подпись JWKS, iss, aud, azp, exp, nonce, sub
    C->>C: Поиск (issuer, sub) в user_identities, проверка статуса и Membership
    C-->>U: 302 GET / (новая сессия Chimera + session_version)

    Note over U,M: Повторное открытие Manticore в том же браузере
    U->>M: GET /auth/oidc/login
    M-->>U: 302 GET /authorize (manticore-server, свой state/nonce/PKCE)
    U->>I: Активная сессия IdP (без повторного пароля)
    I-->>U: 302 GET /auth/oidc/callback?code=...&state=...
    U->>M: GET /auth/oidc/callback (cookie manticore_session)
    M->>I: POST /token (code, manticore secret, code_verifier)
    M->>M: Поиск (issuer, sub) в oidc_identities, проверка is_active и approved=1
    M-->>U: 302 GET / (независимая сессия и роль Manticore)

    Note over U,I: Выход (RP-Initiated Logout)
    U->>C: POST /logout (CSRF)
    C->>C: Аудит auth.logout, session.clear()
    C-->>U: 302 GET end_session_endpoint (client_id, post_logout_redirect_uri)
```

### Особенность Windows Desktop Remote (WebView2)

- В режиме Remote приложение открывает `https://<CHIMERA_SERVER_NAME>` внутри WebView2 с собственным хранилищем профиля (`config_dir/webview`).
- На Этапе 21 в `chimera/desktop/navigation.py::NavigationPolicy` необходимо явно разрешить переходы в окне только к доверенному HTTPS origin IdP (получаемому из явной проверенной конфигурации сервера, например `/auth/oidc/metadata` или `client-config`, без возможности подставить произвольный URL из renderer/JS).
- Поскольку хранилище cookies WebView2 изолировано от системного браузера, вход в Windows Desktop Remote и вход в браузере создают независимые сессии IdP — это штатная граница безопасности ОС.
- Режим Chimera Desktop Local (`127.0.0.1`) не изменяется и не вызывает IdP.

## Роли приложений и несвязанные учётные записи

- **Раздельные права:** роль пользователя в Manticore (`admin|manager|operator|assistant|viewer`) и роли/организации в Chimera (`Membership`, `is_superadmin`, режим «работать как») независимы и никогда не копируются друг из друга.
- **Сценарий несвязанной учётной записи (fail-closed):** если пользователь успешно прошёл аутентификацию в IdP, но для `(issuer, sub)` нет активной привязки в БД приложения (либо нет ни одного активного `Membership` в Chimera, либо `approved=0` / `is_active=0` в Manticore), сессия **не создаётся**, фиксируется событие аудита (`auth.oidc_unlinked` / `auth.oidc_denied`), и отображается понятное русское сообщение с просьбой обратиться к администратору организации.

## Выход (Logout) и немедленное отключение сотрудника

### Безопасный выход

- В обоих приложениях выход выполняется исключительно через **`POST /logout` с проверкой CSRF-токена** (для уже истёкшей сессии в Chimera сохраняется безопасное поведение Этапа 18 без отказа `400`).
- После очистки локальной сессии и записи аудита выполняется `302 GET` на `end_session_endpoint` IdP (RP-Initiated Logout) с `client_id` и точным зарегистрированным `post_logout_redirect_uri`.
- Чтобы не превышать лимит размера signed cookie (~4 КБ), полный `id_token` в cookie не хранится. При необходимости использовать `id_token_hint` следует применять серверное хранилище сессий.

### Процедура блокировки сотрудника (увольнение / инцидент)

1. **Блокировка в IdP:** администратор отключает учётную запись и завершает все активные сессии пользователя в Keycloak — это мгновенно запрещает выдачу новых кодов и токенов для обоих приложений.
2. **Блокировка в Chimera:** перевод `users.status = disabled` (или деактивация конкретного `Membership.is_active = false`) с инкрементом `users.session_version`. Поскольку оба поля перепроверяются на **каждом** HTTP-запросе, активная сессия обрывается на следующем запросе (`< 1 с`).
3. **Блокировка в Manticore:** установка `users.is_active = 0` (и/или `approved = 0`) с инкрементом `users.session_version` и обязательной перепроверкой в `login_required` на **каждом** HTTP-запросе.
4. **Опциональное усиление (рекомендовано на Этапах 21–22):** поддержка **OIDC Back-Channel Logout** (`POST /auth/oidc/backchannel-logout`): приложение проверяет подписанный `logout_token` JWT (`events` содержит `http://schemas.openid.net/event/backchannel-logout`, отсутствует `nonce`, валидны `iss`/`aud`/`sub`) и атомарно увеличивает `users.session_version` в БД без необходимости в Redis.

## Режим недоступного IdP и аварийный доступ (Break-Glass)

### Поведение при недоступности IdP

| Сценарий | Поведение |
|---|---|
| Chimera Desktop Local (`127.0.0.1`) | Работает полностью штатно, без ошибок и сетевых запросов |
| Активные сессии в Chimera Server / Manticore Server | Продолжают работать до истечения локального TTL сессии или отзыва `session_version` |
| Новая попытка входа в `oidc_required` | Отказ **fail-closed** с понятным русским сообщением («Служба единого входа временно недоступна. Повторите попытку позже или обратитесь к администратору.»), без трассировок, URL/путей и без тихого отката к старым локальным паролям |
| Мониторинг `/healthz` | `/healthz` приложения остаётся `200 OK` при живой БД (не валить контейнер из-за сбоя IdP); состояние IdP отображается только в админ-диагностике |

### Политика аварийного входа (Break-Glass)

- **По умолчанию выключен:** `BREAK_GLASS_ENABLED=false`. Маршрут `/auth/emergency-login` возвращает `404` и не отображается на экране входа.
- **Включение только на хосте сервера:** явное изменение `.env` системным оператором (`BREAK_GLASS_ENABLED=true`, белый список `BREAK_GLASS_ALLOWED_USERNAMES` — только выделенные суперадминистраторы) и перезапуск службы/контейнера.
- **Учётные данные:** независимый случайный пароль длиной **не менее 16 символов**, хранимый в оффлайн-сейфе/менеджере паролей; жёсткое ограничение попыток входа (rate limiting).
- **Аудит и индикация:** каждый вход записывается как критичное событие `auth.break_glass_login` с IP-адресом; пока флаг включён, в админ-панели отображается заметный предупреждающий баннер.
- **Завершение инцидента:** после восстановления IdP оператор обязан вернуть `BREAK_GLASS_ENABLED=false`, перезапустить сервис и выполнить ротацию аварийного пароля.

## Резервное копирование и восстановление

| Контур | Что резервируется | Критическая зависимость |
|---|---|---|
| **Chimera Server** | `pg_dump -Fc` PostgreSQL 16 (включая `user_identities`), том вложений `appdata`, отдельно — `DATA_ENCRYPTION_KEY`, `BLIND_INDEX_KEY`, `SECRET_KEY`, `OIDC_CLIENT_SECRET` | Привязки `(issuer, sub)` бесполезны без совпадающих `sub` в БД IdP |
| **Manticore Server** | SQLite backup API для `baze.db` (включая `oidc_identities`), каталог `uploads`, отдельно — `SECRET_KEY`, `OIDC_CLIENT_SECRET` | Аналогичная зависимость от `sub` в БД IdP |
| **IdP (Keycloak)** | **`pg_dump -Fc keycloak`** (основной источник истины с постоянными `sub`), декларативный экспорт realm без секретов (в систему контроля версий / архив конфигурации), отдельно — `OIDC_CLIENT_SECRET` обоих клиентов, сертификаты и приватный ключ TLS / CA | **Критично:** повторное создание пользователей вручную сгенерирует новые `sub` и разорвёт все привязки в Chimera и Manticore |

### Порядок аварийного восстановления (DR)

1. Восстановить внутренний CA и TLS-сертификаты для `idp`, `chimera`, `manticore`.
2. Восстановить базу PostgreSQL `keycloak` из последнего `pg_dump` и запустить IdP с прежним `OIDC_ISSUER` и `client_secret` (сохраняя исходные `sub`).
3. Восстановить БД Chimera (PostgreSQL + `appdata` + ключи) и БД Manticore (`baze.db` + `uploads` + `SECRET_KEY`).
4. Проверить вход тестовой синтетической учётной записью в обе системы и сверить сохранение ролей, организаций и журналов аудита.
5. Отработка процедуры восстановления обязательна на изолированном тестовом стенде до ввода в промышленную эксплуатацию.

## Утверждённые решения по итогам приёмки ADR (перед Этапом 20)

- [x] **Целевой IdP:** утверждён **Keycloak 26.x (Quarkus)** с отдельной БД PostgreSQL 16 (`keycloak`) и интеграцией строго по OIDC Discovery (без vendor lock-in).
- [x] **Схема внутренних DNS и CA:** для тестового стенда (Этап 20) используются выделенные внутренние HTTPS-имена `idp-test.lan.example`, `chimera-test.lan.example`, `manticore-test.lan.example` с сертификатами внутреннего CA (боевые DNS-имена учреждения задаются переменными `.env` вне Git при внедрении).
- [x] **Переходное окно `hybrid` → `oidc_required`:** утверждён ориентир **2–4 недели** с обязательным контрольным списком привязки 100 % активных сотрудников до переключения в `oidc_required`.
- [x] **Аварийный доступ Break-Glass:** учётные данные длиной ≥ 16 символов хранятся в оффлайн-сейфе/менеджере паролей **системного администратора учреждения** (конкретные ФИО и секреты не фиксируются в Git); включение только через `.env` + перезапуск с обязательным отключением и ротацией после инцидента.
- [x] **Автономный локальный режим Manticore Desktop (`mode="local"` / `fallback`):** сохраняется работоспособным с локальным входом без общего SSO до отдельного архитектурного решения.

## Последствия

- На Этапе 19 работающая авторизация Chimera и Manticore, схемы БД и пользовательский интерфейс не изменяются.
- Принятие настоящего ADR разблокирует Этап 20 (подготовка изолированного тестового IdP) и определяет строгие контракты для Этапов 21–23.
- Остаточные риски и конфликты миграции существующих учётных записей вынесены в [MIGRATION_MATRIX.md](../planning/stage-19/MIGRATION_MATRIX.md), а проверяемые требования реализации — в [STAGE_20_22_REQUIREMENTS.md](../planning/stage-19/STAGE_20_22_REQUIREMENTS.md).
