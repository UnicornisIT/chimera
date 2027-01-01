# Единый вход OIDC SSO в серверной Chimera

Документ описывает настройку, эксплуатацию и откат входа OpenID Connect (OIDC)
для **серверной** Chimera (`CHIMERA_MODE=server`). Основание:
[ADR-0002](adr/ADR-0002-oidc-sso-server-manticore.md).

> **Изоляция Desktop Local:** автономный режим `CHIMERA_MODE=desktop-local`
> (`127.0.0.1`, локальная SQLite) не использует OIDC, не требует переменных
> `OIDC_*` и продолжает работать без сети и без IdP.

## 1. Переменные окружения (только `CHIMERA_MODE=server`)

Задаются в серверном `.env` (вне Git).

| Переменная | Обязательна при `hybrid`/`oidc_required` | Описание |
|---|---|---|
| `OIDC_AUTH_MODE` | Да | `local` (по умолчанию), `hybrid` (OIDC + локальный пароль) или `oidc_required` (только SSO) |
| `OIDC_ISSUER` | Да | Канонический HTTPS URL realm IdP без завершающего слэша (например, `https://idp-test.lan.example/realms/chimera-test`) |
| `OIDC_CLIENT_ID` | Да | Идентификатор клиента в IdP (`chimera-server`) |
| `OIDC_CLIENT_SECRET` | Да | Секрет конфиденциального клиента (≥ 16 символов, без заглушек) |
| `OIDC_REDIRECT_URI` | Да | Точный HTTPS callback: `https://<CHIMERA_SERVER_NAME>/auth/oidc/callback` |
| `OIDC_POST_LOGOUT_REDIRECT_URI` | Нет | HTTPS-адрес возврата после выхода (по умолчанию `https://<CHIMERA_SERVER_NAME>/login?logged_out=1`, совпадает с realm Stage 20) |
| `OIDC_SCOPES` | Нет | По умолчанию `openid profile email` (`openid` обязателен) |
| `OIDC_CA_BUNDLE` | Нет | Путь к PEM-сертификату внутреннего CA вне репозитория (проверка TLS всегда включена) |
| `OIDC_PROVIDER_NAME` | Нет | Подпись кнопки входа (по умолчанию `Корпоративный вход (SSO)`) |
| `OIDC_HTTP_TIMEOUT` | Нет | Таймаут запросов к IdP, 2–60 с (по умолчанию `10`) |
| `OIDC_STATE_TTL_SECONDS` | Нет | Время жизни `state`/`nonce`/`PKCE`, 60–600 с (по умолчанию `600`) |
| `OIDC_CLOCK_SKEW_SECONDS` | Нет | Допуск расхождения часов при проверке JWT, 0–60 с (по умолчанию `60`) |
| `OIDC_BACKCHANNEL_LOGOUT_ENABLED` | Нет | Включение `POST /auth/oidc/backchannel-logout` (`false` по умолчанию) |

При неполной или небезопасной конфигурации (например, `http://` вместо `https://`,
wildcard в `redirect_uri`, короткий секрет, отсутствие `openid`) приложение
завершается на старте (fail-fast).

Предпусковая проверка:

```bash
python -m scripts.check_server_deploy --env-file .env --https --check-cert-files
```

## 2. Привязка пользователей по `(issuer, sub)`

- Сопоставление выполняется **строго по паре `(issuer, sub)`** в таблице
  `user_identities`. Автоматическая привязка по `username` или `email` запрещена.
- Права, роли и организации (`Membership`) хранятся и управляются исключительно
  внутри Chimera.
- В карточке пользователя (`/admin/users/<id>`) администратор с правом
  управления учётной записью может:
  - привязать внешний `(issuer, sub)` (справочно можно указать `preferred_username` и `email`);
  - отвязать внешнюю запись (при этом инкрементируется `users.session_version` и
    активные сессии немедленно завершаются);
  - отключить/включить учётную запись (при отключении все сессии обрываются на
    следующем HTTP-запросе).
- При создании пользователя (`/admin/users/new`) при включённом OIDC доступен
  флаг «Только единый вход (без локального пароля)»: для него сохраняется
  невалидируемый маркер `"!oidc-only"`, который отклоняется проверкой пароля.

## 3. Выход и немедленный отзыв доступа

- Выход выполняется через `POST /logout` (с CSRF-токеном для активной сессии).
- Для сессий, открытых через OIDC, после очистки cookie выполняется `302 GET`
  на `end_session_endpoint` IdP (`RP-Initiated Logout`) с `client_id` и
  `post_logout_redirect_uri`. CSP `form-action 'self'` не ослабляется.
- При включении `OIDC_BACKCHANNEL_LOGOUT_ENABLED=true` доступен маршрут
  `POST /auth/oidc/backchannel-logout`: проверяется подписанный `logout_token`
  JWT (`RS256`/`ES256`/`PS256`, `iss`, `aud`, отсутствие `nonce`, событие
  `http://schemas.openid.net/event/backchannel-logout`, `sub`) и атомарно
  инкрементируется `users.session_version`.

## 4. Аварийный вход (Break-Glass)

По умолчанию выключен (`BREAK_GLASS_ENABLED=false`), маршрут
`/auth/emergency-login` возвращает `404` и не отображается на экране входа.

Включается только системным оператором на хосте сервера на время инцидента с IdP:

1. Задайте в `.env`:
   ```env
   BREAK_GLASS_ENABLED=true
   BREAK_GLASS_ALLOWED_USERNAMES=root
   ```
   Учётная запись обязана быть суперадминистратором с локальным паролем длиной
   не менее **16 символов**.
2. Перезапустите службу/контейнер Chimera. В интерфейсе администратора появится
   постоянный предупреждающий баннер.
3. Все входы записываются в журнал аудита как `auth.break_glass_login` с IP.
4. После восстановления IdP верните `BREAK_GLASS_ENABLED=false`, перезапустите
   сервис и выполните ротацию аварийного пароля.

## 5. Windows Desktop в режиме Remote

При подключении Windows-клиента к HTTPS-серверу Chimera клиент запрашивает
`/auth/oidc/metadata` по строгому TLS 1.2+ и добавляет доверенный HTTPS origin
IdP в `NavigationPolicy` только на время работы в HTTPS-режиме (локальный
loopback-режим `127.0.0.1` всегда очищает `idp_origin`). Скрипт
`desktop-updater.js` внедряется только на страницах `app_origin` и не
внедряется на страницах IdP.

## 6. Миграция и план отката (Alembic `0002`)

Обновление схемы:

```bash
python -m chimera migrate
python -m chimera status   # ожидается ревизия 0002
```

### Вариант А — откат режима входа без отката БД (рекомендуемый)

1. В серверном `.env` измените `OIDC_AUTH_MODE=local` и
   `BREAK_GLASS_ENABLED=false`.
2. Перезапустите сервис/контейнер.
3. Привязки в `user_identities`, данные организаций, пользователей и аудит
   сохраняются без изменений.
4. Для пользователей, созданных с маркером `"!oidc-only"`, при необходимости
   локального входа администратор задаёт временный пароль в `/admin/users/<id>`.

### Вариант Б — полный откат схемы `0002` → `0001`

Выполнять **только** после создания резервной копии (`pg_dump -Fc` для
PostgreSQL или копии файла SQLite) и остановки приложения:

```bash
alembic downgrade 0001
```

Откат удалит таблицу `user_identities` и столбец `users.session_version`, не
затрагивая остальные таблицы (`organizations`, `divisions`, `users`,
`memberships`, `access_requests`, `audit_log`, `login_attempts`).
