# Сквозной SSO Manticore ↔ Chimera

Документ описывает архитектуру границ, воспроизводимый запуск сквозной проверки
единого входа (OIDC SSO) между серверной **Chimera**, серверной **Manticore**
и изолированным **Keycloak 26.2**, а также обнаруженные ограничения, чеклист
ручной приёмки и план отката.

Основание: [ADR-0002](adr/ADR-0002-oidc-sso-server-manticore.md),
[docs/idp-test-deploy.md](idp-test-deploy.md),
[docs/oidc-server-chimera.md](oidc-server-chimera.md) и
[требования Этапов 20–23](planning/stage-19/STAGE_20_22_REQUIREMENTS.md).

## 1. Границы интеграции

- **Два отдельных приложения и две отдельные БД:** серверная Chimera работает
  с PostgreSQL 16 (ревизия Alembic `0002`), серверная Manticore — с SQLite
  (версия схемы `v7`). Общие таблицы, миграция паролей и синхронизация прав
  между базами отсутствуют.
- **Один realm IdP, два отдельных OIDC-клиента:** `chimera-server` и
  `manticore-server` с независимыми секретами, обязательным `PKCE S256` и
  точными HTTPS `redirect_uri` / `post_logout_redirect_uri`.
- **Изоляция cookie:** Chimera выдаёт `chimera_session`, Manticore —
  `manticore_session`. Обе cookie имеют флаги `HttpOnly`, `Secure`,
  `SameSite=Lax` и не задают `Domain`, поэтому не перетекают между
  приложениями.
- **Независимые права и роли:** связывание идентичности выполняется строго по
  `(issuer, sub)` в каждом приложении отдельно. Роли, организации
  (`Membership`) и режим «работать как» в Chimera не зависят от ролей
  Manticore.
- **Изоляция Desktop Local:** автономный режим `CHIMERA_MODE=desktop-local`
  (`127.0.0.1` + SQLite) не зависит от IdP, не выполняет сетевых запросов к нему
  и запускается при полностью остановленном IdP.

## 2. Воспроизводимый запуск проверок

### 2.1. Автоматические тесты контракта (`REQ-23-02`, `REQ-23-04`, `REQ-23-05`)

Проверяют переключение организаций, независимый отзыв ролей и изоляцию
`chimera_session`, строгий TLS 1.2+ в Windows Remote (без создания локальной
SQLite и с отказом на недоверенный CA), а также запуск и вход в автономный
`desktop-local` при недоступном IdP:

```powershell
.\.venv\Scripts\pytest.exe -q tests/test_sso_end_to_end.py
```

### 2.2. Сквозной CLI-сценарий по живому HTTPS-стенду (`scripts/verify_sso_e2e.py`)

Предпосылки:

- Запущены по HTTPS с общим доверенным CA (без отключения проверки TLS):
  - Keycloak 26.2 с realm `chimera-test` и клиентами `chimera-server` /
    `manticore-server` (и настроенным `KC_TRUSTSTORE_PATHS` для Back-Channel
    Logout на сертификаты обоих приложений);
  - серверная **Chimera** (`CHIMERA_MODE=server`, PostgreSQL 16, Alembic `0002`,
    `OIDC_AUTH_MODE=oidc_required`, `OIDC_BACKCHANNEL_LOGOUT_ENABLED=true`);
  - серверная **Manticore** (SQLite `v7`, `MANTICORE_AUTH_MODE=oidc_required`,
    `OIDC_BACKCHANNEL_LOGOUT_ENABLED=true`).
- Создан синтетический пользователь в Keycloak (UUID `sub`) и вручную привязан
  по `(issuer, sub)` в обоих приложениях; в Chimera у пользователя есть две
  активные организации (`A` и `B`).
- В окружении переданы секреты без записи в Git:
  - `SSO_E2E_USER` — логин тестового сотрудника в IdP;
  - `SSO_E2E_PASS` — пароль тестового сотрудника в IdP;
  - `SSO_E2E_KC_ADMIN_TOKEN` — свежий bearer-токен администратора Keycloak
    (внимание: TTL токена `admin-cli` по умолчанию 60 с, получайте его
    непосредственно перед запуском команды).

Пример запуска:

```bash
python -m scripts.verify_sso_e2e \
  --idp-url https://idp.sso.test:18443 \
  --chimera-url https://chimera.sso.test:18445 \
  --manticore-url https://manticore.sso.test:18444 \
  --realm chimera-test \
  --ca-bundle /path/to/ca.crt \
  --user-sub <KEYCLOAK_USER_UUID> \
  --chimera-org-a 1 \
  --chimera-org-b 2 \
  --chimera-org-a-label "ТК-23" \
  --chimera-org-b-label "ТВ-23" \
  --resolve-loopback \
  --json-out sso-e2e-results.json
```

Скрипт не отключает проверку TLS и не выводит пароли, токены или секреты. Флаг
`--resolve-loopback` направляет имена тестовых хостов на `127.0.0.1` внутри
процесса без правки системного файла `hosts`.

### 2.3. Проверка в браузере и Windows Remote

- **Браузер:** откройте Manticore `/auth/oidc/login` → выполните вход в IdP →
  в том же окне/профиле браузера откройте Chimera `/auth/oidc/login`. Повторный
  запрос пароля не должен появляться; в DevTools убедитесь, что
  `manticore_session` и `chimera_session` разделены, имеют `HttpOnly`, `Secure`,
  `SameSite=Lax` и пустой/точный `Domain` (без ведущей точки).
- **Windows Remote:** запустите проверку `probe_https_server`,
  `fetch_server_oidc_origin` и `NavigationPolicy` против HTTPS-адреса Chimera
  с доверенным CA (при наличии системного прокси на рабочей станции добавьте
  внутренние домены Chimera и IdP в список исключений / `NO_PROXY`).
- **Desktop Local без IdP:** остановите IdP и запустите локальный клиент в
  режиме `desktop-local` — вход по локальному паролю в SQLite должен работать
  без сетевых обращений.

## 3. Проверенные сценарии (`S1`–`S8`)

| Сценарий | Требование | Что проверяется | Результат |
|---|---|---|---|
| `S1_SSO_SINGLE_SIGN_ON` | `REQ-23-01` | Manticore запрашивает пароль в IdP; Chimera в той же сессии входит без повторного ввода; флаги cookie проверены | **PASS** (живой стек + Chrome CDP) |
| `S2_RELOGIN_ACTIVE_IDP` | `REQ-23-01` | После очистки локальной `chimera_session` повторный вход при активной сессии IdP проходит без пароля | **PASS** |
| `S3_ORG_SWITCH_AND_COOKIE_ISOLATION` | `REQ-23-02` | Переключение организаций в Chimera (`POST /organization/switch` с CSRF) и отказ на чужой `manticore_session` | **PASS** (живой стек + pytest) |
| `S4_INDEPENDENT_LOCAL_REVOCATION` | `REQ-23-02` | Отключение пользователя в Manticore (`is_active=0`, `session_version+1`) обрывает доступ в Manticore (`302`), не затрагивая Chimera (`200`) | **PASS** (живой стек + pytest) |
| `S5_IDP_DISABLE_AND_BACKCHANNEL_LOGOUT` | `REQ-23-03` | Отключение в IdP + реальный Back-Channel Logout push завершают обе активные сессии, запрещают новый вход и пишут `auth.oidc_backchannel_logout` в обе БД | **PASS** (3 записи BCL в каждой БД) |
| `S6_RP_INITIATED_LOGOUT` | `REQ-23-01` | `POST /logout` (с CSRF) + RP-Initiated Logout завершают сессию приложения и IdP с возвратом на `/login?logged_out=1`; следующий вход снова требует пароль | **PASS** |
| `S7_WINDOWS_REMOTE_LIVE_TLS` | `REQ-23-04` | `probe_https_server`, `fetch_server_oidc_origin` (отказ на недоверенный CA) и `NavigationPolicy` против живой Chimera по TLS 1.2+; отсутствие локальной SQLite | **PASS** (живой стек + pytest) |
| `S8_IDP_DOWN_FAIL_CLOSED_AND_LOCAL` | `REQ-23-05` | При остановленном IdP серверная Chimera сохраняет `/healthz` (`200`) и fail-closed на `/auth/oidc/login` (`302`); автономный `desktop-local` работает без сети | **PASS** (живой стек + pytest) |

## 4. Обнаруженные ограничения и нюансы эксплуатации

| Ограничение / нюанс | Влияние и рекомендация |
|---|---|
| Подтверждение выхода в Keycloak 26.2 без `id_token_hint` | Чтобы не передавать `id_token` в URL, при `RP-Initiated Logout` Keycloak 26.2 возвращает форму подтверждения выхода (`200`, поле `confirmLogout=Yes`). Сценарий `verify_sso_e2e.py` поддерживает оба варианта ответа; в браузере пользователь подтверждает выход на экране IdP. |
| Доверие сертификатам для Back-Channel Logout | Keycloak должен доверять TLS-сертификатам Manticore и Chimera (`KC_TRUSTSTORE_PATHS`) и иметь сетевую маршрутизацию до `/auth/oidc/backchannel-logout` обоих сервисов; иначе отзыв сработает только по истечении сессии или локальной блокировке. |
| Системный HTTP/HTTPS-прокси на Windows | Если на рабочей станции включён системный прокси (например, локальный прокси-клиент), внутренние домены Chimera, Manticore и IdP должны быть внесены в исключения прокси / `NO_PROXY`, иначе строгая TLS-проверка `probe_https_server` завершится отказом. |
| Короткий TTL токена администратора Keycloak | Стандартный `access_token` клиента `admin-cli` в realm `master` живёт 60 с; при запуске `verify_sso_e2e.py` получайте `SSO_E2E_KC_ADMIN_TOKEN` непосредственно перед проверкой `S5`. |
| Интерактивное окно WebView2 в `Chimera.exe` | Автоматизированно проверены Chrome CDP и Python-слой Windows Remote (`probe_https_server`, `fetch_server_oidc_origin`, `NavigationPolicy`, `DesktopController`). Ручной прогон живого интерактивного окна WebView2 внутри упакованного `Chimera.exe` с GPO/корпоративным CA остаётся в чеклисте приёмки (`NOT TESTED`). |
| Устаревающее предупреждение `authlib.jose` | `Authlib 1.10.0` выводит `AuthlibDeprecationWarning` (модуль совместим до `2.0.0`, ограничено `Authlib>=1.6,<2.0`). Переход на `joserfc` выносится в отдельную плановую задачу. |

## 5. Чеклист ручной приёмки

- [ ] В одном браузере сотрудник проходит общий вход в обе системы без второго
  ввода пароля при действующей сессии IdP.
- [ ] Права в Chimera и Manticore различаются корректно.
- [ ] Заблокированный тестовый пользователь не может получить новую сессию.
- [ ] Отзыв локальной роли ограничивает доступ только в соответствующем
  приложении.
- [ ] Windows Remote (`Chimera.exe`, WebView2) с установленным корневым CA в
  корпоративной сети проходит OIDC-вход по HTTPS без обхода TLS и не создаёт
  локальную SQLite.
- [ ] Windows Local (`desktop-local`) запускается и работает по локальному
  паролю при недоступном IdP.

## 6. План отката

Этап 23 не изменяет схемы БД и бизнес-код Chimera или Manticore.

- Для удаления только новых артефактов проверки достаточно откатить коммит
  Этапа 23 в ветке разработки (`git revert <commit>`).
- Для оперативного отключения SSO в серверной Chimera (без потери данных и
  привязок `user_identities`) задайте `OIDC_AUTH_MODE=local`,
  `BREAK_GLASS_ENABLED=false` и перезапустите сервис (см.
  [docs/oidc-server-chimera.md](oidc-server-chimera.md#6-миграция-и-план-отката-alembic-0002)).
- Для оперативного отключения SSO в серверной Manticore задайте
  `MANTICORE_AUTH_MODE=local`, `BREAK_GLASS_ENABLED=false` и перезапустите
  сервис.
