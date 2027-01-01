# Этап 20 · Изолированный IdP для тестовой сети (Keycloak 26.2)

Ветка `stage-20-idp-test`, база `360abf8` (`main` после merge PR #36 / Этапа 19).
Код авторизации Chimera (`chimera/`), миграция Alembic `0001`, существующие `deploy/docker-compose.yml` / `deploy/docker-compose.https.yml` и `.github/workflows/ci.yml` **не изменялись**.
Соседний репозиторий `UnicornisIT/manticore` **не изменялся**.
Секреты, пароли, токены, приватные ключи и реальные БД в репозиторий не добавлялись.
Push и merge в `main` не выполнялись.

## Что реализовано

1. **Изолированный стек тестового IdP (`deploy/idp/` и `deploy/systemd/`)**:
   - `deploy/idp/docker-compose.yml` (`name: chimera-idp-test`):
     - `idp_db` (`postgres:16`, том `idp_pgdata`, только внутренняя сеть `idp_backend: internal: true`, без `ports`);
     - `keycloak` (`quay.io/keycloak/keycloak:26.2`, `command: ["start", "--import-realm"]` без `start-dev`, сети `idp_backend` + `idp_frontend`, без `ports`, `expose: ["8080", "9000"]`, `KC_HOSTNAME_STRICT: "true"`, `KC_HEALTH_ENABLED: "true"`, `KC_METRICS_ENABLED: "false"`, healthcheck на `http://127.0.0.1:9000/health/ready` через `/dev/tcp`);
     - `idp_nginx` (`nginx:1.27-alpine`, только сеть `idp_frontend`, `NGINX_ENVSUBST_FILTER: "^IDP_"`, монтирования `:ro`, healthcheck на `http://127.0.0.1:8080/healthz`);
     - `restart: unless-stopped` и ротация логов `json-file` (`max-size: 10m`, `max-file: 5`).
   - `deploy/idp/nginx-idp-https.conf.template`: HTTPS (TLS 1.2/1.3, `http2 on`, `ssl_session_tickets off`), `301`-редирект с HTTP на HTTPS, увеличенные `proxy_buffer_size` / `proxy_buffers` для OIDC/Keycloak, блокировка внешних `^/(health|metrics)` (`404`), loopback `127.0.0.1:8080/healthz` → `http://keycloak:9000/health/ready`.
   - `deploy/idp/realm-chimera-test.template.json`: шаблон realm `chimera-test` **без секретов и пользователей** (`users: []`, `registrationAllowed: false`, `loginWithEmailAllowed: false`, `verifyEmail: false`, `bruteForceProtected: true`, русская локаль), с двумя независимыми конфиденциальными клиентами `chimera-server` и `manticore-server` (обязательный `PKCE S256`, отключены Implicit / Direct Access Grants / Service Accounts, `fullScopeAllowed: false`, точные HTTPS `redirectUris` и `post.logout.redirect.uris` без wildcard, `RS256`).
   - `deploy/idp/idp.env.example`: шаблон настроек (без ведущей точки, все поля секретов/паролей пусты) с командами генерации случайных значений.
   - `deploy/systemd/chimera-idp-test.service`: systemd unit для автоматического запуска тестового стека IdP.

2. **Read-only валидатор и безопасный рендер realm (`scripts/check_idp_deploy.py`)**:
   - Проверяет попарную уникальность и корректность DNS-имён (`IDP_SERVER_NAME`, `CHIMERA_SERVER_NAME`, `MANTICORE_SERVER_NAME` — без `localhost` и wildcard), порты и суффиксы, стойкость паролей и **различие** `CHIMERA_OIDC_CLIENT_SECRET` / `MANTICORE_OIDC_CLIENT_SECRET`, размещение сертификата/ключа/отрендеренного realm **вне репозитория** и TLS-пару (`--check-cert-files`).
   - Рендерит `--render-realm <path>` во внешний файл (POSIX права `0600`, отказ на симлинки и пути внутри репозитория, проверка отсутствия остаточных `__...__` маркеров).
   - Никогда не выводит значения секретов, паролей и ключей.

3. **Runbook и документация (`docs/idp-test-deploy.md`)**:
   - Пошаговая инструкция развёртывания только для TEST-контура (DNS, TLS внутреннего CA, `idp.env`, запуск Compose, проверка изоляции портов и `OIDC Discovery` с `--cacert`).
   - Воспроизводимые команды `kcadm.sh` для создания 4 вымышленных пользователей (`test.shared`, `test.noemail` для `MIG-06`, `test.chimera.only`, `test.manticore.only`), получения `sub`, немедленной блокировки (`enabled=false`) и отзыва сессий.
   - Процедура резервного копирования (`pg_dump -U keycloak -Fc keycloak`, декларативный экспорт realm без секретов, отдельное хранение `idp.env` и TLS) и тестового восстановления с обязательной **сверкой `sub`**.
   - Обновлены перекрёстные ссылки в `docs/project-structure.md` и `docs/deployment.md`.

4. **Автотесты (`tests/test_idp_deploy.py`)**:
   - 9 новых тестов, покрывающих контракты Compose, nginx, realm JSON, `idp.env.example`, systemd unit, runbook, валидатор `scripts/check_idp_deploy.py`, рендер realm и коды возврата CLI.

## Выполненные проверки (PASS / FAIL)

| Команда / проверка | Статус | Детали |
|---|---|---|
| Проверка отсутствия атрибуции инструментов разработки | **PASS** | `ATTRIBUTION_HITS=0` (повторно проверяется и для `REPORT.md`) |
| `.venv\Scripts\python.exe scripts/check_forbidden_files.py <новые и изменённые файлы>` | **PASS** | `FORBIDDEN_CHK=0` |
| `.venv\Scripts\ruff.exe format --check .` | **PASS** | 146 files already formatted |
| `.venv\Scripts\ruff.exe check .` | **PASS** | All checks passed! |
| `.venv\Scripts\mypy.exe` | **PASS** | Success: no issues found in 72 source files |
| `.venv\Scripts\mypy.exe --platform linux` | **PASS** | Success: no issues found in 72 source files |
| `.venv\Scripts\python.exe sync_app_metadata.py --check` | **PASS** | `META_CHK=0` |
| `git diff --check` | **PASS** | `DIFF_CHK=0` |
| `git -C ..\manticore status --short` | **PASS** | чисто (`MANTICORE_STAT=0`) |
| `.venv\Scripts\pytest.exe -q tests/test_idp_deploy.py tests/test_server_deploy.py` | **PASS** | 32 passed, 1 skipped (PostgreSQL WSGI) in 26.82s |
| `.venv\Scripts\pytest.exe -q` (SQLite, в песочнице) | **PASS** (кроме 7 NTFS-тестов песочницы) | 536 passed, 8 skipped (3 PostgreSQL 16 + 5 junction), 7 failed только в NTFS/junction/ACL тестах (`test_dev_test_env.py` — 4, `test_local_profile.py` — 3) |
| `.venv\Scripts\pytest.exe --chimera-postgres -q` (локальный PostgreSQL 16.16, вне песочницы) | **PASS** | 550 passed, 1 skipped (`CHIMERA_STAGE02_TEST_POSTGRES=1`) in 473.96s |
| Живой E2E в **WSL 2 Ubuntu 24.04 + Docker Engine 29.10.2 + Compose v5.8.1** (`smoke-idp.sh`) | **PASS** (7/7) | `check_idp_deploy` + TLS + рендер realm (`1000:1000`, `0600`); все 3 контейнера `healthy` (`idp_db`, `keycloak:26.2.5`, `idp_nginx:1.27`); `REQ-20-01` (0 портов у `idp_db`/`keycloak`); `REQ-20-02` (HTTPS Discovery `200`, точный `issuer` + `S256`, HTTP→`301`, `/metrics`=`404`, `/health/ready`=`404`); `REQ-20-03/04/05` (оба клиента: PKCE `S256`→`200`, без PKCE→`302 invalid_request`, сторонний `redirect_uri`→`400`); `REQ-20-07` (`kcadm.sh`: создание `test.shared`/`test.noemail`, блокировка `enabled=false` + `/logout`); `REQ-20-08` (`pg_dump`/`pg_restore`: удаление `test.shared` и восстановление с побайтовым совпадением `sub` UUID для обоих пользователей); стек и `/tmp/chimera-idp-smoke` полностью очищены |

### Исправления, выявленные при живом запуске в Docker

- В `deploy/idp/docker-compose.yml` увеличен healthcheck контейнера `keycloak` (`start_period: 120s`, `retries: 24` вместо `60s` / `10`), так как первый холодный старт `keycloak:26.2` выполняет Quarkus augmentation (~56 с) и инициализацию схемы Liquibase (~120 с).
- В `docs/idp-test-deploy.md` добавлена команда `sudo chown 1000:1000 /etc/chimera-idp/realm-chimera-test.json` (контейнер `keycloak:26.2` работает от UID `1000` и требует право чтения на файл `0600`).

## Невыполненные проверки (NOT TESTED)

- **NOT TESTED:** Проверка HTTPS Discovery с **отдельного физического Windows-клиента** в корпоративной LAN через доменный DNS и корневой сертификат внутреннего CA, развёрнутый через GPO/certlm.msc (живой тест выполнен локально в WSL 2 через `--cacert` и `--resolve`).
- **NOT TESTED:** Работа `chimera-idp-test.service` после перезагрузки отдельной Linux VM Hyper-V (локально проверен запуск через `docker compose` в WSL 2 с `systemd`).

## Инструкция ручной проверки на Linux VM

Выполните шаги 1–6 из [docs/idp-test-deploy.md](../../idp-test-deploy.md):
- [ ] Подготовлены 3 разных внутренних DNS-имени и сертификат внутреннего CA для `idp-test.lan.example` вне репозитория.
- [ ] Команда `python3 -m scripts.check_idp_deploy --env-file /etc/chimera-idp/idp.env --check-cert-files --render-realm /etc/chimera-idp/realm-chimera-test.json` завершилась с кодом `0`.
- [ ] Контейнеры `idp_db`, `keycloak`, `idp_nginx` поднялись в состоянии `healthy`; у `idp_db` и `keycloak` нет опубликованных портов; `/metrics` и `/health/ready` возвращают `404` снаружи.
- [ ] Discovery URL открывается по HTTPS с `--cacert` без `-k`/`--insecure`.
- [ ] Создан и заблокирован синтетический пользователь (`enabled=false` + `logout`), проверен `pg_dump` / `pg_restore` с совпадением `sub`.

## Добавленные и изменённые файлы

- Добавлены:
  - `deploy/idp/docker-compose.yml`
  - `deploy/idp/nginx-idp-https.conf.template`
  - `deploy/idp/realm-chimera-test.template.json`
  - `deploy/idp/idp.env.example`
  - `deploy/systemd/chimera-idp-test.service`
  - `scripts/check_idp_deploy.py`
  - `docs/idp-test-deploy.md`
  - `tests/test_idp_deploy.py`
  - `docs/planning/stage-20/REPORT.md`
- Изменены:
  - `docs/project-structure.md`
  - `docs/deployment.md`

## Риски и план отката

- **Основной риск:** первый холодный старт `keycloak:26.2` на слабом CPU занимает ~2–3 минуты (покрыто `start_period: 120s`, `retries: 24`). При развёртывании на отдельной Linux VM Hyper-V потребуется дополнительно проверить доступ с Windows-клиентов по корпоративному DNS и GPO CA.
- **Откат:** удаление ветки `stage-20-idp-test` или `git revert` коммита этапа. Действующие сервисы Chimera, Manticore и схема БД (`0001`) не затронуты.
