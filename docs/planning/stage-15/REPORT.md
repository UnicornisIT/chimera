# Этап 15 · Сервер PostgreSQL 16 в LAN через HTTPS

Ветка `stage-15-postgres-https-server`, база `e8cfd48` (после merge PR #30 /
финализации Этапа 14). Миграция Alembic `0001` не изменялась. Репозиторий
Manticore не изменялся. Push и merge в `main`, публикация релизов и операции
на продуктивном сервере не выполнялись.

> [!IMPORTANT]
> Локальный PostgreSQL 16, Docker Engine и реальный Hyper-V Linux VM / LAN
> TLS-стенд в этой среде отсутствуют. **Работоспособность реального HTTPS в
> LAN не подтверждена** и должна быть проверена вручную по чек-листу в
> [docs/server-lan-https.md](../../server-lan-https.md).

## Что сделано

1. **Минимальный endpoint проверки готовности `/healthz`**:
   - [`chimera/web/main.py`](../../../chimera/web/main.py): добавлен `GET /healthz`
     (выполняет `SELECT 1`, возвращает `200 {"status": "ok"}` или
     `503 {"status": "unavailable"}` без версий, диалекта БД, путей, SQL,
     ревизии схемы и трассировок).
   - [`chimera/web/__init__.py`](../../../chimera/web/__init__.py): `/healthz`
     исключён из сессии, CSRF и перехвата `SETUP_PENDING`, но сохраняет
     защитные заголовки, `Cache-Control: no-store` и проверку loopback в
     `desktop-local`.
2. **Изолированный Docker Compose и HTTPS-overlay**:
   - [`deploy/Dockerfile`](../../../deploy/Dockerfile): `HEALTHCHECK` переведён
     на `http://127.0.0.1:8000/healthz`.
   - [`deploy/docker-compose.yml`](../../../deploy/docker-compose.yml):
     добавлены сети `backend` (`internal: true`) и `frontend`, якорь ротации
     логов `json-file` (`10m × 5`), `restart: unless-stopped` и `healthcheck`
     для `db`, `app`, `nginx`. `db` (`postgres:16`) остаётся без `ports` и
     только в `backend`; `app` (`CHIMERA_MODE=server`, обязательный
     `DATABASE_URL`, `SESSION_COOKIE_SECURE=true`, `CHIMERA_DATA_DIR=/var/lib/chimera`)
     без `ports`, только `expose: ["8000"]`; `nginx` слушает
     `${HTTP_BIND:-127.0.0.1}:${HTTP_PORT:-80}` и не входит в `backend`.
   - [`deploy/docker-compose.https.yml`](../../../deploy/docker-compose.https.yml):
     overlay для тестового LAN-стенда с HTTPS (порт `443`, без дублирования
     порта `80`, обязательные `CHIMERA_SERVER_NAME`, `TLS_CERT_PATH`,
     `TLS_KEY_PATH`, монтирование шаблона и сертификатов `:ro`,
     `NGINX_ENVSUBST_FILTER: "^CHIMERA_"`, `healthcheck` по loopback
     `http://127.0.0.1:8080/healthz` без обхода проверки TLS).
   - [`deploy/nginx.conf`](../../../deploy/nginx.conf),
     [`deploy/nginx-https-docker.conf.template`](../../../deploy/nginx-https-docker.conf.template),
     [`deploy/nginx-https.example.conf`](../../../deploy/nginx-https.example.conf):
     TLS 1.2/1.3, современные AEAD-шифры, `ssl_session_tickets off`,
     `301`-редирект с HTTP на фиксированное имя `CHIMERA_SERVER_NAME`,
     `X-Forwarded-For $remote_addr`, `X-Forwarded-Proto https`, единичные
     заголовки безопасности через `proxy_hide_header` + `add_header ... always`,
     отсутствие `listen [::]:` в Docker-шаблоне, отдельный loopback-сервер
     `127.0.0.1:8080` только для `/healthz`.
   - [`deploy/systemd/chimera-compose.service`](../../../deploy/systemd/chimera-compose.service):
     systemd unit для автозапуска стека в Linux VM без входа пользователя.
   - [`.env.example`](../../../.env.example): задокументированы переменные
     HTTPS-overlay (`CHIMERA_SERVER_NAME`, `CHIMERA_HTTPS_PORT_SUFFIX`,
     `HTTPS_BIND`, `HTTPS_PORT`, `HTTP_BIND`, `HTTP_PORT`, `TLS_CERT_PATH`,
     `TLS_KEY_PATH`).
3. **Read-only валидатор серверной конфигурации**:
   - [`scripts/check_server_deploy.py`](../../../scripts/check_server_deploy.py):
     проверяет явный `CHIMERA_MODE=server`, PostgreSQL URL (запрет SQLite),
     стойкость `POSTGRES_PASSWORD` и совпадение с `DATABASE_URL` для хоста `db`
     (с учётом percent-encoding), `SECRET_KEY`, `DATA_ENCRYPTION_KEY`,
     `SESSION_COOKIE_SECURE=true`, `APP_DEBUG=false`, `ADMIN_DEFAULT_PASSWORD`,
     а с флагами `--https --check-cert-files` — DNS-имя, порты, размещение
     сертификатов вне репозитория, срок действия, SAN, соответствие пары
     ключ/сертификат и POSIX-права ключа. Значения секретов не выводятся.
4. **Проверка HTTPS в CI (Ubuntu runner)**:
   - [`.github/workflows/ci.yml`](../../../.github/workflows/ci.yml): в job
     `docker` добавлены проверки `/healthz` (без `Set-Cookie`), редиректа
     `/admin/` → `/login`, отсутствия опубликованного порта `db:5432`, а также
     запуск `deploy/docker-compose.https.yml` с временным тестовым CA и
     проверкой через `curl --cacert` (без `-k`/`--insecure`), `301`-редиректом
     с HTTP и перезапуском стека.
5. **Документация**:
   - Создан [`docs/server-lan-https.md`](../../server-lan-https.md) (архитектура,
     Hyper-V VM с автозапуском без входа Windows-пользователя, установка Docker
     Engine + Compose, чек-лист внутреннего DNS/TLS/фаервола, `.env`,
     `healthcheck`/логи/ротация, многопользовательский доступ, обновление и
     откат, чек-лист ручной приёмки в LAN).
   - Обновлены ссылки в [`docs/deployment.md`](../../deployment.md),
     [`docs/installation.md`](../../installation.md),
     [`docs/project-structure.md`](../../project-structure.md).
6. **Автоматические тесты**:
   - Создан [`tests/test_server_deploy.py`](../../../tests/test_server_deploy.py)
     (24 теста: контракт YAML для Compose/nginx/Dockerfile/systemd/CI/docs,
     `/healthz` в норме/при сбое БД/на loopback в `desktop-local`, авторизация
     всех `/admin/*` маршрутов для анонима/`curator`/`viewer`/`admin`,
     `ProxyFix` + `Secure` cookie + `HSTS` + одновременные сессии трёх
     пользователей и аудит IP, live PostgreSQL 16 WSGI тест, проверки
     `scripts/check_server_deploy.py` включая синтетические X.509 сертификаты).

## Выполненные проверки (`PASS`)

| Проверка | Статус |
|---|---|
| `.venv\Scripts\ruff.exe format --check .` | **PASS** (128 files already formatted) |
| `.venv\Scripts\ruff.exe check .` | **PASS** (All checks passed!) |
| `.venv\Scripts\mypy.exe` | **PASS** (68 source files, 0 issues) |
| `.venv\Scripts\mypy.exe --platform linux` | **PASS** (68 source files, 0 issues) |
| `.venv\Scripts\python.exe sync_app_metadata.py --check` | **PASS** (exit 0) |
| `scripts/check_forbidden_files.py` (все tracked + новые файлы) | **PASS** (`FORBIDDEN_EXIT=0`) |
| `git diff --check` и проверка отсутствия атрибуции инструментов | **PASS** (`GIT_DIFF_CHECK=0`, `ATTRIBUTION_HITS=0`) |
| `pytest tests/test_server_deploy.py tests/test_config.py tests/test_platform.py tests/test_navigation.py tests/test_auth.py` | **PASS** (132 passed, 2 skipped PostgreSQL 16) |
| Полный `.venv\Scripts\pytest.exe` (в песочнице + 7 NTFS junction/hardlink/ACL тестов вне песочницы) | **PASS** (499 в песочнице + 3 `test_local_profile.py` + 4 `test_dev_test_env.py` = 506 passed, 8 skipped) |
| `git -C ...\manticore status --short` | **PASS** (чисто, exit 0) |

## Не выполнялось (`NOT TESTED`)

| Проверка | Статус |
|---|---|
| Live PostgreSQL 16 (`--chimera-postgres` и `test_wsgi_server_healthz_and_multiuser_on_live_postgres`, `test_server_wsgi_settings_on_live_postgres`, `test_dev_test_env.py` PostgreSQL) | **NOT TESTED** (локального PostgreSQL 16 нет; выполняется в Ubuntu CI) |
| Сборка и запуск Docker Compose (`base` + `https` overlay) и шаг `docker` в GitHub Actions | **NOT TESTED** (Docker не установлен локально; push в репозиторий не выполнялся) |
| Реальный Hyper-V Linux VM стенд в LAN: доверие к CA на Windows-клиентах, HTTPS без предупреждений, `HTTP → HTTPS` / отключение HTTP, недоступность порта `5432` из LAN, переживание перезагрузки VM без входа Windows-пользователя | **NOT TESTED** |
| 5 NTFS junction-проверок, пропущенных самим pytest в песочнице (`test_desktop_mode_chooser.py:426`, `test_desktop_packaging.py:177`, `test_desktop_update_trust.py:784`, `test_desktop_updater.py:703`, `test_local_profile.py:600`) | **NOT TESTED** |

## Краткая инструкция запуска тестового сервера (Linux VM)

Полная инструкция — в [docs/server-lan-https.md](../../server-lan-https.md):

1. Подготовить Ubuntu 24.04 LTS VM на Hyper-V (`AutomaticStartAction Start`),
   установить Docker Engine + Compose plugin.
2. Настроить внутренний DNS, выпустить TLS-сертификат с SAN от внутреннего CA
   вне репозитория (`0600` на ключ), установить CA в доверенные корни на
   тестовых Windows-клиентах, настроить `ufw` (`443/tcp`, опц. `80/tcp`,
   ограниченный `22/tcp`).
3. Заполнить `.env` (`CHIMERA_MODE=server`, явный `DATABASE_URL` на `db:5432`,
   `SECRET_KEY`, `DATA_ENCRYPTION_KEY`, `CHIMERA_SERVER_NAME`, `TLS_CERT_PATH`,
   `TLS_KEY_PATH`) и выполнить:
   `python -m scripts.check_server_deploy --env-file .env --https --check-cert-files`.
4. Запустить стек:
   `docker compose -f deploy/docker-compose.yml -f deploy/docker-compose.https.yml --env-file .env up -d --build --wait`.
5. Пройти чек-лист ручной приёмки в разделе 8 `docs/server-lan-https.md` с
   отдельного Windows-компьютера в LAN.

## Риски и план отката

- **Основной риск:** конфигурация `docker-compose.https.yml` и обновлённый
  job `docker` в `ci.yml` ещё не запускались на живом Docker-демоне и реальном
  LAN TLS-стенде — возможны мелкие расхождения окружения VM/прокси/CA.
- **Откат:** удалить ветку `stage-15-postgres-https-server` или выполнить
  `git revert` коммита этапа. Миграций БД нет, схема Alembic остаётся `0001`.
