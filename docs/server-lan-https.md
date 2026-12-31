# Тестовый сервер Chimera: PostgreSQL 16 в LAN через HTTPS

> [!IMPORTANT]
> Это инструкция для **тестовой** серверной конфигурации в локальной сети
> (Linux VM под Hyper-V на Windows Server или Windows Pro). Не выполняйте эти
> команды на продуктивном сервере. **HTTPS нельзя считать работоспособным**,
> пока конфигурация не проверена на реальном TLS-стенде с клиентами в LAN.

## Архитектура тестового стенда

```text
Windows-клиенты в LAN (браузер / Windows Desktop в режиме Remote)
    │
    │ HTTPS :443 (TLS 1.2/1.3, проверенный сертификат внутреннего CA)
    ▼
Хост Windows Server / Windows Pro (Hyper-V, запуск VM через службу vmms)
    └── Linux VM (Ubuntu 24.04 LTS, systemd, Docker Engine + Compose plugin)
        ├── nginx (1.27-alpine)  ── сеть frontend ──► порты :443 (и опц. :80 → 301)
        ├── app (gunicorn + Chimera, CHIMERA_MODE=server) ── сети frontend + backend
        └── db (postgres:16, том pgdata) ── сеть backend (internal: true), БЕЗ ports
```

Ключевые гарантии архитектуры:

- **Нет прямого доступа к PostgreSQL из LAN:** у сервиса `db` отсутствуют
  пробросы `ports`, сеть `backend` объявлена как `internal: true`, а `nginx`
  не подключён к `backend`. Windows-клиент подключается только к HTTPS-адресу
  веб-сервера Chimera.
- **Нет SQLite fallback на сервере:** в `deploy/docker-compose.yml` жёстко
  заданы `CHIMERA_MODE: server`, обязательный `DATABASE_URL` на PostgreSQL 16
  и `SESSION_COOKIE_SECURE: "true"`.
- **Независимость от входа Windows-пользователя:** Linux VM запускается
  службой Hyper-V (`vmms`), Docker и контейнеры поднимаются автоматически с
  политикой `restart: unless-stopped` (и опциональным systemd unit).
- **Все административные разделы `/admin/*` закрыты авторизацией** и проверкой
  прав. Публично доступна только минимальная проба `/healthz` (`{"status":"ok"}`
  или `503 {"status":"unavailable"}` без версий, путей и трассировок).

## 1. Подготовка Linux VM на Hyper-V

Ориентиры для пилотного контура (до ~300 студентов, уточняются нагрузочными
испытаниями): **4 vCPU**, **8–12 ГБ RAM**, **SSD от 100 ГБ**.

1. Создайте виртуальную машину Generation 2 с Ubuntu Server 24.04 LTS,
   подключите к внешнему виртуальному коммутатору (External Virtual Switch) и
   закрепите статический IP или DHCP-резервирование.
2. На хосте Windows Server / Windows Pro (PowerShell от администратора)
   настройте автоматический запуск и корректное завершение VM **без входа
   пользователя Windows**:

   ```powershell
   Set-VM -Name "chimera-test-vm" -AutomaticStartAction Start -AutomaticStartDelay 15 -AutomaticStopAction ShutDown
   ```

3. Внутри Linux VM включите базовые службы (при желании добавьте
   `deploy/systemd/chimera-compose.service` после шага 5):

   ```bash
   sudo apt-get update && sudo apt-get install -y ca-certificates curl gnupg openssh-server ufw
   ```

## 2. Установка Docker Engine и Compose plugin (Ubuntu 24.04 LTS)

```bash
sudo install -m 0755 -d /etc/apt/keyrings
curl -fsSL https://download.docker.com/linux/ubuntu/gpg | sudo gpg --dearmor -o /etc/apt/keyrings/docker.gpg
sudo chmod a+r /etc/apt/keyrings/docker.gpg
echo \
  "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.gpg] https://download.docker.com/linux/ubuntu \
  $(. /etc/os-release && echo "$VERSION_CODENAME") stable" | \
  sudo tee /etc/apt/sources.list.d/docker.list > /dev/null
sudo apt-get update
sudo apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
sudo systemctl enable --now docker containerd
docker --version && docker compose version
```

Для повседневного администрирования без `root` можно добавить сервисного
администратора в группу `docker` (учтите, что членство в группе `docker`
эквивалентно правам `root` на хосте).

## 3. Чек-лист внутреннего DNS, TLS-сертификатов и фаервола

### Внутренний DNS

- [ ] Создана A-запись во внутреннем DNS, например `chimera-test.lan.example` →
  статический IP Linux VM.
- [ ] С каждого тестового Windows-клиента имя разрешается в нужный IP
  (`Resolve-DnsName chimera-test.lan.example`).
- [ ] Не используйте `localhost`, голый IP без SAN или временные имена в
  `/etc/hosts` вместо DNS при приёмке LAN.

### TLS-сертификат (внутренний CA)

- [ ] Выпущен сертификат от внутреннего корпоративного/тестового CA (не
  используйте самоподписанный сертификат без настроенного доверия и не
  отключайте проверку TLS в браузере или Windows-клиенте).
- [ ] В расширении `subjectAltName` сертификата указано точное `DNS`-имя из
  `CHIMERA_SERVER_NAME`.
- [ ] Файлы размещены **вне репозитория**, например:
  - `/etc/chimera/tls/fullchain.pem` (`0644`)
  - `/etc/chimera/tls/privkey.pem` (`0600`, владелец `root:root`)
- [ ] Корневой сертификат внутреннего CA установлен в хранилище **«Доверенные
  корневые центры сертификации»** локального компьютера на Windows-клиентах
  (`certlm.msc` или GPO).
- [ ] Проверен срок действия и план обновления сертификата до истечения.

### Фаервол (`ufw` в Linux VM) и сетевая изоляция

- [ ] Открыт только `443/tcp` из целевой подсети LAN.
- [ ] Порт `80/tcp` либо оставлен закрытым (`HTTP_BIND=127.0.0.1` — HTTP
  полностью отключён в LAN), либо открыт только для `301`-редиректа на HTTPS
  (`HTTP_BIND=0.0.0.0`).
- [ ] Порт `22/tcp` (SSH) ограничен подсетью администраторов.
- [ ] Порты `5432/tcp` (PostgreSQL), `8000/tcp` (Gunicorn) и `8080/tcp`
  (внутренний healthcheck nginx) **закрыты и не опубликованы** в Compose.

> [!NOTE]
> Docker добавляет правила `iptables` в цепочку `DOCKER` в обход `ufw` для
> портов из `ports:`. Поэтому главная защита БД и приложения — **отсутствие
> `ports:` у `db` и `app`** плюс изолированная сеть `backend: internal: true`.
> При необходимости ограничивайте опубликованный порт nginx через
> `HTTPS_BIND` или правила `DOCKER-USER`.

Пример настройки `ufw` (подставьте реальную подсеть LAN и админскую подсеть):

```bash
sudo ufw default deny incoming
sudo ufw default allow outgoing
sudo ufw allow from 10.0.10.0/24 to any port 22 proto tcp
sudo ufw allow from 10.0.0.0/16 to any port 443 proto tcp
# Опционально, только если нужен HTTP → HTTPS редирект в LAN:
# sudo ufw allow from 10.0.0.0/16 to any port 80 proto tcp
sudo ufw enable
sudo ufw status verbose
```

## 4. Настройка `.env` и предпусковая проверка

Разместите репозиторий в `/opt/chimera`, скопируйте `.env.example` в `.env` и
сгенерируйте уникальные секреты:

```bash
sudo mkdir -p /opt/chimera /etc/chimera/tls
# (клонируйте репозиторий Chimera в /opt/chimera)
cd /opt/chimera
cp .env.example .env
chmod 600 .env
```

Генерация секретов (не коммитьте `.env` и сохраните копию
`DATA_ENCRYPTION_KEY` отдельно от бэкапов):

```bash
python3 -c "import secrets; print(secrets.token_urlsafe(48))"
python3 -c "import base64, os; print(base64.urlsafe_b64encode(os.urandom(32)).decode())"
python3 -c "import secrets; print(secrets.token_urlsafe(24))"
```

Обязательные параметры `.env` для тестового LAN-сервера:

```dotenv
CHIMERA_MODE=server
POSTGRES_DB=chimera
POSTGRES_USER=chimera
POSTGRES_PASSWORD=<стойкий_пароль_БД>
DATABASE_URL=postgresql+psycopg://chimera:<пароль_БД_в_percent_encoding>@db:5432/chimera
SECRET_KEY=<случайный_ключ_от_32_символов>
DATA_ENCRYPTION_KEY=<ключ_Fernet>
CHIMERA_DATA_DIR=/var/lib/chimera
SESSION_COOKIE_SECURE=true
ENABLE_HSTS=false

ADMIN_DEFAULT_USERNAME=admin
ADMIN_DEFAULT_PASSWORD=<временный_сложный_пароль_смените_при_первом_входе>
CHIMERA_DEFAULT_ORG_NAME=Тестовая организация Chimera
CHIMERA_DEFAULT_ORG_TYPE=college

CHIMERA_SERVER_NAME=chimera-test.lan.example
CHIMERA_HTTPS_PORT_SUFFIX=
HTTPS_BIND=0.0.0.0
HTTPS_PORT=443
# 127.0.0.1 отключает HTTP в LAN; 0.0.0.0 включает только 301-редирект на HTTPS.
HTTP_BIND=127.0.0.1
HTTP_PORT=80
TLS_CERT_PATH=/etc/chimera/tls/fullchain.pem
TLS_KEY_PATH=/etc/chimera/tls/privkey.pem
```

Если пароль БД содержит спецсимволы (`@`, `:`, `/`, `%`, `#` и т. п.),
закодируйте их для `DATABASE_URL` (percent-encoding). После заполнения `.env`
выполните read-only проверку (в окружении с установленными зависимостями):

```bash
python -m scripts.check_server_deploy --env-file .env --https --check-cert-files
```

## 5. Запуск, healthcheck, логи и автостарт

Сборка и запуск стека:

```bash
cd /opt/chimera
docker compose -f deploy/docker-compose.yml -f deploy/docker-compose.https.yml --env-file .env up -d --build --wait
```

Опциональный systemd unit для автоматического подъёма после перезагрузки VM:

```bash
sudo cp deploy/systemd/chimera-compose.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable chimera-compose.service
```

После первого успешного входа смените пароль администратора и удалите
`ADMIN_DEFAULT_PASSWORD` из `.env`. После подтверждения работы HTTPS с
клиентов можно включить `ENABLE_HSTS=true` и применить изменения повторным
`up -d`.

### Мониторинг и логи

Для всех трёх сервисов (`db`, `app`, `nginx`) настроены `healthcheck`,
`restart: unless-stopped` и ротация логов `json-file` (`max-size: 10m`,
`max-file: 5`).

```bash
docker compose -f deploy/docker-compose.yml -f deploy/docker-compose.https.yml --env-file .env ps
docker compose -f deploy/docker-compose.yml -f deploy/docker-compose.https.yml --env-file .env logs --tail=100 -f app nginx db
docker compose -f deploy/docker-compose.yml -f deploy/docker-compose.https.yml --env-file .env exec app python -m chimera status
```

Убедитесь, что `db` и `app` не публикуют порты на хосте:

```bash
for svc in db app; do
  cid=$(docker compose -f deploy/docker-compose.yml -f deploy/docker-compose.https.yml --env-file .env ps -q "$svc")
  docker inspect -f '{{.Name}}: {{range $p, $conf := .NetworkSettings.Ports}}{{if $conf}}{{$p}} {{end}}{{end}}' "$cid"
done
# После двоеточия для db и app не должно быть ни одного порта.
```

## 6. Многопользовательский доступ

- Gunicorn запускается в нескольких рабочих процессах (`GUNICORN_WORKERS=3`,
  `GUNICORN_THREADS=2` по умолчанию) с общим состоянием в PostgreSQL 16.
- Ограничение неудачных попыток входа и аудит хранятся в PostgreSQL и работают
  одинаково между воркерами.
- Для проверки откройте Chimera одновременно в двух отдельных браузерах /
  профилях (например, `admin` и `curator`): сессии, роли и организации не
  должны пересекаться, а в журнале аудита должны фиксироваться фактические
  пользователи и их клиентские IP-адреса.

## 7. Обновление сервера и откат

Установщик Windows Desktop **никогда** не используется на сервере. Порядок
обновления тестового сервера:

1. Создайте резервную копию PostgreSQL и зафиксируйте текущую ревизию кода:

   ```bash
   git rev-parse HEAD > /var/backups/chimera-prev-commit.txt
   docker compose -f deploy/docker-compose.yml -f deploy/docker-compose.https.yml --env-file .env \
     exec -T db pg_dump -U chimera -Fc chimera > /var/backups/chimera-$(date +%Y%m%d-%H%M%S).dump
   ```

2. Сохраните копию тома вложений `appdata` (и убедитесь, что
   `DATA_ENCRYPTION_KEY` сохранён отдельно).
3. Обновите код (`git pull`) и пересоберите стек:

   ```bash
   docker compose -f deploy/docker-compose.yml -f deploy/docker-compose.https.yml --env-file .env up -d --build --wait
   ```

4. Проверьте `status`, `/healthz` и вход по HTTPS.
5. **Откат:** остановите `app`, верните предыдущий коммит, при изменении схемы
   восстановите PostgreSQL через `pg_restore --clean --if-exists --no-owner`,
   затем снова выполните `up -d --build --wait`.

## 8. Чек-лист ручной приёмки в LAN (на реальном TLS-стенде)

Выполните с отдельного Windows-компьютера в локальной сети:

- [ ] `https://<CHIMERA_SERVER_NAME>/login` открывается в браузере без
  предупреждений о недоверенном сертификате (после установки доверия к CA).
- [ ] `curl.exe -sSI https://<CHIMERA_SERVER_NAME>/login` возвращает
  `HTTP/1.1 200` (или `HTTP/2 200`), заголовки `Content-Security-Policy`,
  `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff` и `Set-Cookie` с
  флагом `Secure`.
- [ ] `curl.exe -sS https://<CHIMERA_SERVER_NAME>/healthz` возвращает
  `{"status":"ok"}` без `Set-Cookie`, версий и внутренних путей.
- [ ] Вход по `http://<CHIMERA_SERVER_NAME>/login` либо недоступен
  (`HTTP_BIND=127.0.0.1`), либо возвращает `301` на
  `https://<CHIMERA_SERVER_NAME>/login`.
- [ ] Прямое подключение к PostgreSQL закрыто:
  `Test-NetConnection -ComputerName <CHIMERA_SERVER_NAME> -Port 5432`
  возвращает `TcpTestSucceeded : False`.
- [ ] Без авторизации `https://<CHIMERA_SERVER_NAME>/admin/` перенаправляет на
  `/login` (`302`).
- [ ] Работают одновременные сессии двух пользователей с разными ролями без
  пересечения прав и организаций.
- [ ] Windows Desktop клиент в режиме «Подключиться к серверу организации»
  принимает `https://<CHIMERA_SERVER_NAME>` и не создаёт локальную SQLite-БД.
- [ ] После полной перезагрузки Linux VM (и хоста Windows без входа
  пользователя) контейнеры поднимаются сами, тестовые данные сохраняются.
