# Изолированный тестовый IdP (Keycloak 26.2) в LAN

> [!IMPORTANT]
> Это воспроизводимый runbook **только для тестового контура** (Linux VM в LAN).
> Не подключайте к нему реальные базы данных Chimera/Manticore и не меняйте
> боевые endpoints. Работоспособность HTTPS и OIDC нельзя считать подтверждённой,
> пока стек не запущен и не проверен с клиентов на реальной Linux VM.

Архитектура соответствует принятому [ADR-0002](adr/ADR-0002-oidc-sso-server-manticore.md)
и требованиям `REQ-20-01`..`REQ-20-09` ([STAGE_20_22_REQUIREMENTS.md](planning/stage-19/STAGE_20_22_REQUIREMENTS.md)).

## Топология

```text
Браузеры / Windows-клиенты в тестовой LAN
    │
    │ HTTPS :443 (TLS 1.2/1.3, сертификат внутреннего CA)
    ▼
Linux VM (Ubuntu 24.04 LTS, Docker Engine + Compose plugin)
    ├── idp_nginx (nginx:1.27-alpine) ── сеть idp_frontend ──► :443 (и опц. :80 → 301)
    ├── keycloak (quay.io/keycloak/keycloak:26.2, start --import-realm)
    │       └── сети idp_frontend + idp_backend (БЕЗ опубликованных ports)
    └── idp_db (postgres:16, том idp_pgdata)
            └── сеть idp_backend (internal: true, БЕЗ ports)
```

Гарантии изоляции:

- Выделенная БД PostgreSQL 16 (`keycloak`) не связана с БД Chimera и Manticore.
- Ни `idp_db`, ни `keycloak` не публикуют порты на хосте; `idp_backend` объявлена как `internal: true`.
- Служебные endpoints `/health*` и `/metrics*` закрыты на внешнем HTTPS reverse proxy (`404`); healthcheck использует только loopback `127.0.0.1:8080/healthz` → `keycloak:9000/health/ready`.
- В репозитории нет паролей, `client_secret`, токенов, приватных ключей и реальных пользователей.

## 1. Подготовка внутреннего DNS и TLS-сертификата

1. Создайте три **различные** A-записи во внутреннем DNS:
   - `idp-test.lan.example` → IP Linux VM с тестовым IdP;
   - `chimera-test.lan.example` → IP тестового сервера Chimera;
   - `manticore-test.lan.example` → IP тестового сервера Manticore.
2. Выпустите сертификат внутреннего CA с точным `DNS:idp-test.lan.example` в `subjectAltName`.
3. Разместите файлы **вне репозитория**:
   - `/etc/chimera-idp/tls/fullchain.pem` (`0644`);
   - `/etc/chimera-idp/tls/privkey.pem` (`0600`, владелец `root:root`).
4. Установите корневой сертификат внутреннего CA в доверенное хранилище тестовых Windows-клиентов (`certlm.msc` или GPO).

## 2. Настройка `idp.env`, проверка и рендер realm

```bash
sudo install -d -m 0700 /etc/chimera-idp /etc/chimera-idp/tls
sudo cp /opt/chimera/deploy/idp/idp.env.example /etc/chimera-idp/idp.env
sudo chmod 600 /etc/chimera-idp/idp.env
```

Сгенерируйте 4 **разных** секрета и заполните `/etc/chimera-idp/idp.env` (не сохраняйте их в Git):

```bash
# IDP_POSTGRES_PASSWORD (≥ 16 символов)
python3 -c "import secrets; print(secrets.token_urlsafe(24))"
# KC_BOOTSTRAP_ADMIN_PASSWORD (≥ 14 символов, буквы + цифры/символы)
python3 -c "import secrets; print('Adm-' + secrets.token_urlsafe(18) + '-9')"
# CHIMERA_OIDC_CLIENT_SECRET (≥ 32 символов)
python3 -c "import secrets; print(secrets.token_urlsafe(48))"
# MANTICORE_OIDC_CLIENT_SECRET (≥ 32 символов, отличен от секрета Chimera)
python3 -c "import secrets; print(secrets.token_urlsafe(48))"
```

Выполните read-only проверку конфигурации, TLS-пары и безопасный рендер realm JSON во внешний файл:

```bash
cd /opt/chimera
sudo python3 -m scripts.check_idp_deploy \
  --env-file /etc/chimera-idp/idp.env \
  --check-cert-files \
  --render-realm /etc/chimera-idp/realm-chimera-test.json
sudo chown 1000:1000 /etc/chimera-idp/realm-chimera-test.json
sudo chmod 600 /etc/chimera-idp/realm-chimera-test.json
```

Отрендеренный `/etc/chimera-idp/realm-chimera-test.json` содержит два независимых конфиденциальных клиента:

- `chimera-server`: обязательный `PKCE S256`, отключены Implicit Flow и Direct Access Grants, точный `redirectUri` `https://<CHIMERA_SERVER_NAME>/auth/oidc/callback`, `post.logout.redirect.uris` `https://<CHIMERA_SERVER_NAME>/login?logged_out=1`.
- `manticore-server`: аналогичные строгие ограничения, точный `redirectUri` `https://<MANTICORE_SERVER_NAME>/auth/oidc/callback`, `post.logout.redirect.uris` `https://<MANTICORE_SERVER_NAME>/login?logged_out=1`.

## 3. Запуск стека и проверка изоляции

```bash
cd /opt/chimera
sudo docker compose -f deploy/idp/docker-compose.yml --env-file /etc/chimera-idp/idp.env up -d --wait
sudo docker compose -f deploy/idp/docker-compose.yml --env-file /etc/chimera-idp/idp.env ps
```

При необходимости включите автозапуск после перезагрузки VM:

```bash
sudo cp /opt/chimera/deploy/systemd/chimera-idp-test.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable chimera-idp-test.service
```

Проверьте, что `idp_db` и `keycloak` не публикуют порты:

```bash
for svc in idp_db keycloak; do
  cid=$(sudo docker compose -f deploy/idp/docker-compose.yml --env-file /etc/chimera-idp/idp.env ps -q "$svc")
  sudo docker inspect -f '{{.Name}}: {{range $p, $conf := .NetworkSettings.Ports}}{{if $conf}}{{$p}} {{end}}{{end}}' "$cid"
done
# После двоеточия не должно быть ни одного порта.
```

Проверьте OIDC Discovery с доверием к внутреннему CA (без отключения TLS-проверки):

```bash
curl -sSf --cacert /etc/chimera-idp/tls/ca.pem \
  https://idp-test.lan.example/realms/chimera-test/.well-known/openid-configuration | head -c 400
```

Проверьте, что `/metrics` и `/health/ready` недоступны извне (`404`):

```bash
curl -sS --cacert /etc/chimera-idp/tls/ca.pem -o /dev/null -w '%{http_code}\n' \
  https://idp-test.lan.example/metrics
curl -sS --cacert /etc/chimera-idp/tls/ca.pem -o /dev/null -w '%{http_code}\n' \
  https://idp-test.lan.example/health/ready
```

После первого входа в консоль администратора (`https://idp-test.lan.example/admin`) создайте именную учётную запись администратора IdP, отключите/удалите временную `idp-admin` и удалите `KC_BOOTSTRAP_ADMIN_PASSWORD` из `/etc/chimera-idp/idp.env`.

## 4. Синтетические тестовые пользователи (`kcadm.sh`)

> Все учётные записи ниже — **вымышленные**. Никогда не используйте реальные ФИО, почты или пароли сотрудников на тестовом стенде.

Войдите в `kcadm.sh` внутри контейнера `keycloak`:

```bash
KC="sudo docker compose -f deploy/idp/docker-compose.yml --env-file /etc/chimera-idp/idp.env exec -T keycloak /opt/keycloak/bin/kcadm.sh"
$KC config credentials --server http://127.0.0.1:8080 --realm master --user idp-admin
```

Создайте 4 синтетических пользователей (пароль вводится интерактивно или задаётся временным с обязательной сменой при первом входе `temporary=true`):

| Логин | Назначение | Email |
|---|---|---|
| `test.shared` | Общий тестовый сотрудник для обоих приложений | `test.shared@lan.example` |
| `test.noemail` | Проверка сценария `MIG-06` (без email) | *отсутствует* |
| `test.chimera.only` | Доступ только в Chimera (в Manticore → fail-closed) | `test.chimera@lan.example` |
| `test.manticore.only` | Доступ только в Manticore (в Chimera → fail-closed) | `test.manticore@lan.example` |

Пример создания пользователя и вывода его неизменяемого `sub` (UUID):

```bash
$KC create users -r chimera-test \
  -s username=test.shared -s enabled=true \
  -s firstName=Тест -s lastName=Общий \
  -s email=test.shared@lan.example -s emailVerified=false
$KC set-password -r chimera-test --username test.shared --new-password '<временный_пароль>' --temporary

# Пользователь без email (сценарий MIG-06):
$KC create users -r chimera-test \
  -s username=test.noemail -s enabled=true \
  -s firstName=Тест -s lastName=БезПочты
$KC set-password -r chimera-test --username test.noemail --new-password '<временный_пароль>' --temporary

# Получить стабильный sub (поле id) для ручной привязки и контроля восстановления:
$KC get users -r chimera-test -q username=test.shared --fields id,username,enabled
```

**Немедленная блокировка и отзыв всех сессий тестового пользователя:**

```bash
USER_ID="$($KC get users -r chimera-test -q username=test.shared --fields id | python3 -c "import json,sys; print(json.load(sys.stdin)[0]['id'])")"
$KC update "users/${USER_ID}" -r chimera-test -s enabled=false
$KC create "users/${USER_ID}/logout" -r chimera-test
```

Для проверки повторного включения верните `enabled=true`.

## 5. Резервное копирование и восстановление с сохранением `sub`

> [!WARNING]
> **Критично:** повторное создание пользователей вручную сгенерирует новые UUID `sub`
> и разорвёт все привязки `(issuer, sub)` в Chimera и Manticore. Основным источником
> резервной копии IdP является именно **дамп PostgreSQL `keycloak`**.

### Резервное копирование

1. Дамп БД PostgreSQL `keycloak`:

   ```bash
   mkdir -p /var/backups/chimera-idp
   chmod 700 /var/backups/chimera-idp
   sudo docker compose -f deploy/idp/docker-compose.yml --env-file /etc/chimera-idp/idp.env \
     exec -T idp_db pg_dump -U keycloak -Fc keycloak \
     > "/var/backups/chimera-idp/keycloak-$(date +%Y%m%d-%H%M%S).dump"
   ```

2. Декларативный экспорт realm **без секретов** (для аудита и сравнения настроек):

   ```bash
   sudo docker compose -f deploy/idp/docker-compose.yml --env-file /etc/chimera-idp/idp.env \
     exec -T keycloak /opt/keycloak/bin/kc.sh export \
     --file /tmp/realm-export.json --realm chimera-test --users skip
   ```

   *(В экспортированном файле удалите/обнулите поля `secret`, если копируете его вне зашифрованного сейфа.)*

3. **Отдельно** (в защищённом хранилище/сейфе) храните копии `/etc/chimera-idp/idp.env` и TLS-файлов `/etc/chimera-idp/tls/`.

### Восстановление и сверка `sub`

1. Перед тестом восстановления сохраните контрольный список `id` (`sub`) синтетических пользователей из `kcadm.sh get users`.
2. На чистом тестовом экземпляре восстановите дамп БД:

   ```bash
   sudo docker compose -f deploy/idp/docker-compose.yml --env-file /etc/chimera-idp/idp.env \
     exec -T idp_db pg_restore --clean --if-exists --no-owner -U keycloak -d keycloak \
     < /var/backups/chimera-idp/keycloak-<дата>.dump
   sudo docker compose -f deploy/idp/docker-compose.yml --env-file /etc/chimera-idp/idp.env restart keycloak
   ```

3. Повторно выполните `kcadm.sh get users -r chimera-test --fields id,username,enabled` и убедитесь, что значения `id` (`sub`) **совпадают байт в байт**.

## 6. Чек-лист ручной приёмки на Linux VM (`REQ-20-01`..`REQ-20-09`)

- [ ] `https://idp-test.lan.example/realms/chimera-test/.well-known/openid-configuration` открывается с Windows-клиента без предупреждений TLS.
- [ ] В realm зарегистрированы два отдельных конфиденциальных клиента `chimera-server` и `manticore-server` с обязательным `PKCE S256` и точными HTTPS `redirect_uri`.
- [ ] Запрос авторизации без `code_challenge` или со сторонним `redirect_uri` отклоняется.
- [ ] Порты `idp_db` и `keycloak` не опубликованы на хосте; `/metrics` и `/health/ready` возвращают `404` снаружи.
- [ ] Синтетический пользователь `test.shared` создан, его `sub` зафиксирован, блокировка (`enabled=false`) и отзыв сессий работают.
- [ ] Выполнено тестовое восстановление `pg_dump -Fc keycloak` с подтверждённым совпадением `sub`.
- [ ] В Git нет паролей, `client_secret`, токенов, приватных ключей и отрендеренного `realm-chimera-test.json`.
