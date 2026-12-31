# Установка и настройка

## Требования

- CPython **3.11** (ровно; 3.12 не поддерживается — совместимость с Manticore);
- для сервера — PostgreSQL 16 и клиент `pg_dump` той же версии;
- для Docker-установки — Docker Engine 24+ с плагином Compose.

## Вариант 1. Docker Compose (рекомендуется для сервера)

1. Скопируйте пример настроек и заполните секреты:

   ```bash
   cp .env.example .env
   python -c "import secrets; print(secrets.token_urlsafe(48))"            # SECRET_KEY
   python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"  # DATA_ENCRYPTION_KEY
   ```

   Обязательно задайте `DATABASE_URL`, `SECRET_KEY`, `DATA_ENCRYPTION_KEY`, `POSTGRES_PASSWORD` и
   `ADMIN_DEFAULT_PASSWORD` (не короче 10 символов, буквы и цифры).
   В `DATABASE_URL` укажите хост `db` и порт `5432`. Имя базы, роль и пароль
   должны совпадать с настройками контейнера PostgreSQL. Пароль в URL нужен
   в percent-encoding, например `a%40b%3Ac` для `a@b:c`.
   Укажите `CHIMERA_DEFAULT_ORG_NAME` и `CHIMERA_DEFAULT_ORG_TYPE`
   (`university` или `college`) — так будет создана первая организация.

2. Соберите и запустите:

   ```bash
   docker compose -f deploy/docker-compose.yml --env-file .env up -d --build
   ```

   Контейнер приложения перед миграцией проверяет ключи и PostgreSQL 16
   и создаёт начального администратора, если пользователей ещё нет.

3. Откройте адрес доверенного HTTPS-прокси и войдите под `admin` (или `ADMIN_DEFAULT_USERNAME`).
   Система потребует сменить пароль. После этого `ADMIN_DEFAULT_PASSWORD`
   можно удалить из `.env`.

Для Server настройте HTTPS по [инструкции](deployment.md). Пошаговый чек-лист
тестового LAN-стенда на Linux VM (Hyper-V) с PostgreSQL 16 и HTTPS-overlay —
в [docs/server-lan-https.md](server-lan-https.md). Защитите доступ к файлу
`.env` и храните резервные копии ключей отдельно от базы.

## Вариант 2. Ручная установка

```bash
python3.11 -m venv .venv
.venv/bin/python -m pip install -r requirements-prod.lock   # Linux, точные версии
.venv/bin/python -m pip install --no-deps -e .
cp .env.example .env     # задайте URL PostgreSQL, ключи и CHIMERA_DATA_DIR
.venv/bin/python -m chimera migrate
.venv/bin/python -m chimera bootstrap   # спросит пароль, если ADMIN_DEFAULT_PASSWORD не задан
.venv/bin/gunicorn --config deploy/gunicorn.conf.py chimera.wsgi:app
```

На Windows используйте `py -3.11 -m venv .venv` и `.venv\Scripts\python.exe`.

## Локальный режим (одна машина, SQLite)

Установите `CHIMERA_MODE=desktop-local` в окружении. Оставьте
`DATABASE_URL` пустым и используйте `APP_HOST=127.0.0.1`.
В новом профиле Windows база `chimera.db` и файлы ключей `secret_key` и
`data_encryption.key` создаются в `%LOCALAPPDATA%/Chimera`. Linux из исходников
по умолчанию использует `instance`. При обнаружении прежней базы, ключей,
загрузок или копий в `instance` явно укажите `CHIMERA_DATA_DIR=instance`, чтобы продолжить
работу с этими файлами. Явно настроенный каталог сохраняет приоритет.
Пароль нового администратора задаётся в окне браузера после команды `run`.
Затем войдите с этим паролем. При следующих запусках откройте
`http://127.0.0.1:5000/login` или адрес с вашим `APP_PORT`.

```powershell
$env:CHIMERA_MODE = 'desktop-local'
python -m chimera run
```

Если SQLite отсутствует, а в профиле остались вложения, резервные копии,
признаки старой базы или ключи без отметки о начатом первом запуске,
проверьте исходный путь. Для проверки копии используйте отдельный каталог.
Для новой установки выберите новый `CHIMERA_DATA_DIR`.

Если файл SQLite уже существует, запуск требует ключ подписи и исходный
ключ шифрования. Восстановите `secret_key` и `data_encryption.key` из копии
или укажите ключи явно в `SECRET_KEY` и `DATA_ENCRYPTION_KEY`. Для нового
профиля ключи создаёт команда `run` или `migrate`.

### Стартовое окно выбора режима (Windows Desktop)

Запуск оболочки выбора режима:

```powershell
python -m chimera.desktop               # нативное окно WebView2 (требуется .[desktop])
python -m chimera.desktop --prototype   # локальный HTTP-прототип в браузере
python -m chimera.desktop --choose-mode # принудительно открыть окно выбора режима
```

При первом запуске показываются два варианта: **«Работать на этом
компьютере»** (локальная SQLite, выбран по умолчанию, сетевые настройки не
требуются) и **«Подключиться к серверу организации»** (принимается только
HTTPS-адрес веб-сервера, прямое подключение к PostgreSQL запрещено).
Технические подробности скрыты в раскрываемом блоке «Подробнее о режимах».
Флажок **«Запомнить мой выбор»** включён по умолчанию; при снятом флажке
окно появляется снова при следующем запуске с выбранным локальным режимом.
Сменить режим можно из раздела «Профиль → Режим работы» без переустановки:
локальная база, ключи и вложения не удаляются и не синхронизируются с
сервером. При недоступности сервера или ошибке запуска открывается понятный
экран восстановления с кнопками «Повторить» и «Изменить режим работы» без
трассировок и локальных путей.

В файле `client-config.json` (по умолчанию в `%LOCALAPPDATA%/Chimera`)
хранятся только режим, параметр запоминания и проверенный HTTPS-адрес;
пароли и токены туда не записываются. Диагностический журнал без ПДн,
секретов и трассировок пишется в `%LOCALAPPDATA%/Chimera/logs/desktop.log`.

### Сборка Windows Desktop EXE и установщика (x64)

Требования на машине сборки: CPython **3.11** x64 и Inno Setup 6 (`ISCC.exe`).
На машине пользователя Python не требуется; для нативного окна нужен
Microsoft Edge WebView2 Runtime (при его отсутствии клиент показывает
понятное сообщение со ссылкой на установщик Microsoft).

```powershell
powershell -ExecutionPolicy Bypass -File .\build_windows_desktop.ps1
```

Скрипт создаёт отдельное окружение `.venv-desktop`, ставит зависимости из
`requirements-desktop.lock`, собирает `dist\Chimera.exe` (PyInstaller,
включая шаблоны, статику, UI выбора режима и миграции Alembic), запускает
smoke-проверку без Python в `PATH`, собирает установщик
`dist\installer\Chimera-Setup-<версия>.exe` (Inno Setup 6 x64, установка в
`%LOCALAPPDATA%\Programs\Chimera`) и формирует `SHA256SUMS.txt`.

Рабочая база `chimera.db`, ключи, вложения, резервные копии и настройки
клиента хранятся отдельно в `%LOCALAPPDATA%\Chimera`, запрещены внутри
каталога программы и не удаляются при обновлении или деинсталляции.
Автообновление неподписанными файлами не используется.

Служебные флаги проверки сборки:

```powershell
.\dist\Chimera.exe --build-info-file .\build-info.json
.\dist\Chimera.exe --smoke-test-dir .\smoke-tmp --smoke-result-file .\smoke-result.json
.\dist\Chimera.exe --skip-update
```

После запуска окна Windows-клиент выполняет одну неблокирующую фоновую
проверку обновлений из официального репозитория `UnicornisIT/chimera`
(каналы `stable` и `preview`, флаг `--skip-update` отключает её на текущий
запуск). Отсутствие интернета не мешает работе приложения. Ручная проверка,
описание изменений, загрузка с прогрессом и кнопка «Напомнить позже» доступны
в разделе «О приложении». Скачивание начинается только по действию
пользователя, временные файлы хранятся в `%LOCALAPPDATA%\Chimera\updates\staging`,
повреждённые и неподписанные пакеты удаляются. В установленной Windows-сборке
кнопка «Перезапустить и установить» повторно проверяет размер, SHA-256 и
подпись издателя перед запуском, запрашивает подтверждение, штатно закрывает
окно и локальный сервер, дожидается освобождения файлов и запускает проверенный
установщик Inno Setup без удаления `%LOCALAPPDATA%\Chimera`. При отмене UAC или
ошибке установки открывается прежняя рабочая версия с понятным сообщением.
Подробнее о каналах, подписи, CI-сборках и чеклисте выпуска — в
[docs/desktop-updates.md](desktop-updates.md).

### Полная копия и проверочное восстановление

Кнопка в разделе «Резервные копии» сохраняет зафиксированные записи SQLite
во время работы приложения. Для полной копии остановите Desktop Local и
выполните `python -m chimera backup-profile`. Команда выведет имя каталога
копии внутри `backups`. Полная копия содержит SQLite, вложения, исходные
ключи и настройки слепого индекса. В Windows каталог копии создаётся
с закрытой DACL для владельца, SYSTEM и локальных администраторов.
Используйте том с поддержкой постоянных ACL и каталог, который могут
изменять только доверенные пользователи. Если настроенный каталог
вложений отсутствует, проверьте путь перед созданием полной копии.
Для переноса используйте защищённое хранилище. Для расшифрования
данных нужен исходный ключ.

```powershell
python -m chimera restore-profile 'C:\Private\Chimera\backups\profile-…' 'C:\Private\Chimera-check' --confirm
```

Укажите новый каталог рядом с рабочим профилем. Родительский каталог уже
должен существовать. Восстановление требует, чтобы менять его и его
предков могли только доверенные пользователи.
Для проверки укажите `CHIMERA_DATA_DIR` восстановленного профиля в отдельном
сеансе PowerShell и используйте стандартные пути SQLite и загрузок. Очистите
в этом сеансе внешние переопределения ключей и используйте InPrivate в браузере.
Настройки темы и панели хранятся у браузера.

## Команды

| Команда | Назначение |
|---|---|
| `python -m chimera migrate` | обновить схему базы до последней версии |
| `python -m chimera status` | версия приложения и ревизия схемы |
| `python -m chimera bootstrap` | создать первую организацию и администратора |
| `python -m chimera run` | HTTP-запуск Desktop Local на loopback |
| `python -m chimera backup-profile` | Полная копия остановленного Desktop Local |
| `python -m chimera restore-profile ИСТОЧНИК НАЗНАЧЕНИЕ --confirm` | Проверочное восстановление в новый каталог |

При установке из wheel миграции поставляются в `chimera/migrations/`.
Для `migrate`, `status` и `bootstrap --no-input` достаточно активировать
окружение пакета и передать настройки режима. Эти команды можно запустить
из любого каталога. Файл `alembic.ini` используется в checkout для разработки.
Автономные команды Alembic с SQLite запускайте на отдельной тестовой базе,
задав отдельный `CHIMERA_DATA_DIR`. Они берут блокировку профиля, но
предмиграционное резервирование рабочего профиля выполняет
`python -m chimera migrate`.
Из другого каталога передайте `python -m alembic -c /путь/к/checkout/alembic.ini`
с нужной командой Alembic.

## Переменные окружения

Полный список с комментариями — в [`.env.example`](../.env.example). Главные:

| Переменная | Смысл |
|---|---|
| `CHIMERA_MODE` | `server` или `desktop-local` |
| `DATABASE_URL` | Server требует URL PostgreSQL, Desktop Local принимает URL файла SQLite или пустое значение |
| `SECRET_KEY` | подпись сессий, ≥ 32 символов |
| `DATA_ENCRYPTION_KEY` | ключ Fernet для персональных данных; несколько через запятую — ротация |
| `CHIMERA_DATA_DIR` | Server требует отдельный каталог, Desktop Local использует каталог профиля или явный путь |
| `PG_DUMP_PATH` | путь к `pg_dump` для резервных копий PostgreSQL |
| `LOGIN_MAX_ATTEMPTS`, `LOGIN_WINDOW_SECONDS` | ограничение попыток входа |


Относительные значения `CHIMERA_DATA_DIR`, `CHIMERA_UPLOAD_DIR` и
`CHIMERA_BACKUP_DIR` разрешаются от корня checkout или от домашнего каталога
при установке wheel. Установленный Desktop Local на Linux по умолчанию
использует `$XDG_DATA_HOME/Chimera` или `~/.local/share/Chimera`.
Относительный путь в
SQLite URL разрешается от текущего рабочего каталога процесса. Для
однозначного запуска используйте абсолютные пути, например
`sqlite:///C:/Users/USER/AppData/Local/Chimera/chimera.db` на Windows и
`sqlite:////home/user/chimera/chimera.db` на Linux. Каталог и существующий
файл должны быть доступны текущему пользователю. Desktop Local отклоняет
каталоги сборки и временный каталог распаковки приложения.

Для диагностики проверьте режим, имя параметра в сообщении, права доступа и
`python -m chimera status`. При обращении за поддержкой передавайте сообщение
об ошибке без файла `.env`, ключей и строки подключения.

## Изолированные тесты

Из checkout с установленными зависимостями разработки запустите `python -m
pytest` для SQLite или `python -m pytest --chimera-postgres` для PostgreSQL
16. Добавьте каталог утилит PostgreSQL 16 в `PATH` и освободите loopback-порт
55439. Pytest создаёт временный кластер, проверяет его каталог и останавливает
после тестов. Для браузера используйте `python -m scripts.dev_test_env
postgres run` или `python -m scripts.dev_test_env sqlite run`. См.
[инструкцию стендов](planning/STAGE_02_TEST_ENVS.md).

Проверка поставки запускается через `python -m scripts.check_installed_migrations`
из checkout при установленном модуле `build`. Она собирает два wheel, проверяет
архивы и запускает команды из отдельных временных окружений. Флаг `--postgres`
добавляет проверку на выделенном PostgreSQL 16 (loopback-порт 55441).
