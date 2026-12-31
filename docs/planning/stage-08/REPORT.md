# Этап 08 · Стартовое окно Windows: выбор режима с SQLite по умолчанию

Ветка `stage-08-windows-mode-chooser`, база `0c315046f899ac0d825d8ff95ae3ecc5cd88b6c6`.
Опубликованная миграция `0001` не изменялась.

## Реализованный контракт

1. **Первый запуск.** При отсутствии файла `client-config.json` (или при
   ранее сохранённом `remember: false`) отображаются ровно два варианта:
   - **«Локальная база SQLite»** — выбран заранее по умолчанию, сетевые
     настройки не требуются;
   - **«Подключиться к серверу Chimera»** — поле HTTPS-адреса веб-сервера
     появляется только при выборе серверного режима.
   Чекбокс **«Запомнить мой выбор»** изначально включён. Основная кнопка —
   «Продолжить».
2. **Повторный запуск и смена режима.**
   - При `remember: true` следующий запуск сразу открывает сохранённый режим
     без окна выбора.
   - При `remember: false` окно появляется снова, вновь с выбранным по
     умолчанию SQLite и включённым чекбоксом запоминания.
   - В «Профиль → Режим работы» добавлена скрытая в обычном браузере панель
     с кнопкой **«Изменить режим работы»**: она отображается только внутри
     Windows-клиента (`window.pywebview.api`) без переустановки и раскрытия
     локальных путей файлов.
3. **Изоляция режимов и безопасность.**
   - Локальный режим запускает штатный backend Chimera строго на `127.0.0.1`
     с существующим `own_local_profile`, `load_local_keys` и `create_app`.
   - Серверный режим принимает только проверенный `https://` URL веб-сервера.
     Отклоняются `http://`, `file://`, `javascript:`, `data:`, `ftp://`,
     схемы БД (`postgresql://`, `postgres://`, `postgresql+psycopg://`,
     `sqlite://`, `mysql://`, `mssql://`), логин/пароль в URL, параметры
     запроса/якорь, обратные слеши и сегменты `..`.
   - Проверка соединения `probe_https_server` использует строгий TLS
     (`CERT_REQUIRED`, `check_hostname = True`), отклоняет отключение
     проверки сертификата и блокирует downgrade-редиректы на не-HTTPS URL.
   - Серверный режим не создаёт локальную SQLite, ключи или каталоги
     вложений. Переключение `local ↔ server` сохраняет локальную базу,
     ключи и вложения без изменений; автоматической синхронизации нет.
   - В `client-config.json` записываются только `version`, `mode`,
     `server_url` и `remember`. Неизвестные ключи (включая пароли/токены),
     дублирующиеся ключи JSON и ссылки/junction отклоняются.

## Изменённые и добавленные файлы

| Область | Файлы |
|---|---|
| Конфигурация и TLS | `chimera/desktop/__init__.py`, `chimera/desktop/config.py` |
| Локальный запуск и оркестрация | `chimera/desktop/local_server.py`, `chimera/desktop/launcher.py`, `chimera/desktop/chooser_web.py`, `chimera/desktop/window.py`, `chimera/desktop/__main__.py` |
| UI стартового окна | `chimera/desktop/ui/setup.html`, `chimera/desktop/ui/setup.css`, `chimera/desktop/ui/setup.js` |
| Переключение из профиля | `chimera/static/js/desktop-mode.js`, `chimera/templates/auth/profile.html`, `chimera/templates/base.html` |
| Упаковка и документация | `pyproject.toml`, `docs/installation.md`, этот отчёт |
| Тесты | `tests/test_desktop_mode_chooser.py` |

Оформление `setup.{html,css,js}` соответствует токенам `chimera/static/css/tokens.css`,
поддерживает светлую/тёмную/системную темы, соблюдает CSP без inline-скриптов
и использует только бренд Chimera (без атрибуции инструментов разработки).

## Фактические проверки

| Проверка | Команда / способ | Результат |
|---|---|---|
| Тесты Этапа 08 (выбор по умолчанию, `remember`, валидация URL, реальный TLS/self-signed/downgrade, изоляция и сохранность БД, config security, junction, HTTP-прототип, `/profile`) | `.venv\Scripts\python.exe -m pytest -q tests/test_desktop_mode_chooser.py` (вне песочницы для реального junction) | **PASS**, 32/32 |
| Полный `pytest` на SQLite (Windows) | `.venv\Scripts\python.exe -m pytest -q --tb=short` (351 passed в песочнице + 9 NTFS-тестов вне песочницы) | **PASS**, 360 passed, 2 PG-теста пропущены |
| Линт, формат, типы, метаданные, запрещённые файлы, diff | `ruff check .`, `ruff format --check .`, `mypy`, `sync_app_metadata.py --check`, `scripts/check_forbidden_files.py`, `git diff --check` | **PASS** (102 файла отформатированы, `mypy`: 59 файлов без ошибок) |
| Состав wheel (`chimera/desktop/*`, `desktop/ui/*`, `desktop-mode.js`) | `python -m build --wheel` + проверка zip-архива | **PASS** (`WHEEL_ENTRIES_OK 99`) |
| Установка и миграции из wheel вне checkout | `PYTHONUTF8=1 python -m scripts.check_installed_migrations` | **PASS** (прямой wheel и `sdist → wheel` в путях с кириллицей и пробелами, HTTP 200, отказ на неизвестной ревизии, `site-packages` не изменён) |
| Нативное окно WebView2 / `pywebview` и Windows EXE | Требуются пакеты `.[desktop]` и сборка EXE (Этап 10) | **NOT TESTED** |
| Локальный PostgreSQL 16 | `pytest --chimera-postgres` (на хосте нет утилит PG16; покрывается CI) | **NOT TESTED** |

## Ручная приёмка

1. Запустите прототип в отдельном временном каталоге:
   ```powershell
   .venv\Scripts\python.exe -m chimera.desktop --prototype --config-dir .chimera-tmp-cfg --data-dir .chimera-tmp-data
   ```
2. Убедитесь, что открыты ровно два варианта, **«Локальная база SQLite»** уже
   выбрана, поле URL скрыто, флажок **«Запомнить мой выбор»** включён, есть
   кнопка **«Продолжить»**.
3. Нажмите «Продолжить» без ввода адреса — должна открыться локальная Chimera
   на `127.0.0.1` и создаться `client-config.json` без паролей и токенов.
4. Закройте и перезапустите команду: должно сразу открыться локальное
   приложение.
5. Перезапустите с `--choose-mode`, снимите «Запомнить мой выбор» и продолжите.
   На следующем обычном запуске окно выбора должно появиться снова с выбранным
   SQLite.
6. Проверьте отклонение `http://`, `postgresql://...` и самоподписанного
   HTTPS-сертификата. При переключении на сервер локальные файлы SQLite и
   ключи должны остаться нетронутыми.

## Ограничения и откат

- Бинарная сборка Windows EXE, установщик и нативная оболочка WebView2
  планируются на этапах 09–10.
- `client-config.json` проверяется на ссылки/junction и запрещённые поля;
  изменение родительских каталогов должно оставаться доступным только
  доверенным пользователям ОС.
- Для отката удалите ветку `stage-08-windows-mode-chooser` или выполните
  `git revert` коммита этапа. Миграций БД нет, ревизия остаётся `0001`.
