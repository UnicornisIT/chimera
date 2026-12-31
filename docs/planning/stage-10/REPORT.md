# Этап 10 · Сборка Windows Desktop EXE и установщика

Ветка `stage-10-windows-installer`, база `f0ccf9af4fe1288977a15451041ccc73ca6be219` (после merge PR #24).
Миграция Alembic `0001` не изменялась.

## Что сделано

1. **Защита путей в собранном EXE и корректная версия** (`chimera/core/metadata.py`,
   `chimera/core/config.py`, `chimera/desktop/config.py`):
   - `app_version()` в frozen-режиме читает `VERSION` из `_MEIPASS`;
   - `_check_desktop_location()` и `_check_not_bundle_dir()` в frozen-режиме
     также запрещают хранение БД, ключей, вложений, резервных копий,
     `client-config.json` и журналов в каталоге установки (`Path(sys.executable).parent`).
2. **Диагностический журнал без ПДн и секретов** (`chimera/desktop/diagnostics.py`):
   - ротируемый журнал `%LOCALAPPDATA%\Chimera\logs\desktop.log`
     (`512 KiB × 3`, проверка ссылок/junction и запрет каталога программы);
   - `_SanitizingFilter` и `sanitize_diagnostic_text()` маскируют учётные
     данные и query/fragment в URL, `Bearer`-токены, `secret_key`,
     `data_encryption_key`, `password`, токены Fernet, email, СНИЛС, паспорта
     и пути профиля ОС; поля `exc_info`/`stack_info` очищаются, чтобы
     трассировки не попадали в журнал.
3. **Проверка WebView2, единственный экземпляр и проверка ресурсов**
   (`chimera/desktop/runtime.py`):
   - `detect_webview2_version()` / `is_webview2_available()` проверяют
     Microsoft Edge WebView2 Runtime в `HKLM` (WOW6432Node и native) и `HKCU`;
   - `SingleInstanceGuard` использует именованный мьютекс Win32
     (`ChimeraDesktopClient` для стандартного профиля, совпадает с `AppMutex`
     установщика; `sha256[:16]` для пользовательского `--config-dir`) и событие
     активации окна; на POSIX предусмотрен `fcntl.flock`;
   - `verify_bundled_resources()` проверяет наличие `templates/base.html`,
     статики (`favicon.ico`, `images/chimera-head.png`), всех 8 файлов
     `chimera/desktop/ui/*` и ресурсов Alembic (`env.py`, `script.py.mako`,
     `versions/20261025_0001_initial_schema.py`).
4. **Оболочка окна и smoke-флаги CLI** (`chimera/desktop/window.py`,
   `chimera/desktop/launcher.py`, `chimera/desktop/chooser_web.py`,
   `chimera/desktop/__init__.py`):
   - на Windows перед запуском `pywebview` проверяется WebView2; при его
     отсутствии показывается понятный диалог со ссылкой Microsoft и код возврата `3`;
   - экраны `startup.html`, `setup.html` (добавлен alias `/setup.html`),
     `connection_error.html`, логотип и `favicon.ico` отдаются через эфемерный
     loopback-сервер (`127.0.0.1:0`) со строгим CSP;
   - закрытие окна (`events.closing`, `atexit`, `finally`) гарантированно
     останавливает `LocalBackendRunner` и UI-сервер;
   - добавлены служебные флаги `--build-info-file`, `--smoke-test-dir` и
     `--smoke-result-file` для проверки собранного EXE без GUI и без Python.
5. **Упаковка PyInstaller, установщик Inno Setup 6 x64 и CI**
   (`desktop/chimera_desktop.py`, `desktop/release_tools.py`,
   `desktop/Chimera.spec`, `desktop/Chimera.iss`,
   `desktop/package_smoke_test.py`, `build_windows_desktop.ps1`,
   `pyproject.toml`, `.github/workflows/ci.yml`):
   - `Chimera.spec` собирает onefile GUI EXE (`console=False`, `upx=False`,
     иконка `chimera/static/favicon.ico`, ресурсы версии Windows), включая
     шаблоны, статику, UI выбора режима, миграции Alembic, `VERSION`,
     `build-metadata.json`, `webview`, `clr_loader`, `pythonnet`,
     `psycopg_binary`, `tzdata`;
   - `Chimera.iss` (Inno Setup 6, x64, `PrivilegesRequired=lowest`, русский и
     английский языки) устанавливает в `%LOCALAPPDATA%\Programs\Chimera`,
     учитывает `AppMutex=ChimeraDesktopClient` и не затрагивает
     `%LOCALAPPDATA%\Chimera` ни при обновлении, ни при удалении;
   - `build_windows_desktop.ps1` воспроизводимо собирает EXE, установщик и
     `SHA256SUMS.txt` и запускает `package_smoke_test.py` без Python в `PATH`;
   - в `.github/workflows/ci.yml` добавлена задача `desktop-windows` (сборка +
     тихая установка + smoke + удаление с проверкой сохранности профиля).
   - автообновление неподписанными файлами не добавлялось.

## Собранные артефакты (локально, вне Git)

| Артефакт | Размер | SHA-256 |
|---|---:|---|
| `dist\Chimera.exe` | 34 790 124 байт | `d55023c1abbd2683fb2624825b4f278c0d05f0ee69738e21b9f441622339a038` |
| `dist\installer\Chimera-Setup-0.1.0.exe` | 36 543 523 байт | `eb45959dce07c39887b89eae67d3da8aff0827a0577986d8142fe411da34969f` |
| `dist\installer\SHA256SUMS.txt` | — | сверён `package_smoke_test.py` |

## Проверки

| Проверка | Статус |
|---|---|
| `ruff format --check .`, `ruff check .`, `mypy`, `sync_app_metadata.py --check`, `scripts/check_forbidden_files.py`, `git diff --check` | **PASS** (111 файлов отформатированы, `mypy`: 64 файла без ошибок) |
| Полный `pytest` на SQLite (Windows) | **PASS**, 378 passed (368 в песочнице + 10 NTFS/junction вне песочницы), 2 PG-теста пропущены |
| `scripts.check_installed_migrations` (прямой wheel и `sdist → wheel`) | **PASS** (пути с кириллицей и пробелами, HTTP 200, отказ на неизвестной ревизии, `site-packages` не изменён) |
| `powershell -ExecutionPolicy Bypass -File .\build_windows_desktop.ps1` | **PASS** (`.venv-desktop`, PyInstaller, Inno Setup 6.7.3, `SHA256SUMS.txt`) |
| `desktop/package_smoke_test.py` (очищенный `PATH` без Python) | **PASS** (`resources.ok`, `bundle_dir_rejected`, `first_run_http_status=200`, `backend_stopped_port_closed`, `reopen_http_status=200`, `future_revision_rejected`, `future_db_unchanged`, `diagnostics_redacted`, PE/SHA-256 установщика) |
| Тихая установка → smoke установленного EXE (без Python в `PATH`) → удаление во временном каталоге | **PASS** (`Chimera.exe` удалён; `chimera.db`, `secret_key`, `data_encryption.key`, `client-config.json` сохранены байт в байт) |
| Живой E2E нативного окна WebView2 (очищенный `PATH`, без Python) | **PASS** — заголовок `Chimera`, класс `WindowsForms10.Window.8.app.0.aec740_r24_ad1` (не консоль), дочерний `msedgewebview2.exe`, только `127.0.0.1` (`0` внешних слушателей); визуально проверены скриншоты экрана выбора режима и экрана «Создание администратора» |
| Второй экземпляр при открытом GUI и штатное закрытие (`WM_CLOSE`) | **PASS** — второй запуск завершился с кодом `0`, первый остался активен (`Secondary instance skipped; activation requested`); после закрытия окна процесс `Chimera.exe` завершён и оба loopback-порта (`64376`, `61376`) закрыты |
| Удаление → повторная установка → повторное открытие профиля | **PASS** — все 4 файла профиля (`chimera.db`, `secret_key`, `data_encryption.key`, `client-config.json`) сохранились байт в байт, переустановленный `Chimera.exe` открыл прежний профиль; в `desktop.log` нет трассировок, путей `C:\Users\` и секретов |
| Цифровая подпись Authenticode (код не подписан на данном этапе) | **NOT TESTED** |
| Локальный PostgreSQL 16 (утилиты отсутствуют на хосте; покрывается Ubuntu CI) | **NOT TESTED** |

## Ручная приёмка (Windows)

1. Запустите `dist\installer\Chimera-Setup-0.1.0.exe` (при предупреждении SmartScreen
   учтите, что тестовая сборка без сертификата Authenticode).
2. Убедитесь, что установщик предлагает `%LOCALAPPDATA%\Programs\Chimera`,
   интерфейс на русском языке, установка проходит без прав администратора.
3. Запустите `Chimera` из меню «Пуск»:
   - появляется экран запуска, затем окно выбора режима;
   - по умолчанию выбран **«Работать на этом компьютере»**;
   - при продолжении открывается локальный интерфейс без консольных окон.
4. Запустите второй экземпляр `Chimera.exe` — должен активироваться существующий
   экземпляр без конфликта SQLite.
5. Закройте окно и проверьте в Диспетчере задач, что процесс `Chimera.exe`
   завершён (нет зависшего backend).
6. Удалите приложение через «Параметры → Приложения» и убедитесь, что
   `%LOCALAPPDATA%\Chimera` (БД, ключи, вложения, `client-config.json`) сохранился.
7. Повторно установите `Chimera-Setup-0.1.0.exe` и убедитесь, что прежний
   локальный профиль и вход продолжают работать.

## Риски и план отката

- **Неподписанный бинарник:** тестовая сборка без Authenticode может вызывать
  предупреждение SmartScreen; перед публичным релизом потребуется сертификат
  подписи кода и проверка подписи в релизном процессе.
- **Обновление/переход на новую ревизию схемы:** будущая неизвестная ревизия
  блокируется без изменения байтов БД (проверено smoke-тестом).
- **Откат:** `git revert` коммита этапа или удаление ветки
  `stage-10-windows-installer`. Миграций БД нет, ревизия Alembic остаётся `0001`.
