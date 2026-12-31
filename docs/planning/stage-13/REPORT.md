# Этап 13 · Установка Desktop-обновлений и безопасный перезапуск

Ветка `stage-13-update-install`, база `39262e4` (после merge PR #27 / Этапа 12).
Миграция Alembic `0001` не изменялась. Репозиторий Manticore не изменялся.
Реальный запуск установщика поверх рабочей установки Windows на данном этапе не
выполнялся (помечен как `NOT TESTED`).

## Что сделано

1. **Модуль установки и безопасного перезапуска
   `chimera/desktop/update_install.py`** (реэкспорт в
   `chimera/desktop/__init__.py`):
   - `InstallGuard`, `install_mutex_name()`, `is_install_in_progress()` —
     межпроцессная блокировка (именованный мьютекс Win32
     `ChimeraDesktopInstaller` для стандартного профиля и `sha256[:16]` для
     пользовательского `--config-dir`; на POSIX — `fcntl.flock` на
     `<config_dir>/updates/.install.lock`), предотвращающая параллельный запуск
     двух апдейтеров или старой версии во время установки;
   - `detect_install_scope()` — сохраняет текущий режим установки
     (`/ALLUSERS` или `/CURRENTUSER`) по ключу реестра Inno Setup Chimera
     (`{D6E9C3B4-7A2F-4E81-9B5E-3C1A8F4D2E60}_is1`);
   - `confirm_native_install()` — нативное окно подтверждения Windows
     (`MB_YESNO | MB_ICONQUESTION | MB_DEFBUTTON2`, по умолчанию выбрано «Нет»);
   - `verify_staged_installer_for_install()` — повторная проверка пути внутри
     защищённого `updates/staging`, запрет symlink/NTFS junction, проверка
     размера, `SHA-256`, анти-отката и подписи издателя (TOCTOU) непосредственно
     перед запуском;
   - `build_handoff_powershell_script()` и `launch_installer_after_exit()` —
     запуск отдельного скрытого PowerShell 5.1-процесса (многострочный
     валидный скрипт, проверенный системным парсером PowerShell 5.1) с
     `PYINSTALLER_RESET_ENVIRONMENT=1` (без изменения `os.environ` текущего
     процесса), который захватывает мьютекс, дожидается завершения клиента и
     родительского bootloader (при совпадении пути образа `parent_pid` с
     `exePath`), дожидается освобождения файла EXE, запускает Inno Setup через
     `ProcessStartInfo` (`UseShellExecute = $true`, `/VERYSILENT`,
     `/SUPPRESSMSGBOXES`, `/NORESTART`, `/CLOSEAPPLICATIONS`,
     `/NORESTARTAPPLICATIONS`, проверенные `/DIR=` и `/LOG=`), корректно
     разворачивает `Win32Exception` из `InnerException` и обрабатывает отмену
     UAC (`1223`, коды выхода `2`/`5`), атомарно записывает
     `install-result.json`, освобождает мьютекс и перезапускает приложение с
     `subprocess.list2cmdline(...)` и `PYINSTALLER_RESET_ENVIRONMENT=1` без
     удаления `%LOCALAPPDATA%\Chimera`;
   - `consume_install_result()` — читает и удаляет `install-result.json` после
     перезапуска; при успехе удаляет только временный установщик из
     `updates/staging`, не затрагивая `chimera.db`, ключи, вложения и
     `client-config.json`; при отмене UAC / таймауте / ошибке возвращает
     понятное русское сообщение и даёт открыть прежнюю версию без автоотката
     схемы БД.
2. **Интеграция в `updater.py`, `launcher.py`, `runtime.py`, `window.py`**:
   - добавлен `ChannelUpdater.install()` и `DesktopUpdateManager.install()` с
     общей межканальной блокировкой `_install_lock` (во время установки одного
     канала блокируются `check`/`download`/`install` другого);
   - в `ModeChooserApi` добавлен единственный метод `install_update(channel="")`
     (без параметров URL, пути или команд);
   - добавлен `show_native_info()` в `chimera/desktop/runtime.py`;
   - при старте `run_desktop_client()` проверяется `is_install_in_progress()`
     до захвата `SingleInstanceGuard` и выполняется `consume_install_result()`
     после захвата; в `_run_webview()` установка разрешена только для
     установленной frozen Windows-сборки (`install_allowed=True`).
3. **Интерфейс «О приложении» и плавающее уведомление**
   (`chimera/templates/about.html`, `chimera/static/js/desktop-updater.js`):
   - добавлена кнопка **«Перезапустить и установить»** (`data-install-update`),
     отображаемая только в состоянии `downloaded` при `install_supported=true`
     (или `installing`);
   - во время `installing` кнопки обеих карточек блокируются; в плавающем
     уведомлении кнопка «Перезапустить и установить» переходит в `Установка…`
     и скрывает «Закрыть».
4. **Тесты и документация**:
   - добавлен `tests/test_desktop_update_install.py` (13 тестов: 11 контрактных
     и синтетических, включая JS/DOM-тест перехода `downloaded → installing` и
     показа ошибки в `downloaded` через Node, плюс 2 живых теста на реальном
     Windows PowerShell 5.1 — парсинг скрипта с пробелами, кириллицей и
     апострофом и выполнение 6 сценариев: успех, отмена UAC `exit 2`, ошибка
     `exit 1`, `Win32Exception(2)` → `blocked`, удержание `InstallGuard`-мьютекса
     из Python и таймаут эксклюзивно заблокированного EXE);
   - обновлён белый список методов и проверка сигнатуры `install_update` в
     `tests/test_desktop_update_trust.py`;
   - обновлены `docs/installation.md` и `docs/project-structure.md`.

## Дефекты, найденные и исправленные при живом прогоне Windows

1. **Синтаксис PowerShell 5.1 в `build_handoff_powershell_script()`**:
   парсер `System.Management.Automation.Language.Parser::ParseInput` выявлял
   лишние закрывающие скобки (3 ошибки без `parent_pid`, 4 с `parent_pid`).
   Скрипт переписан в читаемом многострочном виде с управляющим флагом
   `$canProceed` и проверяется живым тестом парсинга.
2. **Владение Win32-мьютексом в `InstallGuard`**:
   `CreateMutexW` вызывался с `bInitialOwner=False`, без `ReleaseMutex()`.
   Исправлено на `CreateMutexW(None, True, ...)` и явный `ReleaseMutex()` перед
   `CloseHandle()`, чтобы `Mutex.WaitOne(0, $false)` в PowerShell блокировал
   второй экземпляр при удержании блокировки из Python.
3. **Запуск установщика, развёртывание `Win32Exception` и экранирование путей**:
   переход со `Start-Process` на `[System.Diagnostics.ProcessStartInfo]` с
   `UseShellExecute = $true` (обход цепочки `InnerException` для
   `Win32Exception`), валидация `"`/`\r`/`\n` в `/DIR` и `/LOG`, а для
   перезапуска — `UseShellExecute = $false`, `subprocess.list2cmdline(...)` и
   явный `EnvironmentVariables['PYINSTALLER_RESET_ENVIRONMENT'] = '1'`.
4. **Ожидание `parent_pid`**: добавлена проверка совпадения пути образа
   `$pp.Path -ieq $exePath`, чтобы исключить ожидание `explorer.exe` или
   переиспользованного PID.
5. **Отображение ошибок в UI и устаревший комментарий**:
   в `chimera/static/js/desktop-updater.js` состояние `downloaded` теперь
   показывает текст `value.error` (например, конфликт параллельной установки),
   а заголовок уведомления об ошибке изменён на «Ошибка обновления»; из
   `chimera/desktop/updater.py` удалена устаревшая строка про отсутствие запуска
   установщика.

## Выполненные проверки

| Проверка | Статус |
|---|---|
| `node --check chimera/static/js/desktop-updater.js` | **PASS** (exit 0) |
| `.venv\Scripts\ruff.exe format --check .` | **PASS** (122 files already formatted) |
| `.venv\Scripts\ruff.exe check .` | **PASS** (All checks passed!) |
| `.venv\Scripts\mypy.exe` | **PASS** (67 source files, 0 issues) |
| `.venv\Scripts\mypy.exe --platform linux` | **PASS** (67 source files, 0 issues) |
| `.venv\Scripts\python.exe sync_app_metadata.py --check` | **PASS** (exit 0) |
| `.venv\Scripts\python.exe scripts/check_forbidden_files.py` | **PASS** (exit 0) |
| `git diff --check` | **PASS** (exit 0) |
| `pytest tests/test_desktop_update_install.py` | **PASS** (13/13 passed, включая живой парсинг и 6 сценариев PowerShell 5.1) |
| Полный `pytest` на SQLite (Windows) | **PASS** (466 в песочнице + 12 NTFS/junction/ACL вне песочницы = 478 passed, 2 PG-теста пропущены) |

## Запланированные / не выполнявшиеся проверки

| Проверка | Статус |
|---|---|
| Реальный end-to-end сценарий обновления Windows (установка версии A → B, живой диалог UAC, закрытие/перезапуск `Chimera.exe`, проверка профиля) | **NOT TESTED** (проверяется на отдельной тестовой Windows VM после Этапа 14) |
| Реальная подпись Authenticode и публикация через GitHub Actions (Этап 14) | **NOT TESTED** |
| Локальный PostgreSQL 16 (утилиты отсутствуют на хосте; покрывается Ubuntu CI) | **NOT TESTED** |

## Ручная приёмка (Этап 13)

- [ ] На тестовой Windows VM установить подписанную версию A с тестовой БД,
  ключами и настройками; убедиться, что после обновления на B данные и
  `client-config.json` сохранились.
- [ ] Проверить, что окно приложения и локальный backend закрываются штатно,
  после установки автоматически открывается версия B.
- [ ] Проверить отмену UAC: открывается прежняя версия A с понятным сообщением
  без потери данных.
- [ ] Проверить, что второй параллельный апдейтер или запуск старой версии во
  время установки блокируются.

## Риски и план отката

- **До Этапа 14** реальные ключи подписи не встроены, поэтому `evaluate_update_trust`
  в `UNCONFIGURED`-режиме не позволит запустить неподписанный установщик.
- **Схема БД:** автоматический откат ревизии Alembic запрещён; при отказе
  установки остаётся прежняя версия приложения.
- **Откат:** `git revert` коммита этапа или удаление ветки
  `stage-13-update-install`. Миграций БД нет, ревизия Alembic остаётся `0001`.
