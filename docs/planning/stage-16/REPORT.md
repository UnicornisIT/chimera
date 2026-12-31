# Этап 16 · Подключение Windows-клиента к серверной Chimera

Ветка `stage-16-remote-windows-client`, база `560d364` (после merge PR #31 /
Этапа 15). Миграция Alembic `0001` не изменялась. Репозиторий Manticore не
изменялся. Самодельные токены и общие cookies с Manticore не добавлялись.
Push и merge в `main` не выполнялись.

## Что сделано

1. **Политика навигации и доверенных внешних ссылок WebView**:
   - создан [`chimera/desktop/navigation.py`](../../../chimera/desktop/navigation.py):
     `NavigationAction`, `NavigationDecision`, `validate_external_url()`,
     `open_external_url()`, `NavigationPolicy`. Разрешаются только локальный
     loopback UI, активный origin приложения (с проверкой `app_path_prefix`) и
     доверенные ссылки из `APP_METADATA` (`GitHub`, `Telegram`, `mailto`);
     произвольные внешние домены, downgrade и небезопасные схемы (`http:`,
     `file:`, `javascript:`, `vbscript:`, `data:`, `blob:`, `ftp:`, `smb:`,
     `ms-msdt:`, `postgresql:`, `sqlite:`, userinfo, `..`) блокируются;
   - создан [`chimera/static/js/desktop-nav-guard.js`](../../../chimera/static/js/desktop-nav-guard.js)
     (перехват `click` по `a[href]` и `window.open`, защита от `target="_blank"`
     и небезопасных схем без inline-кода);
   - экспортированы публичные символы в
     [`chimera/desktop/__init__.py`](../../../chimera/desktop/__init__.py),
     добавлен `js/desktop-nav-guard.js` в проверку ресурсов сборки в
     [`chimera/desktop/runtime.py`](../../../chimera/desktop/runtime.py).
2. **Усиление TLS-проверки и обработки редиректов**:
   - [`chimera/desktop/config.py`](../../../chimera/desktop/config.py):
     `_HttpsOnlyRedirectHandler` проверяет совпадение `expected_origin`
     (запрещает redirect на HTTP, адрес с учётными данными или другой хост/порт);
     `probe_https_server()` требует `TLSv1.2+` (отклоняет `SSLv3`/`TLSv1`/`TLSv1_1`),
     разделяет сообщения о таймауте и офлайн-ошибках и отклоняет ответы `5xx`
     понятным сообщением на русском.
3. **Отмена подключения, защита WebView и смена режима с экрана входа**:
   - [`chimera/desktop/launcher.py`](../../../chimera/desktop/launcher.py):
     в `DesktopController` добавлена отмена активной попытки подключения
     (`_begin_attempt()`, `_is_current_attempt()`, `cancel_connection()` с
     `threading.Lock()`) — устаревший результат проверки не сохраняет
     `client-config.json`, не останавливает локальный backend и не выполняет
     навигацию; в `ModeChooserApi` добавлены `cancel_connection()` и
     `open_external_url()`.
   - [`chimera/desktop/chooser_web.py`](../../../chimera/desktop/chooser_web.py):
     добавлен `POST /api/cancel-connection` с проверками loopback и `Origin`.
   - [`chimera/desktop/window.py`](../../../chimera/desktop/window.py):
     выставляются `ALLOW_DOWNLOADS=True` и
     `OPEN_EXTERNAL_LINKS_IN_BROWSER=False`; настраивается постоянный каталог
     хранилища WebView (`<config_dir>/webview` с проверками ссылок и каталога
     сборки при поддержке параметров в `webview.start`); `NavigationPolicy`
     применяется в `loaded`/`before_load` с возвратом на безопасный URL при
     блокировке или открытии доверенной внешней ссылки; внедряется
     `desktop-nav-guard.js`.
   - [`chimera/desktop/ui/setup.js`](../../../chimera/desktop/ui/setup.js),
     [`chimera/desktop/ui/connection_error.html`](../../../chimera/desktop/ui/connection_error.html),
     [`chimera/desktop/ui/connection_error.js`](../../../chimera/desktop/ui/connection_error.js):
     добавлена кнопка отмены активного подключения и кнопка «Закрыть» /
     «Отменить» на экране ошибок подключения.
   - [`chimera/templates/auth/login.html`](../../../chimera/templates/auth/login.html)
     и [`chimera/static/css/pages/login.css`](../../../chimera/static/css/pages/login.css):
     добавлен скрытый в браузере блок `data-desktop-mode-panel hidden` с
     кнопкой «Изменить режим работы» (работает через существующий
     `desktop-mode.js`, без inline JS/CSS).
4. **Документация и тесты**:
   - обновлены [`docs/installation.md`](../../installation.md) и
     [`docs/project-structure.md`](../../project-structure.md);
   - создан [`tests/test_desktop_remote_client.py`](../../../tests/test_desktop_remote_client.py)
     (7 сценариев: end-to-end вход по HTTPS с доверенным CA без локальной SQLite,
     просроченный сертификат/SAN mismatch/`TLSv1_1`/downgrade и чужой redirect/`502`/`503`,
     отмена медленного подключения через `/api/cancel-connection`, restart в
     server-режиме и возврат к local с проверкой SHA-256 файлов, offline-старт,
     `NavigationPolicy` + `open_external_url`, поведение `_run_webview`);
   - в [`tests/test_desktop_update_trust.py`](../../../tests/test_desktop_update_trust.py)
     в закреплённый список публичных методов `ModeChooserApi` добавлены
     `cancel_connection` и `open_external_url`.

## Выполненные проверки (`PASS`)

| Проверка | Статус |
|---|---|
| `node --check` (`desktop-nav-guard.js`, `desktop-mode.js`, `setup.js`, `connection_error.js`) | **PASS** (4/4, exit 0) |
| `.venv\Scripts\ruff.exe format --check .` | **PASS** (131 files already formatted) |
| `.venv\Scripts\ruff.exe check .` | **PASS** (All checks passed!) |
| `.venv\Scripts\mypy.exe` | **PASS** (69 source files, 0 issues) |
| `.venv\Scripts\mypy.exe --platform linux` | **PASS** (69 source files, 0 issues) |
| `.venv\Scripts\python.exe sync_app_metadata.py --check` | **PASS** (exit 0) |
| `scripts/check_forbidden_files.py` (все tracked + новые файлы) | **PASS** (`FORBIDDEN_EXIT=0`) |
| `git diff --check` и проверка отсутствия атрибуции инструментов | **PASS** (`GIT_DIFF_CHECK=0`, `ATTRIBUTION_HITS=0`) |
| `pytest` (8 файлов: `test_desktop_remote_client`, `test_desktop_mode_chooser`, `test_desktop_startup_ui`, `test_desktop_packaging`, `test_desktop_updater`, `test_desktop_update_trust`, `test_desktop_update_install`, `test_platform`) | **PASS** (169 passed, 4 skipped junction) |
| `git -C ...\manticore status --short` | **PASS** (чисто, exit 0) |

## Не выполнялось (`NOT TESTED`)

| Проверка | Статус |
|---|---|
| Живой запуск Windows EXE (`Chimera.exe` + WebView2) против реального LAN HTTPS-сервера с PostgreSQL 16 | **NOT TESTED** (реальный Hyper-V LAN TLS-стенд не развёрнут) |
| Live PostgreSQL 16 (`--chimera-postgres`) | **NOT TESTED** (локального PostgreSQL 16 нет; покрывается Ubuntu CI) |
| 4 NTFS junction-теста, пропущенных самим `pytest` на томе в песочнице (`test_desktop_mode_chooser.py:426`, `test_desktop_packaging.py:177`, `test_desktop_updater.py:703`, `test_desktop_update_trust.py:784`) | **NOT TESTED** |

## Инструкция ручной приёмки (Windows Remote)

1. На тестовом компьютере Windows с установленным доверием к внутреннему CA
   запустить Chimera, в окне выбора режима оставить проверку работы по умолчанию
   (выбран локальный вариант), затем переключиться на «Подключиться к серверу
   организации».
2. Во время подключения проверить кнопку «Отмена», затем ввести доверенный
   `https://<CHIMERA_SERVER_NAME>` и войти под тестовой учётной записью.
3. Убедиться, что в `%LOCALAPPDATA%\Chimera` при новом профиле серверного
   режима не создаётся `chimera.db`.
4. Отключить сеть и перезапустить клиент: убедиться, что отображается экран
   ошибки без трассировок, работают «Повторить», «Изменить режим работы» и
   «Закрыть».
5. Вернуться к локальному режиму (из экрана входа или профиля) и убедиться, что
   прежние локальные данные сохранились.
6. Проверить, что ссылки на GitHub/Telegram/email из «О приложении» открываются
   во внешнем браузере, а произвольные внешние и небезопасные ссылки внутри
   WebView блокируются.

## Риски и план отката

- **Основной риск:** интеграция `events.before_load` / `events.loaded` и
  перехвата `desktop-nav-guard.js` проверена с имитацией окна WebView, но не
  проходила живую проверку в Microsoft Edge WebView2 против реального
  LAN HTTPS-сервера.
- **Откат:** удаление ветки `stage-16-remote-windows-client` или `git revert`
  коммита этапа. Миграций БД нет, схема Alembic остаётся `0001`.
