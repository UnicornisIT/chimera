# Этап 18 · Понятные ошибки, диагностика и восстановление рабочего состояния

Ветка `stage-18-recovery-diagnostics`, база `e0737c2` (после merge PR #33 / Этапа 17).
Миграция Alembic `0001` не изменялась. Репозиторий Manticore не изменялся.
Телеметрия и отправка логов во внешние сервисы не добавлялись.
Push и merge в `main` не выполнялись.

## Что реализовано

1. **Общий модуль редактирования диагностических сообщений (`chimera/core/redaction.py`)**:
   - Функция `sanitize_diagnostic_text(text)` скрывает многострочные стектрейсы (`Traceback (most recent call last):` → `<traceback-redacted>`), учётные данные в URL любых схем (`scheme://user:pass@`), query/fragment в HTTP(S)-URL, заголовки `Bearer`/`Basic`, пары ключ-значение секретов (`secret_key`, `data_encryption_key`, `blind_index_key`, `database_url`, `postgres_password`, `password`, `token`, `csrf_token`, `cookie`, `set-cookie`, `authorization`, `chimera_session`, `sessionid`, `api_key`), Fernet-токены (`gAAAA...` вместе с суффиксом `==`), email, СНИЛС, паспорт РФ, телефоны РФ, полные пути профилей ОС (`<USER_PROFILE>`), системные пути (`<PATH>`) и SQL-фрагменты (`<sql-redacted>`).
   - Класс `SanitizingLogFilter(logging.Filter)` маскирует записи `logging` и очищает `exc_info`/`exc_text`/`stack_info`.
   - `chimera/desktop/diagnostics.py` переведён на общий модуль без дублирования регулярных выражений (совместимость реэкспорта сохранена).

2. **Право доступа и сервис системной диагностики**:
   - В `chimera/core/permissions.py` добавлено `SystemPermission.DIAGNOSTICS_VIEW = "system.diagnostics.view"`.
   - В `chimera/services/diagnostics.py` реализованы `DiagnosticBuffer` (потокобезопасный ограниченный кольцевой буфер на 200 записей с обязательным редактированием), `read_local_desktop_log()` (чтение хвоста `desktop.log` не более 64 КБ с отказом от симлинков), `get_snapshot()` (проверка `SystemPermission.DIAGNOSTICS_VIEW`, безопасный `SELECT 1`, состояние схемы, явный признак `telemetry_enabled=False`) и `render_redacted_report()`.

3. **Консистентная обработка ошибок веб-интерфейса и выход при истёкшей сессии**:
   - В `chimera/web/__init__.py` создаётся `DiagnosticBuffer` в `app.extensions["chimera.diagnostics"]`; добавлены безопасные обработчики:
     - `OperationalError` для обоих режимов (`desktop-local` и `server`) с `rollback()` и кодом `503` без SQL, путей и секретов;
     - `SQLAlchemyError` с `rollback()` и кодом `500` без внутренних деталей;
     - `HTTPException` с полными русскими заголовками и сообщениями для `400`, `401`, `403`, `404`, `405`, `408`, `413`, `429`, `500`, `502`, `503`, `504` (с предупреждением для `POST` при `408`/`>=500`);
     - необработанного `Exception` с `rollback()`, записью в буфер только типа ошибки и endpoint, и ответом `500` без трассировки.
   - Для `POST /logout` при уже истёкшей сессии (`SESSION_USER not in session`) выход выполняется без отказа `400` по CSRF; для авторизованного пользователя CSRF на `/logout` остаётся строго обязательным.
   - В `chimera/web/context.py` декоратор `login_required` для запросов с `X-Chimera-Form: 1` и методом != `GET` возвращает `401` вместо `302` на `/login`, чтобы сохранить данные на странице.
   - В `chimera/web/admin/system.py` добавлены `GET /admin/diagnostics` и `GET /admin/diagnostics/export` (`text/plain; charset=utf-8` с записью аудита `diagnostics.exported`), закрытые правом `SystemPermission.DIAGNOSTICS_VIEW`.

4. **Шаблоны, стили и сохранение данных форм**:
   - `chimera/templates/error.html` показывает понятные контекстные действия: «Войти снова» на `401`, «Повторить» на `408`/`>=500`, «Открыть диагностику» только для системного администратора.
   - Добавлены `chimera/templates/admin/diagnostics.html`, пункт «Диагностика» в `chimera/templates/_navigation.html` и карточка в `chimera/templates/admin/index.html` (без inline `<script>`, `style=`, `onclick=`/`onchange=`).
   - В `chimera/static/js/forms.js` добавлены `clearPasswords()` и `preserveFormOnError()` для сохранения введённых непарольных полей при `401`, `403`, `400`, таймауте и ошибках сети; на `401` ссылка в баннере ведёт на `/login` («Войти снова»).
   - Обновлён `chimera/static/css/chimera.css` (`.error-actions`, `.diagnostics-message`).

5. **Оффлайн-справка на экране восстановления Desktop и сохранность локальной SQLite**:
   - На экране `chimera/desktop/ui/connection_error.html` добавлена кнопка **«Открыть справку»** и скрываемый блок `#recovery-help` (без внешних сетевых обращений и без внутренних путей/трассировок).
   - `chimera/desktop/launcher.py::get_connection_state()` возвращает `help_title`, `help_steps` и отредактированный `url` для обоих режимов (`server` и `local`). Набор публичных методов `ModeChooserApi` не изменён.
   - Подтверждено автотестами, что при повреждённой или заблокированной локальной SQLite файл `chimera.db` не пересоздаётся, не усекается и не «авторемонтируется» (SHA-256 до и после попытки запуска совпадает бит в бит).

## Выполненные проверки (PASS / FAIL)

| Команда / проверка | Статус | Детали |
|---|---|---|
| `node --check chimera/static/js/forms.js` | **PASS** | `exit 0` |
| `node --check chimera/desktop/ui/connection_error.js` | **PASS** | `exit 0` |
| `.venv\Scripts\ruff.exe format --check .` | **PASS** | 138 files already formatted |
| `.venv\Scripts\ruff.exe check .` | **PASS** | All checks passed! |
| `.venv\Scripts\mypy.exe` | **PASS** | Success: no issues found in 71 source files |
| `.venv\Scripts\mypy.exe --platform linux` | **PASS** | Success: no issues found in 71 source files |
| `.venv\Scripts\python.exe sync_app_metadata.py --check` | **PASS** | `exit 0` |
| `.venv\Scripts\python.exe scripts/check_forbidden_files.py` | **PASS** | `exit 0` |
| `git diff --check` | **PASS** | `exit 0` |
| `git -C ..\manticore status --short` | **PASS** | чисто (`exit 0`) |
| Проверка отсутствия атрибуции инструментов разработки | **PASS** | `ATTRIBUTION_HITS=0` |
| `pytest tests/test_recovery_diagnostics.py tests/test_desktop_packaging.py` | **PASS** | 18 passed, 1 skipped (junction) |
| Полный `pytest` (в песочнице) | **PASS** (кроме 7 NTFS-тестов песочницы) | 527 passed, 8 skipped (3 PostgreSQL 16 + 5 Windows junction), 7 failed только в NTFS/junction/ACL тестах (`test_dev_test_env.py` — 4, `test_local_profile.py` — 3) |
| Отдельный прогон 7 NTFS/ACL тестов вне песочницы | **PASS** | 7 passed, 44 deselected in 28.39s |

Итого по всем выполненным локальным тестам: **534 passed, 0 failed, 8 skipped**.

## Невыполненные проверки (NOT TESTED)

- **NOT TESTED:** Прогон `pytest --chimera-postgres` на живом PostgreSQL 16 (локального PostgreSQL 16 в этой среде нет; покрывается Ubuntu CI после открытия PR).
- **NOT TESTED:** Живое окно Windows WebView2 против реального удалённого HTTPS LAN-сервера (ручное тестирование обрыва сети и восстановления в интерактивной пользовательской сессии).

## Изменённые и добавленные файлы

- Добавлены:
  - `chimera/core/redaction.py`
  - `chimera/services/diagnostics.py`
  - `chimera/templates/admin/diagnostics.html`
  - `tests/test_recovery_diagnostics.py`
  - `docs/planning/stage-18/REPORT.md`
- Изменены:
  - `chimera/core/permissions.py`
  - `chimera/desktop/diagnostics.py`
  - `chimera/desktop/launcher.py`
  - `chimera/desktop/ui/connection_error.html`
  - `chimera/desktop/ui/connection_error.js`
  - `chimera/desktop/ui/system.css`
  - `chimera/static/css/chimera.css`
  - `chimera/static/js/forms.js`
  - `chimera/templates/_navigation.html`
  - `chimera/templates/admin/index.html`
  - `chimera/templates/error.html`
  - `chimera/web/__init__.py`
  - `chimera/web/admin/system.py`
  - `chimera/web/context.py`
  - `docs/installation.md`
  - `docs/project-structure.md`
  - `docs/security.md`
  - `tests/test_navigation.py`
  - `tests/test_server_deploy.py`

## Риски и план отката

- **Основной риск:** поведение обработчиков `OperationalError`/`SQLAlchemyError` и раздела `/admin/diagnostics` на живом PostgreSQL 16 локально не проверялось — требуется подтверждение Ubuntu CI (`--chimera-postgres`) в PR и ручная проверка WebView2 в LAN.
- **Откат:** удаление ветки `stage-18-recovery-diagnostics` или `git revert` коммита этапа. Миграций БД нет, ревизия Alembic остаётся `0001`.
