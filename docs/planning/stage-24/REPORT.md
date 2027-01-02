# Этап 24 · Собственное рабочее место администратора как куратора

Ветка `stage-24-admin-curator-switch`, база `b12fa8e` (`main` в `UnicornisIT/chimera` после merge PR #39).
Второй репозиторий `UnicornisIT/manticore` **не изменялся** (чистая ветка `main`, коммит `85c3b2d`).
Миграции БД не требовались (ревизия Alembic остаётся `0002`, полный паритет SQLite и PostgreSQL 16).
Секреты и посторонняя атрибуция отсутствуют. Push, создание PR и merge в `main` не выполнялись.

## Что реализовано

1. **Режимы рабочего пространства и контекст ([chimera/core/permissions.py](../../../chimera/core/permissions.py), [chimera/core/context.py](../../../chimera/core/context.py))**:
   - Добавлен `WorkspaceMode` (`standard`, `admin`, `own_curator`, `act_as`).
   - `ServiceContext` получил `workspace_mode`, свойства `is_own_curator_mode` и `effective_subject_user_id`; `is_acting` теперь явно отражает только `WorkspaceMode.ACT_AS`.
   - `can_system()` отключает системные права суперадминистратора как в `ACT_AS`, так и в `OWN_CURATOR`.

2. **Контракт объектных разрешений fail-closed ([chimera/core/access.py](../../../chimera/core/access.py))**:
   - Выделен независимый модуль слоя `core` (без импортов `models`, `services` и `web`).
   - Реализованы `ObjectScopeKind` (`none`, `own_groups`, `division`, `organization`), `AccessScope`, `resolve_object_scope()`, `can_access_group()`, `require_group_access()`, `can_edit_student_in_group()`, `require_student_edit()`.
   - Межорганизационные обращения, `HEAD` без подразделения, `CURATOR`/`STAROSTA` без закреплённых групп и все остальные роли отклоняются по умолчанию.

3. **Сервис переключения ([chimera/services/workspace.py](../../../chimera/services/workspace.py))**:
   - `OwnCuratorSummary` и `own_curator_summary()` (задел для Этапа 27, до появления таблицы групп возвращает пустой список с `groups_module_available=False`).
   - `can_enter_own_curator_workspace()`, `enter_own_curator()` (аудит `workspace.curator_entered`), `exit_own_curator()` (аудит `workspace.curator_exited`).
   - Жёсткое взаимоисключение с диагностическим режимом `act_as`.

4. **Маршруты, стартовые редиректы и изоляция ([chimera/web/context.py](../../../chimera/web/context.py), [chimera/web/auth.py](../../../chimera/web/auth.py), [chimera/web/main.py](../../../chimera/web/main.py), [chimera/web/admin/__init__.py](../../../chimera/web/admin/__init__.py), [chimera/web/admin/users.py](../../../chimera/web/admin/users.py))**:
   - После входа (локального, OIDC, Break-Glass или обязательной смены пароля) `admin` по умолчанию направляется в `/admin/`, остальные роли — в `/`.
   - Добавлены `GET /curator` (`@permission_required(Permission.STUDENTS_EDIT)`), `POST /workspace/curator` и `POST /workspace/admin` (с CSRF).
   - Подделка `session["workspace_mode"]` неадминистративными ролями сбрасывается в `load_request_context()`.
   - Переключение организации (`POST /organization/switch`) закрывает `OWN_CURATOR` / `ACT_AS` и направляет по новой роли; `POST /act-as/stop` возвращает в `/admin/`.

5. **Интерфейс и стили в стилистике Manticore ([chimera/templates/base.html](../../../chimera/templates/base.html), [chimera/templates/_navigation.html](../../../chimera/templates/_navigation.html), [chimera/templates/_ui_macros.html](../../../chimera/templates/_ui_macros.html), [chimera/templates/admin/index.html](../../../chimera/templates/admin/index.html), [chimera/templates/curator/workspace.html](../../../chimera/templates/curator/workspace.html), [chimera/static/css/modern.css](../../../chimera/static/css/modern.css), [chimera/static/css/chimera.css](../../../chimera/static/css/chimera.css))**:
   - Спокойная синяя плашка `.workspace-banner` («Собственное место» + «Вернуться в панель администратора») визуально отделена от предупреждающей плашки `.role-banner` («Диагностика» + «Вернуться»).
   - В `/admin/` размещён ручной переключатель «Моё рабочее место куратора» и блок сопоставления с «Работать как…».
   - На `/curator` реализовано понятное пустое состояние закреплённых групп без технических терминов.
   - Строгий CSP без inline-скриптов и inline-стилей сохранён.

6. **Тесты и документация**:
   - Добавлен [tests/test_admin_curator_workspace.py](../../../tests/test_admin_curator_workspace.py) (10 тестов).
   - Обновлён [tests/test_local_profile.py](../../../tests/test_local_profile.py) (ожидаемый редирект `admin` после входа → `/admin/`).
   - Обновлён [scripts/check_installed_migrations.py](../../../scripts/check_installed_migrations.py) (`LOCAL_FIRST_RUN`: ожидаемый редирект `admin` после входа → `/admin/`).
   - Создан [docs/admin-curator-workspace.md](../../admin-curator-workspace.md), обновлены ссылки в [docs/security.md](../../security.md) и [docs/project-structure.md](../../project-structure.md).

## Выполненные проверки (PASS / FAIL)

| Проверка | Команда / среда | Статус | Фактический результат |
|---|---|---|---|
| Тесты Этапа 24 | `.\.venv\Scripts\pytest.exe -q tests/test_admin_curator_workspace.py` | **PASS** | `10 passed, 1 warning in 44.30s` |
| Полный регрессионный прогон с PostgreSQL 16 | `$env:CHIMERA_STAGE02_TEST_POSTGRES='1'; .\.venv\Scripts\pytest.exe --chimera-postgres -q` | **PASS** | **`578 passed, 1 warning in 1041.46s (0:17:21)`** (`0 skipped`, `0 failed`) |
| Форматирование кода | `.\.venv\Scripts\ruff.exe format --check .` | **PASS** | `161 files already formatted` |
| Линтер | `.\.venv\Scripts\ruff.exe check .` | **PASS** | `All checks passed!` |
| Типизация (Windows) | `.\.venv\Scripts\mypy.exe` | **PASS** | `Success: no issues found in 78 source files` |
| Типизация (Linux) | `.\.venv\Scripts\mypy.exe --platform linux --no-incremental` | **PASS** | `Success: no issues found in 78 source files` |
| Неизменность `manticore` | `git -C ..\manticore status --short --branch` | **PASS** | чисто (`## main...origin/main`, коммит `85c3b2d`) |
| Браузерная визуальная, адаптивная, тематическая, print и 4-пунктовая приёмка (**Windows Chrome CDP**) | `verify_stage24_browser.py` (живой Flask + реальный Chrome) | **PASS** | `STAGE24_CHROME_VISUAL_AND_ACCEPTANCE_PASS=1`; `.workspace-banner`: light **6.08:1**, dark **6.95:1** (`1440×900` и `390×844`, без overflow, скрыт в print); `.role-banner`: light **6.22:1**, dark **8.57:1** (отличный фон от `.workspace-banner`, без overflow, скрыт в print); ноль ошибок консоли и битых `/static/`; все 5 событий аудита видны на `/admin/audit` |
| Пересборка Windows EXE и установщика | `.\build_windows_desktop.ps1 -SkipDependencies` | **PASS** | `PACKAGED BUILD INFO: PASS` (`version=0.1.0, head=0002, commit=c236f030dff15fb8d77fdf42f01606c6070702a4`), `PACKAGED SMOKE TEST: PASS`, `INSTALLER PE & CHECKSUM: PASS` (`Chimera-Setup-0.1.0.exe`, `37813946` байт, `sha256=df3795d8a48aa6f07b17d1ac31ec4cb9932b8192b82941933ca48c85018314b6`) |
| Живой прогон в пересобранном **`dist\Chimera.exe` + Edge WebView2** | `verify_stage24_webview2_local.py` (локальный SQLite-профиль) | **PASS** | `STAGE24_CHIMERA_EXE_WEBVIEW2_LOCAL_PASS=1` (`/login` → `/admin/` → `/curator` с `.workspace-banner` и пустым состоянием → возврат в `/admin/`) |

> Примечание: в `pytest` сохраняется прежнее предупреждение `AuthlibDeprecationWarning: authlib.jose module is deprecated` (совместимо до `Authlib 2.0.0`, ограничено `Authlib>=1.6,<2.0`).

## Невыполненные проверки (NOT TESTED)

Обязательные и дополнительные автоматизируемые проверки Этапа 24 выполнены полностью.

- **Замечание по будущим этапам:** визуальная проверка заполненного списка закреплённых групп на `/curator` станет возможна после реализации таблицы учебных групп (Этап 27).

## Инструкция ручной проверки

### Windows Local (`desktop-local`) и Server (PostgreSQL 16)

1. Войдите под учётной записью `admin` — убедитесь, что сразу открывается `/admin/`, а не главная `/`.
2. На `/admin/` нажмите **«Моё рабочее место куратора»** — откроется `/curator` с синей верхней плашкой «Собственное место», пустым состоянием групп и без меню «Управление» / «Системные операции».
3. Проверьте прямой переход на `/admin/` и `/admin/users` — должен быть отказ `403`.
4. Нажмите **«Вернуться в панель администратора»** — вернётся `/admin/`; прямой переход на `/curator` снова вернёт `403`.
5. Откройте `/admin/act-as` и включите режим «Работать как…» — убедитесь, что отображается предупреждающая плашка «Диагностика», а в `/admin/audit` записаны отдельные события `act_as.started` / `act_as.request` / `act_as.stopped` (отлично от `workspace.curator_entered` / `workspace.curator_exited`).

### Windows Remote (`Chimera.exe`)

1. Подключитесь к серверу Chimera по HTTPS.
2. Повторите шаги 1–5 выше внутри окна WebView2.

## Чеклист приёмки

- [x] Admin после входа видит административную панель (`/admin/`).
- [x] Есть переход к собственному кураторскому интерфейсу (`/curator`) и обратно (`/admin/`), проверено в Chrome CDP и `dist\Chimera.exe` (Edge WebView2).
- [x] Режим «как другой куратор» отличается визуально (`.role-banner` vs `.workspace-banner`, контраст ≥ 6.08:1 в обеих темах) и журналируется отдельно (`act_as.*` vs `workspace.curator_*`).
- [x] Простая подмена URL не даёт кураторских (`/curator` → `403` в режиме admin) или админских (`/admin/*` → `403` в режиме `own_curator`) прав.

## Риски и план отката

- **Риски:**
  - До Этапа 27 таблица учебных групп отсутствует, поэтому отображается пустое состояние с закрытой областью объектного доступа (`NONE` / пустые `assigned_group_ids`).
  - Необходимо визуально подтвердить контрастность `.workspace-banner` и `.role-banner` в светлой и тёмной темах при ручной приёмке.
- **План отката:**
  - `git revert <commit>` — схемы БД и репозиторий Manticore не затронуты.
