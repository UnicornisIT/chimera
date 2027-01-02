# Этап 25 · Гибкие разрешения на группы и назначения

Ветка `stage-25-flexible-permissions`, база `c3d5890` (`main` в `UnicornisIT/chimera` после merge PR #40).
Второй репозиторий `UnicornisIT/manticore` **не изменялся**.
Добавлена Alembic-миграция **`0003`** (`20270102_0003_flexible_permissions.py`) с полным паритетом SQLite и PostgreSQL 16.
Секреты и посторонняя атрибуция отсутствуют. Push, создание PR и merge в `main` не выполнялись.

## Что реализовано

1. **Расширенная декларативная матрица разрешений ([chimera/core/permissions.py](../../../chimera/core/permissions.py))**:
   - Добавлены 8 новых прав: `PERMISSIONS_MANAGE`, `GROUPS_CREATE`, `GROUPS_EDIT`, `GROUPS_ASSIGN_CURATOR`, `PROGRAMS_VIEW`, `PROGRAMS_MANAGE`, `STUDENTS_SENSITIVE_VIEW`, `STUDENTS_SENSITIVE_EDIT`.
   - Выделен белый список делегируемых прав (`MANAGEABLE_PERMISSION_SPECS`: `groups.create`, `groups.edit`, `groups.assign_curator`, `programs.manage`) для ролей `HEAD` и `CURATOR`.
   - Закреплён постоянный запрет чувствительных прав для `STAROSTA` и `VIEWER` (`SENSITIVE_FORBIDDEN_ROLES`, `apply_permission_overrides`).

2. **Контекст и объектные проверки fail-closed ([chimera/core/context.py](../../../chimera/core/context.py), [chimera/core/access.py](../../../chimera/core/access.py))**:
   - `ServiceContext.build()` принимает вычисленный набор `permissions` (с принудительной фильтрацией запрещённых чувствительных прав); добавлены `can_any()` и `require_any()`.
   - Убрано безусловное предположение о роли `admin`: `resolve_object_scope()` опирается на явные права (`GROUPS_VIEW_ALL`, `GROUPS_VIEW_DIVISION`, `GROUPS_VIEW_OWN`) и режим рабочего пространства.
   - Добавлены проверки `can_create_group` / `require_group_create`, `can_manage_group` / `require_group_manage`, `can_assign_curator` / `require_curator_assignment`, `can_manage_program` / `require_program_manage`, `can_view_sensitive_student_data` / `require_sensitive_student_view`, `can_edit_sensitive_student_data` / `require_sensitive_student_edit`.

3. **Модели и миграция Alembic `0003` ([chimera/models/permissions.py](../../../chimera/models/permissions.py), [chimera/migrations/versions/20270102_0003_flexible_permissions.py](../../../chimera/migrations/versions/20270102_0003_flexible_permissions.py))**:
   - Таблицы `org_role_permissions` и `membership_permissions` с `OrgScoped`, уникальными ограничениями, `CHECK`-ограничением перечисления, индексами и `ON DELETE CASCADE`/`SET NULL`.
   - Обновлены списки обязательных миграций в `chimera/core/migrations.py`, `chimera/desktop/runtime.py` и `scripts/check_installed_migrations.py`.

4. **Сервис управления и подключение к запросам ([chimera/services/permissions.py](../../../chimera/services/permissions.py), [chimera/services/auth.py](../../../chimera/services/auth.py), [chimera/web/context.py](../../../chimera/web/context.py))**:
   - `resolve_effective_permissions()`, `get_role_matrix()`, `update_role_permissions()`, `list_configurable_members()`, `get_member_permissions()`, `update_member_permissions()`, `group_management_access()`, `program_management_access()`.
   - Антиэскалация: запрещено менять собственные права, настраивать роли `admin`/`starosta`/`viewer`, делегировать системные/неуправляемые права или выдавать право, которого нет у администратора.
   - Пересчёт действующих прав в `load_request_context()` для стандартного режима, `OWN_CURATOR` и `ACT_AS` (немедленный отзыв без повторного входа).

5. **Веб-маршруты, навигация и интерфейс в стилистике Manticore**:
   - [chimera/web/admin/permissions.py](../../../chimera/web/admin/permissions.py): `GET /admin/permissions`, `POST /admin/permissions/roles`, `GET/POST /admin/permissions/members/<id>` (строгий возврат `403` при подмене полей POST).
   - [chimera/web/main.py](../../../chimera/web/main.py): `GET /groups/manage` и `GET /programs/manage`.
   - Новые шаблоны `admin/permissions.html`, `admin/permission_member.html`, `groups/manage.html`, `programs/manage.html`, обновлённые `admin/user_edit.html`, `admin/index.html`, `_navigation.html`, `_ui_macros.html`, `chimera/static/css/chimera.css`. Строгий CSP сохранён.

6. **Тесты и документация**:
   - Добавлен [tests/test_flexible_permissions.py](../../../tests/test_flexible_permissions.py), обновлены [tests/test_permissions.py](../../../tests/test_permissions.py), [tests/test_navigation.py](../../../tests/test_navigation.py), [tests/test_database_parity.py](../../../tests/test_database_parity.py) и [tests/test_oidc.py](../../../tests/test_oidc.py).
   - Создан [docs/flexible-permissions.md](../../flexible-permissions.md), обновлены ссылки в [docs/security.md](../../security.md) и [docs/project-structure.md](../../project-structure.md).

## Выполненные проверки (PASS / FAIL)

| Проверка | Команда / среда | Статус | Фактический результат |
|---|---|---|---|
| Тесты Этапа 25 | `.\.venv\Scripts\pytest.exe -q tests/test_flexible_permissions.py` | **PASS** | `10 passed, 1 warning in 19.03s` |
| Полный регрессионный прогон с PostgreSQL 16 | `$env:CHIMERA_STAGE02_TEST_POSTGRES='1'; .\.venv\Scripts\pytest.exe --chimera-postgres -q` | **PASS** | **`628 passed, 1 warning in 802.31s (0:13:22)`** (`0 skipped`, `0 failed`) |
| Форматирование кода | `.\.venv\Scripts\ruff.exe format --check .` | **PASS** | `169 files already formatted` |
| Линтер | `.\.venv\Scripts\ruff.exe check .` | **PASS** | `All checks passed!` |
| Типизация (Windows) | `.\.venv\Scripts\mypy.exe` | **PASS** | `Success: no issues found in 82 source files` |
| Типизация (Linux) | `.\.venv\Scripts\mypy.exe --platform linux --no-incremental` | **PASS** | `Success: no issues found in 82 source files` |
| Метаданные и запрещённые файлы | `sync_app_metadata.py --check`, `scripts/check_forbidden_files.py`, `git diff --check` | **PASS** | exit `0`, посторонней атрибуции не найдено |
| Неизменность `manticore` | `git -C ..\manticore status --short --branch` | **PASS** | чисто (`## main...origin/main`, коммит `85c3b2d`) |
| Браузерная визуальная, адаптивная, тематическая, CSP и 4-пунктовая приёмка (**Windows Chrome CDP**) | `verify_stage25_browser.py` (живой Flask + реальный Chrome) | **PASS** | `STAGE25_CHROME_VISUAL_AND_ACCEPTANCE_PASS=1`; `/admin/permissions`, `/admin/permissions/members/<id>`, `/groups/manage`: light **14.81:1**, dark **16.25:1**, без overflow на `1440×900` и `390×844`, `0` inline-скриптов/стилей, `0` ошибок консоли и битых `/static/`; `permissions.member_updated` виден на `/admin/audit` |

> Примечание: в `pytest` сохраняется прежнее предупреждение `AuthlibDeprecationWarning: authlib.jose module is deprecated` (совместимо до `Authlib 2.0.0`, ограничено `Authlib>=1.6,<2.0`).

## Невыполненные проверки (NOT TESTED)

- Заполненные списки учебных групп и образовательных программ в `/groups/manage` и `/programs/manage` появятся на Этапах 26–27.

## Инструкция ручной проверки

1. Войдите под `admin` и откройте `/admin/permissions`.
2. Выдайте тестовому куратору разрешение «Создание учебных групп», откройте `/groups/manage` под этим куратором (ожидается `200`).
3. Попытайтесь открыть `/admin/permissions` под куратором (ожидается `403`).
4. Переключитесь в администратора второй организации и попробуйте открыть `/admin/permissions/members/<id_первой_орг>` (ожидается `404`).
5. Отзовите право у куратора и обновите прямую ссылку `/groups/manage` под куратором (ожидается `403`).

## Чеклист приёмки

- [x] Администратор выдаёт тестовому сотруднику разрешение на управление группами и отзывает его.
- [x] Обычный куратор не может сам менять свою матрицу прав.
- [x] Пользователь второй организации не получает доступ к настройкам первой.
- [x] После отзыва права сервер запрещает действие даже по прямой ссылке.

## Риски и план отката

- **Риски:** реальные операции CRUD для групп и программ появятся на Этапах 26–27; текущий этап закрепляет контракт прав, хранилище переопределений, UI настройки и немедленный отзыв.
- **План отката:** выполнить `alembic downgrade 0002` и `git revert` коммитов Этапа 25. Репозиторий Manticore не затронут.
