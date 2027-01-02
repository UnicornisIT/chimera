# Этап 27 · Группы и назначение кураторов

Ветка `stage-27-groups-curator-history`, база `09b1c97` (`main` в `UnicornisIT/chimera` после merge PR #42).
Второй репозиторий `UnicornisIT/manticore` **не изменялся**.
Добавлена Alembic-миграция **`0005`** (`20270102_0005_study_groups.py`) с полным паритетом SQLite и PostgreSQL 16 (включая частичный уникальный индекс `uq_group_curator_active_primary`).
Секреты и посторонняя атрибуция отсутствуют. Push, создание PR и merge в `main` не выполнялись.

## Что реализовано

1. **Модели и миграция Alembic `0005` ([chimera/models/groups.py](../../../chimera/models/groups.py), [chimera/migrations/versions/20270102_0005_study_groups.py](../../../chimera/migrations/versions/20270102_0005_study_groups.py))**:
   - `StudyGroup` (`study_groups`): уникальность `(organization_id, name)`, проверки годов и корректировки курса, ссылки `division_id`, `program_id`, `study_form_id`, необязательный шаблон `default_study_basis_id`, `starosta_user_id`, `is_archived`.
   - `GroupCuratorAssignment` (`group_curator_assignments`): полная история с датами и частичный уникальный индекс `uq_group_curator_active_primary` (не более одного действующего основного куратора на SQLite и PostgreSQL 16).
   - Обновлены списки обязательных миграций в `chimera/core/migrations.py`, `chimera/desktop/runtime.py` и `scripts/check_installed_migrations.py`.

2. **Сервис групп, назначений и интеграция с рабочим местом ([chimera/services/groups.py](../../../chimera/services/groups.py), [chimera/services/workspace.py](../../../chimera/services/workspace.py), [chimera/services/organizations.py](../../../chimera/services/organizations.py))**:
   - CRUD, расчёт курса + аудит корректировки, архивирование/восстановление, замена/завершение кураторов с проверкой пересечений дат.
   - Интеграция с `register_usage_checker()` и `delete_division()` — нельзя удалить используемые подразделение, программу, форму или основу обучения.
   - `own_curator_summary()` переключён на реальные действующие назначения (`groups_module_available=True`).

3. **Веб-маршруты, фича-флаг и интерфейс в стилистике Manticore**:
   - [chimera/web/groups.py](../../../chimera/web/groups.py): `/groups`, `/groups/<id>`, `/groups/<id>/edit`, `/groups/<id>/archive`, `/groups/<id>/curators`, `/groups/<id>/curators/<aid>/end`.
   - [chimera/web/main.py](../../../chimera/web/main.py): `/groups/manage` обновлён до создания групп с сохранением индикаторов полномочий Этапа 25; `/curator` отображает реальные закреплённые группы.
   - Фича-флаг `groups` переведён в `BETA`, подключены ссылки в `_navigation.html`, `dashboard.py` и `admin/index.html`. Строгий CSP без inline-скриптов/стилей сохранён.

4. **Тесты и документация**:
   - Добавлен [tests/test_study_groups.py](../../../tests/test_study_groups.py), обновлены [tests/test_database_parity.py](../../../tests/test_database_parity.py), [tests/test_admin_curator_workspace.py](../../../tests/test_admin_curator_workspace.py), [tests/test_flexible_permissions.py](../../../tests/test_flexible_permissions.py), [tests/test_academic_dictionaries.py](../../../tests/test_academic_dictionaries.py) и [tests/test_core_units.py](../../../tests/test_core_units.py).
   - Создан [docs/study-groups.md](../../study-groups.md), обновлены [docs/project-structure.md](../../project-structure.md) и [docs/security.md](../../security.md).

## Выполненные проверки (PASS / FAIL)

| Проверка | Команда / среда | Статус | Фактический результат |
|---|---|---|---|
| Полный прогон pytest (SQLite + PostgreSQL 16, Alembic `0005`, `compare_metadata`) | `CHIMERA_STAGE02_TEST_POSTGRES=1 pytest --chimera-postgres -q` | PASS (с точечным фиксом) | `637 passed, 1 failed, 1 warning in 684.98s` (`AuthlibDeprecationWarning`). Единственный сбой — устаревший `test_planned_features_are_not_available` (ожидал `groups` в статусе `PLANNED`); исправлен в [tests/test_core_units.py](../../../tests/test_core_units.py). |
| Повторный прогон обновлённого unit-теста | `pytest tests/test_core_units.py -q` | PASS | `27 passed, 1 warning in 1.90s` (`documents` — `PLANNED`, `groups` — `BETA`, `dashboard` — `STABLE`). |
| Форматирование и линтер | `ruff format --check .` и `ruff check .` (+ `tests/test_core_units.py` после правки) | PASS | `183 files already formatted`, `All checks passed!` (`tests/test_core_units.py`: `1 file already formatted`, `All checks passed!`). |
| Проверка типов (Windows + Linux) | `mypy` и `mypy --platform linux --no-incremental` (+ `tests/test_core_units.py` после правки) | PASS | `Success: no issues found in 90 source files` (оба таргета); после правки: `Success: no issues found in 1 source file` (оба таргета). |
| Метаданные, запрещённые файлы, пробелы | `sync_app_metadata.py --check`, `scripts/check_forbidden_files.py`, `git diff --check` | PASS | Выход `0`. |
| Проверка отсутствия посторонней атрибуции | Проверка новых файлов Этапа 27 | PASS | `STAGE27_ATTRIBUTION_CLEAN=1`. |
| Проверка `manticore` | `git -C ..\manticore status --short --branch` | PASS | Чистая ветка `main`, коммит `85c3b2d` (не изменялся). |
| Визуальная и сценарная проверка в Chrome CDP | `verify_stage27_browser.py` (`/groups/manage`, `/groups`, `/groups/<id>`) | PASS | `STAGE27_CHROME_VISUAL_AND_ACCEPTANCE_PASS=1`; контраст светлая `14.81:1` / тёмная `16.25:1`, `overflow: false` (`1440×900`, `390×844`), `0` inline-скриптов/стилей, `0` ошибок консоли, `0` битых `/static/`. Все 4 сценария приёмки пройдены. |

## Невыполненные проверки (NOT TESTED)

- Локальный `gitleaks` (отсутствует в PATH Windows/WSL 2; выполняется автоматически в GitHub Actions при открытии PR).
- Повторный полный прогон PostgreSQL 16 после правки чисто unit-теста [tests/test_core_units.py](../../../tests/test_core_units.py) (CI выполнит полный прогон Ubuntu/PG16 при открытии PR).
- Карточки и списки студентов внутри группы появятся на Этапе 28 (начало Очереди IV).

## Инструкция ручной проверки

1. Войдите под `admin` и создайте две группы разных специальностей в `/groups/manage`; откройте обе карточки.
2. В карточке группы назначьте куратора A, затем замените его на куратора B с отметкой «Заменить действующего куратора»; убедитесь, что в истории показаны оба.
3. Попробуйте назначить второго действующего основного куратора без замены — система должна отклонить операцию.
4. Войдите под куратором A и убедитесь, что группа больше не отображается в `/groups` и `/curator`, а прямой URL `/groups/<id>` возвращает `403`.

## Чеклист приёмки

- [x] Можно создать две группы разных специальностей и открыть их карточки.
- [x] Назначить куратора A, затем заменить на B; история показывает обоих.
- [x] Два действующих основных куратора одновременно не назначаются.
- [x] Куратор A не видит группу B как свою после завершения назначения.

## Риски и план отката

- **Риски:** перечень студентов и численность внутри группы появятся на Этапе 28.
- **План отката:** `alembic downgrade 0004` и `git revert` коммитов Этапа 27. Репозиторий Manticore не затронут.
