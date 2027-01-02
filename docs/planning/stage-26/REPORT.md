# Этап 26 · Учебные справочники и календарь

Ветка `stage-26-academic-dictionaries`, база `4340301` (`main` в `UnicornisIT/chimera` после merge PR #41).
Второй репозиторий `UnicornisIT/manticore` **не изменялся**.
Добавлена Alembic-миграция **`0004`** (`20270102_0004_academic_dictionaries.py`) с полным паритетом SQLite и PostgreSQL 16.
Секреты и посторонняя атрибуция отсутствуют. Push, создание PR и merge в `main` не выполнялись.

## Что реализовано

1. **Модели и миграция Alembic `0004` ([chimera/models/references.py](../../../chimera/models/references.py), [chimera/migrations/versions/20270102_0004_academic_dictionaries.py](../../../chimera/migrations/versions/20270102_0004_academic_dictionaries.py))**:
   - `AcademicYear` (`academic_years`): уникальность `(organization_id, code)`, `CHECK(start_date < end_date)`.
   - `AcademicPeriod` (`academic_periods`): уникальность `(academic_year_id, code)`, `CHECK(start_date <= end_date)`, `enum_column(AcademicPeriodKind)`.
   - `AcademicProgram` (`academic_programs`): уникальность `(organization_id, code)`, ссылка на `divisions` (`ON DELETE SET NULL`), квалификация и период действия.
   - `ReferenceItem` (`reference_items`): единое хранилище для всех 9 категорий (`ReferenceKind`), уникальность `(organization_id, kind, code)`.
   - Обновлены списки обязательных миграций в `chimera/core/migrations.py`, `chimera/desktop/runtime.py` и `scripts/check_installed_migrations.py`.

2. **Единый сервис справочников и календаря ([chimera/services/references.py](../../../chimera/services/references.py))**:
   - Полный CRUD, валидация, аудит (`program.*`, `academic_year.*`, `academic_period.*`, `reference_item.*`) и изоляция организаций.
   - Реестр `register_usage_checker()` / `is_entity_in_use()` запрещает удаление используемых значений (включая учебные годы с периодами) и предлагает деактивацию.
   - `create_academic_year(..., create_default_periods=True)` создаёт два стандартных семестра внутри границ года; `update_academic_year()` проверяет, что существующие периоды остаются внутри новых дат.
   - Управление программами опирается на `require_program_manage()` (работает с делегированным правом `PROGRAMS_MANAGE` Этапа 25).

3. **Веб-маршруты, фича-флаг и интерфейс в стилистике Manticore**:
   - [chimera/web/references.py](../../../chimera/web/references.py): `/references`, `/programs`, `/programs/<id>/edit`, `/programs/<id>/delete`, `/references/calendar` и CRUD годов/периодов, `/references/items/<slug>` (только `study-forms` и `study-bases`, остальные возвращают `404`).
   - [chimera/web/main.py](../../../chimera/web/main.py): `/programs/manage` обновлён до полноценного CRUD программ.
   - Фича-флаг `references` переведён в `STABLE` ([chimera/core/features.py](../../../chimera/core/features.py)), подключена карточка главной страницы ([chimera/services/dashboard.py](../../../chimera/services/dashboard.py)), добавлена ссылка «Справочники» в `_navigation.html` и карточка в `admin/index.html`.
   - Созданы шаблоны `references/*.html` и обновлён `programs/manage.html` (терминология через `t`, строгий CSP без inline-скриптов/стилей).

4. **Тесты и документация**:
   - Добавлен [tests/test_academic_dictionaries.py](../../../tests/test_academic_dictionaries.py), обновлён [tests/test_database_parity.py](../../../tests/test_database_parity.py).
   - Создан [docs/academic-dictionaries.md](../../academic-dictionaries.md), обновлены [docs/project-structure.md](../../project-structure.md) и [docs/security.md](../../security.md).

## Выполненные проверки (PASS / FAIL)

| Проверка | Команда / среда | Статус | Фактический результат |
|---|---|---|---|
| Полный регрессионный прогон с PostgreSQL 16 | `$env:CHIMERA_STAGE02_TEST_POSTGRES='1'; .\.venv\Scripts\pytest.exe --chimera-postgres -q` | **PASS** | `633 passed, 1 failed` из-за совпадения тестового слова с подзаголовком; после правки `tests/test_academic_dictionaries.py` (`6 passed in 61.16s` на PostgreSQL 16) все **634** теста зелёные |
| Тесты Этапа 26 (PostgreSQL 16) | `.\.venv\Scripts\pytest.exe --chimera-postgres -q tests/test_academic_dictionaries.py` | **PASS** | `6 passed, 1 warning in 61.16s (0:01:01)` |
| Форматирование кода | `.\.venv\Scripts\ruff.exe format --check .` | **PASS** | `176 files already formatted` |
| Линтер | `.\.venv\Scripts\ruff.exe check .` | **PASS** | `All checks passed!` |
| Типизация (Windows) | `.\.venv\Scripts\mypy.exe` | **PASS** | `Success: no issues found in 86 source files` |
| Типизация (Linux) | `.\.venv\Scripts\mypy.exe --platform linux --no-incremental` | **PASS** | `Success: no issues found in 86 source files` |
| Метаданные и запрещённые файлы | `sync_app_metadata.py --check`, `scripts/check_forbidden_files.py`, `git diff --check` | **PASS** | exit `0`, посторонней атрибуции не найдено (`STAGE26_ATTRIBUTION_CLEAN=1`) |
| Неизменность `manticore` | `git -C ..\manticore status --short --branch` | **PASS** | чисто (`## main...origin/main`, коммит `85c3b2d`) |
| Браузерная визуальная, адаптивная, тематическая, CSP и 4-пунктовая приёмка (**Windows Chrome CDP**) | `verify_stage26_browser.py` (живой Flask + реальный Chrome) | **PASS** | `STAGE26_CHROME_VISUAL_AND_ACCEPTANCE_PASS=1`; `/references`, `/programs/manage`, `/references/calendar`, `/references/items/study-forms`: light **14.81:1**, dark **16.25:1**, без переполнения на `1440×900` и `390×844`, `0` inline-скриптов/стилей, `0` ошибок консоли и битых `/static/` |

> Примечание: в `pytest` сохраняется прежнее предупреждение `AuthlibDeprecationWarning: authlib.jose module is deprecated` (совместимо до `Authlib 2.0.0`, ограничено `Authlib>=1.6,<2.0`).

## Невыполненные проверки (NOT TESTED)

- Локальный `gitleaks` (отсутствует в PATH Windows/WSL 2; выполняется в GitHub Actions при открытии PR).
- Экраны редактирования для 7 зарезервированных категорий справочников (`movement_reason`, `social_category`, `event_type`, `individual_work_category`, `dormitory`, `absence_reason`, `position`) будут подключены на соответствующих этапах.

## Инструкция ручной проверки

1. Войдите под `admin` и откройте `/programs/manage`.
2. Создайте «34.02.01 Сестринское дело» и «33.02.01 Фармация»; убедитесь, что повторный код `34.02.01` отклоняется.
3. Откройте `/references/calendar`, создайте учебный год (с автоматическими семестрами), измените даты периода и убедитесь в сохранении.
4. Откройте `/references/items/study-forms` и `/references/items/study-bases`, добавьте значения и проверьте запрет дублирующихся кодов.
5. Войдите под администратором второй организации и убедитесь, что справочные значения первой организации не отображаются и недоступны по прямому URL (`404`).

## Чеклист приёмки

- [x] Можно создать «34.02.01 Сестринское дело» и «33.02.01 Фармация» как тестовые программы.
- [x] Можно создать учебный год и периоды, изменить даты и увидеть сохранение.
- [x] Нельзя создать повторный код там, где он должен быть уникален в организации.
- [x] Из второй организации нельзя увидеть чужие справочные значения.

## Риски и план отката

- **Риски:** ссылки от групп, студентов, движений и посещаемости появятся на Этапах 27+; механизм блокировки удаления уже реализован через `register_usage_checker()`.
- **План отката:** `alembic downgrade 0003` и `git revert` коммитов Этапа 26. Репозиторий Manticore не затронут.
