# Учебные группы и история назначений кураторов

Модуль реализует цепочку **организация → подразделение → программа → группа** и историю назначений кураторов (миграция Alembic **`0005`**, модели в `chimera/models/groups.py`, сервис в `chimera/services/groups.py`).

## Модели данных

Все таблицы наследуют `OrgScoped` (изоляция организаций) и `TimestampMixin`:

- `study_groups`:
  - `UNIQUE(organization_id, name)`;
  - `CHECK(admission_year >= 1950 AND admission_year <= 2100)`, `CHECK(graduation_year >= admission_year AND graduation_year <= 2110)`, `CHECK(course_override IS NULL OR (course_override >= 1 AND course_override <= 8))`;
  - ссылки `division_id`, `program_id`, необязательная `study_form_id`, необязательный **шаблон** `default_study_basis_id` (итоговый признак «бюджет/платно» хранится только на уровне конкретного обучения студента), необязательный `starosta_user_id`, признак архива `is_archived`.
- `group_curator_assignments`:
  - `CHECK(ended_at IS NULL OR ended_at >= started_at)`;
  - частичный уникальный индекс `uq_group_curator_active_primary` на `group_id` при `is_primary = TRUE AND ended_at IS NULL` (работает одинаково на SQLite и PostgreSQL 16 и гарантирует не более одного действующего основного куратора).

## Правила доступа и сохранность истории

- `list_groups()` и `get_group()` опираются на контракт `chimera/core/access.py` (`resolve_object_scope`, `require_group_access`).
- После завершения или замены назначения куратор теряет доступ к группе (исчезает из `/groups` и `/curator`, прямой URL `/groups/<id>` возвращает `403`).
- `chimera/services/workspace.py` (`own_curator_summary`) подключён к таблице `group_curator_assignments` (`groups_module_available=True`): администратор может переключиться в собственное рабочее место куратора (`/workspace/curator`) только при наличии хотя бы одной действующей закреплённой группы.
- Запрещено удаление подразделений, программ, форм и основ обучения, на которые ссылается хотя бы одна учебная группа (проверки зарегистрированы в `chimera/services/references.py` и `chimera/services/organizations.py`).

## Маршруты

| Маршрут | Метод | Доступ | Назначение |
|---|---|---|---|
| `/groups` | `GET` | `GROUPS_VIEW_ALL` / `GROUPS_VIEW_DIVISION` / `GROUPS_VIEW_OWN` | Список групп с фильтрами |
| `/groups/manage` | `GET/POST` | одно из `GROUPS_CREATE` / `GROUPS_EDIT` / `GROUPS_ASSIGN_CURATOR` | Создание групп и обзор полномочий |
| `/groups/<id>` | `GET` | объектная проверка `require_group_access` | Карточка группы и история кураторов |
| `/groups/<id>/edit` | `GET/POST` | `require_group_manage` | Редактирование и корректировка курса |
| `/groups/<id>/archive` | `POST` | `require_group_manage` | Архивирование / возврат из архива |
| `/groups/<id>/curators` | `POST` | `require_curator_assignment` | Назначение или замена основного куратора |
| `/groups/<id>/curators/<aid>/end` | `POST` | `require_curator_assignment` | Завершение назначения с сохранением истории |

Все изменения пишутся в `audit_log` (`group.created`, `group.updated`, `group.course_adjusted`, `group.archived`, `group.restored`, `group.curator_assigned`, `group.curator_ended`).
