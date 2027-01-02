# Учебные справочники и календарь организации

Модуль реализует изолированные по организациям справочники, перечень образовательных программ и единый учебный календарь (миграция Alembic **`0004`**, модели в `chimera/models/references.py`, сервис в `chimera/services/references.py`).

## Модели данных

Все таблицы наследуют `OrgScoped` (автоматическая фильтрация по текущей организации) и `TimestampMixin`:

- `academic_years` — учебные годы (`UNIQUE(organization_id, code)`, `CHECK(start_date < end_date)`). Внутри организации не более одного текущего года (`is_current`).
- `academic_periods` — учебные периоды внутри года (`UNIQUE(academic_year_id, code)`, `CHECK(start_date <= end_date)`). Сервис следит, чтобы даты периодов находились строго внутри границ года.
- `academic_programs` — специальности/направления подготовки (`UNIQUE(organization_id, code)`), необязательная привязка к подразделению своей организации (`ON DELETE SET NULL`), квалификация и период действия.
- `reference_items` — единое хранилище справочников (`UNIQUE(organization_id, kind, code)`):
  - **С полноценным UI (Этап 26):** `study_form` (формы обучения), `study_basis` (основы обучения).
  - **Подключены к единому сервису для будущих модулей (без преждевременного UI):** `movement_reason`, `social_category`, `event_type`, `individual_work_category`, `dormitory`, `absence_reason`, `position`.

## Сохранность истории и запрет удаления используемых значений

- Деактивация (`is_active=False`) скрывает значение из новых выборок, но сохраняет все исторические ссылки.
- Реестр `register_usage_checker` / `is_entity_in_use` в `chimera/services/references.py` позволяет последующим модулям (группы, студенты, движения, мероприятия, посещаемость) блокировать удаление используемых значений.
- Учебный год с добавленными периодами удалить нельзя — сервис предлагает деактивацию.
- Ошибки целостности БД (`IntegrityError`) на удалении также переводятся в понятное сообщение пользователю.

## Маршруты и права

| Маршрут | Метод | Право | Назначение |
|---|---|---|---|
| `/references` | `GET` | `references.view` | Обзор справочников и статуса категорий |
| `/programs` | `GET` | `programs.view` | Список программ/специальностей организации |
| `/programs/manage` | `GET/POST` | `programs.manage` | Управление программами (с учётом делегированных прав Этапа 25) |
| `/programs/<id>/edit`, `/programs/<id>/delete` | `GET/POST`, `POST` | `programs.manage` | Редактирование и защищённое удаление программы |
| `/references/calendar` | `GET` | `references.view` | Учебные годы и периоды организации |
| `/references/calendar/years`, `/years/<id>`, `/years/<id>/delete` | `POST`, `GET/POST`, `POST` | `references.manage` | CRUD учебных годов |
| `/references/calendar/years/<id>/periods`, `/periods/<id>`, `/periods/<id>/delete` | `POST`, `GET/POST`, `POST` | `references.manage` | CRUD учебных периодов |
| `/references/items/<slug>` | `GET/POST` | `references.view` / `references.manage` | Только `study-forms` и `study-bases` (остальные возвращают `404`) |
| `/references/items/<slug>/<id>`, `.../delete` | `GET/POST`, `POST` | `references.manage` | Редактирование и защищённое удаление значения |

Все изменения записываются в `audit_log` (`program.*`, `academic_year.*`, `academic_period.*`, `reference_item.*`).
