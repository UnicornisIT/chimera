# Гибкие разрешения на группы, назначения и программы

Механизм расширяет декларативную систему `Permission` (`chimera/core/permissions.py`) и позволяет администратору организации настраивать делегируемые полномочия без вмешательства в код и без нарушения изоляции организаций.

## Архитектурные принципы

1. **Единый белый список делегируемых прав** (`MANAGEABLE_PERMISSION_SPECS`):
   - `groups.create` — создание учебных групп;
   - `groups.edit` — редактирование учебных групп;
   - `groups.assign_curator` — назначение кураторов групп;
   - `programs.manage` — управление образовательными программами и специальностями.

2. **Запрет делегирования критических и системных прав**:
   - `permissions.manage`, `org.manage`, `users.manage`, `role.act_as` и все права `SystemPermission` (`system.organizations.create`, `system.backups.manage`, `system.diagnostics.view`) не могут быть делегированы через матрицу организации.
   - Роли `starosta` и `viewer` не получают `students.sensitive.view` / `students.sensitive.edit` ни через интерфейс, ни при прямом изменении таблиц БД (`apply_permission_overrides` и `ServiceContext.build` принудительно исключают чувствительные права).

3. **Принцип deny-by-default и объектные границы** (`chimera/core/access.py`):
   - Нет безусловного правила «если `admin`, то разрешено всё».
   - Функции `resolve_object_scope`, `can_create_group`, `can_manage_group`, `can_assign_curator`, `can_manage_program`, `can_view_sensitive_student_data`, `can_edit_sensitive_student_data` одновременно проверяют разрешение, организацию, режим рабочего пространства и подразделение/закреплённую группу.

4. **Хранение и миграции** (`chimera/models/permissions.py`, ревизия Alembic `0003`):
   - `org_role_permissions` — политика роли внутри организации (`UNIQUE(organization_id, role, permission)`).
   - `membership_permissions` — индивидуальное переопределение участника (`UNIQUE(membership_id, permission)`, `ON DELETE CASCADE` при удалении членства).
   - Порядок вычисления: базовая матрица `ROLE_PERMISSIONS` → политика роли в организации → индивидуальное переопределение (`inherit` / `grant` / `deny`) → принудительная фильтрация запрещённых чувствительных прав.

5. **Защита от самоповышения и немедленный отзыв**:
   - Администратор не может редактировать собственную матрицу разрешений (`membership.user_id == ctx.user_id`).
   - Изменять права можно только в режиме панели администратора (`OWN_CURATOR` и `ACT_AS` не имеют `permissions.manage`).
   - Невозможно выдать разрешение, которого нет у самого администратора.
   - Контекст запроса пересчитывает действующие права из БД на каждом запросе, поэтому отзыв права немедленно закрывает прямой URL (`/groups/manage`, `/programs/manage` → `403`).
   - Все изменения пишутся в `audit_log` (`permissions.role_updated`, `permissions.member_updated`).

## Маршруты

| Маршрут | Метод | Требуемое право | Назначение |
|---|---|---|---|
| `/admin/permissions` | `GET` | `permissions.manage` | Матрица ролей и список настраиваемых сотрудников |
| `/admin/permissions/roles` | `POST` | `permissions.manage` | Сохранение политики делегируемых ролей |
| `/admin/permissions/members/<id>` | `GET/POST` | `permissions.manage` | Индивидуальные переопределения сотрудника |
| `/groups/manage` | `GET` | одно из `groups.create` / `groups.edit` / `groups.assign_curator` | Раздел управления учебными группами (контур прав до Этапа 27) |
| `/programs/manage` | `GET` | `programs.manage` | Раздел управления образовательными программами (контур прав до Этапа 26) |
