# Этап 17 · Проверка паритета SQLite и PostgreSQL 16

Ветка `stage-17-database-parity`, база `6eec3d9` (после merge PR #32 / Этапа 16).
Миграция Alembic `0001` не изменялась. Репозиторий Manticore не изменялся.
Прямые `sqlite3`-запросы вместо ORM не вводились; авто-синхронизация между
режимами не добавлялась. Push и merge в `main` не выполнялись.

## Выявленные несовместимости и минимальные безопасные исправления

1. **JSON-сериализация кириллицы (`chimera/core/db.py::make_engine`)**:
   - По умолчанию SQLAlchemy сериализует `JSON` с `ensure_ascii=True`, поэтому
     русские строки в `audit_log.changes` сохранялись как `\u0424\u0430\u043a...`
     и не находились поиском `audit_log.search(..., query="кириллица")`.
   - **Исправление:** добавлен `_json_dumps(value)` (`json.dumps(value, ensure_ascii=False)`),
     передан как `json_serializer=_json_dumps` в оба `create_engine(...)`
     (SQLite и PostgreSQL). Обратно совместимо без миграции схемы.
2. **Диалект-независимое распознавание `UNIQUE`-конфликта (`chimera/core/db.py::is_unique_violation`)**:
   - SQLite возвращает `sqlite_errorcode == 2067`, PostgreSQL —
     `sqlstate == "23505"` (и без `SAVEPOINT` переводит внешнюю транзакцию в
     состояние `aborted`).
   - **Исправление:** добавлен хелпер `is_unique_violation(exc: IntegrityError)`;
     вставки/изменения обёрнуты в `with session.begin_nested():` с переводом в
     доменные ошибки в:
     - [`chimera/services/auth.py`](../../../chimera/services/auth.py) (`register()`),
     - [`chimera/services/users.py`](../../../chimera/services/users.py) (`create_member()`, `approve_request()`),
     - [`chimera/services/organizations.py`](../../../chimera/services/organizations.py) (`create_division()`, `update_division()`).
3. **Атомарный конкурентный переход статуса заявки (`chimera/services/users.py`)**:
   - Добавлен хелпер `_transition_pending_request()`: выполняет условный
     `UPDATE access_requests SET ... WHERE id = :id AND status = 'pending'` и
     проверяет `result.rowcount == 1` (иначе `ServiceError("Заявка уже рассмотрена.")`),
     используется в `approve_request()` и `reject_request()`.

## Матрица паритета (SQLite vs PostgreSQL 16)

| Проверка | SQLite (локально) | PostgreSQL 16 (локально) |
|---|---|---|
| Alembic `head`, `compare_metadata`, цикл `upgrade → downgrade → upgrade` | **PASS** | **NOT TESTED** (Ubuntu CI `--chimera-postgres`) |
| FK, `ON DELETE CASCADE`, `ON DELETE SET NULL` | **PASS** | **NOT TESTED** (Ubuntu CI `--chimera-postgres`) |
| `UNIQUE` (`users.username`, `memberships`, `divisions` с `parent_id`) | **PASS** | **NOT TESTED** (Ubuntu CI `--chimera-postgres`) |
| `CHECK` на `enum_column` | **PASS** | **NOT TESTED** (Ubuntu CI `--chimera-postgres`) |
| `UTCDateTime` (отказ на наивный, хранение UTC, диапазонные запросы) | **PASS** | **NOT TESTED** (Ubuntu CI `--chimera-postgres`) |
| `EncryptedString`, `BlindIndex`, ротация `MultiFernet` | **PASS** | **NOT TESTED** (Ubuntu CI `--chimera-postgres`) |
| Кириллица в JSON-аудите и поиск `Ё`/`ё` + экранирование `%`/`_` | **PASS** | **NOT TESTED** (Ubuntu CI `--chimera-postgres`) |
| Изоляция организаций (`Division`, `Membership`, `AuditLog`, отказ без org) | **PASS** | **NOT TESTED** (Ubuntu CI `--chimera-postgres`) |
| `SAVEPOINT` при ошибке не ломает внешнюю транзакцию | **PASS** | **NOT TESTED** (Ubuntu CI `--chimera-postgres`) |
| Конкурентные записи (`register`, `approve_request`, `division`) | **PASS** | **NOT TESTED** (Ubuntu CI `--chimera-postgres`) |
| Backup / Restore (SQLite snapshot vs `pg_dump`/`pg_restore`) | **PASS** | **NOT TESTED** (Ubuntu CI `--chimera-postgres`) |
| Независимость двух локальных установок SQLite (нет авто-синхронизации) | **PASS** | — |

> [!NOTE]
> Локального PostgreSQL 16 в этой среде нет. Все тесты в
> [`tests/test_database_parity.py`](../../../tests/test_database_parity.py)
> используют общие фикстуры `tests/conftest.py` и автоматически выполняются на
> выделенном PostgreSQL 16 в Ubuntu CI (`pytest --chimera-postgres`) после
> открытия PR.

## Выполненные проверки

| Команда / проверка | Статус |
|---|---|
| `.venv\Scripts\ruff.exe format --check .` | **PASS** (134 files already formatted) |
| `.venv\Scripts\ruff.exe check .` | **PASS** (All checks passed!) |
| `.venv\Scripts\mypy.exe` | **PASS** (69 source files, 0 issues) |
| `.venv\Scripts\mypy.exe --platform linux` | **PASS** (69 source files, 0 issues) |
| `.venv\Scripts\python.exe sync_app_metadata.py --check` | **PASS** (exit 0) |
| `scripts/check_forbidden_files.py` (все tracked + новые файлы) | **PASS** (`FORBIDDEN_EXIT=0`) |
| `git diff --check` и проверка отсутствия атрибуции инструментов | **PASS** (`GIT_DIFF_CHECK=0`, `ATTRIBUTION_HITS=0`) |
| `pytest tests/test_database_parity.py` | **PASS** (12 passed in 5.68s) |
| Регрессионные тесты (`test_admin`, `test_auth`, `test_tenancy`, `test_crypto`, `test_platform`, `test_config`) | **PASS** (142 passed, 1 skipped PostgreSQL 16) |
| `git -C ...\manticore status --short` | **PASS** (чисто, exit 0) |

## Изменённые и добавленные файлы

- Изменены: `chimera/core/db.py`, `chimera/services/auth.py`,
  `chimera/services/users.py`, `chimera/services/organizations.py`,
  `docs/DEVELOPMENT.md`, `docs/project-structure.md`.
- Созданы: `tests/test_database_parity.py`, `docs/database-parity.md`,
  `docs/planning/stage-17/REPORT.md`.

## Риски и план отката

- **Основной риск:** поведение многопоточных тестов и `pg_restore` на
  PostgreSQL 16 не проверялось локально — требует подтверждения прогоном Ubuntu
  CI (`--chimera-postgres`) в PR.
- **Откат:** удаление ветки `stage-17-database-parity` или `git revert` коммита
  этапа. Миграций БД нет, ревизия Alembic остаётся `0001`.
