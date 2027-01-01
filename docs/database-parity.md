# Паритет SQLite и PostgreSQL 16

Chimera использует единую кодовую базу (SQLAlchemy 2 + Alembic) для двух
независимых режимов хранения:

- **Desktop Local:** SQLite (WAL, `127.0.0.1`, локальный профиль пользователя).
- **Server:** PostgreSQL 16 (через `psycopg`, за доверенным HTTPS-прокси).

Автоматической синхронизации между локальной SQLite и серверной PostgreSQL 16
нет; прямые `sqlite3`-запросы вместо ORM в предметных сервисах запрещены.

## Различия СУБД и безопасные адаптеры Chimera

| Область | SQLite | PostgreSQL 16 | Адаптер / правило Chimera |
|---|---|---|---|
| `datetime` с часовым поясом | Не хранит offset | `TIMESTAMPTZ` | `UTCDateTime` в `chimera/core/db.py` (приводит к UTC, отклоняет наивные `datetime`, возвращает aware `UTC`) |
| Перечисления (`Enum`) | Нет нативного ENUM | Есть нативный ENUM | `enum_column()` с `native_enum=False, create_constraint=True` (строковый `VARCHAR(32)` + `CHECK`) |
| Поиск без учёта регистра (кириллица) | Встроенный `LOWER()` только ASCII | В локали `C` `lower()` только ASCII | `contains_text()` в `chimera/services/listing.py` (`chimera_lower` для SQLite, `translate(lower(...))` для PostgreSQL) |
| JSON и кириллица | Хранит текст | `JSON` | `json_serializer` с `ensure_ascii=False` в `make_engine()` — русский текст в `audit_log.changes` сохраняется в UTF-8 и находится поиском |
| Нарушение `UNIQUE` | `sqlite_errorcode == 2067` | `sqlstate == "23505"` (и abort внешней транзакции без `SAVEPOINT`) | `is_unique_violation()` + `with session.begin_nested():` с переводом в `FieldErrors` / `ServiceError` |
| Конкурентные переходы статуса | `busy_timeout = 5000` | Row-level lock / MVCC | Атомарный условный `UPDATE ... WHERE status = 'pending'` с проверкой `rowcount == 1` |
| `NULL` в `UNIQUE` | Два `NULL` считаются разными | По умолчанию два `NULL` считаются разными | Проверка дублей в сервисах (`_validate_division`) и не-`NULL` ключи в новых ограничениях |
| Внешние ключи и WAL | По умолчанию FK выключены | Всегда включены | `PRAGMA foreign_keys=ON`, `busy_timeout=5000`, `journal_mode=WAL` в `_configure_sqlite()` |
| Проверка версии БД | — | Требуется PostgreSQL 16 | `do_connect` в `make_engine()` отклоняет другие основные версии до любых запросов |
| Миграции DDL | Не транзакционны без `BEGIN IMMEDIATE` | Транзакционные | `upgrade_head()` начинает `BEGIN IMMEDIATE` для SQLite; `env.py` включает `render_as_batch=True` для SQLite |
| Резервные копии | SQLite Backup API + проверка целостности | `pg_dump --format=custom` через `PG*` env | `chimera/services/backup.py` (без секретов в аргументах CLI) |

## Правила для новых предметных модулей

1. Используйте `UTCDateTime`, `enum_column()`, `EncryptedString`, `BlindIndex`
   и `OrgScoped` из `chimera/core/`.
2. Все конкурентные вставки с `UNIQUE`-ограничением оборачивайте в
   `with session.begin_nested():` и переводите `IntegrityError` через
   `is_unique_violation()`.
3. Для идемпотентных смен статуса используйте условный `UPDATE` с проверкой
   `rowcount == 1`.
4. Поиск по строкам и вложенному JSON выполняйте через `contains_text()`.
5. Каждый новый модуль должен проходить паритетные тесты в CI как на SQLite,
   так и на PostgreSQL 16 (`pytest --chimera-postgres`).
