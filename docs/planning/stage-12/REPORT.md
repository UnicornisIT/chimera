# Этап 12 · Автопроверка обновлений, уведомление и безопасная загрузка

Ветка `stage-12-update-check`, база `ce1460f` (после merge PR #26 / Этапа 11).
Миграция Alembic `0001` не изменялась. Запуск установщиков и перезапуск на этом
этапе не выполнялись (Этап 13). Репозиторий Manticore не изменялся.

## Что сделано

1. **Модуль автопроверки и безопасной загрузки `chimera/desktop/updater.py`**
   (реэкспорт в `chimera/desktop/__init__.py`):
   - `load_bundled_trust_policy()` читает встроенную политику доверия только из
     каталога сборки; при её отсутствии возвращает fail-closed режим
     `TrustMode.UNCONFIGURED` (пользовательский каталог, переменные окружения и
     `client-config.json` не используются);
   - строгий транспорт HTTPS (TLS 1.2+, `CERT_REQUIRED`, `check_hostname=True`),
     раздельные обработчики перенаправлений `_ApiRedirectHandler` (только
     `api.github.com`) и `_AssetRedirectHandler` (только закреплённые хосты
     загрузки GitHub);
   - `fetch_github_releases()` — проверка страниц GitHub Releases репозитория
     `UnicornisIT/chimera` с лимитом размера ответа (2 MiB) и пагинации
     (10 страниц), понятные русские сообщения для HTTP 403/404/429/5xx,
     `UpdateOfflineError` при отсутствии сети/таймауте, `ReleaseMetadataError`
     при повреждённом JSON;
   - `check_for_channel_update()` — каналы `stable`/`preview` (включая переход
     с `preview` на более новую `stable` при фоновой проверке), защита от
     отката, загрузка и перекрёстная сверка `desktop-update.json` и
     `desktop-update.json.sig` без загрузки EXE;
   - `download_and_verify_update()` — потоковая загрузка с прогрессом,
     проверкой свободного места, лимитом размера и таймаутом в защищённый
     временный каталог `<config_dir>/updates/staging` (проверка symlink и
     NTFS junction), обязательная проверка SHA-256 и подлинности издателя
     через `evaluate_update_trust()` (Ed25519 / Authenticode); при любой ошибке
     временный файл немедленно удаляется;
   - `DesktopUpdateManager` и `ChannelUpdater` — независимые состояния каналов
     `stable`/`preview`, дедупликация параллельных проверок/загрузок,
     сохранение `last_checked_at` и отложенного уведомления («Напомнить позже»,
     24 ч) в `<config_dir>/updates/update-status.json` (отдельно от
     `client-config.json`); наружу не отдаются локальные пути и URL загрузки.
2. **Интеграция в оболочку Windows-клиента** (`chimera/desktop/launcher.py`,
   `chimera/desktop/window.py`, `chimera/desktop/runtime.py`):
   - в `ModeChooserApi` добавлены ровно 5 безопасных методов:
     `get_update_status`, `get_update_channels`, `check_for_update`,
     `download_update`, `dismiss_update_notice` (методов установки и подмены
     источника/TLS нет);
   - добавлен флаг `--skip-update`; фоновая проверка планируется через
     `4.0` с **после** навигации на рабочий экран и отменяется при закрытии;
   - `js/desktop-updater.js` добавлен в обязательные ресурсы сборки
     (`verify_bundled_resources()`).
3. **Экран «О приложении», уведомление и стили** (`chimera/web/main.py`,
   `chimera/templates/about.html`, `chimera/templates/base.html`,
   `chimera/static/css/chimera.css`, `chimera/static/js/desktop-updater.js`):
   - маршрут `GET /about` (для всех ролей после входа, одинаково на SQLite и
     PostgreSQL 16), ссылки в меню пользователя и подвале;
   - две карточки каналов (`stable` и `preview`): текущая версия, статус,
     время последней проверки, описание изменений, прогресс-бар, кнопки
     «Проверить обновления», «Скачать обновление», «Напомнить позже»;
   - ненавязчивое уведомление на остальных страницах при наличии новой версии;
   - строгий CSP без `<style>`, `style=`, inline-скриптов и обработчиков;
     безопасный DOM-рендеринг описания релиза;
   - при ошибке загрузки в плавающем уведомлении показывается причина с
     кнопкой «Повторить проверку» и «Закрыть» (уведомление не исчезает молча);
     закрытие уведомления в состояниях `downloaded`/`error` запоминается и не
     появляется повторно при последующих опросах.
4. **Тесты и документация**:
   - добавлен `tests/test_desktop_updater.py` (22 синтетических теста, включая
     JS/DOM-проверку `desktop-updater.js` через Node и сценарии `preview`
     graduation / сброса отложенного уведомления при выходе более новой версии);
   - обновлён белый список методов `ModeChooserApi` в
     `tests/test_desktop_update_trust.py`;
   - обновлена справка `docs/installation.md` (описание фоновой проверки и
     `--skip-update`).

## Выполненные проверки

| Проверка | Статус |
|---|---|
| `node --check chimera/static/js/desktop-updater.js` | **PASS** (exit 0) |
| `.venv\Scripts\ruff.exe format --check .` | **PASS** (118 files already formatted) |
| `.venv\Scripts\ruff.exe check .` | **PASS** (All checks passed!) |
| `.venv\Scripts\mypy.exe` | **PASS** (66 source files, 0 issues) |
| `.venv\Scripts\mypy.exe --platform linux` | **PASS** (66 source files, 0 issues) |
| `.venv\Scripts\python.exe sync_app_metadata.py --check` | **PASS** (exit 0) |
| `git diff --check` | **PASS** (exit 0) |
| `pytest tests/test_desktop_updater.py` | **PASS** (19 в песочнице + 1 junction-тест вне песочницы = 20 passed) |
| Таргетированный прогон (`updater`, `update_trust`, `packaging`, `mode_chooser`, `startup_ui`, `navigation`, `platform`) | **PASS** (154 passed + junction-тесты вне песочницы) |
| Полный `pytest` на SQLite (Windows) | **PASS** (451 в песочнице + 12 NTFS/junction/ACL вне песочницы = 463 passed, 2 PG-теста пропущены) |

## Запланированные / не выполнявшиеся проверки

| Проверка | Статус |
|---|---|
| Живое обращение к `api.github.com` и загрузка реального релиза | **NOT TESTED** (реализуется и проверяется после публикации релизов Этапа 14) |
| Запуск и проверка установщика, перезапуск приложения (Этап 13) | **NOT TESTED** (вне объёма Этапа 12) |
| Реальная подпись Authenticode и GitHub Actions release workflow (Этап 14) | **NOT TESTED** |
| Локальный PostgreSQL 16 (утилиты отсутствуют на хосте; покрывается Ubuntu CI) | **NOT TESTED** |

## Ручная приёмка (Этап 12)

- [x] При наличии новой версии появляется ненавязчивое уведомление (текущая и
  новая версии, краткое описание, «Скачать обновление» / «Напомнить позже»).
- [x] Без интернета приложение продолжает работать (`state == "offline"`,
  работа с SQLite / сервером не блокируется, плавающее уведомление не всплывает).
- [x] Повреждённый, неполный или неподписанный пакет отклоняется и удаляется
  из `updates/staging` (`ready_for_install=False`); при ошибке загрузки из
  плавающего уведомления пользователь видит причину и не теряет уведомление молча.
- [x] Кнопка «Напомнить позже» откладывает уведомление на 24 часа в
  `update-status.json` (сбрасывается при выходе более новой версии); при ручной
  загрузке отображается прогресс; закрытие `downloaded`/`error` уведомления не
  показывает его снова при следующих опросах.
- [x] Страница «О приложении» (`/about`) открывается под всеми ролями с
  корректным CSP и ссылками; Markdown-описание экранирует HTML и `javascript:`-ссылки.

## Риски и план отката

- **До Этапа 14** реальные ключи подписи не встроены: скачанный пакет не
  может пройти `UNCONFIGURED`-политику и будет безопасно отклонён.
- **Установка** на этом этапе не выполняется (`install_supported=False`).
- **Откат:** `git revert` коммита этапа или удаление ветки
  `stage-12-update-check`. Миграций БД нет, ревизия Alembic остаётся `0001`.
