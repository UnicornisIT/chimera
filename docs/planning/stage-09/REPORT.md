# Этап 09 · Полировка стартового окна двух режимов

Ветка `stage-09-startup-polish`, база `e2f85c1c8ae976627da0454121a110a31dec8844`.
Миграция Alembic `0001` не изменялась.

## Что сделано

1. **Понятные заголовки на стартовом экране** (`chimera/desktop/ui/setup.html`,
   `setup.css`):
   - **«Работать на этом компьютере»** (выбран заранее по умолчанию, поле
     адреса скрыто);
   - **«Подключиться к серверу организации»** (поле HTTPS-адреса открывается
     отдельно только при выборе этого варианта);
   - технические подробности (SQLite / PostgreSQL 16) вынесены в компактный
     раскрываемый блок **«Подробнее о режимах»**;
   - чекбокс **«Запомнить мой выбор»** изначально включён; смена режима
     остаётся в «Профиль → Режим работы».
2. **Экран запуска (`startup.html`, `startup.js`, `system.css`)**:
   - фирменный логотип Chimera, статус «Запуск приложения…», индикатор
     загрузки и поддержка светлой/тёмной/системной темы;
   - нативный режим (`pywebview`) сразу открывает `startup.html`, затем в
     callback `bootstrap` переключает окно на приложение, `setup.html` или
     `connection_error.html` без консольных окон и трассировок.
3. **Экран ошибки подключения и восстановления (`connection_error.html`,
   `connection_error.js`)**:
   - для серверного режима показывает проверенный HTTPS-адрес, понятную
     причину и подсказки; никогда не создаёт локальную SQLite и не
     переключается на неё автоматически;
   - для локального режима не раскрывает пути файлов ОС (`url == ""`);
   - кнопки **«Повторить»** (`/api/retry`) и **«Изменить режим работы»**
     (`/api/open-chooser`) работают и через `pywebview`, и в `--prototype`;
   - неожиданные ошибки санитизируются (`_sanitize_user_error`): пути,
     `Traceback`, SQL и имена ключей в UI не попадают.
4. **Маршруты и иконка**:
   - `chimera/desktop/chooser_web.py` обслуживает все ресурсы
     `chimera/desktop/ui/*`, `/favicon.ico` и API `/api/startup-state`,
     `/api/connection-state`, `/api/retry`, `/api/open-chooser` с проверкой
     loopback, Origin и строгим CSP (`script-src 'self'`).

## Изменённые и добавленные файлы

| Область | Файлы |
|---|---|
| Логика запуска и ошибок | `chimera/desktop/launcher.py`, `chimera/desktop/chooser_web.py`, `chimera/desktop/window.py` |
| UI экранов | `chimera/desktop/ui/setup.html`, `chimera/desktop/ui/setup.css`, `chimera/desktop/ui/startup.html`, `chimera/desktop/ui/startup.js`, `chimera/desktop/ui/system.css`, `chimera/desktop/ui/connection_error.html`, `chimera/desktop/ui/connection_error.js` |
| Профиль | `chimera/templates/auth/profile.html`, `chimera/static/js/desktop-mode.js` |
| Документация | `docs/installation.md`, этот отчёт |
| Тесты | `tests/test_desktop_mode_chooser.py`, `tests/test_desktop_startup_ui.py` |

## Проверки

| Проверка | Статус |
|---|---|
| `pytest tests/test_desktop_mode_chooser.py tests/test_desktop_startup_ui.py` (вне песочницы для реального junction) | **PASS**, 40/40 |
| Полный `pytest` на SQLite (Windows) | **PASS**, 368 passed (359 в песочнице + 9 NTFS-тестов вне песочницы), 2 PG-теста пропущены |
| `ruff check .`, `ruff format --check .`, `mypy`, `sync_app_metadata.py --check`, `scripts/check_forbidden_files.py`, `git diff --check` | **PASS** (105 файлов отформатированы, `mypy`: 59 файлов без ошибок) |
| Сборка wheel (`chimera/desktop/ui/*` — все 8 файлов) | **PASS** (`WHEEL_UI_OK 104`) |
| `scripts.check_installed_migrations` (прямой wheel и `sdist → wheel`) | **PASS** (пути с кириллицей и пробелами, HTTP 200, отказ на неизвестной ревизии, `site-packages` не изменён) |
| Живая проверка экранов в Chrome (`startup.html`, `connection_error.html`, `setup.html`) | **PASS** (логотип/прогресс/версия, `/favicon.ico` 200, адаптив `480px`, `Повторить` + `#inline-status`, `Изменить режим работы` в режиме смены `reconfiguring: true`, раскрытие «Подробнее о режимах», 0 ошибок JS) |
| Нативное окно WebView2 / Windows EXE (Этап 10) | **NOT TESTED** |
| Локальный PostgreSQL 16 (утилиты отсутствуют на хосте; покрывается CI) | **NOT TESTED** |

## Ручная приёмка

1. На чистом профиле запустите:
   ```powershell
   .venv\Scripts\python.exe -m chimera.desktop --prototype --config-dir .chimera-tmp-cfg --data-dir .chimera-tmp-data
   ```
2. Убедитесь, что **«Работать на этом компьютере»** выбран заранее, адрес
   сервера не спрашивается, блок «Подробнее о режимах» свёрнут.
3. Раскройте «Подробнее о режимах» — там кратко поясняются режимы.
4. Переключитесь на **«Подключиться к серверу организации»**, проверьте
   отдельный блок ввода HTTPS-адреса и понятные сообщения об ошибках.
5. Проверьте экраны `/startup.html` и `/connection_error.html`: отсутствие
   консольных окон, путей файлов и трассировок; работоспособность кнопок
   «Повторить» и «Изменить режим работы».

## Ограничения и откат

- Бинарная сборка Windows EXE, установщик и реальный WebView2 проверяются
  на Этапе 10.
- Откат: `git revert` коммита этапа или удаление ветки
  `stage-09-startup-polish`. Миграций БД нет, ревизия остаётся `0001`.
