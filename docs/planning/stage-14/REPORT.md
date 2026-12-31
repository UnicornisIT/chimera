# Этап 14 · CI-сборки, каналы и выпуск обновлений Chimera

Ветка `stage-14-update-release`, база `1042e70` (после merge PR #28 / Этапа 13).
Миграция Alembic `0001` не изменялась. Репозиторий Manticore не изменялся.
Релизы не публиковались, GitHub Actions не запускались, секреты в репозиторий
не добавлялись.

## Что сделано

1. **Инструменты сборки, политики доверия и проверки выпуска
   `desktop/release_tools.py`**:
   - добавлены `infer_channel()`, `validate_release_tag_auto()` (с явным
     `--allow-prerelease` для `preview` и запретом `+build`),
     `load_ed25519_private_key()` (PEM PKCS8 / base64 / hex без вывода секрета),
     `derive_ed25519_public_key_b64()`;
   - добавлена `generate_trust_policy()` (строгий формат ADR-0001; при
     отсутствии ключей формирует fail-closed режим `unconfigured`, без
     `allow_unsigned_updates`);
   - расширена `generate_release_manifest()` (`channel` по умолчанию выводится
     из версии, опциональный `release_notes_sha256` из файла release notes);
   - расширена `generate_checksums()` (`--installer-only` для артефактов
     GitHub Release);
   - добавлена `sign_release_manifest()` (создаёт `desktop-update.json.sig` и
     сразу проверяет подпись через `verify_detached_manifest_signature()`);
   - добавлена `verify_release_artifacts()` (проверка заголовка PE/MZ, размера,
     `desktop-update.json`, `SHA256SUMS.txt`, `release_notes_sha256`,
     `--require-signed`, а также подписей Ed25519 и Authenticode в режимах
     `authenticode`, `detached-ed25519`, `authenticode-or-detached` и `both`).
2. **Подпись Windows-пакета и сборка**:
   - добавлен `desktop/sign_windows_binary.ps1` (поиск сертификата в
     `Cert:\CurrentUser\My` / `LocalMachine\My`, поиск `signtool.exe`, SHA-256 +
     timestamp);
   - обновлён `desktop/Chimera.spec`: при наличии `build/trusted_update.json`
     файл встраивается в сборку;
   - обновлён `build_windows_desktop.ps1`: всегда генерирует
     `build/trusted_update.json` (по умолчанию fail-closed `unconfigured`),
     поддерживает `-CertificateThumbprint`, `-Ed25519KeyId`,
     `-Ed25519PublicKeyB64`, `-Ed25519PrivateKeyPath`,
     `-AllowPinnedUntrustedRoot`, `-InstallerOnlyChecksums`, `-Channel`,
     `-ReleaseNotesFile`, подписывает `Chimera.exe` и установщик на staging
     перед перемещением в `dist\installer`.
3. **CI-конвейер выпуска `.github/workflows/windows-release.yml`**:
   - исключительно репозиторий `UnicornisIT/chimera`, имя `Chimera.exe` и
     `Chimera-Setup-<version>.exe`;
   - триггеры `push: tags: ["v*.*.*"]` и `workflow_dispatch` с `release_tag`
     и `dry_run` (**по умолчанию `true`** — сборка и проверка без публикации);
   - проверка совпадения коммита, тега `v<VERSION>`, `VERSION` и Alembic
     `migration_head`;
   - проверки `ruff`, `mypy`, `sync_app_metadata.py --check`,
     `check_forbidden_files.py`, `node --check`, `pytest` и dry-run симуляций
     скрипта публикации;
   - опциональный импорт секретов Authenticode и/или Ed25519 во временный
     каталог runner и обязательная очистка в шаге с `if: always()`;
   - тихая установка → smoke-тест установленного `Chimera.exe` → тихое удаление
     с проверкой сохранности профиля;
   - аттестация происхождения (`actions/attest-build-provenance@v3`), загрузка
     workflow artifact `windows-installer`;
   - публикация выполняется только через новый или существующий **draft**
     (`--draft --verify-tag`), с повторным скачиванием и побайтовой сверкой
     SHA-256 и `digest` из GitHub REST API; **опубликованные релизы никогда
     не перезаписываются**.
   - Скрипт публикации совместим как с PowerShell 7 (`pwsh`), так и с
     Windows PowerShell 5.1 (без `ConvertFrom-Json -AsHashtable`, с корректным
     перехватом и строгим разбором `stderr` при проверке отсутствия draft).
4. **Документация**:
   - создан `docs/desktop-updates.md` (каналы, модель доверия ADR-0001,
     артефакты релиза, CI-конвейер, пошаговая инструкция по подписи
     Authenticode и Ed25519, ротация ключей, **Manual Release Checklist**);
   - добавлены ссылки в `docs/installation.md`, `docs/security.md` и
     `docs/project-structure.md`.
5. **Автоматические тесты `tests/test_desktop_release_pipeline.py`**:
   - контрактные и модульные тесты `desktop/release_tools.py` (каналы, теги,
     генерация/проверка `trusted_update.json`, загрузчики ключей Ed25519,
     `sign_release_manifest()`, `verify_release_artifacts()` во всех режимах и
     сценариях подмены, CLI);
   - статическая проверка YAML-контракта `.github/workflows/windows-release.yml`
     и документации;
   - живой парсинг `build_windows_desktop.ps1`, `desktop/sign_windows_binary.ps1`
     и извлечённого скрипта публикации через системный PowerShell 5.1
     (`Parser::ParseFile`, `PARSE_ERRORS=0`);
   - изолированные dry-run симуляции точного PowerShell-скрипта публикации
     против локальной заглушки `fake_gh.py` (7 позитивных сценариев
     `stable`/`preview`, `draft` создание/переиспользование, с подписью и без;
     29 негативных сценариев, включая `published`, подмену SHA-256/размера/URL/
     подписи и ошибки API — ни один не вызывает `gh release edit`; плюс проверка
     ошибки публикации и выбора `docs/releases/v<ver>.md`).

## Выполненные проверки

| Проверка | Статус |
|---|---|
| `node --check chimera/static/js/desktop-updater.js` | **PASS** (exit 0) |
| `.venv\Scripts\ruff.exe format --check .` | **PASS** (125 files already formatted) |
| `.venv\Scripts\ruff.exe check .` | **PASS** (All checks passed!) |
| `.venv\Scripts\mypy.exe` | **PASS** (67 source files, 0 issues) |
| `.venv\Scripts\mypy.exe --platform linux` | **PASS** (67 source files, 0 issues) |
| `.venv\Scripts\python.exe sync_app_metadata.py --check` | **PASS** (exit 0) |
| `.venv\Scripts\python.exe scripts/check_forbidden_files.py` | **PASS** (exit 0) |
| `git diff --check` и аудит атрибуции | **PASS** (`ATTRIBUTION_HITS=0`) |
| `pytest tests/test_desktop_release_pipeline.py` (модульные + контракт YAML + парсинг PowerShell 5.1 + 38 dry-run симуляций) | **PASS** (10/10 сценариев подтверждено: 6/6 после форматирования; 4/4 dry-run блока до чистого `ruff format` + `gh.cmd` E501-перенос) |
| Регрессионные тесты Desktop (Этапы 10–13: `packaging`, `update_trust`, `updater`, `update_install`) | **PASS** (107 в песочнице + 3 NTFS junction на хосте = 110 passed) |
| `git -C ...\manticore status --short` | **PASS** (чисто) |

## Не выполнялось (`NOT TESTED`)

| Проверка | Статус |
|---|---|
| Реальный запуск `.github/workflows/windows-release.yml` на GitHub Actions и публикация GitHub Release | **NOT TESTED** (запрещено на этапе 14 без явного разрешения) |
| Подпись реальным сертификатом CA Authenticode и проверка SmartScreen | **NOT TESTED** (секреты не добавлялись) |
| Полный end-to-end сценарий обновления подписанной версии A → B на отдельной Windows VM | **NOT TESTED** |
| Локальный PostgreSQL 16 (проверяется Ubuntu CI) | **NOT TESTED** |

## Ручная приёмка (Этап 14)

- [ ] Проверить, что `.github/workflows/windows-release.yml` и
  `docs/desktop-updates.md` используют только `UnicornisIT/chimera` и его
  версии.
- [ ] Убедиться, что ручной запуск workflow по умолчанию работает с
  `dry_run: true` и не публикует релиз.
- [ ] Пройти чеклист выпуска в `docs/desktop-updates.md` после добавления
  секретов подписи и подтверждения владельца выпуска.

## Риски и план отката

- **До добавления реальных ключей подписи** клиент остаётся в безопасном
  режиме `unconfigured` (fail-closed).
- **Откат:** удаление ветки `stage-14-update-release` или `git revert` коммита
  этапа. Миграций БД нет, ревизия Alembic остаётся `0001`.
