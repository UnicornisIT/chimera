# Этап 11 · Модель доверия и правила обновлений Windows-клиента

Ветка `stage-11-update-trust`, база `a0c28ea` (после merge PR #25 / Этапа 10).
Миграция Alembic `0001` не изменялась. Установщики не запускались, сетевые
загрузки обновлений не добавлялись, репозиторий Manticore не изменялся.

## Что сделано

1. **Архитектурное решение `docs/adr/ADR-0001-desktop-update-trust.md`**:
   - сопоставлены изученные файлы Manticore (`desktop/windows_client.py`,
     `desktop_releases.py`, `docs/desktop-updates.md`, `desktop/release_tools.py`,
     `docs/security.md`) и целевые правила Chimera;
   - закреплён фиксированный доверенный источник `UnicornisIT/chimera` без
     возможности подмены из UI, `client-config.json`, IPC или ответа сервера;
   - зафиксированы каналы `stable`/`preview`, строгие правила SemVer 2.0.0,
     формат манифеста `desktop-update.json` (схема v1), перекрёстная сверка с
     GitHub Releases API, запрет обхода TLS и произвольного запуска URL/EXE;
   - явно зафиксировано, что `SHA-256` из того же неподписанного релиза
     подтверждает только целостность байтов, но **не** подтверждает личность
     издателя;
   - описаны два механизма подтверждения издателя (закреплённый Authenticode
     и отделённая подпись Ed25519 `desktop-update.json.sig`), строгий режим
     `both`, ротация ключей/сертификатов и защита от отката (rollback).
2. **Чистый модуль валидации `chimera/desktop/update_trust.py`** (и реэкспорт
   в `chimera/desktop/__init__.py`):
   - не импортирует `subprocess`, `urllib.request` или `http.client`;
   - `SemVer`, `parse_semver`, `compare_versions`, `is_newer_version`,
     `default_channel_for_version`, `expected_installer_name`,
     `expected_release_tag`, `validate_tag_for_version`;
   - `validate_release_asset_url`, `validate_download_redirect_url`,
     `validate_tls_context` (TLS 1.2+, `CERT_REQUIRED`, `check_hostname`);
   - `TrustPolicy`, `PinnedEd25519Key`, `parse_trust_policy`,
     `default_unconfigured_trust_policy` (fail-closed: `UNCONFIGURED` отклоняет
     обновления, ключи `allow_unsigned_updates` и `update_server_url`
     запрещены);
   - `ReleaseManifest`, `InstallerArtifact`, `parse_release_manifest`,
     `serialize_release_manifest` (строгий UTF-8 JSON <= 64 KiB, запрет
     дублирующихся/неизвестных ключей, `NaN`/`Infinity`, `bool` вместо `int`);
   - `GitHubReleaseMetadata`, `validate_github_release`,
     `select_release_candidate` (без тихого отката при повреждённом новейшем
     кандидате), `cross_validate_release_and_manifest`;
   - `check_rollback_protection` (запрет равных, старых и ниже `min_version`);
   - `parse_detached_signature`, `sign_manifest_bytes`,
     `verify_detached_manifest_signature` (Ed25519 с доменом
     `chimera-desktop-update-v1\n`);
   - `AuthenticodeEvidence`, `verify_authenticode_evidence` (закреплённый
     отпечаток SHA-256; `0x800B0109` запрещён по умолчанию);
   - `verify_artifact_integrity` (запрет symlink/junction, всегда
     `publisher_authenticated=False`) и `evaluate_update_trust` (объединяет
     все проверки в fail-closed решение).
3. **Расширение `desktop/release_tools.py`** (обратно совместимо с Этапом 10):
   - `read_version()` использует строгий `parse_semver`;
   - добавлены `validate_release_tag()` и `generate_release_manifest()`
     (с самопроверкой через `parse_release_manifest`) и CLI-флаги
     `--check-tag`, `--channel`, `--manifest`.
4. **Обновление документации**:
   - `docs/security.md` — раздел «Обновления Windows-клиента» со ссылкой на
     ADR-0001;
   - `docs/project-structure.md` — добавлены `chimera/desktop/`, `desktop/` и
     `docs/adr/`.
5. **Автоматические синтетические тесты `tests/test_desktop_update_trust.py`**
   (65 тестов): SemVer 2.0.0 §11, каналы и теги, манифест `desktop-update.json`,
   метаданные GitHub API и выбор без тихого отката, перекрёстная сверка,
   недостаточность одного SHA-256, подпись/ротация/подмена Ed25519, свидетельства
   Authenticode и политика `0x800B0109`, комбинированные режимы `both` и
   `authenticode-or-detached`, защита от отката, политика TLS/перенаправлений,
   целостность и запрет symlink/junction, неизменяемость `client-config.json`,
   UI API и маршрутов, отсутствие импортов `subprocess`/`urllib.request` в
   `update_trust.py`, интеграция с `desktop/release_tools.py`.

## Выполненные проверки

| Проверка | Статус |
|---|---|
| `.venv\Scripts\ruff.exe format --check .` | **PASS** (115 files already formatted) |
| `.venv\Scripts\ruff.exe check .` | **PASS** (All checks passed!) |
| `.venv\Scripts\mypy.exe` | **PASS** (65 source files, 0 issues) |
| `.venv\Scripts\mypy.exe --platform linux` | **PASS** (65 source files, 0 issues) |
| `.venv\Scripts\python.exe sync_app_metadata.py --check` | **PASS** (exit 0) |
| `git diff --check` | **PASS** (exit 0) |
| `.venv\Scripts\python.exe scripts/check_forbidden_files.py` (все отслеживаемые и новые файлы) | **PASS** (выполнено перед коммитом) |
| `pytest tests/test_desktop_update_trust.py` | **PASS** (64 в песочнице + 1 junction-тест вне песочницы = 65 passed) |
| Полный `pytest` на SQLite (Windows) | **PASS** (432 в песочнице + 11 NTFS/junction/ACL вне песочницы = 443 passed, 2 PG-теста пропущены) |
| Интерактивная приёмка безопасности и CLI (`desktop/release_tools.py --check-tag`, `DesktopController.submit_choice`, подмена `client-config.json`, `TrustMode.UNCONFIGURED` fail-closed, синтетические Ed25519 + Authenticode, AST-проверка импортов, аудит атрибуции) | **PASS** (0 совпадений атрибуции; `v0.1.0`/`stable` exit `0`, `v0.1.1`/`stable` и `v0.1.0`/`preview` exit `1`; `ALL_MANUAL_PROBES_PASS`) |

## Запланированные / не выполнявшиеся проверки

| Проверка | Статус |
|---|---|
| Сетевая проверка и потоковая загрузка релизов с GitHub (Этап 12) | **NOT TESTED** (вне объёма Этапа 11) |
| Запуск и проверка установщика, откат/перезапуск (Этап 13) | **NOT TESTED** (на Этапе 11 установщики не запускаются) |
| Реальная подпись Authenticode и публикация через GitHub Actions (Этап 14) | **NOT TESTED** |
| Локальный PostgreSQL 16 (утилиты отсутствуют на хосте; проверяется Ubuntu CI) | **NOT TESTED** |

## Ручная приёмка (Этап 11)

- [x] Проверить `docs/adr/ADR-0001-desktop-update-trust.md`: закреплён
  `UnicornisIT/chimera`, описаны каналы `stable`/`preview`, SemVer, схема
  манифеста, защита от отката и запрет обхода TLS.
- [x] Убедиться, что источник обновления невозможно подменить из UI,
  `client-config.json` или `ModeChooserApi` (проверено тестами
  `test_client_config_rejects_update_source_overrides`,
  `test_ui_api_and_routes_expose_no_update_override_or_installer_exec` и
  интерактивным прогоном `submit_choice` / `load_client_config`).
- [x] Убедиться, что неподписанный/повреждённый пакет не объявляется
  доверенным (проверено тестами `test_sha256_alone_is_never_trusted`,
  `test_detached_ed25519_verification_and_rotation`,
  `test_authenticode_evidence_and_untrusted_root_policy` и интерактивным
  прогоном с 1-байтной подменой установщика).
- [x] Проверить тесты release metadata и SemVer
  (`tests/test_desktop_update_trust.py` и CLI `desktop/release_tools.py --check-tag`).
- [x] Подтвердить, что ни один установщик на этом этапе не запускается и
  `chimera/desktop/update_trust.py` не импортирует `subprocess`,
  `urllib.request`, `http.client`, `socket`, `ctypes` или `os`.

## Риски и план отката

- **До Этапа 14** реальные ключи Ed25519 / сертификат Authenticode не выпущены:
  встроенная политика по умолчанию (`TrustMode.UNCONFIGURED`) работает в режиме
  fail-closed и не допускает автопринятия неподписанных обновлений.
- **Откат:** `git revert` коммита этапа или удаление ветки
  `stage-11-update-trust`. Миграций БД нет, ревизия Alembic остаётся `0001`.
