# Выпуск и обновления Windows-клиента Chimera

Документ описывает конвейер сборки, подписи, проверки и публикации релизов
Windows x64 Desktop-клиента Chimera (`UnicornisIT/chimera`). Модель доверия и
криптографические правила зафиксированы в
[ADR-0001](adr/ADR-0001-desktop-update-trust.md).

## Архитектура и каналы

- Клиент: Python 3.11, `pywebview`/WebView2, один файл `Chimera.exe`
  (PyInstaller) и установщик Inno Setup 6 x64 (`Chimera-Setup-<version>.exe`).
- Единственный источник обновлений: публичные GitHub Releases репозитория
  `UnicornisIT/chimera` по HTTPS (TLS 1.2+ с проверкой сертификата и имени
  узла). Приватный токен в клиент не встраивается.
- Каналы обновлений:
  - **`stable`** — только стабильные версии SemVer 2.0.0 без суффикса
    prerelease и с флагом `prerelease=false` (публикуются как `latest`).
  - **`preview`** — предварительные версии (`-alpha`, `-beta`, `-rc.1` и т. п.)
    с `prerelease=true` и `latest=false`.
- Единый источник версии — файл `VERSION` в корне репозитория (без префикса
  `v` и без метаданных `+build` для релизов). Тег Git обязан точно совпадать
  с `v<VERSION>`. Теги `-rebuild` не поддерживаются.
- Сравнение версий идёт строго по приоритету SemVer 2.0.0 §11. Установка
  равной или более старой версии (rollback) запрещена.
- Серверная часть (Linux + PostgreSQL 16 + Alembic + резервные копии)
  обновляется отдельно; установщик Desktop никогда не применяется на сервере.

## Модель доверия и почему одного SHA-256 недостаточно

Контрольная сумма **SHA-256** (в `SHA256SUMS.txt`, `desktop-update.json` и поле
`digest` GitHub API) подтверждает только **целостность байтов**, но **не
подтверждает личность издателя**.

Политика доверия встраивается в клиент в виде `trusted_update.json`
(см. `desktop/Chimera.spec`). Если при сборке не переданы ключи или сертификат
подписи, записывается режим **`unconfigured` (fail-closed)**: клиент проверяет
и скачивает пакет только для диагностики, но **не допускает установку**
неподписанного файла. Обход проверки через UI, `client-config.json`, JS/IPC
или ответ сервера запрещён.

Поддерживаются два независимых механизма подлинности издателя:

1. **Authenticode (Windows)** — подпись `Chimera.exe` и
   `Chimera-Setup-<version>.exe` сертификатом издателя через `signtool.exe`
   (SHA-256 + timestamp). В `trusted_update.json` закрепляется SHA-256
   отпечаток сертификата.
2. **Отделённая подпись манифеста Ed25519 (`desktop-update.json.sig`)** —
   подпись байтов `b"chimera-desktop-update-v1\n" + manifest_bytes`. В
   `trusted_update.json` закрепляются `key_id` и 32-байтный открытый ключ.

В комбинированном режиме `both` требуются **оба** доказательства одновременно.

## Артефакты релиза

Каждый выпуск публикует в GitHub Release:

| Файл | Назначение |
|---|---|
| `Chimera-Setup-<version>.exe` | Установщик Windows x64 (Inno Setup 6) |
| `desktop-update.json` | Манифест схемы v1 (`product`, `repository`, `channel`, `version`, `tag`, `published_at`, `installer.*`, `migration_head`, опционально `release_notes_sha256`) |
| `SHA256SUMS.txt` | Контрольная сумма установщика (`<sha256>  Chimera-Setup-<version>.exe`) |
| `desktop-update.json.sig` | Отделённая подпись Ed25519 манифеста (при настроенном ключе) |

Если в репозитории присутствует файл `docs/releases/v<version>.md`, его текст
используется как release notes, а SHA-256 файла записывается в
`desktop-update.json` (`release_notes_sha256`).

## CI-конвейер выпуска (`.github/workflows/windows-release.yml`)

Триггеры:
- `push` тега `v*.*.*`;
- `workflow_dispatch` с параметрами `release_tag` и `dry_run` (по умолчанию
  **`dry_run: true`** — сборка, проверки и загрузка artifacts без публикации
  релиза; в режиме `dry_run: true` параметр `release_tag` можно оставить пустым
  для проверки текущей ветки, при `dry_run: false` тег обязателен).

Этапы конвейера:
1. Проверка совпадения коммита, тега `v<VERSION>`, `VERSION`, канала и
   `migration_head` Alembic.
2. Установка зависимостей из `requirements-desktop.lock` и `.[dev]`, проверка
   `pip check`.
3. Статические проверки (`ruff`, `mypy`, `sync_app_metadata.py --check`,
   `check_forbidden_files.py`, `node --check`), основной `pytest` и
   изолированные dry-run симуляции скрипта публикации
   (`tests/test_desktop_release_pipeline.py`).
4. Импорт опциональных секретов подписи во временный каталог runner
   (`$RUNNER_TEMP`); неполная пара секретов немедленно останавливает сборку.
5. Сборка `Chimera.exe`, опциональная подпись Authenticode, проверка
   `--build-info-file` и `desktop/package_smoke_test.py`.
6. Сборка установщика Inno Setup 6, опциональная подпись, тихая установка →
   smoke-тест установленного `Chimera.exe` → тихое удаление с побайтовой
   проверкой сохранности `chimera.db`, ключей и `client-config.json`.
7. Генерация `SHA256SUMS.txt` (`--installer-only`), `desktop-update.json`,
   опциональной подписи `desktop-update.json.sig` и проверка согласованности
   и подписей через `desktop/release_tools.py --verify-release`.
8. Аттестация происхождения (`actions/attest-build-provenance@v3`) и загрузка
   workflow artifact `windows-installer`.
9. *(Только если не `dry_run`)*: создание нового **draft** (или повторное
   использование существующего **draft** того же тега), загрузка артефактов,
   повторное скачивание во временный каталог и побайтовая сверка SHA-256,
   сверка метаданных и `digest` через GitHub REST API по `releaseId`,
   публикация в канал (`--latest` для `stable`, `--prerelease --latest=false`
   для `preview`). Опубликованный релиз **никогда не перезаписывается**.
10. В шаге с `if: always()` временные файлы ключей/PFX и импортированный
    сертификат удаляются с runner.

Рекомендуется включить **GitHub Immutable Releases** в настройках репозитория
`UnicornisIT/chimera`, чтобы запретить изменение файлов после публикации.

## Инструкция по подписи Windows-пакета

### Вариант A. Сертификат Authenticode (рекомендуется для SmartScreen)

1. Получите действующий сертификат подписи кода Windows (PFX с закрытым ключом)
   и пароль к нему. **Никогда не добавляйте PFX, пароли или ключи в Git.**
2. В настройках GitHub репозитория (`Settings → Secrets and variables → Actions`)
   создайте секреты:
   - `WINDOWS_CERTIFICATE_BASE64` — содержимое PFX в кодировке Base64
     (например, `[Convert]::ToBase64String([IO.File]::ReadAllBytes('cert.pfx'))`);
   - `WINDOWS_CERTIFICATE_PASSWORD` — пароль от PFX.
3. При локальной сборке импортируйте сертификат в хранилище Windows и передайте
   его отпечаток SHA-1 (`Thumbprint`):
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\build_windows_desktop.ps1 `
     -CertificateThumbprint "<THUMBPRINT>" `
     -InstallerOnlyChecksums
   ```
   Скрипт вызовет `desktop/sign_windows_binary.ps1` (`signtool.exe sign /fd SHA256 /tr http://timestamp.digicert.com /td SHA256`),
   а SHA-256 сертификата встроит в `build/trusted_update.json`.

### Вариант B. Отделённая подпись манифеста Ed25519

1. Сгенерируйте пару ключей Ed25519 вне репозитория и храните закрытый ключ в
   защищённом хранилище (менеджер секретов / HSM).
2. Создайте секреты в GitHub Actions:
   - `UPDATE_MANIFEST_ED25519_PRIVATE_KEY_B64` — закрытый ключ Ed25519 (PEM PKCS8
     или 32 байта raw), закодированный в Base64;
   - `UPDATE_MANIFEST_ED25519_KEY_ID` — идентификатор ключа
     (например, `chimera-release-2026-01`).
3. Локальная сборка с подписью манифеста:
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\build_windows_desktop.ps1 `
     -Ed25519KeyId "chimera-release-2026-01" `
     -Ed25519PrivateKeyPath "C:\Secure\chimera-ed25519.key" `
     -InstallerOnlyChecksums
   ```
   Открытый ключ вычисляется автоматически (`desktop/release_tools.py --derive-ed25519-public-key`)
   и записывается в `build/trusted_update.json`. Закрытый ключ в сборку не попадает.

### Ротация ключей и сертификатов

Выпустите переходный релиз, подписанный **старым** ключом/сертификатом, но
включающий в `trusted_update.json` **оба** отпечатка (старый и новый). После
обновления клиентов подписывайте новые релизы новым ключом, а устаревший
удалите в следующем выпуске.

## Чеклист ручного выпуска релиза (Manual Release Checklist)

- [ ] Проверены изменения ветки `main`; все 7/7 проверок CI пройдены.
- [ ] Файл `VERSION` обновлён до новой версии SemVer 2.0.0 без префикса `v` и
      без `+build`; ревизия Alembic зафиксирована и совместима с обновлением.
- [ ] При необходимости подготовлен файл `docs/releases/v<VERSION>.md` с
      понятным описанием изменений без секретов, путей и служебных деталей.
- [ ] Выполнена локальная проверка соответствия тега:
      `python desktop/release_tools.py --check-tag v<VERSION>` (для preview —
      с флагом `--allow-prerelease`).
- [ ] Проверены настроенные секреты подписи в GitHub Actions (Authenticode
      и/или Ed25519); секреты не присутствуют в репозитории и логах.
- [ ] Выполнен пробный запуск workflow с `dry_run: true`; скачан artifact
      `windows-installer`, проверены `desktop-update.json`, `SHA256SUMS.txt`,
      `desktop-update.json.sig` (если включена) и smoke-тест установки/удаления.
- [ ] Создан тег `v<VERSION>` и отправлен в `origin` (только после явного
      подтверждения владельца выпуска).
- [ ] Workflow `Windows desktop release` завершился успешно; в GitHub Releases
      опубликованы ровно ожидаемые файлы (`Chimera-Setup-<VERSION>.exe`,
      `desktop-update.json`, `SHA256SUMS.txt`, при наличии —
      `desktop-update.json.sig`), для `preview` стоит `prerelease=true`,
      `latest=false`, для `stable` — `latest`.
- [ ] Проверено, что повторный запуск для уже опубликованного тега
      отказывается его перезаписывать.
- [ ] На отдельной тестовой Windows VM выполнена проверка обновления A → B:
      уведомление → загрузка с прогрессом → подтверждение → перезапуск в B →
      сохранность `chimera.db`, ключей, вложений и `client-config.json` →
      отмена UAC открывает прежнюю версию без потери данных.

## Ограничения и диагностика

- Журналы на клиентской машине: `%LOCALAPPDATA%\Chimera\logs\desktop.log`,
  `%LOCALAPPDATA%\Chimera\logs\installer.log`, временный результат
  `%LOCALAPPDATA%\Chimera\updates\install-result.json` (удаляется после
  перезапуска).
- Локальная проверка артефактов без публикации:
  ```powershell
  .venv\Scripts\python.exe desktop/release_tools.py --verify-release --channel auto
  ```
- Откат: удалите ошибочный **draft** до публикации. Для уже опубликованного
  релиза нельзя перезаписывать тег или файлы — выпустите новую версию
  SemVer с исправлением.
