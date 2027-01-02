# Структура проекта

Весь код приложения — в пакете `chimera/`. В корне репозитория нет модулей
приложения, чтобы при объединении с Manticore в общий лаунчер имена не
конфликтовали.

```text
chimera/
  __init__.py           версия пакета
  __main__.py           CLI: python -m chimera migrate|status|bootstrap|run
  wsgi.py               точка входа gunicorn (chimera.wsgi:app)
  core/                 будущий общий с Manticore код
    config.py           типизированные настройки из окружения и .env
    db.py               движок, сессии, базовый класс моделей, UTC-время, PRAGMA SQLite
    tenancy.py          изоляция организаций: ORM-фильтр и проверка при сохранении
    context.py          ServiceContext: пользователь, организация, роль; ошибки сервисов
    permissions.py      роли, режимы рабочего пространства и матрица разрешений
    access.py           контракт объектных разрешений fail-closed
    audit.py            таблица audit_log, снимки и diff было/стало
    crypto.py           Fernet-шифрование полей, EncryptedString, слепой индекс
    security.py         пароли, CSRF, заголовки безопасности и CSP
    terms.py            терминология по типу организации
    features.py         фича-флаги «В разработке» и бейджи
    migrations.py       Alembic из кода, проверка версии схемы
    metadata.py         название, версия, контакты разработчика
    redaction.py        маскирование ПДн, секретов, путей, SQL и трассировок
    validation.py       нормализация и проверка полей форм
  models/
    groups.py           StudyGroup, GroupCuratorAssignment
    organization.py     Organization, Division
    permissions.py      OrgRolePermission, MembershipPermission
    references.py       AcademicYear, AcademicPeriod, AcademicProgram, ReferenceItem
    user.py             User, Membership, AccessRequest, LoginAttempt
  services/             бизнес-логика без Flask
    auth.py             вход, пароли, регистрация, начальный администратор, Break-Glass
    groups.py           учебные группы и история назначений кураторов
    workspace.py        переключение собственного рабочего места администратора и куратора
    oidc_client.py      OIDC Discovery, PKCE S256, проверка JWKS/JWT и logout_token
    oidc.py             вход по (issuer, sub), привязки и Back-Channel Logout
    organizations.py    организации и подразделения
    permissions.py      управление гибкими разрешениями ролей и сотрудников
    references.py       справочники, программы и учебный календарь
    users.py            пользователи, роли, заявки
    impersonation.py    режим «работать как»
    audit_log.py        поиск по журналу аудита
    backup.py           резервные копии SQLite / pg_dump
    diagnostics.py      кольцевой буфер, снимок состояния и экспорт без ПДн
    dashboard.py        карточки главной страницы
  web/                  Flask: фабрика и Blueprints
    __init__.py         create_app, CSRF, заголовки, обработчики ошибок
    context.py          контекст запроса, декораторы прав
    auth.py, main.py    вход/профиль, главная/переключатель организации
    admin/              администрирование
  templates/            Jinja-шаблоны (base.html, _ui_macros.html, auth/, admin/ включая diagnostics.html)
  static/
    css/                tokens.css, legacy.css, modern.css (из Manticore), chimera.css
    js/                 theme.js, chimera-ui.js, user-menu.js
    images/             логотип
  desktop/              Windows-клиент (выбор режима, WebView2, модель доверия обновлений)
    config.py           client-config.json и проверка HTTPS-адреса сервера
    diagnostics.py      ротируемый журнал desktop.log без ПДн и трассировок
    launcher.py         оркестрация запуска двух режимов, отмены подключения и ошибок
    local_server.py     локальный loopback-сервер SQLite
    navigation.py       политика навигации WebView и allowlist доверенных внешних ссылок
    runtime.py          проверка ресурсов сборки, WebView2 и единственный экземпляр
    update_install.py   подтверждение, TOCTOU-проверка, блокировка и перезапуск установщика
    update_trust.py     валидатор SemVer, манифеста, подписи издателя и анти-отката
    updater.py          автопроверка релизов, уведомления и безопасная загрузка
    window.py           оболочка pywebview и smoke-флаги CLI
    chooser_web.py      локальный сервер экранов запуска и выбора режима
    ui/                 HTML/CSS/JS экранов запуска, выбора режима и ошибок
chimera/migrations/     Alembic (env.py, versions/)
desktop/                упаковка PyInstaller, Inno Setup, sign_windows_binary.ps1, release_tools и smoke-тест
deploy/                 Dockerfile, docker-compose (base + https overlay), idp/ (тестовый Keycloak), nginx, systemd, шрифты
tests/                  pytest; фикстуры с Faker ru_RU
scripts/                служебные проверки (check_forbidden_files.py, check_server_deploy.py, check_idp_deploy.py, verify_sso_e2e.py)
docs/                   документация (включая desktop-updates.md, server-lan-https.md, idp-test-deploy.md, oidc-server-chimera.md, sso-end-to-end.md, admin-curator-workspace.md, flexible-permissions.md, academic-dictionaries.md, study-groups.md, database-parity.md)
  adr/                  архитектурные решения (ADR-0001-desktop-update-trust.md, ADR-0002-oidc-sso-server-manticore.md)
```

## Слои

1. **Роут** (`web/`) читает форму, вызывает сервис, фиксирует транзакцию и
   рендерит шаблон. Логики в роутах нет; роут длиннее ~40 строк — повод
   вынести код в сервис.
2. **Сервис** (`services/`) получает `ServiceContext`, проверяет права
   (`ctx.require(...)`), работает с моделями и пишет аудит. Сервисы не
   импортируют Flask и тестируются без HTTP.
3. **Модели** (`models/`) — типизированные `Mapped[...]`; предметные модели
   наследуют `OrgScoped`.

## Зависимости между пакетами

`core` не импортирует `models`, `services` и `web`. `services` не импортирует
`web`. Шаблоны получают терминологию через переменную `t` и не содержат
слов вида «факультет»/«отделение» напрямую.
