"""Оболочка окна Windows-клиента (pywebview), loopback-прототип и smoke-режимы."""

from __future__ import annotations

import argparse
import atexit
import hashlib
import importlib
import inspect
import json
import logging
import os
import shutil
import socket
import sqlite3
import sys
import threading
import urllib.request
import webbrowser
from contextlib import suppress
from pathlib import Path
from typing import Any, cast
from urllib.parse import urlsplit

from werkzeug.serving import ThreadedWSGIServer, make_server

from chimera.core.config import LOOPBACK, PROJECT_ROOT, ConfigError, load_settings
from chimera.core.metadata import app_version
from chimera.desktop.chooser_web import create_chooser_app
from chimera.desktop.config import (
    ClientConfig,
    ClientConfigError,
    ClientMode,
    _check_not_bundle_dir,
    _reject_links,
    default_client_config_dir,
    fetch_server_oidc_origin,
    save_client_config,
)
from chimera.desktop.diagnostics import close_desktop_logging, configure_desktop_logging
from chimera.desktop.launcher import DesktopController, ModeChooserApi
from chimera.desktop.local_server import LocalBackendRunner
from chimera.desktop.navigation import NavigationAction, NavigationPolicy, open_external_url
from chimera.desktop.runtime import (
    WEBVIEW2_DOWNLOAD_URL,
    SingleInstanceGuard,
    activate_own_window,
    is_webview2_available,
    read_build_metadata,
    show_native_error,
    show_native_info,
    verify_bundled_resources,
)
from chimera.desktop.update_install import (
    InstallOutcome,
    consume_install_result,
    is_install_in_progress,
    launch_installer_after_exit,
)
from chimera.desktop.updater import (
    STARTUP_CHECK_DELAY_SECONDS,
    DesktopUpdateManager,
    load_bundled_trust_policy,
)

log = logging.getLogger("chimera.desktop")


def _write_json(path: Path, payload: dict[str, object]) -> None:
    resolved = path.resolve()
    resolved.parent.mkdir(parents=True, exist_ok=True)
    resolved.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def _start_ui_server(
    controller: DesktopController,
) -> tuple[ThreadedWSGIServer, threading.Thread, str]:
    app = create_chooser_app(controller)
    server = cast(ThreadedWSGIServer, make_server(LOOPBACK, 0, app, threaded=True))
    server.daemon_threads = False
    authority = f"{LOOPBACK}:{server.server_port}"
    server.app = create_chooser_app(controller, authority=authority)
    thread = threading.Thread(target=server.serve_forever, name="chimera-desktop-ui", daemon=True)
    thread.start()
    return server, thread, authority


def _stop_ui_server(server: ThreadedWSGIServer | None, thread: threading.Thread | None) -> None:
    if server is not None:
        with suppress(Exception):
            server.shutdown()
        with suppress(Exception):
            server.server_close()
    if thread is not None:
        thread.join(timeout=5.0)


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _http_status(url: str) -> int:
    clean_url = url.split("#", 1)[0]
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(clean_url, timeout=5) as response:
        return int(response.status)


def _port_is_closed(url: str) -> bool:
    parts = urlsplit(url.split("#", 1)[0])
    host = parts.hostname or LOOPBACK
    port = parts.port
    if port is None:
        return True
    try:
        with socket.create_connection((host, port), timeout=1.0):
            return False
    except OSError:
        return True


def _run_smoke_test(smoke_dir: Path, result_file: Path | None) -> int:
    root = smoke_dir.resolve()
    config_dir = root / "config"
    data_dir = root / "data"
    future_dir = root / "future"
    checks: dict[str, object] = {}
    ok = False
    error_message = ""
    backend: LocalBackendRunner | None = None
    reopened: LocalBackendRunner | None = None
    future_backend: LocalBackendRunner | None = None

    try:
        resources = verify_bundled_resources()
        checks["resources"] = resources
        if not resources["ok"]:
            raise RuntimeError(f"Отсутствуют ресурсы сборки: {resources['missing']}")

        forbidden_dir = (
            Path(sys.executable).resolve().parent
            if getattr(sys, "frozen", False)
            else PROJECT_ROOT / "dist"
        )
        bundle_rejected = False
        try:
            load_settings(
                {"CHIMERA_MODE": "desktop-local", "CHIMERA_DATA_DIR": str(forbidden_dir)},
                require_secrets=False,
            )
        except ConfigError:
            bundle_rejected = True
        checks["bundle_dir_rejected"] = bundle_rejected
        if not bundle_rejected:
            raise RuntimeError("Каталог программы должен отклоняться для хранения данных.")

        log_path = configure_desktop_logging(config_dir)
        log.info("Smoke check secret_key=fake123 user@example.org")
        save_client_config(
            config_dir,
            ClientConfig(mode=ClientMode.LOCAL, server_url=None, remember=True),
        )

        # 1. Первый запуск Desktop Local (SQLite + Alembic + HTTP 200).
        backend = LocalBackendRunner(data_dir=data_dir)
        first_url = backend.start()
        first_status = _http_status(first_url)
        checks["first_run_http_status"] = first_status
        if first_status != 200:
            raise RuntimeError(f"Ожидался HTTP 200 при первом запуске, получено {first_status}.")
        for filename in ("chimera.db", "secret_key", "data_encryption.key"):
            if not (data_dir / filename).is_file():
                raise RuntimeError(f"Не создан файл профиля: {filename}")
        backend.stop()
        port_closed = _port_is_closed(first_url)
        checks["backend_stopped_port_closed"] = port_closed
        if not port_closed or backend.running:
            raise RuntimeError("Локальный backend остался запущен после остановки.")
        backend = None

        # 2. Повторное открытие существующей SQLite с теми же ключами.
        reopened = LocalBackendRunner(data_dir=data_dir)
        reopen_url = reopened.start()
        reopen_status = _http_status(reopen_url)
        checks["reopen_http_status"] = reopen_status
        if reopen_status != 200:
            raise RuntimeError(
                f"Ожидался HTTP 200 при повторном запуске, получено {reopen_status}."
            )
        reopened.stop()
        reopened = None

        # 3. Неизвестная будущая ревизия схемы отклоняется без изменения байтов БД.
        if future_dir.exists():
            shutil.rmtree(future_dir)
        shutil.copytree(data_dir, future_dir)
        future_db = future_dir / "chimera.db"
        conn = sqlite3.connect(future_db)
        try:
            conn.execute("UPDATE alembic_version SET version_num = '9999_future_revision'")
            conn.commit()
        finally:
            conn.close()
        before_hash = _sha256(future_db)
        future_rejected = False
        future_backend = LocalBackendRunner(data_dir=future_dir)
        try:
            future_backend.start()
        except ConfigError:
            future_rejected = True
        finally:
            future_backend.stop()
            future_backend = None
        after_hash = _sha256(future_db)
        checks["future_revision_rejected"] = future_rejected
        checks["future_db_unchanged"] = before_hash == after_hash
        if not future_rejected or before_hash != after_hash:
            raise RuntimeError("База с неизвестной ревизией должна отклоняться без изменений.")

        close_desktop_logging()
        log_clean = False
        if log_path is not None and log_path.is_file():
            log_text = log_path.read_text(encoding="utf-8")
            log_clean = "fake123" not in log_text and "user@example.org" not in log_text
        checks["diagnostics_redacted"] = log_clean
        if not log_clean:
            raise RuntimeError("Журнал диагностики не замаскировал чувствительные значения.")
        ok = True
    except Exception as exc:
        error_message = f"{type(exc).__name__}: {exc}"
    finally:
        for runner in (backend, reopened, future_backend):
            if runner is not None:
                with suppress(Exception):
                    runner.stop()
        close_desktop_logging()

    payload: dict[str, object] = {
        "ok": ok,
        "build": read_build_metadata(),
        "checks": checks,
    }
    if error_message:
        payload["error"] = error_message
    if result_file is not None:
        _write_json(result_file, payload)
    else:
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    return 0 if ok else 1


def _run_prototype(controller: DesktopController, *, force_chooser: bool) -> int:
    decision = controller.initial_screen(force_chooser=force_chooser)
    if not decision.show_chooser and not decision.show_error and decision.target_url is not None:
        print(f"Режим: {decision.mode.value}. Адрес: {decision.target_url}")
        if controller.backend is None:
            controller.shutdown()
            return 0
        try:
            webbrowser.open(decision.target_url)
            input("Нажмите Enter, чтобы остановить локальный сервер…\n")
        finally:
            controller.shutdown()
        return 0

    server: ThreadedWSGIServer | None = None
    try:
        app = create_chooser_app(controller)
        server = cast(ThreadedWSGIServer, make_server(LOOPBACK, 0, app, threaded=True))
        authority = f"{LOOPBACK}:{server.server_port}"
        server.app = create_chooser_app(controller, authority=authority)
        path = "/connection_error.html" if decision.show_error else "/"
        ui_url = f"http://{authority}{path}"
        print(f"Окно выбора режима открыто на {ui_url}")
        webbrowser.open(ui_url)
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        if server is not None:
            server.server_close()
        controller.shutdown()
    return 0


def _run_webview(
    config_dir: Path,
    data_dir: Path | None,
    *,
    force_chooser: bool,
    skip_update: bool = False,
    custom_config_dir: bool = False,
) -> int:
    if sys.platform == "win32" and not is_webview2_available():
        message = (
            "Не найден компонент Microsoft Edge WebView2 Runtime.\n\n"
            "Установите WebView2 Runtime со страницы Microsoft и запустите Chimera снова:\n"
            f"{WEBVIEW2_DOWNLOAD_URL}"
        )
        log.error("Microsoft Edge WebView2 Runtime is not installed")
        show_native_error("Chimera", message)
        return 3

    try:
        webview: Any = importlib.import_module("webview")
    except ImportError:
        message = (
            "Для запуска нативного окна Windows установите зависимости desktop "
            "(pip install -e '.[desktop]') или используйте флаг --prototype."
        )
        log.error("pywebview dependency is missing")
        show_native_error("Chimera", message)
        return 2

    window_holder: list[Any] = []
    target_holder: list[str] = []
    timer_holder: list[threading.Timer] = []
    ui_server: ThreadedWSGIServer | None = None
    ui_thread: threading.Thread | None = None
    cleanup_done = threading.Event()
    nav_policy_holder: list[NavigationPolicy] = []

    def navigate(target_url: str) -> None:
        if nav_policy_holder:
            if target_url in {startup_url, chooser_url, error_url}:
                target_holder[:] = [target_url]
            else:
                nav_policy_holder[0].set_app_url(target_url)
                if target_url.startswith("https://"):
                    idp_origin = fetch_server_oidc_origin(target_url)
                    nav_policy_holder[0].set_idp_url(idp_origin)
                else:
                    nav_policy_holder[0].set_idp_url(None)
                target_holder[:] = [target_url]
        else:
            target_holder[:] = [target_url]
        if window_holder:
            window_holder[0].load_url(target_url)

    active = DesktopController(
        config_dir=config_dir,
        data_dir=data_dir,
        on_navigate=navigate,
        on_open_chooser=lambda: navigate(chooser_url),
        on_close=lambda: window_holder[0].destroy() if window_holder else None,
    )
    try:
        trust_policy = load_bundled_trust_policy()
    except Exception:
        log.warning("Bundled update trust policy is invalid; using fail-closed unconfigured mode")
        trust_policy = None
    relaunch_args: list[str] = ["--skip-update"]
    if custom_config_dir:
        relaunch_args.extend(["--config-dir", str(config_dir)])
    if data_dir is not None:
        relaunch_args.extend(["--data-dir", str(data_dir)])

    def request_close() -> None:
        if window_holder:
            with suppress(Exception):
                window_holder[0].destroy()

    def launch_update_installer(
        installer_path: Path,
        target_version: str,
        previous_version: str,
    ) -> None:
        launch_installer_after_exit(
            installer_path,
            config_dir=config_dir,
            target_version=target_version,
            previous_version=previous_version,
            relaunch_args=relaunch_args,
            custom_config_dir=custom_config_dir,
        )

    install_allowed = bool(getattr(sys, "frozen", False) and sys.platform == "win32")
    update_manager = DesktopUpdateManager(
        config_dir=config_dir,
        current_version=app_version(),
        trust_policy=trust_policy,
        install_allowed=install_allowed,
        install_launcher=launch_update_installer,
        on_request_close=request_close,
        custom_config_dir=custom_config_dir,
    )
    update_manager.cleanup_stale_downloads()

    try:
        ui_server, ui_thread, authority = _start_ui_server(active)
    except OSError:
        active.shutdown()
        log.error("Failed to bind loopback UI server")
        show_native_error("Chimera", "Не удалось открыть локальное окно приложения.")
        return 4

    startup_url = f"http://{authority}/startup.html"
    chooser_url = f"http://{authority}/setup.html"
    error_url = f"http://{authority}/connection_error.html"
    nav_policy = NavigationPolicy(ui_origin=("http", authority))
    nav_policy_holder.append(nav_policy)

    settings_dict = getattr(webview, "settings", None)
    if isinstance(settings_dict, dict):
        settings_dict["ALLOW_DOWNLOADS"] = True
        settings_dict["OPEN_EXTERNAL_LINKS_IN_BROWSER"] = False

    def cleanup() -> None:
        if cleanup_done.is_set():
            return
        cleanup_done.set()
        for timer in list(timer_holder):
            timer.cancel()
        timer_holder.clear()
        update_manager.shutdown()
        active.shutdown()
        _stop_ui_server(ui_server, ui_thread)

    atexit.register(cleanup)
    api = ModeChooserApi(active, update_manager=update_manager)
    window = webview.create_window(
        "Chimera",
        startup_url,
        js_api=api,
        width=760,
        height=600,
        min_size=(460, 420),
    )
    window_holder.append(window)
    events = getattr(window, "events", None)
    closing = getattr(events, "closing", None)
    if closing is not None:
        with suppress(Exception):
            closing += cleanup

    static_js_dir = Path(__file__).resolve().parents[1] / "static" / "js"
    nav_guard_script_path = static_js_dir / "desktop-nav-guard.js"
    updater_script_path = static_js_dir / "desktop-updater.js"

    def _enforce_navigation_policy(*args: Any) -> str | None:
        raw_arg = args[0] if args and isinstance(args[0], str) else ""
        current_url = raw_arg or str(window.get_current_url() or "")
        if not current_url:
            return None
        decision = nav_policy.evaluate(current_url)
        fallback_url = target_holder[0] if target_holder else chooser_url
        if decision.action is NavigationAction.BLOCK:
            log.warning("Blocked disallowed WebView navigation")
            if current_url != fallback_url:
                window.load_url(fallback_url)
            return None
        if decision.action is NavigationAction.OPEN_EXTERNAL:
            try:
                open_external_url(decision.url)
            except ClientConfigError:
                log.warning("Failed to open trusted external URL from WebView navigation")
            if current_url != fallback_url:
                window.load_url(fallback_url)
            return None
        return current_url

    def on_before_load(*args: Any) -> None:
        # before_load выполняется синхронно на UI-потоке WinForms (EdgeChrome):
        # evaluate_js() здесь вызовет взаимную блокировку окна WebView2.
        try:
            _enforce_navigation_policy(*args)
        except Exception:
            log.warning("Could not enforce desktop WebView navigation policy")

    def on_page_loaded(*args: Any) -> None:
        try:
            current_url = _enforce_navigation_policy(*args)
            if current_url is None:
                return
            if nav_guard_script_path.is_file():
                window.evaluate_js(nav_guard_script_path.read_text(encoding="utf-8"))
            parsed_current = urlsplit(current_url)
            current_origin = (parsed_current.scheme.lower(), parsed_current.netloc.lower())
            is_app_page = (
                nav_policy.app_origin is not None
                and current_origin == nav_policy.app_origin
                and current_url not in {startup_url, chooser_url, error_url}
            )
            if is_app_page and updater_script_path.is_file():
                window.evaluate_js(updater_script_path.read_text(encoding="utf-8"))
        except Exception:
            log.warning("Could not initialize bundled desktop WebView guards")

    loaded = getattr(events, "loaded", None)
    if loaded is not None:
        with suppress(Exception):
            loaded += on_page_loaded
    before_load = getattr(events, "before_load", None)
    if before_load is not None:
        with suppress(Exception):
            before_load += on_before_load

    def schedule_startup_update_check() -> None:
        if skip_update or cleanup_done.is_set():
            return
        timer = threading.Timer(STARTUP_CHECK_DELAY_SECONDS, update_manager.schedule_startup_check)
        timer.daemon = True
        timer_holder.append(timer)
        timer.start()

    def bootstrap() -> None:
        try:
            decision = active.initial_screen(force_chooser=force_chooser)
            if decision.show_error:
                navigate(error_url)
            elif decision.show_chooser or not decision.target_url:
                navigate(chooser_url)
            else:
                navigate(decision.target_url)
            schedule_startup_update_check()
        except Exception as exc:
            log.error("Desktop bootstrap failed (%s)", type(exc).__name__)
            navigate(error_url)

    start_kwargs: dict[str, Any] = {
        "gui": "edgechromium" if sys.platform == "win32" else None,
    }
    try:
        start_sig = inspect.signature(webview.start)
        params = start_sig.parameters
        accepts_kwargs = any(
            param.kind is inspect.Parameter.VAR_KEYWORD for param in params.values()
        )
        if accepts_kwargs or ("private_mode" in params and "storage_path" in params):
            webview_storage = config_dir / "webview"
            _reject_links(webview_storage)
            _check_not_bundle_dir(webview_storage)
            webview_storage.mkdir(mode=0o700, parents=True, exist_ok=True)
            start_kwargs["private_mode"] = False
            start_kwargs["storage_path"] = str(webview_storage)
    except (ClientConfigError, OSError, TypeError, ValueError):
        log.warning("Could not configure persistent WebView storage directory")

    try:
        webview.start(bootstrap, **start_kwargs)
    finally:
        atexit.unregister(cleanup)
        cleanup()
    return 0


def run_desktop_client(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m chimera.desktop",
        description="Стартовый экран выбора режима Windows-клиента Chimera.",
    )
    parser.add_argument(
        "--choose-mode",
        action="store_true",
        help="показать окно выбора режима даже при сохранённом выборе",
    )
    parser.add_argument(
        "--config-dir",
        type=Path,
        default=None,
        help="каталог хранения файла client-config.json",
    )
    parser.add_argument(
        "--data-dir",
        type=Path,
        default=None,
        help="каталог данных локальной SQLite",
    )
    parser.add_argument(
        "--skip-update",
        action="store_true",
        help="пропустить фоновую проверку обновлений при этом запуске",
    )
    parser.add_argument(
        "--prototype",
        action="store_true",
        help="запустить локальный HTTP-прототип экрана выбора в браузере",
    )
    parser.add_argument(
        "--build-info-file",
        type=Path,
        default=None,
        help="сохранить метаданные сборки и проверку ресурсов в JSON и выйти",
    )
    parser.add_argument(
        "--smoke-test-dir",
        type=Path,
        default=None,
        help="выполнить проверку локального запуска и закрытия без GUI в указанном каталоге",
    )
    parser.add_argument(
        "--smoke-result-file",
        type=Path,
        default=None,
        help="сохранить отчёт --smoke-test-dir в JSON",
    )
    args = parser.parse_args(argv)

    if args.build_info_file is not None:
        resources = verify_bundled_resources()
        payload: dict[str, object] = {**read_build_metadata(), "resources": resources}
        _write_json(args.build_info_file, payload)
        return 0 if resources["ok"] else 1

    if args.smoke_test_dir is not None:
        return _run_smoke_test(args.smoke_test_dir, args.smoke_result_file)

    try:
        config_dir = args.config_dir.resolve() if args.config_dir else default_client_config_dir()
    except ClientConfigError as exc:
        show_native_error("Chimera", f"Ошибка настройки: {exc}")
        return 2

    configure_desktop_logging(config_dir)
    custom_config_dir = args.config_dir is not None or bool(
        os.environ.get("CHIMERA_CLIENT_CONFIG_DIR")
    )
    if is_install_in_progress(config_dir, custom_config_dir=custom_config_dir):
        log.info("Update installation is currently in progress; startup postponed")
        show_native_info(
            "Обновление Chimera",
            "Выполняется установка обновления Chimera. Дождитесь автоматического перезапуска.",
        )
        close_desktop_logging()
        return 0

    guard = SingleInstanceGuard(
        config_dir,
        custom_config_dir=custom_config_dir,
        on_activate=activate_own_window,
    )
    if not guard.acquire():
        guard.signal_existing()
        log.info("Secondary instance skipped; activation requested")
        close_desktop_logging()
        return 0

    try:
        install_result = consume_install_result(config_dir, current_version=app_version())
        if install_result is not None:
            log.info(
                "Previous update install result: status=%s exit_code=%s target=%s current=%s",
                install_result.status.value,
                install_result.exit_code,
                install_result.target_version,
                install_result.current_version,
            )
            if install_result.status is InstallOutcome.UAC_CANCELLED:
                show_native_info(install_result.title, install_result.message)
            elif install_result.is_error:
                show_native_error(install_result.title, install_result.message)
        log.info("Starting Chimera desktop client (prototype=%s)", bool(args.prototype))
        if args.prototype:
            controller = DesktopController(config_dir=config_dir, data_dir=args.data_dir)
            return _run_prototype(controller, force_chooser=args.choose_mode)
        return _run_webview(
            config_dir,
            args.data_dir,
            force_chooser=args.choose_mode,
            skip_update=args.skip_update,
            custom_config_dir=custom_config_dir,
        )
    finally:
        guard.release()
        close_desktop_logging()
