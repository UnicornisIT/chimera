"""Оболочка окна Windows-клиента (pywebview) и loopback-прототип."""

from __future__ import annotations

import argparse
import importlib
import sys
import webbrowser
from pathlib import Path
from typing import Any, cast

from werkzeug.serving import ThreadedWSGIServer, make_server

from chimera.core.config import LOOPBACK
from chimera.desktop.chooser_web import UI_DIR, create_chooser_app
from chimera.desktop.config import ClientConfigError, default_client_config_dir
from chimera.desktop.launcher import DesktopController, ModeChooserApi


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


def _run_webview(config_dir: Path, data_dir: Path | None, *, force_chooser: bool) -> int:
    try:
        webview: Any = importlib.import_module("webview")
    except ImportError:
        print(
            "Для запуска нативного окна Windows установите зависимости desktop "
            "(pip install -e '.[desktop]') или используйте флаг --prototype.",
            file=sys.stderr,
        )
        return 2

    window_holder: list[Any] = []
    startup_uri = (UI_DIR / "startup.html").as_uri()
    chooser_uri = (UI_DIR / "setup.html").as_uri()
    error_uri = (UI_DIR / "connection_error.html").as_uri()

    def navigate(target_url: str) -> None:
        if window_holder:
            window_holder[0].load_url(target_url)

    def show_chooser() -> None:
        if window_holder:
            window_holder[0].load_url(chooser_uri)

    def close_window() -> None:
        if window_holder:
            window_holder[0].destroy()

    active = DesktopController(
        config_dir=config_dir,
        data_dir=data_dir,
        on_navigate=navigate,
        on_open_chooser=show_chooser,
        on_close=close_window,
    )
    api = ModeChooserApi(active)
    window = webview.create_window(
        "Chimera",
        startup_uri,
        js_api=api,
        width=760,
        height=600,
        min_size=(460, 420),
    )
    window_holder.append(window)

    def bootstrap() -> None:
        try:
            decision = active.initial_screen(force_chooser=force_chooser)
            if decision.show_error:
                navigate(error_uri)
            elif decision.show_chooser or not decision.target_url:
                navigate(chooser_uri)
            else:
                navigate(decision.target_url)
        except Exception:
            navigate(error_uri)

    try:
        webview.start(bootstrap, gui="edgechromium" if sys.platform == "win32" else None)
    finally:
        active.shutdown()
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
        "--prototype",
        action="store_true",
        help="запустить локальный HTTP-прототип экрана выбора в браузере",
    )
    args = parser.parse_args(argv)
    try:
        config_dir = args.config_dir.resolve() if args.config_dir else default_client_config_dir()
    except ClientConfigError as exc:
        print(f"Ошибка настройки: {exc}", file=sys.stderr)
        return 2

    if args.prototype:
        controller = DesktopController(config_dir=config_dir, data_dir=args.data_dir)
        return _run_prototype(controller, force_chooser=args.choose_mode)
    return _run_webview(config_dir, args.data_dir, force_chooser=args.choose_mode)
