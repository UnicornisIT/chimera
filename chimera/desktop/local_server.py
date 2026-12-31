"""Запуск локального backend Chimera (SQLite) строго на 127.0.0.1."""

from __future__ import annotations

import secrets
import socket
import threading
from contextlib import ExitStack, suppress
from pathlib import Path
from typing import cast

from werkzeug.serving import ThreadedWSGIServer, make_server

from chimera.core.config import LOOPBACK, load_local_keys, load_settings
from chimera.core.local_profile import own_local_profile
from chimera.web import create_app
from chimera.web.local_setup import SETUP_PENDING


def _allocate_loopback_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind((LOOPBACK, 0))
        return int(probe.getsockname()[1])


class LocalBackendRunner:
    """Управляет жизненным циклом локального loopback-сервера Desktop Local."""

    def __init__(self, *, data_dir: Path | None = None, port: int = 0) -> None:
        self._data_dir = data_dir
        self._requested_port = port
        self._lock = threading.Lock()
        self._stack: ExitStack | None = None
        self._server: ThreadedWSGIServer | None = None
        self._thread: threading.Thread | None = None
        self._app_db: object | None = None
        self._port: int | None = None
        self._url: str | None = None

    @property
    def host(self) -> str:
        return LOOPBACK

    @property
    def port(self) -> int | None:
        return self._port

    @property
    def url(self) -> str | None:
        return self._url

    @property
    def running(self) -> bool:
        with self._lock:
            return self._server is not None and self._thread is not None and self._thread.is_alive()

    def start(self) -> str:
        with self._lock:
            if self._server is not None and self._url is not None:
                return self._url
            chosen_port = (
                _allocate_loopback_port() if self._requested_port == 0 else self._requested_port
            )
            env: dict[str, str] = {
                "CHIMERA_MODE": "desktop-local",
                "APP_HOST": LOOPBACK,
                "APP_PORT": str(chosen_port),
                "DATABASE_URL": "",
                "APP_DEBUG": "0",
            }
            if self._data_dir is not None:
                env["CHIMERA_DATA_DIR"] = str(self._data_dir)

            stack = ExitStack()
            db_to_dispose: object | None = None
            server: ThreadedWSGIServer | None = None
            try:
                settings = load_settings(env, require_secrets=False)
                stack.enter_context(own_local_profile(settings))
                token = secrets.token_urlsafe(32)
                settings = load_local_keys(settings)
                app = create_app(settings, setup_token=token)
                app.debug = False
                db_to_dispose = app.extensions["chimera.db"]
                server = cast(
                    ThreadedWSGIServer,
                    make_server(LOOPBACK, chosen_port, app, threaded=True),
                )
                server.daemon_threads = False
                thread = threading.Thread(
                    target=server.serve_forever,
                    name="chimera-local-backend",
                    daemon=True,
                )
                thread.start()
            except Exception:
                if server is not None:
                    with suppress(Exception):
                        server.server_close()
                if db_to_dispose is not None and hasattr(db_to_dispose, "dispose"):
                    with suppress(Exception):
                        db_to_dispose.dispose()
                with suppress(Exception):
                    stack.close()
                raise

            actual_port = int(server.server_port)
            self._stack = stack
            self._server = server
            self._thread = thread
            self._app_db = db_to_dispose
            self._port = actual_port
            if app.extensions.get(SETUP_PENDING):
                self._url = f"http://{LOOPBACK}:{actual_port}/local-setup#{token}"
            else:
                self._url = f"http://{LOOPBACK}:{actual_port}/login"
            return self._url

    def stop(self) -> None:
        with self._lock:
            server = self._server
            thread = self._thread
            app_db = self._app_db
            stack = self._stack
            self._server = None
            self._thread = None
            self._app_db = None
            self._stack = None
            self._port = None
            self._url = None

        if server is not None:
            with suppress(Exception):
                server.shutdown()
            with suppress(Exception):
                server.server_close()
        if thread is not None:
            thread.join(timeout=5.0)
        if app_db is not None and hasattr(app_db, "dispose"):
            with suppress(Exception):
                app_db.dispose()
        if stack is not None:
            with suppress(Exception):
                stack.close()
