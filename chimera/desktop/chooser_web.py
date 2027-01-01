"""Локальный HTTP-прототип экранов запуска, выбора режима и восстановления."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from flask import Flask, Response, abort, jsonify, request, send_from_directory

from chimera.core.config import LOOPBACK
from chimera.core.security import security_headers
from chimera.desktop.launcher import DesktopController

UI_DIR = Path(__file__).resolve().parent / "ui"
STATIC_DIR = Path(__file__).resolve().parents[1] / "static"
IMAGES_DIR = STATIC_DIR / "images"


def create_chooser_app(controller: DesktopController, *, authority: str | None = None) -> Flask:
    app = Flask(__name__, static_folder=None)

    def _check_loopback() -> None:
        if request.remote_addr is not None and request.remote_addr != LOOPBACK:
            abort(403)
        if authority is not None and request.host != authority:
            abort(403)

    def _check_origin() -> None:
        origin = request.headers.get("Origin")
        if origin is None:
            return
        expected = f"http://{authority}" if authority is not None else None
        if expected is not None and origin != expected:
            abort(403)
        if expected is None and not origin.startswith(f"http://{LOOPBACK}"):
            abort(403)

    @app.after_request
    def apply_headers(response: Response) -> Response:
        for header, value in security_headers(hsts=False).items():
            response.headers.setdefault(header, value)
        response.headers.setdefault("Cache-Control", "no-store")
        return response

    def _serve_ui(filename: str) -> Any:
        _check_loopback()
        return send_from_directory(UI_DIR, filename)

    @app.get("/")
    def index() -> Any:
        return _serve_ui("setup.html")

    @app.get("/setup.html")
    def setup_html() -> Any:
        return _serve_ui("setup.html")

    @app.get("/setup.css")
    def setup_css() -> Any:
        return _serve_ui("setup.css")

    @app.get("/setup.js")
    def setup_js() -> Any:
        return _serve_ui("setup.js")

    @app.get("/startup.html")
    def startup_html() -> Any:
        return _serve_ui("startup.html")

    @app.get("/startup.js")
    def startup_js() -> Any:
        return _serve_ui("startup.js")

    @app.get("/system.css")
    def system_css() -> Any:
        return _serve_ui("system.css")

    @app.get("/connection_error.html")
    def connection_error_html() -> Any:
        return _serve_ui("connection_error.html")

    @app.get("/connection_error.js")
    def connection_error_js() -> Any:
        return _serve_ui("connection_error.js")

    @app.get("/favicon.ico")
    def favicon() -> Any:
        _check_loopback()
        return send_from_directory(STATIC_DIR, "favicon.ico")

    @app.get("/assets/chimera-head.png")
    def brand_icon() -> Any:
        _check_loopback()
        return send_from_directory(IMAGES_DIR, "chimera-head.png")

    @app.get("/api/state")
    def api_state() -> Any:
        _check_loopback()
        return jsonify(controller.get_state())

    @app.get("/api/startup-state")
    def api_startup_state() -> Any:
        _check_loopback()
        return jsonify(controller.get_startup_state())

    @app.get("/api/connection-state")
    def api_connection_state() -> Any:
        _check_loopback()
        return jsonify(controller.get_connection_state())

    @app.post("/api/submit")
    def api_submit() -> Any:
        _check_loopback()
        _check_origin()
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict):
            return jsonify({"ok": False, "error": "Некорректный запрос формы."}), 400
        result = controller.submit_choice(payload)
        return jsonify(result), (200 if result.get("ok") else 400)

    @app.post("/api/retry")
    def api_retry() -> Any:
        _check_loopback()
        _check_origin()
        result = controller.retry_connection()
        return jsonify(result), (200 if result.get("ok") else 400)

    @app.post("/api/cancel-connection")
    def api_cancel_connection() -> Any:
        _check_loopback()
        _check_origin()
        return jsonify(controller.cancel_connection())

    @app.post("/api/open-chooser")
    def api_open_chooser() -> Any:
        _check_loopback()
        _check_origin()
        return jsonify(controller.open_mode_chooser())

    @app.post("/api/cancel")
    def api_cancel() -> Any:
        _check_loopback()
        _check_origin()
        return jsonify(controller.cancel())

    return app
