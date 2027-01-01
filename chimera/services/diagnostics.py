"""Системная диагностика: отредактированный журнал событий без ПДн, секретов и телеметрии."""

from __future__ import annotations

import os
import re
import stat
import threading
from collections import deque
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError

from chimera.core.config import AppMode, Settings
from chimera.core.context import ServiceContext
from chimera.core.db import Database, utcnow
from chimera.core.metadata import app_version
from chimera.core.migrations import schema_state
from chimera.core.permissions import SystemPermission
from chimera.core.redaction import sanitize_diagnostic_text

VALID_LEVELS = frozenset({"INFO", "WARNING", "ERROR"})
MAX_BUFFER_ENTRIES = 200
MAX_DESKTOP_LOG_BYTES = 64 * 1024
_DESKTOP_LOG_LINE_RE = re.compile(
    r"^(?P<stamp>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})(?:,\d+)?\s+"
    r"(?P<level>DEBUG|INFO|WARNING|ERROR|CRITICAL)\s+"
    r"(?P<source>[A-Za-z0-9_.-]+):\s*(?P<message>.*)$"
)


@dataclass(frozen=True, slots=True)
class DiagnosticEntry:
    timestamp: datetime
    level: str
    source: str
    message: str


@dataclass(frozen=True, slots=True)
class DiagnosticsSnapshot:
    app_version: str
    mode_label: str
    dialect_label: str
    db_ok: bool
    schema_current: str | None
    schema_head: str
    schema_up_to_date: bool
    session_cookie_secure: bool
    hsts_enabled: bool
    telemetry_enabled: bool
    entries: tuple[DiagnosticEntry, ...]
    oidc_auth_mode: str = "local"
    oidc_issuer: str | None = None
    oidc_status: str = "выключен"
    break_glass_enabled: bool = False


def _normalize_level(level: str | None) -> str | None:
    if not level:
        return None
    normalized = level.strip().upper()
    if normalized == "CRITICAL":
        return "ERROR"
    return normalized if normalized in VALID_LEVELS else None


def _is_safe_regular_file(path: Path) -> bool:
    for candidate in (path, *path.parents):
        try:
            info = os.lstat(candidate)
        except OSError:
            return False
        if stat.S_ISLNK(info.st_mode):
            return False
        if candidate == path and not stat.S_ISREG(info.st_mode):
            return False
    return True


class DiagnosticBuffer:
    """Потокобезопасный ограниченный кольцевой буфер отредактированных событий."""

    def __init__(self, *, maxlen: int = MAX_BUFFER_ENTRIES) -> None:
        self._lock = threading.Lock()
        self._items: deque[DiagnosticEntry] = deque(maxlen=maxlen)

    def record(self, level: str, source: str, message: str) -> None:
        normalized_level = _normalize_level(level) or "INFO"
        clean_source = sanitize_diagnostic_text(source)[:64] or "app"
        clean_message = sanitize_diagnostic_text(message)[:500]
        if not clean_message:
            return
        entry = DiagnosticEntry(
            timestamp=utcnow(),
            level=normalized_level,
            source=clean_source,
            message=clean_message,
        )
        with self._lock:
            self._items.append(entry)

    def entries(self, *, level: str | None = None, limit: int = 100) -> list[DiagnosticEntry]:
        wanted = _normalize_level(level)
        safe_limit = max(1, min(limit, MAX_BUFFER_ENTRIES))
        with self._lock:
            items = list(self._items)
        items.reverse()
        if wanted is not None:
            items = [item for item in items if item.level == wanted]
        return items[:safe_limit]


def read_local_desktop_log(data_dir: Path, *, limit: int = 50) -> list[DiagnosticEntry]:
    """Читает хвост desktop.log без симлинков, возвращая только отредактированные строки."""
    log_path = data_dir / "logs" / "desktop.log"
    if not _is_safe_regular_file(log_path):
        return []
    try:
        with log_path.open("rb") as handle:
            handle.seek(0, os.SEEK_END)
            size = handle.tell()
            handle.seek(max(0, size - MAX_DESKTOP_LOG_BYTES), os.SEEK_SET)
            raw = handle.read(MAX_DESKTOP_LOG_BYTES)
    except OSError:
        return []

    decoded = raw.decode("utf-8", errors="replace")
    lines = decoded.splitlines()
    if size > MAX_DESKTOP_LOG_BYTES and lines:
        lines = lines[1:]

    parsed: list[DiagnosticEntry] = []
    for line in lines:
        cleaned_line = line.strip()
        if not cleaned_line:
            continue
        match = _DESKTOP_LOG_LINE_RE.match(cleaned_line)
        if match:
            try:
                stamp = datetime.strptime(match.group("stamp"), "%Y-%m-%d %H:%M:%S").replace(
                    tzinfo=UTC
                )
            except ValueError:
                stamp = utcnow()
            level = _normalize_level(match.group("level")) or "INFO"
            source = sanitize_diagnostic_text(match.group("source"))[:64] or "desktop"
            message = sanitize_diagnostic_text(match.group("message"))[:500]
        else:
            stamp = utcnow()
            level = "INFO"
            source = "desktop"
            message = sanitize_diagnostic_text(cleaned_line)[:500]
        if message:
            parsed.append(
                DiagnosticEntry(timestamp=stamp, level=level, source=source, message=message)
            )

    parsed.reverse()
    return parsed[: max(1, min(limit, MAX_BUFFER_ENTRIES))]


def get_snapshot(
    ctx: ServiceContext,
    database: Database,
    settings: Settings,
    buffer: DiagnosticBuffer,
    *,
    level: str | None = None,
    limit: int = 100,
    oidc_ok: bool | None = None,
) -> DiagnosticsSnapshot:
    """Возвращает снимок состояния и отредактированные события для системного администратора."""
    ctx.require_system(SystemPermission.DIAGNOSTICS_VIEW)

    db_ok = True
    try:
        with database.engine.connect() as conn:
            conn.execute(text("SELECT 1"))
    except SQLAlchemyError:
        db_ok = False

    try:
        state = schema_state(database.engine, database.url)
        schema_current = state.current
        schema_head = state.head or "—"
        schema_up_to_date = state.up_to_date
    except SQLAlchemyError:
        schema_current = None
        schema_head = "—"
        schema_up_to_date = False

    wanted_level = _normalize_level(level)
    safe_limit = max(1, min(limit, MAX_BUFFER_ENTRIES))

    combined: list[DiagnosticEntry] = buffer.entries(level=wanted_level, limit=safe_limit)
    if settings.mode is AppMode.DESKTOP_LOCAL:
        desktop_entries = read_local_desktop_log(settings.data_dir, limit=safe_limit)
        if wanted_level is not None:
            desktop_entries = [item for item in desktop_entries if item.level == wanted_level]
        combined.extend(desktop_entries)

    combined.sort(key=lambda item: item.timestamp, reverse=True)
    mode_label = (
        "Локальный профиль (Desktop Local)"
        if settings.mode is AppMode.DESKTOP_LOCAL
        else "Сервер организации"
    )
    dialect_label = "PostgreSQL" if database.dialect == "postgresql" else "SQLite"

    if not settings.oidc_enabled:
        oidc_status = "выключен"
    elif oidc_ok is True:
        oidc_status = "доступен"
    elif oidc_ok is False:
        oidc_status = "недоступен"
    else:
        oidc_status = "не проверен"

    return DiagnosticsSnapshot(
        app_version=app_version(),
        mode_label=mode_label,
        dialect_label=dialect_label,
        db_ok=db_ok,
        schema_current=schema_current,
        schema_head=schema_head,
        schema_up_to_date=schema_up_to_date,
        session_cookie_secure=settings.session_cookie_secure,
        hsts_enabled=settings.enable_hsts,
        telemetry_enabled=False,
        entries=tuple(combined[:safe_limit]),
        oidc_auth_mode=settings.oidc_auth_mode.value,
        oidc_issuer=settings.oidc_issuer if settings.oidc_enabled else None,
        oidc_status=oidc_status,
        break_glass_enabled=settings.mode is AppMode.SERVER and settings.break_glass_enabled,
    )


def render_redacted_report(snapshot: DiagnosticsSnapshot) -> str:
    """Формирует текстовый UTF-8 отчёт диагностики без ПДн, секретов, путей и телеметрии."""
    lines = [
        "Chimera — отредактированный отчёт диагностики",
        f"Версия: {snapshot.app_version}",
        f"Режим: {snapshot.mode_label}",
        f"СУБД: {snapshot.dialect_label}",
        f"Доступность БД: {'OK' if snapshot.db_ok else 'Недоступна'}",
        (
            f"Ревизия схемы: {snapshot.schema_current or '—'} "
            f"(целевая: {snapshot.schema_head}, "
            f"актуальна: {'да' if snapshot.schema_up_to_date else 'нет'})"
        ),
        f"Защищённые cookie (Secure): {'да' if snapshot.session_cookie_secure else 'нет'}",
        f"HSTS: {'включён' if snapshot.hsts_enabled else 'выключен'}",
        f"Режим аутентификации (OIDC): {snapshot.oidc_auth_mode} ({snapshot.oidc_status})",
        (
            "Аварийный вход (Break-Glass): "
            f"{'включён' if snapshot.break_glass_enabled else 'выключен'}"
        ),
        "Телеметрия и внешняя отправка журналов: отключены",
        "",
        "События (от новых к старым):",
    ]
    if not snapshot.entries:
        lines.append("(записей нет)")
    else:
        for entry in snapshot.entries:
            stamp = entry.timestamp.strftime("%Y-%m-%d %H:%M:%S UTC")
            lines.append(
                sanitize_diagnostic_text(f"[{stamp}] {entry.level} {entry.source}: {entry.message}")
            )
    return "\n".join(lines) + "\n"
