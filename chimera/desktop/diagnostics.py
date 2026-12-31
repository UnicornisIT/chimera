"""Диагностический журнал Windows-клиента без ПДн, секретов и трассировок."""

from __future__ import annotations

import logging
import re
from contextlib import suppress
from logging.handlers import RotatingFileHandler
from pathlib import Path

from chimera.desktop.config import ClientConfigError, _check_not_bundle_dir, _reject_links

LOG_DIR_NAME = "logs"
LOG_FILE_NAME = "desktop.log"
MAX_LOG_BYTES = 512 * 1024
BACKUP_COUNT = 3
LOGGER_NAME = "chimera.desktop"

_HANDLER_MARKER = "_chimera_desktop_log_handler"

_URL_USERINFO_RE = re.compile(r"(?i)(https?://)([^/\s:@]+:[^/\s@]+@)")
_URL_QUERY_OR_FRAGMENT_RE = re.compile(r"(?i)(https?://[^\s?#]+)[?#][^\s\"'<>]*")
_KEY_VALUE_SECRET_RE = re.compile(
    r"(?i)\b(secret[_-]?key|data[_-]?encryption[_-]?key|blind[_-]?index[_-]?key|"
    r"password|passwd|pwd|token|csrf[_-]?token|cookie|set-cookie|authorization|"
    r"session(?:id)?|api[_-]?key)\s*([=:])\s*([^\s,;\"'&]+)"
)
_BEARER_RE = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]+")
_FERNET_TOKEN_RE = re.compile(r"\bgAAAA[A-Za-z0-9_-]{20,}={0,2}\b")
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_SNILS_RE = re.compile(r"(?<!\d)\d{3}-\d{3}-\d{3}[ -]\d{2}(?!\d)")
_PASSPORT_RE = re.compile(r"(?<!\d)\d{4}\s\d{6}(?!\d)")
_WIN_PROFILE_RE = re.compile(r"(?i)[A-Z]:\\Users\\[^\\/:*?\"<>|\r\n]+")
_WIN_PROFILE_SLASH_RE = re.compile(r"(?i)[A-Z]:/Users/[^/:*?\"<>|\r\n]+")
_POSIX_PROFILE_RE = re.compile(r"/(?:home|Users)/[^/\s\"'<>:]+")


def sanitize_diagnostic_text(text: str) -> str:
    """Маскирует секреты, токены, ПДн и имена профилей ОС в строках журнала."""
    cleaned = str(text or "")
    cleaned = _URL_USERINFO_RE.sub(r"\1***@", cleaned)
    cleaned = _URL_QUERY_OR_FRAGMENT_RE.sub(r"\1?<redacted>", cleaned)
    cleaned = _BEARER_RE.sub("Bearer <redacted>", cleaned)
    cleaned = _KEY_VALUE_SECRET_RE.sub(r"\1\2<redacted>", cleaned)
    cleaned = _FERNET_TOKEN_RE.sub("<fernet-redacted>", cleaned)
    cleaned = _EMAIL_RE.sub("***@***", cleaned)
    cleaned = _SNILS_RE.sub("***-***-*** **", cleaned)
    cleaned = _PASSPORT_RE.sub("**** ******", cleaned)
    cleaned = _WIN_PROFILE_RE.sub("<USER_PROFILE>", cleaned)
    cleaned = _WIN_PROFILE_SLASH_RE.sub("<USER_PROFILE>", cleaned)
    cleaned = _POSIX_PROFILE_RE.sub("<USER_PROFILE>", cleaned)
    return cleaned.replace("\r", " ").replace("\n", " ").strip()


class _SanitizingFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        try:
            rendered = record.getMessage()
        except Exception:
            rendered = str(record.msg)
        record.msg = sanitize_diagnostic_text(rendered)
        record.args = ()
        # Трассировки стека могут содержать локальные пути и значения переменных.
        record.exc_info = None
        record.exc_text = None
        record.stack_info = None
        return True


def _is_managed_handler(handler: logging.Handler) -> bool:
    return bool(getattr(handler, _HANDLER_MARKER, False))


def close_desktop_logging() -> None:
    """Закрывает и снимает управляемые файловые обработчики журнала desktop."""
    logger = logging.getLogger(LOGGER_NAME)
    for handler in list(logger.handlers):
        if not _is_managed_handler(handler):
            continue
        logger.removeHandler(handler)
        with suppress(OSError, ValueError):
            handler.flush()
        with suppress(OSError, ValueError):
            handler.close()


def configure_desktop_logging(config_dir: Path) -> Path | None:
    """Настраивает ротируемый журнал desktop.log без ПДн вне каталога программы."""
    close_desktop_logging()
    try:
        _reject_links(config_dir)
        _check_not_bundle_dir(config_dir)
        log_dir = config_dir / LOG_DIR_NAME
        _reject_links(log_dir)
        _check_not_bundle_dir(log_dir)
        log_path = log_dir / LOG_FILE_NAME
        _reject_links(log_path)
        log_dir.mkdir(mode=0o700, parents=True, exist_ok=True)

        handler = RotatingFileHandler(
            log_path,
            maxBytes=MAX_LOG_BYTES,
            backupCount=BACKUP_COUNT,
            encoding="utf-8",
            delay=False,
        )
        handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
        handler.addFilter(_SanitizingFilter())
        setattr(handler, _HANDLER_MARKER, True)
        with suppress(OSError):
            log_path.chmod(0o600)

        logger = logging.getLogger(LOGGER_NAME)
        logger.setLevel(logging.INFO)
        logger.propagate = False
        logger.addHandler(handler)
        return log_path
    except (ClientConfigError, OSError):
        return None
