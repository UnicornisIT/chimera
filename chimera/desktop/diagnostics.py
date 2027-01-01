"""Диагностический журнал Windows-клиента без ПДн, секретов и трассировок."""

from __future__ import annotations

import logging
from contextlib import suppress
from logging.handlers import RotatingFileHandler
from pathlib import Path

from chimera.core.redaction import SanitizingLogFilter, sanitize_diagnostic_text
from chimera.desktop.config import ClientConfigError, _check_not_bundle_dir, _reject_links

LOG_DIR_NAME = "logs"
LOG_FILE_NAME = "desktop.log"
MAX_LOG_BYTES = 512 * 1024
BACKUP_COUNT = 3
LOGGER_NAME = "chimera.desktop"

_HANDLER_MARKER = "_chimera_desktop_log_handler"
_SanitizingFilter = SanitizingLogFilter

__all__ = [
    "BACKUP_COUNT",
    "LOGGER_NAME",
    "LOG_DIR_NAME",
    "LOG_FILE_NAME",
    "MAX_LOG_BYTES",
    "SanitizingLogFilter",
    "close_desktop_logging",
    "configure_desktop_logging",
    "sanitize_diagnostic_text",
]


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
