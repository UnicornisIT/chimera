"""Windows-клиент Chimera: выбор режима работы и локальный запуск."""

from __future__ import annotations

from chimera.desktop.config import (
    CONFIG_FILENAME,
    ClientConfig,
    ClientConfigError,
    ClientMode,
    default_client_config_dir,
    load_client_config,
    probe_https_server,
    save_client_config,
    should_show_chooser,
    validate_server_url,
)
from chimera.desktop.diagnostics import (
    close_desktop_logging,
    configure_desktop_logging,
    sanitize_diagnostic_text,
)
from chimera.desktop.runtime import (
    APP_MUTEX_NAME,
    WEBVIEW2_DOWNLOAD_URL,
    SingleInstanceGuard,
    bundle_root,
    detect_webview2_version,
    instance_names,
    is_webview2_available,
    read_build_metadata,
    verify_bundled_resources,
)

__all__ = [
    "APP_MUTEX_NAME",
    "CONFIG_FILENAME",
    "WEBVIEW2_DOWNLOAD_URL",
    "ClientConfig",
    "ClientConfigError",
    "ClientMode",
    "SingleInstanceGuard",
    "bundle_root",
    "close_desktop_logging",
    "configure_desktop_logging",
    "default_client_config_dir",
    "detect_webview2_version",
    "instance_names",
    "is_webview2_available",
    "load_client_config",
    "probe_https_server",
    "read_build_metadata",
    "sanitize_diagnostic_text",
    "save_client_config",
    "should_show_chooser",
    "validate_server_url",
    "verify_bundled_resources",
]
