"""Редактирование диагностических сообщений: скрытие ПДн, секретов, путей и SQL."""

from __future__ import annotations

import logging
import re

_TRACEBACK_RE = re.compile(r"(?is)\btraceback\s*\(most recent call last\):.*$")
_URL_USERINFO_RE = re.compile(r"(?i)([a-z][a-z0-9+.-]*://)([^/\s:@]+:[^/\s@]+@)")
_URL_QUERY_OR_FRAGMENT_RE = re.compile(r"(?i)(https?://[^\s?#]+)[?#][^\s\"'<>]*")
_AUTH_SCHEME_RE = re.compile(r"(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]+")
_KEY_VALUE_SECRET_RE = re.compile(
    r"(?i)\b(secret[_-]?key|data[_-]?encryption[_-]?key|blind[_-]?index[_-]?key|"
    r"database[_-]?url|postgres[_-]?password|password|passwd|pwd|token|"
    r"oidc[_-]?client[_-]?secret|client[_-]?secret|id[_-]?token|access[_-]?token|"
    r"refresh[_-]?token|logout[_-]?token|code[_-]?verifier|"
    r"csrf[_-]?token|set-cookie|cookie|authorization|chimera[_-]?session|"
    r"session(?:id)?|api[_-]?key)\s*([=:])\s*([^\s,;\"'&]+)"
)
_FERNET_TOKEN_RE = re.compile(r"\bgAAAA[A-Za-z0-9_-]{20,}={0,2}(?=$|[\s,;\"'&)\]])")
_SQL_STATEMENT_RE = re.compile(
    r"(?i)\b(?:SELECT\s+.+?\s+FROM\s+\S+|INSERT\s+INTO\s+\S+|"
    r"UPDATE\s+\S+\s+SET\s+.+?(?=[;\n]|$)|DELETE\s+FROM\s+\S+)"
)
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_SNILS_RE = re.compile(r"(?<!\d)\d{3}-\d{3}-\d{3}[ -]\d{2}(?!\d)")
_PASSPORT_RE = re.compile(r"(?<!\d)\d{4}\s\d{6}(?!\d)")
_PHONE_RE = re.compile(r"(?<!\d)(?:\+7|8)[\s-]?\(?\d{3}\)?[\s-]?\d{3}[\s-]?\d{2}[\s-]?\d{2}(?!\d)")
_WIN_PROFILE_RE = re.compile(r"(?i)[A-Z]:\\Users\\[^\s\"'<>|]+")
_WIN_PROFILE_SLASH_RE = re.compile(r"(?i)[A-Z]:/Users/[^\s\"'<>|]+")
_POSIX_PROFILE_RE = re.compile(r"/(?:home|Users)/[^\s\"'<>:]+")
_WIN_PATH_RE = re.compile(r"(?i)\b[A-Z]:\\[^\s\"'<>:]+")
_WIN_PATH_SLASH_RE = re.compile(r"(?i)\b[A-Z]:/[^\s\"'<>:]+")
_POSIX_SYSTEM_PATH_RE = re.compile(r"/(?:var|etc|opt|tmp|srv)/[^\s\"'<>:]+")


def sanitize_diagnostic_text(text: str) -> str:
    """Маскирует секреты, токены, ПДн, пути ОС, SQL и трассировки."""
    cleaned = str(text or "")
    cleaned = _TRACEBACK_RE.sub("<traceback-redacted>", cleaned)
    cleaned = _URL_USERINFO_RE.sub(r"\1***@", cleaned)
    cleaned = _URL_QUERY_OR_FRAGMENT_RE.sub(r"\1?<redacted>", cleaned)
    cleaned = _AUTH_SCHEME_RE.sub(r"\1 <redacted>", cleaned)
    cleaned = _KEY_VALUE_SECRET_RE.sub(r"\1\2<redacted>", cleaned)
    cleaned = _FERNET_TOKEN_RE.sub("<fernet-redacted>", cleaned)
    cleaned = _EMAIL_RE.sub("***@***", cleaned)
    cleaned = _SNILS_RE.sub("***-***-*** **", cleaned)
    cleaned = _PASSPORT_RE.sub("**** ******", cleaned)
    cleaned = _PHONE_RE.sub("<phone-redacted>", cleaned)
    # Профильные пути маскируются раньше общих путей ОС.
    cleaned = _WIN_PROFILE_RE.sub("<USER_PROFILE>", cleaned)
    cleaned = _WIN_PROFILE_SLASH_RE.sub("<USER_PROFILE>", cleaned)
    cleaned = _POSIX_PROFILE_RE.sub("<USER_PROFILE>", cleaned)
    cleaned = _WIN_PATH_RE.sub("<PATH>", cleaned)
    cleaned = _WIN_PATH_SLASH_RE.sub("<PATH>", cleaned)
    cleaned = _POSIX_SYSTEM_PATH_RE.sub("<PATH>", cleaned)
    cleaned = _SQL_STATEMENT_RE.sub("<sql-redacted>", cleaned)
    return cleaned.replace("\r", " ").replace("\n", " ").strip()


class SanitizingLogFilter(logging.Filter):
    """Фильтр logging, удаляющий ПДн, секреты и стектрейсы из записей журнала."""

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
