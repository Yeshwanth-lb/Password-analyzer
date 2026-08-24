"""Logging setup with defence-in-depth password redaction.

No code path in this application logs request bodies, but as a safety net a
filter scrubs anything resembling ``password=...`` / ``"password": ...``
from every record that reaches the root or uvicorn loggers.
"""

from __future__ import annotations

import logging
import re

_REDACTION_PATTERN = re.compile(
    r"""(?ix)                      # case-insensitive, verbose
    (?P<prefix>
        "?password"?               # key name, optionally quoted
        \s*[:=]\s*                 # separator
    )
    (?P<value>"[^"]*"|\S+)         # quoted or bare value
    """
)

REDACTED_PLACEHOLDER = "[REDACTED]"


class SensitiveDataFilter(logging.Filter):
    """Redact password-like assignments from log records before emission.

    Records whose rendered message does not mention ``password`` are left
    completely untouched, so formatters that rely on ``record.args``
    (e.g. uvicorn's access logger) keep working unchanged.
    """

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            message = record.getMessage()
        except Exception:
            return True
        if "password" not in message.lower():
            return True
        record.msg = _REDACTION_PATTERN.sub(
            lambda match: match.group("prefix") + REDACTED_PLACEHOLDER,
            message,
        )
        record.args = None
        return True


def _install(logger: logging.Logger, log_filter: SensitiveDataFilter) -> None:
    if not any(isinstance(f, SensitiveDataFilter) for f in logger.filters):
        logger.addFilter(log_filter)


def configure_logging(level: int = logging.INFO) -> None:
    """Attach the redaction filter to the relevant loggers."""
    log_filter = SensitiveDataFilter()
    for name in ("root", "backend", "uvicorn", "uvicorn.access", "uvicorn.error"):
        target = logging.getLogger() if name == "root" else logging.getLogger(name)
        _install(target, log_filter)
    logging.basicConfig(level=level)
