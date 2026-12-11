"""Структуровані журнали подій у форматі JSON Lines з ротацією файлів."""
from __future__ import annotations

import contextvars
import json
import logging
import logging.handlers
from datetime import datetime, timezone
from pathlib import Path

request_id_var: contextvars.ContextVar[str | None] = contextvars.ContextVar("request_id", default=None)
client_ip_var: contextvars.ContextVar[str | None] = contextvars.ContextVar("client_ip", default=None)
user_var: contextvars.ContextVar[str | None] = contextvars.ContextVar("user", default=None)


class JSONFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        data = {
            "ts": datetime.fromtimestamp(record.created, timezone.utc).isoformat(timespec="milliseconds")
            .replace("+00:00", "Z"),
            "level": record.levelname,
            "event": record.getMessage(),
        }
        for key, var in (("request_id", request_id_var), ("ip", client_ip_var), ("user", user_var)):
            val = var.get()
            if val is not None:
                data[key] = val
        fields = getattr(record, "fields", None)
        if isinstance(fields, dict):
            data.update({k: v for k, v in fields.items() if v is not None})
        if record.exc_info:
            data["exc"] = self.formatException(record.exc_info)
        return json.dumps(data, ensure_ascii=False)


class EventLogger:
    """Тонка обгортка: log.event("auth.login.fail", level="WARNING", reason=...)."""

    def __init__(self, logger: logging.Logger):
        self._l = logger

    def event(self, name: str, level: str = "INFO", suspicious: bool = False, exc_info=None, **fields):
        if suspicious:
            fields["suspicious"] = True
        self._l.log(getattr(logging, level), name, extra={"fields": fields}, exc_info=exc_info)


def get_logger(log_path: Path, name: str = "secure-net-app") -> EventLogger:
    log_path = Path(log_path)
    log_path.parent.mkdir(parents=True, exist_ok=True)
    logger = logging.getLogger(f"{name}:{log_path}")
    logger.setLevel(logging.INFO)
    logger.propagate = False
    if not logger.handlers:
        fh = logging.handlers.RotatingFileHandler(log_path, maxBytes=5_000_000, backupCount=5, encoding="utf-8")
        fh.setFormatter(JSONFormatter())
        logger.addHandler(fh)
    return EventLogger(logger)
