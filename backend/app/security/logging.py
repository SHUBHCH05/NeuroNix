"""Privacy-preserving logging utilities that redact sensitive user data and secrets."""

import logging
import re
from typing import Any, Dict

_SENSITIVE_KEYS = {
    "content",
    "message",
    "raw_text",
    "transcript",
    "audio",
    "audio_bytes",
    "file_bytes",
    "api_key",
    "apikey",
    "x-apikey",
    "authorization",
    "virustotal_api_key",
    "gemini_api_key",
    "password",
    "otp",
    "secret",
    "token",
}

_API_KEY_PATTERN = re.compile(
    r"(x-apikey|api[_-]?key|authorization|bearer)\s*[:=]\s*[^\s,;]+",
    re.IGNORECASE,
)


class RedactingFilter(logging.Filter):
    """Strip common credential patterns from log record messages."""

    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.msg, str):
            record.msg = _API_KEY_PATTERN.sub(r"\1=[REDACTED]", record.msg)
        return True


def redact_dict(payload: Dict[str, Any]) -> Dict[str, Any]:
    """Return a shallow copy of payload with sensitive keys masked."""
    sanitized: Dict[str, Any] = {}
    for key, value in payload.items():
        if key.lower() in _SENSITIVE_KEYS:
            sanitized[key] = "[REDACTED]"
        elif isinstance(value, dict):
            sanitized[key] = redact_dict(value)
        else:
            sanitized[key] = value
    return sanitized


def get_logger(name: str) -> logging.Logger:
    """Configure and return a privacy-safe logger."""
    logger = logging.getLogger(name)
    if not logger.handlers:
        handler = logging.StreamHandler()
        formatter = logging.Formatter(
            "%(asctime)s | %(levelname)s | %(name)s | %(message)s"
        )
        handler.setFormatter(formatter)
        handler.addFilter(RedactingFilter())
        logger.addHandler(handler)
        logger.setLevel(logging.INFO)
        logger.propagate = False
    return logger
