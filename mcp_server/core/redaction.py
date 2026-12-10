"""Idempotent secret redaction helpers for audit logs, results, and evidence."""

from __future__ import annotations

import re
from typing import Any

REDACTED = "[REDACTED]"

SENSITIVE_KEY_NAMES = frozenset(
    {
        "authorization",
        "cookie",
        "set-cookie",
        "proxy-authorization",
        "token",
        "password",
        "passwd",
        "secret",
        "api_key",
        "apikey",
        "x-api-key",
    }
)

SENSITIVE_KEY_SUBSTRINGS = ("token", "secret", "key", "pass")

_HEADER_LINE_RE = re.compile(
    r"(?im)^([ \t]*(?:"
    r"authorization|proxy-authorization|cookie|set-cookie|x-api-key|"
    r"[A-Za-z0-9-]*(?:token|secret|key|pass)[A-Za-z0-9-]*"
    r")\s*:\s*)(.+)$"
)
_SENSITIVE_FIELD_RE_FRAGMENT = (
    r"password|passwd|secret|token|api[_-]?key|"
    r"access[_-]?token|refresh[_-]?token|auth[_-]?token|id[_-]?token|"
    r"session[_-]?token|session[_-]?id|client[_-]?secret|private[_-]?key|secret[_-]?key|"
    r"x[_-]api[_-]key|x[_-]auth[_-]token|"
    r"authorization|cookie|set-cookie|proxy-authorization"
)
_BEARER_RE = re.compile(r"(?i)\b(Bearer\s+)(?!\[REDACTED\])([^\s,;\"']+)")
_URL_USERINFO_RE = re.compile(
    r"(https?://[^/\s:@\"']+:)(?!\[REDACTED\])([^/\s@\"']+)(@)"
)
_KV_SECRET_RE = re.compile(
    rf"(?i)\b({_SENSITIVE_FIELD_RE_FRAGMENT})"
    r"(\s*[=:]\s*)(?!\[REDACTED\])(\"[^\"]*\"|'[^']*'|[^\s;,&]+)"
)
_JSON_KV_SECRET_RE = re.compile(
    rf"(?i)([\"'])({_SENSITIVE_FIELD_RE_FRAGMENT})\1(\s*:\s*)([\"'])"
    r"(?!\[REDACTED\])([^\"']+)\4"
)
_JWT_RE = re.compile(
    r"\beyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.(?:[A-Za-z0-9_-]{4,}\b|(?=$|[^A-Za-z0-9_-]))"
)


def redact_text(value: str | bytes) -> str:
    """Redact credentials, headers, Bearer tokens, URL userinfo, key=value secrets, and JWTs."""
    if isinstance(value, bytes):
        text = value.decode("utf-8", errors="replace")
    elif isinstance(value, str):
        text = value
    else:
        text = str(value)

    text = _HEADER_LINE_RE.sub(lambda m: f"{m.group(1)}{REDACTED}", text)
    text = _BEARER_RE.sub(lambda m: f"{m.group(1)}{REDACTED}", text)
    text = _URL_USERINFO_RE.sub(lambda m: f"{m.group(1)}{REDACTED}{m.group(3)}", text)
    text = _JSON_KV_SECRET_RE.sub(
        lambda m: (
            f"{m.group(1)}{m.group(2)}{m.group(1)}{m.group(3)}"
            f"{m.group(4)}{REDACTED}{m.group(4)}"
        ),
        text,
    )
    text = _KV_SECRET_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}{REDACTED}", text)
    text = _JWT_RE.sub(REDACTED, text)
    return text


def _is_sensitive_key(key: Any) -> bool:
    if not isinstance(key, str):
        return False
    lowered = key.strip().lower()
    if lowered in SENSITIVE_KEY_NAMES:
        return True
    return any(sub in lowered for sub in SENSITIVE_KEY_SUBSTRINGS)


def redact_obj(obj: Any) -> Any:
    """Recursively redact sensitive keys and text values inside nested structures."""
    if isinstance(obj, dict):
        sanitized: dict[Any, Any] = {}
        for key, val in obj.items():
            if _is_sensitive_key(key):
                sanitized[key] = REDACTED
            else:
                sanitized[key] = redact_obj(val)
        return sanitized
    if isinstance(obj, list):
        return [redact_obj(item) for item in obj]
    if isinstance(obj, tuple):
        return tuple(redact_obj(item) for item in obj)
    if isinstance(obj, (str, bytes)):
        return redact_text(obj)
    return obj
