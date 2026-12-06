"""Shared validation and error envelopes; independent of storage components."""

from __future__ import annotations

import hashlib
import json
import sqlite3
from datetime import UTC, datetime
from typing import Any

MAX_TEXT_LENGTH = 4096
MAX_IDENTIFIER_LENGTH = 160
MAX_SUMMARY_LENGTH = 32768
MAX_JSON_BYTES = 262144
MAX_JSON_DEPTH = 24
DATA_ACCESS_ERRORS = (ValueError, sqlite3.Error, OSError)


class MemoryValidationError(ValueError):
    """Invalid input/storage identity; messages do not contain submitted values."""


def validate_text(value: Any, field: str, maximum: int = MAX_TEXT_LENGTH) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > maximum:
        raise MemoryValidationError(f"invalid_{field}")
    if "\x00" in value:
        raise MemoryValidationError(f"invalid_{field}")
    try:
        value.encode("utf-8")
    except UnicodeError:
        raise MemoryValidationError(f"invalid_{field}") from None
    return value


def validate_optional_text(
    value: Any, field: str, maximum: int = MAX_TEXT_LENGTH
) -> str | None:
    return None if value is None else validate_text(value, field, maximum)


def validate_summary(value: Any) -> str:
    """A completed operation may legitimately have an empty summary."""
    if not isinstance(value, str) or len(value) > MAX_SUMMARY_LENGTH or "\x00" in value:
        raise MemoryValidationError("invalid_result_summary")
    try:
        value.encode("utf-8")
    except UnicodeError:
        raise MemoryValidationError("invalid_result_summary") from None
    return value


def normalize_timestamp(value: str | None = None) -> str:
    if value is None:
        parsed = datetime.now(UTC)
    else:
        validate_text(value, "timestamp", 80)
        try:
            parsed = datetime.fromisoformat(value)
        except ValueError:
            raise MemoryValidationError("invalid_timestamp") from None
        if parsed.tzinfo is None or parsed.utcoffset() is None:
            raise MemoryValidationError("timestamp_requires_timezone")
    try:
        utc_value = parsed.astimezone(UTC)
    except (OverflowError, ValueError):
        raise MemoryValidationError("invalid_timestamp") from None
    return utc_value.isoformat(timespec="microseconds").replace("+00:00", "Z")


def _validate_json(value: Any, depth: int = 0) -> None:
    if depth > MAX_JSON_DEPTH:
        raise MemoryValidationError("json_too_deep")
    if isinstance(value, dict):
        if any(not isinstance(key, str) for key in value):
            raise MemoryValidationError("json_keys_must_be_strings")
        for child in value.values():
            _validate_json(child, depth + 1)
    elif isinstance(value, list):
        for child in value:
            _validate_json(child, depth + 1)
    elif value is not None and not isinstance(value, (str, int, float, bool)):
        raise MemoryValidationError("invalid_json_value")


def serialize_json(value: Any, maximum: int = MAX_JSON_BYTES) -> str:
    _validate_json(value)
    try:
        encoded = json.dumps(
            value,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        )
        size = len(encoded.encode("utf-8"))
    except (ValueError, TypeError, RecursionError):
        raise MemoryValidationError("invalid_json_value") from None
    if size > maximum:
        raise MemoryValidationError("json_too_large")
    return encoded


def hash_arguments(arguments: dict[str, Any]) -> str:
    if not isinstance(arguments, dict):
        raise MemoryValidationError("arguments_must_be_object")
    return hashlib.sha256(serialize_json(arguments).encode("utf-8")).hexdigest()


def storage_error_code(exc: Exception) -> str:
    if isinstance(exc, MemoryValidationError):
        return str(exc)
    return "memory_database_unavailable"


def tool_error_response(
    tool_name: str | None, error: str | Exception, *, lead_id: Any = None
) -> dict[str, Any]:
    code = storage_error_code(error) if isinstance(error, Exception) else error
    response: dict[str, Any] = {"status": "error", "errors": [code]}
    if tool_name == "query_findings_db":
        response.update(already_executed=False, records=[])
    elif tool_name == "get_leads":
        response["leads"] = []
    elif tool_name == "update_lead_status":
        try:
            response["lead_id"] = validate_text(
                lead_id, "lead_id", MAX_IDENTIFIER_LENGTH
            )
        except MemoryValidationError:
            response["lead_id"] = ""
    return response
