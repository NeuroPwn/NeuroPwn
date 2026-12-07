"""Append-only redacted JSONL audit logger that never raises into callers."""

from __future__ import annotations

import logging
import threading
from pathlib import Path
from typing import Any

from mcp_server.core.models import AuditRecord
from mcp_server.core.redaction import redact_obj

logger = logging.getLogger(__name__)


class AuditLogger:
    """Thread-safe JSONL writer enforcing AuditRecord schema and secret redaction."""

    def __init__(self, path: Path | str) -> None:
        self.path = Path(path)
        self._lock = threading.Lock()
        self._failures = 0

    @property
    def failures(self) -> int:
        """Number of audit write failures encountered since instantiation."""
        return self._failures

    def write(self, record: AuditRecord | dict[str, Any]) -> bool:
        """Validate, redact, and append one JSONL audit line without raising."""
        try:
            validated = (
                record
                if isinstance(record, AuditRecord)
                else AuditRecord.model_validate(record)
            )
            redacted = validated.model_copy(update={"inputs": redact_obj(validated.inputs)})
            line = redacted.model_dump_json() + "\n"
            with self._lock:
                self.path.parent.mkdir(parents=True, exist_ok=True)
                with self.path.open("a", encoding="utf-8", newline="\n") as handle:
                    handle.write(line)
            return True
        except Exception as exc:  # noqa: BLE001
            with self._lock:
                self._failures += 1
            logger.error("Audit log write failed: %s", exc)
            return False
