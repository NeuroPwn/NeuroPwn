"""Explicit host adapter registry (Burp Suite registers here in P06).

How to register a host adapter:
1. Implement an adapter module under `mcp_server/integrations/<adapter>/adapter.py`
   conforming to the Executor protocol (`run(job: ExecutionJob) -> ExecutorOutput`),
   plus an optional health check callable `health() -> dict[str, Any] | None`.
2. Register the adapter entry explicitly in `ADAPTERS` via `register_adapter(...)`
   (or populate `ADAPTERS[name] = AdapterEntry(...)`) so `manifest_validator` V15
   and `ExecutionService` can verify and dispatch `kind: "host_adapter"` tools.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class AdapterEntry:
    """Registered host adapter descriptor and optional runtime factories."""

    name: str
    description: str
    build_executor: Callable[..., Any] | None = None
    health_check: Callable[..., dict[str, Any] | None] | None = None


ADAPTERS: dict[str, AdapterEntry] = {}


def register_adapter(entry: AdapterEntry) -> None:
    """Explicitly register a host adapter in ADAPTERS."""
    ADAPTERS[entry.name] = entry


def get_adapter(name: str) -> AdapterEntry | None:
    """Look up a registered host adapter by name."""
    return ADAPTERS.get(name)
