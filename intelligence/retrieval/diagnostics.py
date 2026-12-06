"""Opt-in in-process retrieval receipts; no serving-time file writes."""
from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar
from typing import Any, Iterator

_sink: ContextVar[list[dict[str, Any]] | None] = ContextVar("retrieval_trace", default=None)


def enabled() -> bool:
    return _sink.get() is not None


def record(event: dict[str, Any]) -> None:
    sink = _sink.get()
    if sink is not None:
        sink.append(event)


@contextmanager
def capture() -> Iterator[list[dict[str, Any]]]:
    events: list[dict[str, Any]] = []
    token = _sink.set(events)
    try:
        yield events
    finally:
        _sink.reset(token)
