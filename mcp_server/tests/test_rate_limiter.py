"""Tests for ConcurrencyGate, TokenBucket, and effective_rate."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from mcp_server.core.errors import Busy
from mcp_server.core.models import ScopeConfig
from mcp_server.core.rate_limiter import ConcurrencyGate, TokenBucket, effective_rate

CONFIG_DIR = Path(__file__).resolve().parent.parent / "config"


def test_concurrency_gate_busy_and_release_on_exception() -> None:
    gate = ConcurrencyGate(max_concurrent=1, queue_timeout_s=0.05)

    with gate:
        with pytest.raises(Busy):
            with gate:
                pass

    # Must release cleanly even when inside block raises
    with pytest.raises(RuntimeError):
        with gate:
            raise RuntimeError("boom")

    with gate:
        pass


def test_token_bucket_refill_with_fake_clock() -> None:
    now = [10.0]
    bucket = TokenBucket(rate_per_s=2.0, burst=2, clock=lambda: now[0])

    assert bucket.acquire(timeout=0.0) is True
    assert bucket.acquire(timeout=0.0) is True
    assert bucket.acquire(timeout=0.0) is False

    # Advance 0.5s -> 1 token refilled (rate=2/s)
    now[0] += 0.5
    assert bucket.acquire(timeout=0.0) is True
    assert bucket.acquire(timeout=0.0) is False

    # Advance 5s -> capped at burst=2
    now[0] += 5.0
    assert bucket.acquire(timeout=0.0) is True
    assert bucket.acquire(timeout=0.0) is True
    assert bucket.acquire(timeout=0.0) is False


def test_effective_rate_respects_scope_and_tool_limit() -> None:
    legacy_path = Path(__file__).resolve().parent / "fixtures" / "scope_legacy.json"
    raw = json.loads(legacy_path.read_text(encoding="utf-8"))
    raw["max_rate_rps"] = 5
    scope = ScopeConfig.model_validate(raw)

    assert effective_rate(scope) == 5
    assert effective_rate(scope, limit=10) == 5
    assert effective_rate(scope, limit=2) == 2
    assert effective_rate(scope, limit=0) == 1
