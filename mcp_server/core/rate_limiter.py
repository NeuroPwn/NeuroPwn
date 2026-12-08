"""Execution concurrency gate and token-bucket rate limiter (MASTER 5.14)."""

from __future__ import annotations

import threading
import time
from collections.abc import Callable
from types import TracebackType

from mcp_server.core.errors import Busy
from mcp_server.core.models import ScopeConfig


class ConcurrencyGate:
    """Context manager limiting concurrent executions with a bounded semaphore."""

    def __init__(self, max_concurrent: int, queue_timeout_s: float) -> None:
        if max_concurrent < 1:
            raise ValueError("max_concurrent must be >= 1")
        self._sem = threading.BoundedSemaphore(max_concurrent)
        self._timeout = max(0.0, float(queue_timeout_s))

    def __enter__(self) -> ConcurrencyGate:
        acquired = self._sem.acquire(timeout=self._timeout)
        if not acquired:
            raise Busy("Execution concurrency gate timed out waiting for a slot.")
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        self._sem.release()


class TokenBucket:
    """Thread-safe token bucket with injectable monotonic clock."""

    def __init__(
        self,
        rate_per_s: float,
        burst: int | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if rate_per_s <= 0:
            raise ValueError("rate_per_s must be > 0")
        self.rate_per_s = float(rate_per_s)
        self.burst = burst if burst is not None else max(1, int(self.rate_per_s))
        if self.burst < 1:
            raise ValueError("burst must be >= 1")
        self._clock = clock
        self._lock = threading.Lock()
        self._tokens = float(self.burst)
        self._last_ts = self._clock()

    def _refill(self, now: float) -> None:
        elapsed = max(0.0, now - self._last_ts)
        self._tokens = min(float(self.burst), self._tokens + elapsed * self.rate_per_s)
        self._last_ts = now

    def acquire(self, timeout: float = 0.0) -> bool:
        """Acquire one token within timeout seconds; returns True if granted."""
        deadline = self._clock() + max(0.0, float(timeout))
        while True:
            with self._lock:
                now = self._clock()
                self._refill(now)
                if self._tokens >= 1.0:
                    self._tokens -= 1.0
                    return True
                remaining = deadline - now
                if remaining <= 0.0:
                    return False
                needed = (1.0 - self._tokens) / self.rate_per_s
                sleep_for = min(remaining, needed, 0.05)
            time.sleep(max(0.001, sleep_for))


NO_DOS_MAX_RATE_RPS = 50


def effective_rate(scope_cfg: ScopeConfig, limit: int | None = None) -> int:
    """Compute effective integer requests-per-second rate (>= 1).

    Under ``ScopeConfig.no_dos`` the rate is bounded to ``NO_DOS_MAX_RATE_RPS``
    so requests can never disable rate limiting or exceed the safe ceiling.
    """
    rate = max(1, int(scope_cfg.max_rate_rps))
    if limit is not None:
        rate = min(rate, int(limit))
    if scope_cfg.no_dos:
        rate = min(rate, NO_DOS_MAX_RATE_RPS)
    return max(1, rate)
