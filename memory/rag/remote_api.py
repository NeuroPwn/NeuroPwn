"""Private HTTP transport over the unchanged native cve_rag_search adapter."""

from __future__ import annotations

import asyncio
import collections
import hashlib
import hmac
import json
import math
import os
import re
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import asynccontextmanager
from dataclasses import dataclass
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, Response

from .contracts import validate_tool_call
from .remote_client import MAX_REQUEST_BYTES, MAX_RESPONSE_BYTES, validate_response


class TransportError(Exception):
    def __init__(self, status, code):
        self.status = status
        self.code = code


@dataclass(frozen=True)
class Limits:
    workers: int = 2
    queue: int = 4
    admission_seconds: float = 5
    execution_seconds: float = 30
    body_seconds: float = 5
    response_bytes: int = MAX_RESPONSE_BYTES
    rate_per_minute: int = 60
    burst: int = 10

    def __post_init__(self):
        if (
            not 1 <= self.workers <= 8
            or not 1 <= self.queue <= 32
            or not 1 <= self.rate_per_minute <= 600
            or not 1 <= self.burst <= 60
        ):
            raise ValueError("Invalid bounded resource configuration")
        if any(
            not math.isfinite(v) or not 0.01 <= v <= 600
            for v in (self.admission_seconds, self.execution_seconds, self.body_seconds)
        ):
            raise ValueError("Invalid budget")
        if not 1024 <= self.response_bytes <= MAX_RESPONSE_BYTES:
            raise ValueError("Invalid response bound")


class Keys:
    def __init__(self, path):
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        self.keys = data["keys"]
        if not 1 <= len(self.keys) <= 64 or any(
            not isinstance(k, str)
            or not isinstance(v, str)
            or len(v) != 64
            or any(c not in "0123456789abcdef" for c in v)
            for k, v in self.keys.items()
        ):
            raise ValueError("Invalid credential registry")

    def identify(self, header):
        if not isinstance(header, str) or len(header) > 264:
            return None
        scheme, sep, token = header.partition(" ")
        if not sep or scheme.lower() != "bearer":
            return None
        digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
        matched = None
        for name, expected in self.keys.items():
            if hmac.compare_digest(digest, expected):
                matched = name
        return matched


class Bucket:
    def __init__(self, rate, burst):
        self.rate = rate / 60
        self.burst = burst
        self.values = {}

    def allow(self, key):
        now = time.monotonic()
        tokens, last = self.values.get(key, (self.burst, now))
        tokens = min(self.burst, tokens + (now - last) * self.rate)
        allowed = tokens >= 1
        self.values[key] = (tokens - 1 if allowed else tokens, now)
        return allowed


def encode_bounded(value, maximum):
    chunks = []
    count = 0
    for fragment in json.JSONEncoder(
        ensure_ascii=False, allow_nan=False, separators=(",", ":")
    ).iterencode(value):
        fragment = fragment.encode("utf-8")
        count += len(fragment)
        if count > maximum:
            raise TransportError(502, "response_too_large")
        chunks.append(fragment)
    return b"".join(chunks)


class NativeBackend:
    def start(self):
        # Explicit native path. Never select based on RAG_MODE or call HTTP here.
        from .rag_engine import get_engine

        self.engine = get_engine()
        self.engine.start()
        if self.engine.service.state != "ready":
            raise RuntimeError("Backend startup failed")
        root = self.engine.settings.root
        paths = [
            root / x["path"]
            for x in json.loads((root / "ASSET_MANIFEST.json").read_text(encoding="utf-8"))["assets"]
        ]
        self.assets = [(p, p.stat().st_size, p.stat().st_mtime_ns) for p in paths]

    def available(self):
        if not hasattr(self, "assets") or self.engine.service.state != "ready":
            return False
        try:
            return all(
                (p.stat().st_size, p.stat().st_mtime_ns) == (size, mtime)
                for p, size, mtime in self.assets
            )
        except OSError:
            return False

    def search(self, payload):
        from .rag_engine import execute_tool_call

        value = execute_tool_call(payload, engine=self.engine)
        if value.get("status") == "error" and (
            not self.available()
            or re.search(
                r"(?i)[a-z]:[\\/]|file:|traceback|/(?:home|users|tmp)/",
                value.get("error", ""),
            )
        ):
            raise TransportError(503, "backend_unavailable")
        if value.get("status") in {"success", "no_data"} and "db" in value.get(
            "meta", {}
        ):
            value = {
                **value,
                "meta": {**value["meta"], "db": "configured-native-store"},
            }
        return value

    def close(self):
        from .rag_engine import close_engines

        close_engines()


@dataclass(eq=False)
class Job:
    payload: dict
    started: asyncio.Future
    result: asyncio.Future
    cancelled: bool = False


class Scheduler:
    def __init__(self, backend, limits):
        self.backend = backend
        self.limits = limits
        self.pending = collections.deque()
        self.wakeup = asyncio.Event()
        self.pool = ThreadPoolExecutor(
            max_workers=limits.workers, thread_name_prefix="rag-native"
        )
        self.tasks = []
        self.ready = False
        self.closing = False
        self.active = 0
        self.peak_active = 0
        self.completed = 0
        self.timeouts = 0
        self.start_count = 0

    async def initialize(self):
        try:
            self.start_count += 1
            await asyncio.get_running_loop().run_in_executor(
                self.pool, self.backend.start
            )
            self.ready = bool(self.backend.available())
            if self.ready:
                self.tasks = [
                    asyncio.create_task(self.worker())
                    for _ in range(self.limits.workers)
                ]
        except Exception:
            self.ready = False

    def submit(self, payload):
        if self.closing or not self.ready or not self.backend.available():
            raise TransportError(503, "backend_unavailable")
        if len(self.pending) >= self.limits.queue:
            raise TransportError(429, "queue_full")
        loop = asyncio.get_running_loop()
        job = Job(payload, loop.create_future(), loop.create_future())
        self.pending.append(job)
        self.wakeup.set()
        return job

    def cancel(self, job):
        job.cancelled = True
        try:
            self.pending.remove(job)
        except ValueError:
            pass
        if not job.result.done():
            job.result.cancel()

    def execute(self, job):
        try:
            value = self.backend.search(job.payload)
            validate_response(value)
            return encode_bounded(value, self.limits.response_bytes)
        except TransportError:
            raise
        except Exception:
            raise TransportError(503, "backend_unavailable") from None

    async def worker(self):
        while True:
            await self.wakeup.wait()
            if not self.pending:
                self.wakeup.clear()
                if self.closing:
                    return
                continue
            job = self.pending.popleft()
            if not self.pending:
                self.wakeup.clear()
            if job.cancelled:
                continue
            self.active += 1
            self.peak_active = max(self.peak_active, self.active)
            if not job.started.done():
                job.started.set_result(None)
            work = asyncio.get_running_loop().run_in_executor(
                self.pool, self.execute, job
            )
            try:
                try:
                    data = await asyncio.wait_for(
                        asyncio.shield(work), self.limits.execution_seconds
                    )
                except asyncio.TimeoutError:
                    self.timeouts += 1
                    if not job.result.done():
                        job.result.set_result(TransportError(504, "execution_timeout"))
                    # The actual executor work retains this worker slot until finished.
                    try:
                        await asyncio.shield(work)
                    except Exception:
                        pass
                except Exception as exc:
                    if not job.result.done():
                        job.result.set_result(
                            exc
                            if isinstance(exc, TransportError)
                            else TransportError(503, "backend_unavailable")
                        )
                else:
                    if not job.result.done():
                        job.result.set_result(data)
            finally:
                self.active -= 1
                self.completed += 1
                job.payload = {}
                # Drop work/result references before waiting for another job.
                work = None
                data = None
            if self.closing and not self.pending:
                self.wakeup.set()

    async def close(self):
        self.closing = True
        self.ready = False
        for job in list(self.pending):
            self.pending.remove(job)
            if not job.started.done():
                job.started.set_result(None)
            if not job.result.done():
                job.result.set_result(TransportError(503, "shutting_down"))
        self.wakeup.set()
        if self.tasks:
            await asyncio.gather(*self.tasks)
        await asyncio.get_running_loop().run_in_executor(self.pool, self.backend.close)
        # All actual work has finished; no new jobs can be submitted.
        self.pool.shutdown(wait=True, cancel_futures=True)


async def wait_for_stage(future, request, timeout=None):
    # Do not cancel a separate task inside Starlette's is_disconnected cancel
    # scope: cancellation may be consumed there and make cleanup wait forever.
    deadline = None if timeout is None else time.monotonic() + timeout
    while not future.done():
        if await request.is_disconnected():
            raise TransportError(499, "client_disconnected")
        remaining = 0.05 if deadline is None else min(0.05, deadline - time.monotonic())
        if remaining <= 0:
            raise TransportError(429, "admission_timeout")
        await asyncio.wait((future,), timeout=remaining)
    return future.result()


def create_app(*, key_file=None, limits=None, backend=None):
    keys = Keys(key_file or os.environ.get("RAG_API_KEYS_FILE", ""))
    limits = limits or Limits()
    scheduler = Scheduler(backend or NativeBackend(), limits)
    rates = Bucket(limits.rate_per_minute, limits.burst)
    bad_auth = Bucket(60, 20)

    @asynccontextmanager
    async def lifespan(app):
        startup = asyncio.create_task(scheduler.initialize())
        try:
            yield
        finally:
            scheduler.closing = True
            await asyncio.shield(startup)
            await scheduler.close()

    app = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
    app.state.scheduler = scheduler

    @app.exception_handler(TransportError)
    async def transport_error(request, exc):
        headers = {"Cache-Control": "no-store"}
        if exc.status == 401:
            headers["WWW-Authenticate"] = "Bearer"
        if exc.status == 429:
            headers["Retry-After"] = "1"
        return JSONResponse(
            {"error": {"code": exc.code}}, status_code=exc.status, headers=headers
        )

    @app.exception_handler(Exception)
    async def unexpected(request, exc):
        return JSONResponse({"error": {"code": "internal_error"}}, status_code=500)

    @app.get("/health")
    async def health():
        return {"status": "alive"}

    @app.get("/ready")
    async def ready():
        ok = scheduler.ready and not scheduler.closing and scheduler.backend.available()
        return JSONResponse({"ready": bool(ok)}, status_code=200 if ok else 503)

    @app.post("/v1/search")
    async def search(request: Request):
        identity = keys.identify(request.headers.get("authorization"))
        if identity is None:
            if not bad_auth.allow("all-invalid"):
                raise TransportError(429, "rate_limit")
            raise TransportError(401, "unauthorized")
        if not rates.allow(identity):
            raise TransportError(429, "rate_limit")
        if (
            request.headers.get("content-type", "").split(";")[0].strip().lower()
            != "application/json"
        ):
            raise TransportError(415, "json_required")
        length = request.headers.get("content-length")
        if length is not None and (
            not length.isdecimal() or int(length) > MAX_REQUEST_BYTES
        ):
            raise TransportError(413, "request_too_large")

        async def read_body():
            body = bytearray()
            async for chunk in request.stream():
                if len(body) + len(chunk) > MAX_REQUEST_BYTES:
                    raise TransportError(413, "request_too_large")
                body.extend(chunk)
            return body

        try:
            body = await asyncio.wait_for(read_body(), limits.body_seconds)
        except asyncio.TimeoutError:
            raise TransportError(408, "body_timeout") from None
        try:
            payload = json.loads(body)
        except (ValueError, UnicodeError, RecursionError):
            raise TransportError(400, "malformed_json") from None
        try:
            payload = validate_tool_call(payload)
        except Exception:
            raise TransportError(422, "invalid_tool_call") from None
        job = scheduler.submit(payload)
        queued = time.perf_counter()
        try:
            await wait_for_stage(job.started, request, limits.admission_seconds)
            admitted = time.perf_counter()
            data = await wait_for_stage(job.result, request)
            if isinstance(data, TransportError):
                raise data
            return Response(
                data,
                media_type="application/json",
                headers={
                    "Cache-Control": "no-store",
                    "X-RAG-Admission-Ms": f"{(admitted - queued) * 1000:.2f}",
                    "X-RAG-Execution-Ms": f"{(time.perf_counter() - admitted) * 1000:.2f}",
                },
            )
        finally:
            scheduler.cancel(job)

    return app
