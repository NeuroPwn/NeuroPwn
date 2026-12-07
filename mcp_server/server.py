"""Orchestrator-to-MCP bridge and server facade (restores original ``mcp_server/server.py``).

Two roles live cleanly here without altering teammate files in ``core/``:

1. **Zero-edit Orchestrator Bridge (``ToolGateway._auto_external_handler``):**
   ``core/orchestrator.py`` imports ``from mcp_server import server`` and looks
   for ``handle_tool_call``, ``execute_tool_call``, or ``call_tool``. Those
   functions delegate through a single lazy, long-lived ``NeuroPwnClient``
   STDIO session (:class:`OrchestratorMCPBridge`) running ``python -m
   mcp_server.main --transport stdio`` — never spawning one process per call.

2. **Server Facade:**
   Re-exports ``create_mcp_server``, ``run_stdio``, and ``collect_scope_warnings``
   from :mod:`mcp_server.core.server` where the low-level MCP server lives.
"""

from __future__ import annotations

import asyncio
import atexit
import logging
import os
import threading
from collections.abc import Mapping
from concurrent.futures import Future
from pathlib import Path
from typing import Any

from mcp_server.client import EvidenceContent, NeuroPwnClient
from mcp_server.core.models import ExecutionResult
from mcp_server.core.server import (
    SERVER_VERSION,
    STATUS_TOOL_NAME,
    collect_scope_warnings,
    create_mcp_server,
    run_stdio,
)

logger = logging.getLogger(__name__)

_TRUTHY = frozenset({"1", "true", "yes", "on"})


def _env_bool(name: str, default: bool = False) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in _TRUTHY


class OrchestratorMCPBridge:
    """Thread-safe sync facade over one persistent :class:`NeuroPwnClient` session.

    Importing this module has no side effects and spawns no subprocess. The MCP
    server subprocess starts lazily on the first tool/status call and stays open
    for the lifetime of the engagement until :meth:`shutdown` or interpreter exit.
    """

    def __init__(
        self,
        *,
        mock: bool | None = None,
        scope_file: Path | str | None = None,
        config_dir: Path | str | None = None,
        storage_dir: Path | str | None = None,
        log_level: str | None = None,
    ) -> None:
        self._explicit_mock = mock
        self._explicit_scope_file = scope_file
        self._explicit_config_dir = config_dir
        self._explicit_storage_dir = storage_dir
        self._explicit_log_level = log_level

        self._lock = threading.RLock()
        self._loop: asyncio.AbstractEventLoop | None = None
        self._thread: threading.Thread | None = None
        self._client: NeuroPwnClient | None = None
        self._stop_event: asyncio.Event | None = None
        self._owner_future: Future[Any] | None = None
        self._connected = False

    def _resolve_client_kwargs(self) -> dict[str, Any]:
        mock = (
            self._explicit_mock
            if self._explicit_mock is not None
            else _env_bool("NEUROPWN_MOCK", default=False)
        )
        env_scope = os.getenv("NEUROPWN_SCOPE_FILE", "").strip()
        scope_file: Path | str | None = (
            self._explicit_scope_file
            if self._explicit_scope_file is not None
            else (env_scope or None)
        )
        env_config = os.getenv("NEUROPWN_CONFIG_DIR", "").strip()
        config_dir: Path | str | None = (
            self._explicit_config_dir
            if self._explicit_config_dir is not None
            else (env_config or None)
        )
        env_storage = os.getenv("NEUROPWN_STORAGE_DIR", "").strip()
        storage_dir: Path | str | None = (
            self._explicit_storage_dir
            if self._explicit_storage_dir is not None
            else (env_storage or None)
        )
        log_level = (
            self._explicit_log_level
            if self._explicit_log_level is not None
            else os.getenv("NEUROPWN_LOG_LEVEL", "WARNING")
        )
        return {
            "mock": mock,
            "scope_file": scope_file,
            "config_dir": config_dir,
            "storage_dir": storage_dir,
            "log_level": log_level,
        }

    def _ensure_loop_locked(self) -> asyncio.AbstractEventLoop:
        if self._loop is not None and self._thread is not None and self._thread.is_alive():
            return self._loop

        ready = threading.Event()
        loop_holder: list[asyncio.AbstractEventLoop] = []

        def _runner() -> None:
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            loop_holder.append(loop)
            ready.set()
            try:
                loop.run_forever()
            finally:
                loop.close()

        thread = threading.Thread(target=_runner, name="neuropwn-mcp-bridge", daemon=True)
        thread.start()
        ready.wait(timeout=10.0)
        if not loop_holder:
            raise RuntimeError("Failed to start background event loop for NeuroPwn MCP bridge.")
        self._thread = thread
        self._loop = loop_holder[0]
        return self._loop

    def _ensure_connected(self) -> tuple[NeuroPwnClient, asyncio.AbstractEventLoop]:
        with self._lock:
            if (
                self._connected
                and self._owner_future is not None
                and self._owner_future.done()
            ):
                # Recover cleanly if the stdio session owner task exited unexpectedly.
                self._connected = False
                self._client = None
                self._stop_event = None
                self._owner_future = None

            loop = self._ensure_loop_locked()
            if not self._connected or self._client is None:
                client = NeuroPwnClient(**self._resolve_client_kwargs())
                ready_fut: Future[None] = Future()
                stop_holder: list[asyncio.Event] = []

                async def _session_owner() -> None:
                    stop_event = asyncio.Event()
                    stop_holder.append(stop_event)
                    try:
                        async with client:
                            ready_fut.set_result(None)
                            await stop_event.wait()
                    except BaseException as exc:
                        if not ready_fut.done():
                            ready_fut.set_exception(exc)
                        raise

                owner_fut = asyncio.run_coroutine_threadsafe(_session_owner(), loop)
                try:
                    ready_fut.result(timeout=30.0)
                except Exception:
                    if stop_holder:
                        try:
                            loop.call_soon_threadsafe(stop_holder[0].set)
                        except Exception:  # noqa: BLE001 - best-effort cleanup
                            logger.debug("Ignoring stop signal error after connect failure")
                    try:
                        owner_fut.result(timeout=5.0)
                    except Exception:  # noqa: BLE001 - surface original failure
                        logger.debug("Ignoring session owner unwind error", exc_info=True)
                    raise

                self._client = client
                self._stop_event = stop_holder[0]
                self._owner_future = owner_fut
                self._connected = True
            return self._client, loop

    @property
    def is_connected(self) -> bool:
        """Return whether a persistent MCP stdio session is currently open."""
        return bool(
            self._connected
            and self._client is not None
            and self._owner_future is not None
            and not self._owner_future.done()
        )

    def list_tools(self) -> list[dict[str, Any]]:
        """List MCP tools exposed by the connected server."""
        client, loop = self._ensure_connected()
        return asyncio.run_coroutine_threadsafe(client.list_tools(), loop).result(timeout=30.0)

    def status(self) -> dict[str, Any]:
        """Query built-in ``neuropwn_status`` from the connected MCP server."""
        client, loop = self._ensure_connected()
        return asyncio.run_coroutine_threadsafe(client.status(), loop).result(timeout=30.0)

    def call_tool(
        self,
        tool: str,
        arguments: Mapping[str, Any] | None = None,
        *,
        timeout: float = 300.0,
    ) -> dict[str, Any]:
        """Execute one tool call over the persistent stdio session and return JSON dict."""
        client, loop = self._ensure_connected()
        result: ExecutionResult = asyncio.run_coroutine_threadsafe(
            client.call(tool, arguments), loop
        ).result(timeout=timeout)
        return result.model_dump(mode="json")

    def record_approval(self, approval_id: str, *, by: str = "human") -> dict[str, Any]:
        """Record an out-of-band human approval in the configured state DB."""
        client = self._client or NeuroPwnClient(**self._resolve_client_kwargs())
        return client.record_approval(approval_id, by=by)

    def record_denial(self, approval_id: str, *, by: str = "human") -> dict[str, Any]:
        """Record an out-of-band human denial in the configured state DB."""
        client = self._client or NeuroPwnClient(**self._resolve_client_kwargs())
        return client.record_denial(approval_id, by=by)

    def read_evidence(self, relative_path: str, *, max_bytes: int = 200_000) -> EvidenceContent:
        """Safely read an MCP evidence artifact under storage_dir."""
        client = self._client or NeuroPwnClient(**self._resolve_client_kwargs())
        return client.read_evidence(relative_path, max_bytes=max_bytes)

    def shutdown(self) -> None:
        """Close the persistent MCP stdio session and stop its background event loop."""
        with self._lock:
            stop_event = self._stop_event
            owner_fut = self._owner_future
            loop = self._loop
            thread = self._thread
            self._client = None
            self._stop_event = None
            self._owner_future = None
            self._connected = False
            self._loop = None
            self._thread = None

            if stop_event is not None and loop is not None and not loop.is_closed():
                try:
                    loop.call_soon_threadsafe(stop_event.set)
                except Exception:  # noqa: BLE001 - loop may already be stopping
                    logger.debug("Ignoring error signaling MCP bridge shutdown", exc_info=True)
            if owner_fut is not None:
                try:
                    owner_fut.result(timeout=10.0)
                except Exception:  # noqa: BLE001 - best-effort shutdown on exit
                    logger.debug("Ignoring error while closing NeuroPwnClient", exc_info=True)
            if loop is not None and not loop.is_closed():
                try:
                    loop.call_soon_threadsafe(loop.stop)
                except Exception:  # noqa: BLE001 - loop may already be stopping
                    logger.debug("Ignoring error stopping MCP bridge event loop", exc_info=True)
            if thread is not None and thread.is_alive():
                thread.join(timeout=5.0)


_BRIDGE_LOCK = threading.Lock()
_DEFAULT_BRIDGE: OrchestratorMCPBridge | None = None


def configure_bridge(
    *,
    mock: bool | None = None,
    scope_file: Path | str | None = None,
    config_dir: Path | str | None = None,
    storage_dir: Path | str | None = None,
    log_level: str | None = None,
) -> OrchestratorMCPBridge:
    """Configure (and reset if open) the default persistent Orchestrator MCP bridge."""
    global _DEFAULT_BRIDGE
    with _BRIDGE_LOCK:
        if _DEFAULT_BRIDGE is not None:
            _DEFAULT_BRIDGE.shutdown()
        _DEFAULT_BRIDGE = OrchestratorMCPBridge(
            mock=mock,
            scope_file=scope_file,
            config_dir=config_dir,
            storage_dir=storage_dir,
            log_level=log_level,
        )
        return _DEFAULT_BRIDGE


def get_bridge() -> OrchestratorMCPBridge:
    """Return the singleton :class:`OrchestratorMCPBridge`, creating it lazily."""
    global _DEFAULT_BRIDGE
    with _BRIDGE_LOCK:
        if _DEFAULT_BRIDGE is None:
            _DEFAULT_BRIDGE = OrchestratorMCPBridge()
        return _DEFAULT_BRIDGE


def shutdown_bridge() -> None:
    """Shutdown the singleton Orchestrator MCP bridge if currently initialized."""
    global _DEFAULT_BRIDGE
    with _BRIDGE_LOCK:
        if _DEFAULT_BRIDGE is not None:
            _DEFAULT_BRIDGE.shutdown()
            _DEFAULT_BRIDGE = None


def handle_tool_call(
    tool: str,
    arguments: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Entrypoint auto-discovered by ``ToolGateway._auto_external_handler()``."""
    return get_bridge().call_tool(tool, arguments)


def execute_tool_call(
    tool: str,
    arguments: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Alias for :func:`handle_tool_call` (supported by ``ToolGateway``)."""
    return handle_tool_call(tool, arguments)


def call_tool(
    tool: str,
    arguments: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Alias for :func:`handle_tool_call` (supported by ``ToolGateway``)."""
    return handle_tool_call(tool, arguments)


atexit.register(shutdown_bridge)

__all__ = [
    "OrchestratorMCPBridge",
    "SERVER_VERSION",
    "STATUS_TOOL_NAME",
    "call_tool",
    "collect_scope_warnings",
    "configure_bridge",
    "create_mcp_server",
    "execute_tool_call",
    "get_bridge",
    "handle_tool_call",
    "run_stdio",
    "shutdown_bridge",
]
