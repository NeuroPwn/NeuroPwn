"""FastAPI backend for the NeuroPwn local web UI (black-and-red console).

Binds strictly to loopback by default, enforces a custom header + loopback Origin
check on all mutating endpoints (preventing CSRF against out-of-band human
approvals), never persists or echoes LLM API keys, and routes all tool calls
through the real NeuroPwn MCP server pipeline.
"""

from __future__ import annotations

import json
import os
import re
import sqlite3
import subprocess
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from core.agent_loader import AgentLoader
from core.brain import _PROVIDER_DEFAULTS, LLMClient, LLMError, SchemaRegistry
from core.cli import _load_dotenv, load_scope, resolve_scope_path, target_in_scope
from core.orchestrator import GlobalState, LeadBoardBridge, MemoryBridge, Orchestrator
from mcp_server.core.approval_manager import ApprovalError, ApprovalManager
from mcp_server.core.manifest_loader import load_manifest_file
from mcp_server.core.models import (
    ScopeConfig,
    ScopeConfigError,
    load_scope_file,
    parse_scope_dict,
)
from mcp_server.core.state_store import StateStore, default_utc_clock, parse_utc_iso

_load_dotenv()

PROJECT_ROOT = Path(__file__).resolve().parent.parent
STATIC_DIR = Path(__file__).resolve().parent / "static"
REPORTS_ROOT = PROJECT_ROOT / "data" / "reports"
DEFAULT_DB = PROJECT_ROOT / "data" / "findings.db"
MCP_CONFIG_DIR = PROJECT_ROOT / "mcp_server" / "config"
MCP_STORAGE_DIR = PROJECT_ROOT / "mcp_server" / "storage"
TOOLS_MANIFEST = MCP_CONFIG_DIR / "tools.jsonl"

_RUN_SLUG_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_-]{0,48}$")
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})

_LLM_PROVIDER_KEYS = {
    "openai": "OPENAI_API_KEY",
    "gemini": "GEMINI_API_KEY",
    "openrouter": "OPENROUTER_API_KEY",
    "groq": "GROQ_API_KEY",
    "deepseek": "DEEPSEEK_API_KEY",
    "nvidia": "NVIDIA_API_KEY",
    "anthropic": "ANTHROPIC_API_KEY",
}


def _safe_slug(raw: str | None) -> str | None:
    if not raw:
        return None
    cleaned = re.sub(r"[^a-zA-Z0-9_-]+", "-", raw.strip()).strip("-_")[:48]
    if cleaned and _RUN_SLUG_RE.match(cleaned):
        return cleaned
    return None


def _require_ui_csrf(request: Request) -> None:
    if request.headers.get("x-neuropwn-ui") != "1":
        raise HTTPException(status_code=403, detail="Missing X-NeuroPwn-UI header.")
    origin = request.headers.get("origin")
    if origin:
        parsed = urlsplit(origin)
        if (parsed.hostname or "").lower() not in _LOOPBACK_HOSTS:
            raise HTTPException(status_code=403, detail="Cross-origin request rejected.")


def _active_scope_path() -> Path:
    return resolve_scope_path(None)


def _active_storage_dir() -> Path:
    raw = os.getenv("NEUROPWN_STORAGE_DIR", "").strip()
    if raw:
        p = Path(raw)
        return p if p.is_absolute() else (PROJECT_ROOT / p)
    return MCP_STORAGE_DIR


def _build_approval_manager() -> tuple[ApprovalManager, StateStore]:
    scope_path = _active_scope_path()
    scope_cfg: ScopeConfig = load_scope_file(scope_path).scope
    store = StateStore(_active_storage_dir() / "state" / "state.db")
    return ApprovalManager(store, scope_cfg), store


def _check_docker() -> dict[str, Any]:
    try:
        proc = subprocess.run(  # noqa: S603
            ["docker", "version", "--format", "{{.Server.Version}}"],
            capture_output=True,
            text=True,
            timeout=4,
            check=False,
        )
        if proc.returncode == 0:
            return {"running": True, "version": proc.stdout.strip()}
        return {"running": False, "error": (proc.stderr or proc.stdout).strip()[:200]}
    except Exception as exc:
        return {"running": False, "error": str(exc)[:200]}


def _check_ollama(base_url: str = "http://127.0.0.1:11434") -> dict[str, Any]:
    parsed = urlsplit(base_url)
    if parsed.scheme not in ("http", "https"):
        return {"running": False, "models": []}
    url = f"{parsed.scheme}://{parsed.netloc}/api/tags"
    try:
        with urllib.request.urlopen(url, timeout=2) as resp:  # noqa: S310
            payload = json.loads(resp.read().decode("utf-8"))
        models = [m.get("name") for m in payload.get("models") or [] if isinstance(m, dict) and m.get("name")]
        return {"running": True, "models": models}
    except (urllib.error.URLError, TimeoutError, OSError, ValueError):
        return {"running": False, "models": []}


class RunManager:
    """Thread-safe controller for a single active NeuroPwn orchestration run."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._thread: threading.Thread | None = None
        self._stop_event = threading.Event()
        self._events: list[dict[str, Any]] = []
        self._history: list[dict[str, Any]] = []
        self._state: dict[str, Any] = {
            "status": "idle",
            "run_id": None,
            "target": None,
            "phase": "idle",
            "cycle": 0,
            "max_cycles": 0,
            "started_at": None,
            "finished_at": None,
            "result": None,
            "error": None,
            "report_output_dir": None,
            "db_path": None,
            "pending_approval_id": None,
        }

    def is_running(self) -> bool:
        with self._lock:
            return self._thread is not None and self._thread.is_alive()

    def _on_event(self, ev: dict[str, Any]) -> None:
        with self._lock:
            self._events.append(ev)
            if len(self._events) > 2000:
                self._events = self._events[-2000:]
            etype = ev.get("type")
            if etype == "cycle_start":
                self._state["cycle"] = ev.get("cycle", self._state["cycle"])
                self._state["max_cycles"] = ev.get("max_cycles", self._state["max_cycles"])
                self._state["phase"] = ev.get("phase", self._state["phase"])
            elif etype == "approval_required":
                self._state["pending_approval_id"] = ev.get("approval_id")
            elif etype == "approval_resolved":
                if self._state.get("pending_approval_id") == ev.get("approval_id"):
                    self._state["pending_approval_id"] = None
            elif etype == "tool_result" and ev.get("status") != "approval_required":
                if self._state.get("pending_approval_id") and ev.get("status") in ("success", "denied"):
                    self._state["pending_approval_id"] = None
            elif etype == "run_complete":
                self._state["phase"] = ev.get("phase", self._state["phase"])

    def _wait_for_human_approval(
        self,
        agent_name: str,
        delegation: dict[str, Any],
        approval_id: str | None = None,
        *,
        poll_interval_s: float = 1.0,
        timeout_s: float | None = None,
    ) -> bool:
        """Pause and poll state.db for an explicit out-of-band human decision.

        Never auto-approves: returns True only if a human approves this exact
        approval_id via the Approvals tab or scripts/approve.py before timeout.
        """
        if not approval_id:
            return False
        if timeout_s is None:
            raw_wait = os.getenv("NEUROPWN_UI_APPROVAL_WAIT_S", "").strip()
            try:
                timeout_s = max(1.0, float(raw_wait)) if raw_wait else 300.0
            except ValueError:
                timeout_s = 300.0

        def _now_iso() -> str:
            return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())

        deadline = time.monotonic() + timeout_s
        self._on_event({
            "ts": _now_iso(),
            "type": "approval_wait",
            "agent": agent_name,
            "approval_id": approval_id,
            "timeout_s": int(timeout_s),
            "message": (
                f"Waiting up to {int(timeout_s)}s for your decision on {approval_id} "
                f"({agent_name}) — open Approvals tab to Approve or Deny."
            ),
        })

        while True:
            if self._stop_event.is_set():
                self._on_event({
                    "ts": _now_iso(),
                    "type": "approval_resolved",
                    "approval_id": approval_id,
                    "state": "cancelled",
                    "message": f"Run cancelled while waiting for {approval_id}.",
                })
                return False
            try:
                mgr, store = _build_approval_manager()
                try:
                    row = mgr.show(approval_id)
                finally:
                    store.close()
            except Exception as exc:
                self._on_event({
                    "ts": _now_iso(),
                    "type": "approval_resolved",
                    "approval_id": approval_id,
                    "state": "error",
                    "message": f"Failed checking approval state for {approval_id}: {exc}",
                })
                return False

            if row is None:
                self._on_event({
                    "ts": _now_iso(),
                    "type": "approval_resolved",
                    "approval_id": approval_id,
                    "state": "missing",
                    "message": f"Approval {approval_id} not found in state.db.",
                })
                return False

            state = str(row.get("state") or "")
            if state == "approved":
                self._on_event({
                    "ts": _now_iso(),
                    "type": "approval_resolved",
                    "approval_id": approval_id,
                    "state": "approved",
                    "message": (
                        f"Approval {approval_id} granted by "
                        f"{row.get('decided_by') or 'human'} — re-running {agent_name}."
                    ),
                })
                return True
            if state in ("denied", "expired", "consumed"):
                self._on_event({
                    "ts": _now_iso(),
                    "type": "approval_resolved",
                    "approval_id": approval_id,
                    "state": state,
                    "message": f"Approval {approval_id} is {state} — continuing without execution.",
                })
                return False
            try:
                if row.get("expires_at") and parse_utc_iso(str(row["expires_at"])) <= default_utc_clock():
                    self._on_event({
                        "ts": _now_iso(),
                        "type": "approval_resolved",
                        "approval_id": approval_id,
                        "state": "expired",
                        "message": f"Approval {approval_id} expired while waiting.",
                    })
                    return False
            except Exception:
                pass

            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            self._stop_event.wait(min(poll_interval_s, remaining))

        self._on_event({
            "ts": _now_iso(),
            "type": "approval_resolved",
            "approval_id": approval_id,
            "state": "timeout",
            "message": (
                f"Timed out after {int(timeout_s)}s waiting for {approval_id} "
                "— approve it in the Approvals tab before retrying."
            ),
        })
        return False

    def start(self, req: "StartRunRequest") -> dict[str, Any]:
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                raise HTTPException(status_code=409, detail="An engagement run is already active.")

            scope_path = _active_scope_path()
            try:
                scope_raw = load_scope(scope_path)
            except Exception as exc:
                raise HTTPException(status_code=400, detail=f"Invalid scope file: {exc}") from exc

            target = (req.target or scope_raw.get("target") or "").strip()
            if not target:
                raise HTTPException(status_code=400, detail="Target URL/host is required.")
            ok, reason = target_in_scope(target, scope_raw)
            if not ok:
                raise HTTPException(status_code=400, detail=f"Scope check failed: {reason}")

            run_slug = _safe_slug(req.run_name) or f"run-{time.strftime('%Y%m%d-%H%M%S')}"
            db_path = PROJECT_ROOT / "data" / "findings.db"

            # Pre-validate LLM client before launching thread (key kept in memory only).
            api_key = req.llm_api_key.strip() if req.llm_api_key else None
            try:
                brain = LLMClient(
                    mode=req.llm_mode,
                    base_url=(req.llm_base_url or None),
                    model=(req.llm_model or None),
                    api_key=api_key,
                    schema_registry=SchemaRegistry(PROJECT_ROOT / "config" / "output_schemas.json"),
                )
                loader = AgentLoader(PROJECT_ROOT / "agents")
            except LLMError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc
            except Exception as exc:
                raise HTTPException(status_code=500, detail=f"Init failed: {exc}") from exc

            self._stop_event = threading.Event()
            self._events = []
            started_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
            self._state = {
                "status": "running",
                "run_id": run_slug,
                "target": target,
                "phase": "scope",
                "cycle": 0,
                "max_cycles": req.max_cycles,
                "started_at": started_at,
                "finished_at": None,
                "result": None,
                "error": None,
                "report_output_dir": f"data/reports/{run_slug}",
                "db_path": str(db_path.relative_to(PROJECT_ROOT).as_posix()),
                "pending_approval_id": None,
                "llm_mode": req.llm_mode,
                "llm_model": brain.model,
                "rag_mode": req.rag_mode,
                "mock_mcp": req.mock_mcp,
            }

            def _worker() -> None:
                mcp_bridge_server = None
                try:
                    from mcp_server import server as mcp_bridge_server  # type: ignore

                    mcp_bridge_server.configure_bridge(
                        mock=req.mock_mcp,
                        scope_file=scope_path.resolve(),
                    )
                    state = GlobalState(target, scope_raw)
                    memory = MemoryBridge(db_path)
                    leads = LeadBoardBridge(db_path)
                    orchestrator = Orchestrator(
                        loader,
                        brain,
                        state,
                        memory=memory,
                        leads=leads,
                        approval_callback=self._wait_for_human_approval,
                        max_cycles=req.max_cycles,
                        verbose=False,
                        rag_mode=req.rag_mode,
                        event_callback=self._on_event,
                        stop_event=self._stop_event,
                        report_output_dir=run_slug,
                    )
                    result = orchestrator.run(kickoff_task=(req.task or None))
                    with self._lock:
                        self._state["status"] = result.get("status", "complete")
                        self._state["phase"] = result.get("phase", self._state["phase"])
                        self._state["result"] = result
                        self._state["finished_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
                        self._history.insert(0, dict(self._state))
                        self._history = self._history[:30]
                except Exception as exc:
                    self._on_event({"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "type": "error", "message": str(exc)})
                    with self._lock:
                        self._state["status"] = "error"
                        self._state["error"] = str(exc)
                        self._state["finished_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
                        self._history.insert(0, dict(self._state))
                        self._history = self._history[:30]
                finally:
                    if mcp_bridge_server is not None:
                        try:
                            mcp_bridge_server.shutdown_bridge()
                        except Exception:
                            pass

            self._thread = threading.Thread(target=_worker, name="neuropwn-ui-run", daemon=True)
            self._thread.start()
            return dict(self._state)

    def stop(self) -> dict[str, Any]:
        with self._lock:
            self._stop_event.set()
            self._on_event({
                "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "type": "log",
                "message": "[ui] Cancellation requested — stopping after current step...",
            })
            return {"stopping": True, "status": self._state["status"]}

    def snapshot(self, since: int = 0) -> dict[str, Any]:
        with self._lock:
            start_idx = max(0, min(since, len(self._events)))
            return {
                **self._state,
                "events": list(self._events[start_idx:]),
                "next_index": len(self._events),
                "total_events": len(self._events),
            }

    def history(self) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._history)


class StartRunRequest(BaseModel):
    target: str | None = None
    task: str | None = None
    run_name: str | None = None
    llm_mode: str = "local"
    llm_base_url: str | None = None
    llm_model: str | None = None
    llm_api_key: str | None = None
    rag_mode: str = "disabled"
    max_cycles: int = Field(default=6, ge=1, le=20)
    mock_mcp: bool = False


class ApprovalDecisionRequest(BaseModel):
    decided_by: str = "ui-operator"
    note: str = ""


class ScopeUpdateRequest(BaseModel):
    scope: dict[str, Any]


class DirectToolRequest(BaseModel):
    tool: str
    arguments: dict[str, Any] = Field(default_factory=dict)
    mock: bool = False


RUN_MANAGER = RunManager()
app = FastAPI(title="NeuroPwn Local Console", version="0.1.0")


@app.get("/")
def index() -> FileResponse:
    return FileResponse(STATIC_DIR / "index.html")


@app.get("/api/status")
def api_status() -> dict[str, Any]:
    scope_path = _active_scope_path()
    scope_summary: dict[str, Any] = {"path": str(scope_path.name), "valid": False}
    try:
        loaded = load_scope_file(scope_path)
        sc = loaded.scope
        scope_summary = {
            "path": str(scope_path.relative_to(PROJECT_ROOT).as_posix())
            if scope_path.is_relative_to(PROJECT_ROOT)
            else str(scope_path),
            "valid": True,
            "engagement": sc.engagement_id,
            "in_scope": list(sc.allowed_targets),
            "out_of_scope": list(sc.excluded_targets),
            "allowed_tools": list(sc.allowed_tools),
            "allow_private_ips": sc.allow_private_ips,
            "passive_first": sc.passive_first,
            "max_rate_rps": sc.max_rate_rps,
        }
    except Exception as exc:
        scope_summary["error"] = str(exc)

    pending_count = 0
    try:
        mgr, store = _build_approval_manager()
        try:
            pending_count = len(mgr.list(include_all=False))
        finally:
            store.close()
    except Exception:
        pending_count = 0

    configured_keys = [
        prov for prov, env_name in _LLM_PROVIDER_KEYS.items() if os.getenv(env_name, "").strip()
    ]
    return {
        "docker": _check_docker(),
        "ollama": _check_ollama(os.getenv("NEUROPWN_LLM_BASE_URL", "http://127.0.0.1:11434")),
        "scope": scope_summary,
        "pending_approvals": pending_count,
        "configured_api_providers": configured_keys,
        "default_rag_mode": os.getenv("RAG_MODE", "disabled"),
        "default_llm_mode": os.getenv("NEUROPWN_LLM_MODE", "local"),
        "run_status": RUN_MANAGER.snapshot(since=999999)["status"],
        "providers": {
            name: {"base_url": url, "default_model": model}
            for name, (url, model, _keys) in _PROVIDER_DEFAULTS.items()
        },
    }


@app.get("/api/scope")
def api_get_scope() -> dict[str, Any]:
    path = _active_scope_path()
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc
    return {
        "path": str(path.relative_to(PROJECT_ROOT).as_posix())
        if path.is_relative_to(PROJECT_ROOT)
        else str(path),
        "scope": raw,
    }


@app.put("/api/scope", dependencies=[Depends(_require_ui_csrf)])
def api_update_scope(req: ScopeUpdateRequest) -> dict[str, Any]:
    try:
        validated = parse_scope_dict(req.scope)
    except ScopeConfigError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    path = _active_scope_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(req.scope, indent=2) + "\n", encoding="utf-8", newline="\n")
    return {
        "ok": True,
        "engagement": validated.scope.engagement_id,
        "allowed_targets": list(validated.scope.allowed_targets),
        "allow_private_ips": validated.scope.allow_private_ips,
    }


@app.get("/api/tools")
def api_tools() -> dict[str, Any]:
    loaded, issues = load_manifest_file(TOOLS_MANIFEST)
    tools: list[dict[str, Any]] = []
    for item in loaded:
        m = item.manifest
        inputs = [
            {
                "name": inp.name,
                "type": inp.type.value,
                "required": inp.required,
                "default": inp.default,
                "values": inp.values,
                "description": inp.description,
            }
            for inp in m.inputs
        ]
        tools.append({
            "name": m.name,
            "description": m.description,
            "opsec": m.opsec.value,
            "approval": m.approval.value,
            "enabled": m.enabled,
            "profile_alias": m.profile_alias or ("profile" if m.profiles else None),
            "profiles": list(m.profiles.keys()) if m.profiles else [],
            "default_profile": m.default_profile,
            "inputs": inputs,
        })
    return {"tools": tools, "issues": [i.message for i in issues]}


@app.post("/api/tools/run", dependencies=[Depends(_require_ui_csrf)])
def api_run_tool(req: DirectToolRequest) -> dict[str, Any]:
    if RUN_MANAGER.is_running():
        raise HTTPException(
            status_code=409,
            detail="Cannot run a manual tool while an autonomous engagement is running.",
        )
    scope_path = _active_scope_path()
    from mcp_server.server import OrchestratorMCPBridge

    bridge = OrchestratorMCPBridge(mock=req.mock, scope_file=scope_path.resolve())
    try:
        return bridge.call_tool(req.tool, req.arguments)
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc
    finally:
        bridge.shutdown()


@app.post("/api/runs/start", dependencies=[Depends(_require_ui_csrf)])
def api_start_run(req: StartRunRequest) -> dict[str, Any]:
    return RUN_MANAGER.start(req)


@app.post("/api/runs/stop", dependencies=[Depends(_require_ui_csrf)])
def api_stop_run() -> dict[str, Any]:
    return RUN_MANAGER.stop()


@app.get("/api/runs/current")
def api_current_run(since: int = Query(default=0, ge=0)) -> dict[str, Any]:
    return RUN_MANAGER.snapshot(since=since)


@app.get("/api/runs/history")
def api_run_history() -> dict[str, Any]:
    return {"runs": RUN_MANAGER.history()}


@app.get("/api/approvals")
def api_list_approvals(all: bool = Query(default=False)) -> dict[str, Any]:
    try:
        mgr, store = _build_approval_manager()
        try:
            return {"approvals": mgr.list(include_all=all)}
        finally:
            store.close()
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc


@app.post("/api/approvals/{approval_id}/approve", dependencies=[Depends(_require_ui_csrf)])
def api_approve(approval_id: str, req: ApprovalDecisionRequest) -> dict[str, Any]:
    decider = req.decided_by.strip() or "ui-operator"
    if req.note.strip():
        decider = f"{decider} ({req.note.strip()})"[:120]
    try:
        mgr, store = _build_approval_manager()
        try:
            return {"approval": mgr.approve(approval_id, decided_by=decider)}
        except ApprovalError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        finally:
            store.close()
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc


@app.post("/api/approvals/{approval_id}/deny", dependencies=[Depends(_require_ui_csrf)])
def api_deny(approval_id: str, req: ApprovalDecisionRequest) -> dict[str, Any]:
    decider = req.decided_by.strip() or "ui-operator"
    if req.note.strip():
        decider = f"{decider} ({req.note.strip()})"[:120]
    try:
        mgr, store = _build_approval_manager()
        try:
            return {"approval": mgr.deny(approval_id, decided_by=decider)}
        except ApprovalError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        finally:
            store.close()
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc


@app.get("/api/findings")
def api_findings() -> dict[str, Any]:
    if not DEFAULT_DB.is_file():
        return {"executions": [], "findings": [], "leads": []}
    try:
        conn = sqlite3.connect(DEFAULT_DB.as_uri() + "?mode=ro", uri=True, timeout=5)
        conn.row_factory = sqlite3.Row
        try:
            executions = [
                dict(r)
                for r in conn.execute(
                    "SELECT execution_id, target, tool_name, executed_at, tool_status, "
                    "result_summary, evidence_file, source_agent "
                    "FROM executed_actions ORDER BY executed_at DESC LIMIT 200"
                ).fetchall()
            ]
            findings = [
                dict(r)
                for r in conn.execute(
                    "SELECT f.finding_id, e.target, e.tool_name, e.executed_at, "
                    "f.result_summary, f.verdict, f.poc_bundle_path, f.cve_year, f.remediation "
                    "FROM findings f JOIN executed_actions e USING(execution_id) "
                    "ORDER BY e.executed_at DESC LIMIT 200"
                ).fetchall()
            ]
            leads = [
                dict(r)
                for r in conn.execute(
                    "SELECT lead_id, target, source_agent, status, summary, priority, "
                    "suggested_agent, updated_at FROM leads ORDER BY updated_at DESC LIMIT 200"
                ).fetchall()
            ]
            return {"executions": executions, "findings": findings, "leads": leads}
        finally:
            conn.close()
    except sqlite3.Error as exc:
        return {"executions": [], "findings": [], "leads": [], "error": str(exc)}


@app.get("/api/reports")
def api_list_reports() -> dict[str, Any]:
    if not REPORTS_ROOT.exists():
        return {"reports": []}
    base = REPORTS_ROOT.resolve()
    items: list[dict[str, Any]] = []
    for path in sorted(base.rglob("*.md"), key=lambda p: p.stat().st_mtime, reverse=True):
        if path.is_symlink() or not path.is_file():
            continue
        rel = path.relative_to(base).as_posix()
        st = path.stat()
        items.append({
            "path": rel,
            "name": path.name,
            "group": path.parent.relative_to(base).as_posix() if path.parent != base else "default",
            "bytes": st.st_size,
            "modified_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(st.st_mtime)),
        })
    return {"reports": items}


@app.get("/api/reports/file")
def api_read_report(path: str = Query(...)) -> PlainTextResponse:
    base = REPORTS_ROOT.resolve()
    if not path or "\\" in path or path.startswith("/") or ".." in path.split("/"):
        raise HTTPException(status_code=400, detail="Invalid report path.")
    candidate = (base / path).resolve()
    if not candidate.is_relative_to(base) or candidate.is_symlink() or candidate.suffix.lower() != ".md":
        raise HTTPException(status_code=403, detail="Forbidden report path.")
    if not candidate.is_file():
        raise HTTPException(status_code=404, detail="Report not found.")
    return PlainTextResponse(candidate.read_text(encoding="utf-8", errors="replace"))


@app.get("/api/health")
def api_health() -> JSONResponse:
    return JSONResponse({"ok": True})


app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")
