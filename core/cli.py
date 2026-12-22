from __future__ import annotations

import argparse
import fnmatch
import ipaddress
import json
import os
import sys
from pathlib import Path
from typing import Any, Dict, Optional, Tuple
from urllib.parse import urlparse

from .agent_loader import AgentLoadError, AgentLoader
from .brain import LLMClient, LLMError, SchemaRegistry
from .orchestrator import GlobalState, LeadBoardBridge, MemoryBridge, Orchestrator

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_SCOPE = PROJECT_ROOT / "config" / "scope.json"
MCP_LOCAL_SCOPE = PROJECT_ROOT / "mcp_server" / "config" / "scope.json"
MCP_EXAMPLE_SCOPE = PROJECT_ROOT / "mcp_server" / "config" / "scope.example.json"
DEFAULT_SCHEMAS = PROJECT_ROOT / "config" / "output_schemas.json"
DEFAULT_AGENTS = PROJECT_ROOT / "agents"


def _load_dotenv(dotenv_path: Optional[Path] = None) -> None:
    """Load key=value pairs from .env into os.environ without overriding existing vars."""
    path = dotenv_path or (PROJECT_ROOT / ".env")
    if not path.is_file():
        return
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return
    for raw in lines:
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        if line.startswith("export "):
            line = line[7:].strip()
        key, val = line.split("=", 1)
        key = key.strip()
        val = val.strip()
        if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
            val = val[1:-1]
        if key and key not in os.environ:
            os.environ[key] = val


class ScopeError(RuntimeError):
    pass


def load_scope(path: Path) -> Dict[str, Any]:
    """Load config/scope.json and validate the fields core depends on."""
    try:
        scope = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise ScopeError(f"scope file not found: {path}") from exc
    except json.JSONDecodeError as exc:
        raise ScopeError(f"scope file is not valid JSON ({path}): {exc}") from exc
    if not isinstance(scope, dict):
        raise ScopeError(f"scope file must be a JSON object: {path}")
    for key in ("in_scope", "out_of_scope"):
        value = scope.get(key)
        if not isinstance(value, list) or not all(isinstance(v, str) and v for v in value):
            raise ScopeError(f"scope field '{key}' must be a list of non-empty strings")
    if not scope["in_scope"]:
        raise ScopeError("scope field 'in_scope' must not be empty")
    rules = scope.get("rules")
    if rules is not None and not isinstance(rules, dict):
        raise ScopeError("scope field 'rules' must be an object")
    return scope


def _parse_ip_unmapped(value: str) -> Optional[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    try:
        ip_obj = ipaddress.ip_address(value.strip("[]"))
    except ValueError:
        return None
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        return ip_obj.ipv4_mapped
    return ip_obj


def _target_host(target: str) -> str:
    stripped = target.strip()
    if not stripped:
        return ""
    if "://" not in stripped:
        candidate = stripped.strip("[]")
        try:
            ipaddress.ip_address(candidate)
            return candidate.lower()
        except ValueError:
            pass
    parsed = urlparse(stripped if "://" in stripped else f"//{stripped}", scheme="")
    return (parsed.hostname or stripped.split("/")[0].split(":")[0]).rstrip(".").lower()


def _pattern_matches_target(host: str, target_low: str, pattern: str) -> bool:
    pat = pattern.strip().lower()
    if not pat:
        return False
    if "/" in pat and "://" not in pat:
        try:
            net = ipaddress.ip_network(pat, strict=False)
            ip_val = _parse_ip_unmapped(host)
            return ip_val is not None and ip_val.version == net.version and ip_val in net
        except ValueError:
            pass
    pat_ip = _parse_ip_unmapped(pat)
    host_ip = _parse_ip_unmapped(host)
    if pat_ip is not None or host_ip is not None:
        return pat_ip is not None and host_ip is not None and pat_ip == host_ip
    pat_host = pat.rstrip(".")
    if pat_host.startswith("*.") and "/" not in pat_host:
        suffix = pat_host[2:]
        return bool(suffix) and host != suffix and host.endswith("." + suffix)
    return host == pat_host or fnmatch.fnmatch(host, pat_host) or fnmatch.fnmatch(target_low, pat)


def target_in_scope(target: str, scope: Dict[str, Any]) -> Tuple[bool, str]:
    """out_of_scope patterns win over in_scope; supports hostnames, wildcards, IPs, and CIDRs."""
    host = _target_host(target)
    if not host:
        return False, f"target '{target}' has an empty host"
    target_low = target.lower()
    for pattern in scope["out_of_scope"]:
        if _pattern_matches_target(host, target_low, pattern):
            return False, f"target '{target}' matches out_of_scope pattern '{pattern}'"
    for pattern in scope["in_scope"]:
        if _pattern_matches_target(host, target_low, pattern):
            return True, f"target '{target}' matches in_scope pattern '{pattern}'"
    return False, f"target '{target}' (host '{host}') matches no in_scope pattern"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="neuropwn",
        description="NeuroPwn — local multi-agent VAPT orchestrator")
    parser.add_argument("--target", help="engagement target (default: scope.json 'target')")
    parser.add_argument("--task", default=None, help="kickoff instruction for the operator")
    parser.add_argument("--scope", type=Path, default=None,
                        help="path to scope.json (default: $NEUROPWN_SCOPE_FILE, "
                             "else config/scope.json)")
    parser.add_argument("--agents", type=Path, default=DEFAULT_AGENTS, help="agents directory")
    parser.add_argument("--schemas", type=Path, default=DEFAULT_SCHEMAS,
                        help="path to output_schemas.json")
    parser.add_argument("--db", default="data/findings.db", help="findings DB path")
    parser.add_argument("--cve-db", default=None, help="CVE knowledge-base path (cve_rag_search)")
    parser.add_argument("--mock-llm", action="store_true",
                        help="force deterministic mock LLM (no model server)")
    parser.add_argument("--llm-mode", default=None,
                        help="LLM mode override (mock|local|api|openai|gemini|openrouter|groq|deepseek|nvidia|anthropic)")
    parser.add_argument("--llm-base-url", default=None,
                        help="LLM base URL override (e.g. http://localhost:11434/v1)")
    parser.add_argument("--llm-model", default=None,
                        help="LLM model identifier override")
    parser.add_argument("--rag-mode", choices=["remote", "local", "sqlite", "disabled", "none", "off"], default=None,
                        help="RAG backend mode (disabled = skip CVE/RAG lookups; sqlite = local FTS5 cache; remote = Tailscale HTTPS API)")
    parser.add_argument("--rag-api-url", default=None,
                        help="Remote Tailscale RAG HTTPS URL when --rag-mode=remote")
    parser.add_argument("--approve-all", action="store_true",
                        help="auto-confirm out-of-band approvals for unattended "
                             "--mock-llm lab automation only (never a live MCP bypass)")
    parser.add_argument("--max-cycles", type=int, default=12, help="supervisor cycle limit")
    parser.add_argument("--quiet", action="store_true",
                        help="suppress live per-turn progress logs on stderr")
    return parser


def _approval_callback(approve_all: bool):
    if approve_all:
        return lambda agent, delegation, approval_id=None: True
    if sys.stdin.isatty():
        def _ask(agent: str, delegation: Dict[str, Any],
                 approval_id: Optional[str] = None) -> bool:
            ref = f" {approval_id}" if approval_id else ""
            prompt = (
                f"[approval] {agent} is blocked on a LOUD/state-changing action "
                f"(approval_id{ref or ' unknown'}) for task: "
                f"{str(delegation.get('task'))[:120]!r}.\n"
                f"[approval] Has a human approved it out-of-band via "
                f"scripts/approve.py{ref}? [y/N] "
            )
            return input(prompt).strip().lower() in ("y", "yes")
        return _ask
    return None


def resolve_scope_path(cli_scope: Optional[Path]) -> Path:
    """Unified scope lookup chain across CLI, approve.py, and MCP server:
    1. Explicit --scope
    2. $NEUROPWN_SCOPE_FILE (fail closed if set)
    3. mcp_server/config/scope.json (if present)
    4. config/scope.json (repo default)
    5. mcp_server/config/scope.example.json (fallback if config/scope.json removed)"""
    if cli_scope is not None:
        return cli_scope
    env_scope = os.getenv("NEUROPWN_SCOPE_FILE", "").strip()
    if env_scope:
        path = Path(env_scope)
        return path if path.is_absolute() else (PROJECT_ROOT / path)
    if MCP_LOCAL_SCOPE.is_file():
        return MCP_LOCAL_SCOPE
    if DEFAULT_SCOPE.is_file():
        return DEFAULT_SCOPE
    if MCP_EXAMPLE_SCOPE.is_file():
        return MCP_EXAMPLE_SCOPE
    return DEFAULT_SCOPE


def _effective_approve_all(approve_all: bool, mock_llm: bool) -> bool:
    """--approve-all only auto-confirms out-of-band approvals in offline
    --mock-llm lab runs; it never bypasses live MCP approval (CONTRACTS.md §4)."""
    if approve_all and not mock_llm:
        print("[approval] --approve-all is restricted to offline --mock-llm lab "
              "testing; ignoring it. Live MCP approvals stay human-only and "
              "out-of-band via scripts/approve.py.", file=sys.stderr)
        return False
    return bool(approve_all)


def main(argv: Optional[list] = None) -> int:
    _load_dotenv()
    args = build_parser().parse_args(argv)

    if args.rag_mode:
        os.environ["RAG_MODE"] = args.rag_mode
    if args.rag_api_url:
        os.environ["RAG_API_URL"] = args.rag_api_url

    effective_mock_llm = bool(args.mock_llm or (args.llm_mode and args.llm_mode.lower() == "mock"))
    approve_all = _effective_approve_all(args.approve_all, effective_mock_llm)

    resolved_scope_path = resolve_scope_path(args.scope)
    try:
        scope = load_scope(resolved_scope_path)
    except ScopeError as exc:
        print(f"[scope] {exc}", file=sys.stderr)
        return 2

    target = (args.target or scope.get("target") or "").strip()
    if not target:
        print("[scope] no target: pass --target or set 'target' in scope.json", file=sys.stderr)
        return 2
    ok, reason = target_in_scope(target, scope)
    if not ok:
        print(f"[scope] ABORT: {reason}", file=sys.stderr)
        return 2
    print(f"[scope] {reason}", file=sys.stderr)

    # Keep spawned MCP server bridge aligned on the exact same scope file.
    mcp_bridge_server = None
    try:
        from mcp_server import server as mcp_bridge_server  # type: ignore
        mcp_bridge_server.configure_bridge(scope_file=resolved_scope_path.resolve())
    except Exception as exc:
        print(f"[mcp] warning: could not pre-configure MCP bridge: {exc}", file=sys.stderr)

    llm_mode = "mock" if args.mock_llm else args.llm_mode
    try:
        loader = AgentLoader(args.agents)
        brain = LLMClient(
            mode=llm_mode,
            base_url=args.llm_base_url,
            model=args.llm_model,
            schema_registry=SchemaRegistry(args.schemas),
        )
        state = GlobalState(target, scope)
        memory = MemoryBridge(args.db)
        leads = LeadBoardBridge(args.db)
        orchestrator = Orchestrator(
            loader, brain, state, memory=memory, leads=leads,
            approval_callback=_approval_callback(approve_all),
            cve_db_path=args.cve_db, max_cycles=args.max_cycles,
            verbose=not args.quiet,
            rag_mode=args.rag_mode or os.environ.get("RAG_MODE"))
    except (AgentLoadError, LLMError) as exc:
        print(f"[init] {exc}", file=sys.stderr)
        return 2

    try:
        result = orchestrator.run(kickoff_task=args.task)
    except KeyboardInterrupt:
        print("[run] interrupted", file=sys.stderr)
        return 3
    except Exception as exc:
        print(f"[run] failed: {exc}", file=sys.stderr)
        return 3
    finally:
        if mcp_bridge_server is not None:
            try:
                mcp_bridge_server.shutdown_bridge()
            except Exception as exc:
                print(f"[mcp] warning: failed shutting down MCP bridge: {exc}", file=sys.stderr)

    print(json.dumps(result, indent=2, ensure_ascii=False, default=str))
    return 0


if __name__ == "__main__":
    sys.exit(main())
