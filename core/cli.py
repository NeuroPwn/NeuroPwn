from __future__ import annotations

import argparse
import fnmatch
import json
import sys
from pathlib import Path
from typing import Any, Dict, Optional, Tuple
from urllib.parse import urlparse

from .agent_loader import AgentLoadError, AgentLoader
from .brain import LLMClient, LLMError, SchemaRegistry
from .orchestrator import GlobalState, LeadBoardBridge, MemoryBridge, Orchestrator

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_SCOPE = PROJECT_ROOT / "config" / "scope.json"
DEFAULT_SCHEMAS = PROJECT_ROOT / "config" / "output_schemas.json"
DEFAULT_AGENTS = PROJECT_ROOT / "agents"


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
            raise ScopeError(f"scope field '{key}' must be a non-empty list of strings")
    if not scope["in_scope"]:
        raise ScopeError("scope field 'in_scope' must not be empty")
    rules = scope.get("rules")
    if rules is not None and not isinstance(rules, dict):
        raise ScopeError("scope field 'rules' must be an object")
    return scope


def _target_host(target: str) -> str:
    parsed = urlparse(target if "://" in target else f"//{target}", scheme="")
    return (parsed.hostname or target.split("/")[0].split(":")[0]).lower()


def target_in_scope(target: str, scope: Dict[str, Any]) -> Tuple[bool, str]:
    """out_of_scope patterns win over in_scope; matching is fnmatch on host and target."""
    host = _target_host(target)
    for pattern in scope["out_of_scope"]:
        pat = pattern.lower()
        if fnmatch.fnmatch(host, pat) or fnmatch.fnmatch(target.lower(), pat):
            return False, f"target '{target}' matches out_of_scope pattern '{pattern}'"
    for pattern in scope["in_scope"]:
        pat = pattern.lower()
        if fnmatch.fnmatch(host, pat) or fnmatch.fnmatch(target.lower(), pat):
            return True, f"target '{target}' matches in_scope pattern '{pattern}'"
    return False, f"target '{target}' (host '{host}') matches no in_scope pattern"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="neuropwn",
        description="NeuroPwn — local multi-agent VAPT orchestrator")
    parser.add_argument("--target", help="engagement target (default: scope.json 'target')")
    parser.add_argument("--task", default=None, help="kickoff instruction for the operator")
    parser.add_argument("--scope", type=Path, default=DEFAULT_SCOPE, help="path to scope.json")
    parser.add_argument("--agents", type=Path, default=DEFAULT_AGENTS, help="agents directory")
    parser.add_argument("--schemas", type=Path, default=DEFAULT_SCHEMAS,
                        help="path to output_schemas.json")
    parser.add_argument("--db", default="data/findings.db", help="findings DB path")
    parser.add_argument("--cve-db", default=None, help="CVE knowledge-base path (cve_rag_search)")
    parser.add_argument("--mock-llm", action="store_true",
                        help="force deterministic mock LLM (no model server)")
    parser.add_argument("--approve-all", action="store_true",
                        help="auto-approve LOUD tool delegations (lab automation only)")
    parser.add_argument("--max-cycles", type=int, default=12, help="supervisor cycle limit")
    return parser


def _approval_callback(approve_all: bool):
    if approve_all:
        return lambda agent, delegation: True
    if sys.stdin.isatty():
        def _ask(agent: str, delegation: Dict[str, Any]) -> bool:
            prompt = (f"[approval] {agent} requests a LOUD/state-changing action "
                      f"for task: {str(delegation.get('task'))[:120]!r}. Proceed? [y/N] ")
            return input(prompt).strip().lower() in ("y", "yes")
        return _ask
    return None


def main(argv: Optional[list] = None) -> int:
    args = build_parser().parse_args(argv)

    try:
        scope = load_scope(args.scope)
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

    try:
        loader = AgentLoader(args.agents)
        brain = LLMClient(mode="mock" if args.mock_llm else None,
                          schema_registry=SchemaRegistry(args.schemas))
        state = GlobalState(target, scope)
        memory = MemoryBridge(args.db)
        leads = LeadBoardBridge(args.db)
        orchestrator = Orchestrator(
            loader, brain, state, memory=memory, leads=leads,
            approval_callback=_approval_callback(args.approve_all),
            cve_db_path=args.cve_db, max_cycles=args.max_cycles)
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

    print(json.dumps(result, indent=2, ensure_ascii=False, default=str))
    return 0


if __name__ == "__main__":
    sys.exit(main())
