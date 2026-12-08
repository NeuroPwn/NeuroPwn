"""Out-of-band human CLI to list, inspect, approve, or deny pending approvals."""

from __future__ import annotations

import argparse
import getpass
import os
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from mcp_server.core.approval_manager import ApprovalError, ApprovalManager  # noqa: E402
from mcp_server.core.models import (  # noqa: E402
    ApprovalPolicy,
    ScopeConfig,
    ScopeConfigError,
    load_scope,
)
from mcp_server.core.state_store import StateStore  # noqa: E402


def _resolve_dir(env_name: str, default_rel: str) -> Path:
    """Mirror mcp_server/main.py::_resolve_dir (NEUROPWN_STORAGE_DIR default: mcp_server/storage)."""
    raw = os.getenv(env_name, default_rel)
    path = Path(raw)
    return path if path.is_absolute() else (REPO_ROOT / path)


def _load_scope_for_cli(config_dir: Path) -> ScopeConfig:
    """Resolve scope with the same priority as mcp_server/main.py:
    1. NEUROPWN_SCOPE_FILE (fail closed if set but missing/invalid),
    2. <config_dir>/scope.json (mcp_server/config/scope.json),
    3. repo-root config/scope.json,
    4. config_dir/scope.example.json, else a deny-all scope (fail closed)."""
    env_scope = os.getenv("NEUROPWN_SCOPE_FILE", "").strip()
    if env_scope:
        p = Path(env_scope)
        path = p if p.is_absolute() else (REPO_ROOT / p)
        return load_scope(path)
    candidates = [
        config_dir / "scope.json",
        REPO_ROOT / "config" / "scope.json",
        config_dir / "scope.example.json",
    ]
    for candidate in candidates:
        if candidate.is_file():
            return load_scope(candidate)
    return ScopeConfig(
        schema_version=1,
        engagement_id="default",
        allowed_targets=[],
        max_rate_rps=1,
        approval=ApprovalPolicy(),
    )


def build_manager() -> tuple[ApprovalManager, StateStore]:
    """Instantiate StateStore and ApprovalManager using server env configuration."""
    storage_dir = _resolve_dir("NEUROPWN_STORAGE_DIR", "mcp_server/storage")
    config_dir = _resolve_dir("NEUROPWN_CONFIG_DIR", "mcp_server/config")
    store = StateStore(storage_dir / "state" / "state.db")
    scope_cfg = _load_scope_for_cli(config_dir)
    return ApprovalManager(store, scope_cfg), store


def main(argv: list[str] | None = None) -> int:
    """CLI entry point for human approval workflow."""
    parser = argparse.ArgumentParser(
        prog="approve.py",
        description="Manage out-of-band human approvals for NeuroPwn MCP Server.",
    )
    parser.add_argument(
        "--by",
        dest="decided_by",
        default=getpass.getuser(),
        help="Approver name recorded in state.db (default: current OS user)",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    list_cmd = sub.add_parser("list", help="List approval requests")
    list_cmd.add_argument("--all", action="store_true", help="Include decided and expired records")

    show_cmd = sub.add_parser("show", help="Show full details of an approval request")
    show_cmd.add_argument("approval_id", help="Approval ID (e.g., appr-1a2b3c4d)")

    appr_cmd = sub.add_parser("approve", help="Approve a pending request")
    appr_cmd.add_argument("approval_id", help="Approval ID")
    appr_cmd.add_argument("--by", dest="sub_decided_by", default=None, help="Approver name")

    deny_cmd = sub.add_parser("deny", help="Deny a pending request")
    deny_cmd.add_argument("approval_id", help="Approval ID")
    deny_cmd.add_argument("--by", dest="sub_decided_by", default=None, help="Approver name")

    args = parser.parse_args(argv)
    decided_by = getattr(args, "sub_decided_by", None) or args.decided_by

    try:
        manager, store = build_manager()
    except (ScopeConfigError, OSError) as exc:
        print(f"Error: scope configuration unavailable (fail closed): {exc}")
        return 2
    try:
        if args.command == "list":
            rows = manager.list(include_all=args.all)
            if not rows:
                print("No matching approval requests.")
                return 0
            for row in rows:
                print(
                    f"{row['approval_id']}  state={row['state']}  "
                    f"tool={row['tool']}  engagement={row['engagement_id']}  "
                    f"expires={row['expires_at']}"
                )
            return 0

        if args.command == "show":
            row = manager.show(args.approval_id)
            if row is None:
                print(f"Error: approval {args.approval_id!r} not found.")
                return 1
            print(f"approval_id : {row['approval_id']}")
            print(f"state       : {row['state']}")
            print(f"engagement  : {row['engagement_id']}")
            print(f"tool        : {row['tool']}")
            print(f"fingerprint : {row['fingerprint']}")
            print(f"inputs      : {row['inputs_json']}")
            print(f"created_at  : {row['created_at']}")
            print(f"expires_at  : {row['expires_at']}")
            print(f"decided_by  : {row['decided_by']}")
            print(f"decided_at  : {row['decided_at']}")
            print(f"consumed_at : {row['consumed_at']}")
            return 0

        if args.command == "approve":
            try:
                updated = manager.approve(args.approval_id, decided_by=decided_by)
            except ApprovalError as exc:
                print(f"Error: {exc}")
                return 1
            print(
                f"Approved {updated['approval_id']} for tool={updated['tool']} "
                f"by {updated['decided_by']} (expires {updated['expires_at']})"
            )
            return 0

        if args.command == "deny":
            try:
                updated = manager.deny(args.approval_id, decided_by=decided_by)
            except ApprovalError as exc:
                print(f"Error: {exc}")
                return 1
            print(f"Denied {updated['approval_id']} by {updated['decided_by']}")
            return 0

        return 1
    finally:
        store.close()


if __name__ == "__main__":
    raise SystemExit(main())
