"""CLI entry point for NeuroPwn MCP Server (stdio server, --mock, --check, --list-tools)."""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import os
import sys
from pathlib import Path

from mcp_server.core.artifact_manager import ArtifactManager
from mcp_server.core.audit_logger import AuditLogger
from mcp_server.core.docker_runner import (
    DockerExecutor,
    DockerRunner,
    build_docker_health_status,
)
from mcp_server.core.execution_service import ExecutionService, Executor, MockExecutor
from mcp_server.core.manifest_loader import load_manifest_file
from mcp_server.core.manifest_validator import validate_loaded_tools
from mcp_server.core.models import (
    Policies,
    ScopeConfig,
    ScopeLoadResult,
    load_scope_file,
)
from mcp_server.core.registry import Registry
from mcp_server.core.result_normalizer import ResultNormalizer
from mcp_server.core.server import collect_scope_warnings, create_mcp_server, run_stdio
from mcp_server.core.state_store import StateStore
from mcp_server.integrations import ADAPTERS

REPO_ROOT = Path(__file__).resolve().parent.parent
logger = logging.getLogger("mcp_server")


def _resolve_dir(env_name: str, default_rel: str) -> Path:
    raw = os.getenv(env_name, default_rel)
    path = Path(raw)
    return path if path.is_absolute() else (REPO_ROOT / path)


def _configure_logging(log_level: str) -> None:
    """Configure stderr logging only (stdout belongs to stdio MCP protocol)."""
    level = getattr(logging, log_level.upper(), logging.INFO)
    logging.basicConfig(
        level=level,
        stream=sys.stderr,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        force=True,
    )


def load_policies(config_dir: Path) -> Policies:
    """Load policies.json and apply optional NEUROPWN_BURP_MCP_URL override."""
    policies_path = config_dir / "policies.json"
    raw = json.loads(policies_path.read_text(encoding="utf-8"))
    policies = Policies.model_validate(raw)
    burp_override = os.getenv("NEUROPWN_BURP_MCP_URL")
    if burp_override:
        burp = policies.burp.model_copy(update={"mcp_url": burp_override})
        policies = policies.model_copy(update={"burp": burp})
    return policies


def resolve_scope_path(config_dir: Path) -> Path:
    """Resolve active scope file with strict priority (fail closed if none exist).

    1. ``NEUROPWN_SCOPE_FILE`` override (fail closed if set but missing/invalid:
       the override never falls through to another candidate).
    2. ``<config_dir>/scope.json`` (e.g. ``mcp_server/config/scope.json``).
    3. Repo-root ``config/scope.json`` fallback (legacy top-level config layout).
    4. Fail closed if none exist (the missing default path is returned so the
       caller's loader raises a scope config error).
    """
    override = os.getenv("NEUROPWN_SCOPE_FILE", "").strip()
    if override:
        path = Path(override)
        return path if path.is_absolute() else (REPO_ROOT / path)
    local = config_dir / "scope.json"
    if local.is_file():
        return local
    repo_default = REPO_ROOT / "config" / "scope.json"
    if repo_default.is_file():
        return repo_default
    return local


def load_scope(config_dir: Path) -> ScopeConfig:
    """Load active scope file (team or legacy format; fail closed if missing or invalid)."""
    return load_scope_file(resolve_scope_path(config_dir)).scope


def build_registry(config_dir: Path, policies: Policies) -> Registry:
    """Load tools.jsonl and run V1-V16 semantic validation."""
    loaded, load_issues = load_manifest_file(config_dir / "tools.jsonl")
    valid, val_issues = validate_loaded_tools(loaded, policies, adapters=ADAPTERS)
    return Registry(valid, [*load_issues, *val_issues])


def _print_scope_report(label: str, loaded: ScopeLoadResult, registry: Registry) -> None:
    scope = loaded.scope
    print(
        f"[OK] {label} valid (format={loaded.format}, engagement={scope.engagement_id}, "
        f"allowed_targets={len(scope.allowed_targets)}, "
        f"excluded_targets={len(scope.excluded_targets)}, "
        f"allowed_tools={len(scope.allowed_tools)}, "
        f"max_rate_rps={scope.max_rate_rps}, "
        f"passive_first={scope.passive_first}, "
        f"no_destructive_actions={scope.no_destructive_actions}, "
        f"allow_private_ips={scope.allow_private_ips}, "
        f"blocked_methods={scope.blocked_http_methods_without_approval})"
    )
    if loaded.ignored_keys:
        joined = ", ".join(loaded.ignored_keys)
        print(f"[INFO] Ignored team keys (server enforces stricter rules): {joined}")
    if loaded.unknown_keys:
        print(f"[WARN] Unknown scope keys ignored: {', '.join(loaded.unknown_keys)}")
    if loaded.reduced_entries:
        pairs = ", ".join(f"{src} -> {dst}" for src, dst in loaded.reduced_entries)
        print(f"[WARN] Reduced scope entries to hostnames: {pairs}")
    for warn in collect_scope_warnings(scope, registry):
        print(f"[WARN] {warn}")


def _run_check(config_dir: Path) -> int:
    """Validate policies, scope (or scope.example.json), and manifest; print report to stdout."""
    ok = True
    print("=== NeuroPwn MCP Configuration Check ===")
    try:
        policies = load_policies(config_dir)
        print(f"[OK] policies.json valid (docker.network_mode={policies.docker.network_mode})")
    except Exception as exc:  # noqa: BLE001
        print(f"[FAIL] policies.json invalid: {exc}")
        return 1

    registry = build_registry(config_dir, policies)

    explicit_env = bool(os.getenv("NEUROPWN_SCOPE_FILE", "").strip())
    scope_file = resolve_scope_path(config_dir)
    example_file = config_dir / "scope.example.json"
    if scope_file.exists() or explicit_env:
        try:
            loaded_scope = load_scope_file(scope_file)
            _print_scope_report(scope_file.name, loaded_scope, registry)
        except Exception as exc:  # noqa: BLE001
            print(f"[FAIL] {scope_file.name} invalid: {exc}")
            ok = False
    elif example_file.exists():
        try:
            loaded_scope = load_scope_file(example_file)
            print("[INFO] scope.json not present; checking scope.example.json:")
            _print_scope_report("scope.example.json", loaded_scope, registry)
        except Exception as exc:  # noqa: BLE001
            print(f"[FAIL] scope.example.json invalid: {exc}")
            ok = False
    else:
        print("[FAIL] neither scope.json nor scope.example.json found")
        ok = False

    all_tools = registry.all()
    enabled_tools = registry.enabled()
    print(f"[INFO] Manifest tools loaded={len(all_tools)}, enabled={len(enabled_tools)}")
    for item in all_tools:
        m = item.manifest
        print(f"  - {m.name} (kind={m.kind.value}, opsec={m.opsec.value}, enabled={m.enabled})")

    if registry.issues:
        ok = False
        print(f"[FAIL] Manifest issues ({len(registry.issues)}):")
        for issue in registry.issues:
            print(f"  - {issue.message}")
    else:
        print("[OK] tools.jsonl clean (0 manifest issues)")

    return 0 if ok else 1


def _run_list_tools(config_dir: Path) -> int:
    try:
        policies = load_policies(config_dir)
    except Exception as exc:  # noqa: BLE001
        print(f"Error loading policies.json: {exc}")
        return 1

    registry = build_registry(config_dir, policies)
    allowed: set[str] | None = None
    scope_path = resolve_scope_path(config_dir)
    if scope_path.exists() or bool(os.getenv("NEUROPWN_SCOPE_FILE", "").strip()):
        try:
            allowed = set(load_scope(config_dir).allowed_tools)
        except Exception as exc:  # noqa: BLE001
            print(f"Error loading {scope_path.name}: {exc}")
            return 1

    print("neuropwn_status (builtin)")
    for item in registry.enabled():
        m = item.manifest
        scope_note = ""
        if allowed is not None:
            scope_note = " [in-scope]" if m.name in allowed else " [filtered-by-scope]"
        print(f"{m.name} ({m.kind.value}, opsec={m.opsec.value}){scope_note}")

    if registry.issues:
        print(f"\nManifest issues ({len(registry.issues)}):")
        for issue in registry.issues:
            print(f"  - {issue.message}")
        return 1
    return 0


def build_executors(
    mock_mode: bool,
    *,
    docker_runner: DockerRunner | None = None,
    artifacts: ArtifactManager | None = None,
) -> dict[str, Executor]:
    """Build runtime executors dictionary (MockExecutor in --mock, DockerExecutor otherwise)."""
    if not mock_mode:
        executors: dict[str, Executor] = {}
        if docker_runner is not None:
            executors["docker"] = DockerExecutor(docker_runner, artifacts)
        return executors
    fixtures_dir = REPO_ROOT / "mcp_server" / "tests" / "fixtures" / "mock"
    mock_exec = MockExecutor(fixtures_dir)
    executors = {"docker": mock_exec, "burp": mock_exec}
    for adapter_name in ADAPTERS:
        executors[adapter_name] = mock_exec
    return executors


def main(argv: list[str] | None = None) -> int:
    """Parse CLI options and run check, list-tools, or stdio MCP server."""
    parser = argparse.ArgumentParser(
        prog="python -m mcp_server.main",
        description="NeuroPwn Custom MCP Server",
    )
    parser.add_argument(
        "--mock",
        action="store_true",
        help="Run with MockExecutor reading tests/fixtures/mock/*.json",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Validate manifest, scope, and policies, print report, and exit",
    )
    parser.add_argument(
        "--list-tools",
        action="store_true",
        help="Print enabled tools and exit",
    )
    parser.add_argument(
        "--transport",
        choices=["stdio"],
        default="stdio",
        help="MCP transport protocol (only stdio is supported)",
    )
    args = parser.parse_args(argv)

    config_dir = _resolve_dir("NEUROPWN_CONFIG_DIR", "mcp_server/config")
    storage_dir = _resolve_dir("NEUROPWN_STORAGE_DIR", "mcp_server/storage")
    log_level = os.getenv("NEUROPWN_LOG_LEVEL", "INFO")

    if args.check:
        return _run_check(config_dir)
    if args.list_tools:
        return _run_list_tools(config_dir)

    _configure_logging(log_level)
    mock_mode = bool(args.mock or os.getenv("NEUROPWN_MOCK") == "1")

    try:
        policies = load_policies(config_dir)
    except Exception:
        logger.exception("Failed to load policies.json on startup")
        return 1

    registry = build_registry(config_dir, policies)
    if registry.issues:
        for issue in registry.issues:
            logger.warning("Manifest issue: %s", issue.message)

    state_store = StateStore(storage_dir / "state" / "state.db")
    audit_logger = AuditLogger(storage_dir / "audit_logs" / "audit.jsonl")
    artifact_manager = ArtifactManager(storage_dir, policies)
    normalizer = ResultNormalizer()

    docker_runner: DockerRunner | None = None
    docker_health_fn = None
    if not mock_mode:
        runner = DockerRunner(lambda: load_policies(config_dir))
        runner.cleanup_orphans()
        docker_runner = runner

        def _docker_health() -> dict[str, object]:
            return build_docker_health_status(runner, registry)

        docker_health_fn = _docker_health

    service = ExecutionService(
        registry=registry,
        executors=build_executors(
            mock_mode,
            docker_runner=docker_runner,
            artifacts=artifact_manager,
        ),
        scope_loader=lambda: load_scope(config_dir),
        policies_loader=lambda: load_policies(config_dir),
        state_store=state_store,
        audit=audit_logger,
        artifacts=artifact_manager,
        normalizer=normalizer,
        mock_mode=mock_mode,
    )
    server = create_mcp_server(
        registry=registry,
        execution_service=service,
        scope_loader=lambda: load_scope(config_dir),
        policies_loader=lambda: load_policies(config_dir),
        normalizer=normalizer,
        docker_health=docker_health_fn,
        mock_mode=mock_mode,
    )

    logger.info(
        "Starting NeuroPwn MCP Server (transport=%s, mock=%s, tools=%d)",
        args.transport,
        mock_mode,
        len(registry.enabled()),
    )
    try:
        asyncio.run(run_stdio(server))
    finally:
        state_store.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
