"""Inspect local presence and non-root user config for enabled Docker tool images."""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from mcp_server.core.manifest_loader import load_manifest_file  # noqa: E402
from mcp_server.core.manifest_validator import validate_loaded_tools  # noqa: E402
from mcp_server.core.models import ToolKind  # noqa: E402
from mcp_server.integrations import ADAPTERS  # noqa: E402
from mcp_server.main import load_policies  # noqa: E402


def _resolve_dir(env_name: str, default_rel: str, override: Path | None) -> Path:
    if override is not None:
        return override if override.is_absolute() else (REPO_ROOT / override)
    raw = os.getenv(env_name, default_rel)
    path = Path(raw)
    return path if path.is_absolute() else (REPO_ROOT / path)


def _extract_config_user(stdout: str) -> tuple[bool, str]:
    """Parse docker image inspect JSON to inspect Config.User safely."""
    text = stdout.strip()
    if not text:
        return False, ""
    try:
        payload = json.loads(text)
    except json.JSONDecodeError:
        return False, ""
    item = payload[0] if isinstance(payload, list) and payload else payload
    if not isinstance(item, dict):
        return False, ""
    config = item.get("Config")
    if not isinstance(config, dict):
        return False, ""
    user = config.get("User")
    return True, (user if isinstance(user, str) else "").strip()


def _is_root_user(user_str: str) -> bool:
    return user_str == "" or user_str in {"0", "root"} or user_str.startswith("0:")


def check_images(*, config_dir: Path) -> int:
    """Inspect all enabled Docker tool images and return 1 if any are missing/unavailable."""
    try:
        policies = load_policies(config_dir)
    except Exception as exc:  # noqa: BLE001
        print(f"[FAIL] Cannot load policies.json: {exc}")
        return 1

    loaded, load_issues = load_manifest_file(config_dir / "tools.jsonl")
    valid, val_issues = validate_loaded_tools(loaded, policies, adapters=ADAPTERS)
    for issue in [*load_issues, *val_issues]:
        print(f"[WARN] Manifest issue: {issue.message}")

    docker_tools = [
        item.manifest
        for item in valid
        if item.manifest.enabled and item.manifest.kind == ToolKind.DOCKER and item.manifest.image
    ]

    if not docker_tools:
        print("No enabled Docker tools declared in tools.jsonl.")
        return 0

    docker_bin = policies.docker.bin
    any_missing = False

    print("=== NeuroPwn Docker Image Check ===")
    for manifest in docker_tools:
        image = manifest.image or ""
        try:
            proc = subprocess.run(  # noqa: S603
                [docker_bin, "image", "inspect", image],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
        except FileNotFoundError:
            print(f"[MISSING] {manifest.name}: {image} (docker binary '{docker_bin}' not found)")
            any_missing = True
            continue
        except (OSError, subprocess.SubprocessError) as exc:
            print(f"[MISSING] {manifest.name}: {image} (docker inspect failed: {exc})")
            any_missing = True
            continue

        if proc.returncode != 0:
            err_line = next(
                (ln.strip() for ln in (proc.stderr or proc.stdout).splitlines() if ln.strip()),
                "image not found",
            )
            print(f"[MISSING] {manifest.name}: {image} ({err_line})")
            any_missing = True
            continue

        print(f"[PRESENT] {manifest.name}: {image}")
        parsed, cfg_user = _extract_config_user(proc.stdout)
        if parsed and _is_root_user(cfg_user):
            label = repr(cfg_user) if cfg_user else "<empty>"
            print(
                f"  [WARN] Image {image} has Config.User={label} (runs as root by default; "
                "container still overridden at runtime by policies.docker.user)"
            )

    return 1 if any_missing else 0


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint for inspecting enabled Docker tool images."""
    parser = argparse.ArgumentParser(
        prog="python scripts/check_images.py",
        description="Verify enabled Docker tool images exist locally via docker image inspect.",
    )
    parser.add_argument("--config-dir", type=Path, default=None, help="Override config directory")
    args = parser.parse_args(argv)

    config_dir = _resolve_dir("NEUROPWN_CONFIG_DIR", "mcp_server/config", args.config_dir)
    return check_images(config_dir=config_dir)


if __name__ == "__main__":
    raise SystemExit(main())
