"""Build Docker tool images declared with `image_build` in tools.jsonl."""

from __future__ import annotations

import argparse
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


def build_images(
    *,
    config_dir: Path,
    repo_root: Path,
    only_tool: str | None = None,
    no_cache: bool = False,
) -> int:
    """Validate manifests, locate Dockerfiles, and build enabled tool images."""
    try:
        policies = load_policies(config_dir)
    except Exception as exc:  # noqa: BLE001
        print(f"[FAIL] Cannot load policies.json: {exc}")
        return 1

    loaded, load_issues = load_manifest_file(config_dir / "tools.jsonl")
    valid, val_issues = validate_loaded_tools(loaded, policies, adapters=ADAPTERS)
    for issue in [*load_issues, *val_issues]:
        print(f"[WARN] Skipped invalid manifest entry: {issue.message}")

    candidates = [
        item.manifest
        for item in valid
        if item.manifest.enabled
        and item.manifest.kind == ToolKind.DOCKER
        and item.manifest.image is not None
        and item.manifest.image_build is not None
    ]

    if only_tool is not None:
        candidates = [m for m in candidates if m.name == only_tool]
        if not candidates:
            print(
                f"[FAIL] Tool '{only_tool}' not found among enabled Docker tools with image_build."
            )
            return 1

    if not candidates:
        print("No enabled Docker tools with image_build found.")
        return 0

    root_resolved = repo_root.resolve()
    targets: list[tuple[str, str, Path]] = []
    seen_builds: set[tuple[str, Path]] = set()
    for manifest in candidates:
        if manifest.image is None or manifest.image_build is None:
            continue
        raw_ctx = Path(manifest.image_build)
        context_dir = (
            raw_ctx.resolve() if raw_ctx.is_absolute() else (root_resolved / raw_ctx).resolve()
        )
        try:
            context_dir.relative_to(root_resolved)
        except ValueError:
            print(
                f"[FAIL] Refusing image_build path outside repo root for '{manifest.name}': "
                f"{manifest.image_build}"
            )
            return 1

        dockerfile = context_dir / "Dockerfile"
        if not dockerfile.is_file():
            print(
                f"[FAIL] Missing Dockerfile for '{manifest.name}': expected {dockerfile}"
            )
            return 1

        key = (manifest.image, context_dir)
        if key not in seen_builds:
            seen_builds.add(key)
            targets.append((manifest.name, manifest.image, context_dir))

    docker_bin = policies.docker.bin
    built_images: list[str] = []
    for tool_name, image, context_dir in targets:
        cmd = [docker_bin, "build"]
        if no_cache:
            cmd.append("--no-cache")
        cmd.extend(["-t", image, str(context_dir)])
        print(f"Building '{tool_name}' -> {image} ...")
        try:
            proc = subprocess.run(cmd, check=False)  # noqa: S603
        except FileNotFoundError:
            print(f"[FAIL] Docker binary not found: '{docker_bin}'")
            return 1
        except (OSError, subprocess.SubprocessError) as exc:
            print(f"[FAIL] Failed running docker build for {image}: {exc}")
            return 1

        if proc.returncode != 0:
            print(f"[FAIL] docker build exited {proc.returncode} for {image}")
            return 1
        built_images.append(image)

    print("\nBuilt images:")
    for img in built_images:
        print(f"  - {img}")
    return 0


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint for building enabled Docker tool images."""
    parser = argparse.ArgumentParser(
        prog="python scripts/build_images.py",
        description="Build Docker images referenced by enabled tools in tools.jsonl.",
    )
    parser.add_argument("--only", dest="only_tool", default=None, help="Build only this tool")
    parser.add_argument(
        "--no-cache",
        action="store_true",
        help="Pass --no-cache to docker build",
    )
    parser.add_argument("--config-dir", type=Path, default=None, help="Override config directory")
    parser.add_argument("--repo-root", type=Path, default=REPO_ROOT, help="Override repo root")
    args = parser.parse_args(argv)

    config_dir = _resolve_dir("NEUROPWN_CONFIG_DIR", "mcp_server/config", args.config_dir)
    return build_images(
        config_dir=config_dir,
        repo_root=args.repo_root,
        only_tool=args.only_tool,
        no_cache=bool(args.no_cache),
    )


if __name__ == "__main__":
    raise SystemExit(main())
