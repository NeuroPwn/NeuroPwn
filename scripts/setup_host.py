"""Host preflight setup and verification script (non-destructive, never needs root)."""

from __future__ import annotations

import argparse
import importlib
import importlib.metadata
import os
import shutil
import subprocess
import sys
import tomllib
from dataclasses import dataclass
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from mcp_server.main import load_policies  # noqa: E402

STORAGE_SUBDIRS = ("results", "evidence", "audit_logs", "state")


@dataclass(frozen=True)
class CheckRow:
    """Single check result rendered in the PASS/FAIL table."""

    name: str
    passed: bool
    detail: str


def _resolve_dir(env_name: str, default_rel: str, override: Path | None) -> Path:
    if override is not None:
        return override if override.is_absolute() else (REPO_ROOT / override)
    raw = os.getenv(env_name, default_rel)
    path = Path(raw)
    return path if path.is_absolute() else (REPO_ROOT / path)


def read_pinned_mcp_version(pyproject_path: Path) -> str | None:
    """Extract the exact `mcp==<version>` pin from pyproject.toml."""
    if not pyproject_path.is_file():
        return None
    data = tomllib.loads(pyproject_path.read_text(encoding="utf-8"))
    deps = data.get("project", {}).get("dependencies", [])
    for item in deps:
        if isinstance(item, str):
            stripped = item.strip()
            if stripped.startswith("mcp=="):
                return stripped.split("==", 1)[1].strip()
    return None


def _check_python(version_info: tuple[int, int, int]) -> CheckRow:
    ver_str = f"{version_info[0]}.{version_info[1]}.{version_info[2]}"
    ok = version_info >= (3, 11, 0)
    detail = f"{ver_str} (>= 3.11 required)"
    return CheckRow("Python version", ok, detail)


def _check_mcp_sdk(pyproject_path: Path) -> CheckRow:
    pinned = read_pinned_mcp_version(pyproject_path)
    try:
        importlib.import_module("mcp")
        importlib.import_module("mcp.server.lowlevel")
        installed = importlib.metadata.version("mcp")
    except Exception as exc:  # noqa: BLE001
        return CheckRow("MCP SDK", False, f"not importable ({exc})")

    if pinned is None:
        return CheckRow("MCP SDK", False, f"installed {installed}, no mcp== pin in pyproject.toml")
    if installed != pinned:
        return CheckRow("MCP SDK", False, f"installed {installed} != pinned {pinned}")
    return CheckRow("MCP SDK", True, f"{installed} (matches pin mcp=={pinned})")


def _check_docker(docker_bin: str) -> tuple[CheckRow, CheckRow]:
    resolved_bin = shutil.which(docker_bin)
    if resolved_bin is None:
        return (
            CheckRow("Docker binary", False, f"'{docker_bin}' not found on PATH"),
            CheckRow("Docker daemon", False, "skipped (docker binary not found)"),
        )

    bin_row = CheckRow("Docker binary", True, resolved_bin)
    try:
        proc = subprocess.run(  # noqa: S603
            [resolved_bin, "version", "--format", "{{.Server.Version}}"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        if proc.returncode == 0:
            server_ver = proc.stdout.strip() or "unknown"
            return bin_row, CheckRow("Docker daemon", True, f"reachable (server {server_ver})")
        err_line = next(
            (ln.strip() for ln in (proc.stderr or proc.stdout).splitlines() if ln.strip()),
            "unreachable",
        )
        return bin_row, CheckRow("Docker daemon", False, err_line)
    except (OSError, subprocess.SubprocessError) as exc:
        return bin_row, CheckRow("Docker daemon", False, f"unreachable ({exc})")


def _prepare_storage(storage_dir: Path) -> CheckRow:
    try:
        for sub in STORAGE_SUBDIRS:
            (storage_dir / sub).mkdir(parents=True, exist_ok=True)
        return CheckRow("Storage dirs", True, f"ready at {storage_dir}")
    except OSError as exc:
        return CheckRow("Storage dirs", False, f"failed creating directories ({exc})")


def _prepare_scope(config_dir: Path) -> CheckRow:
    scope_file = config_dir / "scope.json"
    example_file = config_dir / "scope.example.json"
    if scope_file.exists():
        return CheckRow(
            "Scope config",
            True,
            f"{scope_file} present (review allowed_targets before live scans)",
        )
    if not example_file.exists():
        return CheckRow("Scope config", False, f"missing both scope.json and {example_file}")
    try:
        shutil.copy2(example_file, scope_file)
        return CheckRow(
            "Scope config",
            True,
            f"copied from scope.example.json -> {scope_file} (REVIEW before running scans)",
        )
    except OSError as exc:
        return CheckRow("Scope config", False, f"failed copying scope.example.json ({exc})")


def run_host_setup(
    *,
    config_dir: Path,
    storage_dir: Path,
    pyproject_path: Path,
) -> tuple[list[CheckRow], bool]:
    """Run all host checks and filesystem preparations without installing packages."""
    docker_bin = "docker"
    try:
        docker_bin = load_policies(config_dir).docker.bin
    except Exception:  # noqa: BLE001 - fall back cleanly to default docker binary name
        docker_bin = "docker"

    rows: list[CheckRow] = [
        _check_python((sys.version_info.major, sys.version_info.minor, sys.version_info.micro)),
        _check_mcp_sdk(pyproject_path),
    ]
    bin_row, daemon_row = _check_docker(docker_bin)
    rows.extend([bin_row, daemon_row])
    rows.append(_prepare_storage(storage_dir))
    rows.append(_prepare_scope(config_dir))

    all_passed = all(row.passed for row in rows)
    return rows, all_passed


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint for host setup verification."""
    parser = argparse.ArgumentParser(
        prog="python scripts/setup_host.py",
        description="Verify NeuroPwn host prerequisites, create storage dirs, and seed scope.json.",
    )
    parser.add_argument("--config-dir", type=Path, default=None, help="Override config directory")
    parser.add_argument("--storage-dir", type=Path, default=None, help="Override storage directory")
    parser.add_argument(
        "--pyproject",
        type=Path,
        default=REPO_ROOT / "pyproject.toml",
        help="Path to pyproject.toml for MCP SDK pin verification",
    )
    args = parser.parse_args(argv)

    config_dir = _resolve_dir("NEUROPWN_CONFIG_DIR", "mcp_server/config", args.config_dir)
    storage_dir = _resolve_dir("NEUROPWN_STORAGE_DIR", "mcp_server/storage", args.storage_dir)

    rows, all_passed = run_host_setup(
        config_dir=config_dir,
        storage_dir=storage_dir,
        pyproject_path=args.pyproject,
    )

    print("=== NeuroPwn Host Setup Check ===")
    for row in rows:
        tag = "PASS" if row.passed else "FAIL"
        print(f"[{tag}] {row.name:<15}: {row.detail}")

    print()
    if all_passed:
        print("Next command: python -m mcp_server.main --check")
        return 0
    print("Next command: python -m mcp_server.main --check  (or start Docker for live mode)")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
