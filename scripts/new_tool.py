"""One-command generator to scaffold a new Docker tool for NeuroPwn MCP Server."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from mcp_server.core.manifest_loader import LoadedTool  # noqa: E402
from mcp_server.core.manifest_validator import validate_tool  # noqa: E402
from mcp_server.core.models import Policies, ToolManifest  # noqa: E402
from mcp_server.integrations import ADAPTERS  # noqa: E402

SHORT_NAME_RE = re.compile(r"^[a-z][a-z0-9_]{1,30}$")

DEFAULT_PARSER_FOR_FORMAT = {
    "json": "json",
    "jsonl": "jsonl",
    "text": "text",
    "xml": "nmap_xml",
}


def normalize_short_name(raw: str) -> str:
    """Return short tool name without 'run_' prefix and validate characters."""
    cleaned = raw.strip().lower()
    if cleaned.startswith("run_"):
        cleaned = cleaned[4:]
    if not SHORT_NAME_RE.match(cleaned):
        raise ValueError(
            f"Invalid tool name {raw!r}. Use lowercase letters, digits, and underscores only."
        )
    return cleaned


def build_manifest_dict(
    *,
    short_name: str,
    entrypoint: str,
    version: str,
    opsec: str,
    input_type: str,
    output_format: str,
    parser: str,
    description: str,
    rate_flag: str | None = None,
    enabled: bool = False,
) -> dict[str, Any]:
    """Build a manifest dict for a new Docker tool (disabled by default until verified)."""
    tool_name = f"run_{short_name}"
    if input_type == "url":
        input_def = {
            "name": "url",
            "type": "url",
            "description": "One authorized HTTP or HTTPS URL",
            "required": True,
        }
        ports_agnostic = True
        target_token = {"input": "url"}
    else:
        input_def = {
            "name": "target",
            "type": "target",
            "description": "In-scope hostname or IP",
            "required": True,
        }
        ports_agnostic = False
        target_token = {"input": "target", "pin_ip": True}

    argv: list[Any] = [target_token]
    if rate_flag:
        if not rate_flag.startswith("-"):
            raise ValueError(f"--rate-flag must start with '-', got {rate_flag!r}.")
        argv = [rate_flag, {"rate": True}, target_token]
    elif opsec == "LOUD":
        raise ValueError(
            "LOUD tools require an explicit tool-specific --rate-flag (e.g. '--max-rate' for nmap "
            "or '-rate' for ffuf); refusing to guess a generic '-rl' flag."
        )

    return {
        "schema_version": 1,
        "name": tool_name,
        "description": description,
        "kind": "docker",
        "enabled": enabled,
        "opsec": opsec,
        "approval": "required" if opsec == "LOUD" else "none",
        "destructive": False,
        "ports_agnostic": ports_agnostic,
        "image": f"neuropwn/{short_name}:{version}-r1",
        "entrypoint": entrypoint,
        "inputs": [input_def],
        "profiles": {
            "quick": {
                "description": f"Default safe {short_name} run",
                "argv": argv,
            }
        },
        "default_profile": "quick",
        "output": {
            "mode": "stdout",
            "format": output_format,
            "parser": parser,
        },
        "limits": {"timeout_s": 120},
        "capabilities": [],
        "image_build": f"docker/images/{short_name}",
    }


def render_dockerfile(*, short_name: str, entrypoint: str, version: str, base: str) -> str:
    """Render a pinned, non-root Dockerfile scaffold without ENTRYPOINT."""
    header = (
        "# SCAFFOLD ONLY — verify the real installation method, pin exact versions,\n"
        f"# and confirm '{entrypoint} --version' inside the built image before enabling.\n"
    )
    if base == "go-alpine":
        return header + (
            "# Replace GO_VERSION and PUBLISHER before building.\n"
            "FROM golang:1.26-alpine AS build\n"
            f"RUN CGO_ENABLED=0 go install -trimpath -ldflags=\"-s -w\" "
            f"github.com/PUBLISHER/{short_name}/cmd/{entrypoint}@v{version}\n\n"
            "FROM alpine:3.21@sha256:"
            "bc21487101ae47172509130ee1092cc273a831968d64b617776d1f69c81e42ab\n"
            "RUN apk add --no-cache ca-certificates \\\n"
            "    && addgroup -S -g 10001 neuropwn \\\n"
            "    && adduser -S -D -H -u 10001 -G neuropwn neuropwn\n"
            f"COPY --from=build /go/bin/{entrypoint} /usr/local/bin/{entrypoint}\n"
            f'LABEL org.opencontainers.image.title="NeuroPwn {short_name}" \\\n'
            f'      org.opencontainers.image.version="{version}-r1"\n'
            "USER 10001:10001\n"
            "WORKDIR /tmp\n"
        )
    return header + (
        "FROM alpine:3.21@sha256:"
        "bc21487101ae47172509130ee1092cc273a831968d64b617776d1f69c81e42ab\n"
        f"# Replace '{entrypoint}={version}' with the real OS/source package install.\n"
        f"RUN apk add --no-cache ca-certificates {entrypoint} \\\n"
        "    && addgroup -S -g 10001 neuropwn \\\n"
        "    && adduser -S -D -H -u 10001 -G neuropwn neuropwn\n"
        f'LABEL org.opencontainers.image.title="NeuroPwn {short_name}" \\\n'
        f'      org.opencontainers.image.version="{version}-r1"\n'
        "USER 10001:10001\n"
        "WORKDIR /tmp\n"
    )


def render_mock_fixture(output_format: str) -> str:
    """Render a valid mock fixture matching the chosen output format."""
    if output_format == "text":
        payload: dict[str, Any] = {"data": {"lines": ["sample output line"], "line_count": 1}}
    elif output_format == "json":
        payload = {"data": {"ok": True, "items": []}}
    elif output_format == "xml":
        payload = {"data": {"hosts": [], "summary": {"hosts_up": 0, "open_ports": 0}}}
    else:
        payload = {
            "data": {
                "items": [{"target": "127.0.0.1", "status": "ok"}],
                "count": 1,
                "skipped_lines": 0,
            }
        }
    return json.dumps(payload, indent=2) + "\n"


def render_test_file(*, short_name: str, input_type: str) -> str:
    """Render a manifest + hostile-argv unit test for the new tool."""
    tool_name = f"run_{short_name}"
    if input_type == "url":
        valid_args = '{"url": "http://127.0.0.1:3000/", "profile": "quick"}'
        hostile_args = '{"url": "-oN /tmp/pwn", "profile": "quick"}'
        expected_val = '"http://127.0.0.1:3000/"'
    else:
        valid_args = '{"target": "127.0.0.1", "profile": "quick"}'
        hostile_args = '{"target": "-oN /tmp/pwn", "profile": "quick"}'
        expected_val = '"127.0.0.1"'

    return f'''"""Manifest and argv safety tests for {tool_name}."""

from __future__ import annotations

from pathlib import Path

import pytest

from mcp_server.core.errors import PipelineStop
from mcp_server.core.manifest_loader import load_manifest_file
from mcp_server.core.manifest_validator import validate_loaded_tools
from mcp_server.core.models import Policies
from mcp_server.core.tool_factory import build_argv, normalize_inputs, resolve_profile
from mcp_server.integrations import ADAPTERS

REPO_ROOT = Path(__file__).resolve().parents[2]
CONFIG_DIR = REPO_ROOT / "mcp_server" / "config"


def test_{short_name}_manifest_and_hostile_input() -> None:
    policies = Policies.model_validate_json((CONFIG_DIR / "policies.json").read_text("utf-8"))
    loaded, load_errors = load_manifest_file(CONFIG_DIR / "tools.jsonl")
    assert load_errors == []
    valid, issues = validate_loaded_tools(loaded, policies, adapters=ADAPTERS)
    assert issues == []

    manifest = next(item.manifest for item in valid if item.manifest.name == "{tool_name}")
    args = {valid_args}
    profile = resolve_profile(manifest, args)
    normalized = normalize_inputs(manifest, profile, args)
    argv = build_argv(manifest, profile, normalized, {{}}, rate=2)
    assert {expected_val} in argv

    with pytest.raises(PipelineStop):
        normalize_inputs(manifest, profile, {hostile_args})
'''


def scaffold_tool(
    *,
    repo_root: Path,
    raw_name: str,
    entrypoint: str | None = None,
    version: str = "1.0.0",
    opsec: str = "MODERATE",
    input_type: str = "url",
    output_format: str = "jsonl",
    parser: str | None = None,
    description: str | None = None,
    rate_flag: str | None = None,
    base: str = "alpine",
    register: bool = False,
    force: bool = False,
) -> dict[str, Any]:
    """Generate Dockerfile, mock fixture, test file, and optional tools.jsonl entry."""
    short_name = normalize_short_name(raw_name)
    tool_name = f"run_{short_name}"
    ep = (entrypoint or short_name).strip()
    chosen_parser = parser or DEFAULT_PARSER_FOR_FORMAT.get(output_format, "text")
    desc = description or (
        f"Run {ep} against one in-scope {input_type}; not a vulnerability scanner."
    )

    manifest_dict = build_manifest_dict(
        short_name=short_name,
        entrypoint=ep,
        version=version,
        opsec=opsec,
        input_type=input_type,
        output_format=output_format,
        parser=chosen_parser,
        description=desc,
        rate_flag=rate_flag,
        enabled=False,
    )

    manifest_line = json.dumps(manifest_dict, separators=(",", ":"))
    config_dir = repo_root / "mcp_server" / "config"
    policies_path = config_dir / "policies.json"
    if policies_path.exists():
        policies = Policies.model_validate_json(policies_path.read_text(encoding="utf-8"))
        manifest_obj = ToolManifest.model_validate(manifest_dict)
        loaded_item = LoadedTool(
            line_no=1,
            manifest=manifest_obj,
            raw_canonical_json=manifest_line,
            manifest_hash=hashlib.sha256(manifest_line.encode("utf-8")).hexdigest(),
        )
        issues = validate_tool(loaded_item, policies, adapters=ADAPTERS)
        if issues:
            raise ValueError("; ".join(issue.message for issue in issues))

    dockerfile_path = repo_root / "docker" / "images" / short_name / "Dockerfile"
    fixture_path = repo_root / "mcp_server" / "tests" / "fixtures" / "mock" / f"{tool_name}.json"
    test_path = repo_root / "mcp_server" / "tests" / f"test_{tool_name}.py"

    for path in (dockerfile_path, fixture_path, test_path):
        if path.exists() and not force:
            raise FileExistsError(f"Refusing to overwrite existing file without --force: {path}")

    dockerfile_path.parent.mkdir(parents=True, exist_ok=True)
    fixture_path.parent.mkdir(parents=True, exist_ok=True)
    test_path.parent.mkdir(parents=True, exist_ok=True)

    dockerfile_path.write_text(
        render_dockerfile(short_name=short_name, entrypoint=ep, version=version, base=base),
        encoding="utf-8",
    )
    fixture_path.write_text(render_mock_fixture(output_format), encoding="utf-8")
    test_path.write_text(
        render_test_file(short_name=short_name, input_type=input_type),
        encoding="utf-8",
    )

    registered = False
    if register:
        tools_jsonl = config_dir / "tools.jsonl"
        existing = tools_jsonl.read_text(encoding="utf-8") if tools_jsonl.exists() else ""
        existing_names: set[str] = set()
        for ln in existing.splitlines():
            stripped = ln.strip()
            if not stripped or stripped.startswith("#"):
                continue
            try:
                obj = json.loads(stripped)
            except json.JSONDecodeError:
                continue
            if isinstance(obj, dict) and isinstance(obj.get("name"), str):
                existing_names.add(obj["name"])
        if tool_name in existing_names or f'"name":"{tool_name}"' in existing:
            raise FileExistsError(f"{tool_name} is already registered in {tools_jsonl}")
        prefix = "" if (not existing or existing.endswith("\n")) else "\n"
        tools_jsonl.write_text(existing + prefix + manifest_line + "\n", encoding="utf-8")
        registered = True

    return {
        "tool_name": tool_name,
        "dockerfile": str(dockerfile_path),
        "fixture": str(fixture_path),
        "test_file": str(test_path),
        "manifest_line": manifest_line,
        "registered": registered,
    }


def main(argv: list[str] | None = None) -> int:
    """CLI entry point for scaffolding a new Docker tool."""
    parser = argparse.ArgumentParser(
        prog="new_tool.py",
        description="Scaffold Dockerfile, mock fixture, unit test, and manifest for a new tool.",
    )
    parser.add_argument("--name", help="Tool name (with or without run_ prefix, e.g. whois)")
    parser.add_argument("--entrypoint", default=None, help="Binary name inside container")
    parser.add_argument("--version", default="1.0.0", help="Pinned tool version (default: 1.0.0)")
    parser.add_argument(
        "--opsec", choices=["QUIET", "MODERATE", "LOUD"], default="MODERATE", help="OPSEC tier"
    )
    parser.add_argument(
        "--input-type", choices=["url", "target"], default="url", help="Primary scope input type"
    )
    parser.add_argument(
        "--format",
        dest="output_format",
        choices=["json", "jsonl", "text", "xml"],
        default="jsonl",
        help="Tool stdout output format",
    )
    parser.add_argument("--parser", default=None, help="Registered parser name")
    parser.add_argument("--description", default=None, help="Tool description for the agent")
    parser.add_argument(
        "--rate-flag",
        default=None,
        help="Tool-specific CLI rate-limit flag (required for LOUD tools, e.g. --max-rate)",
    )
    parser.add_argument(
        "--base", choices=["alpine", "go-alpine"], default="alpine", help="Dockerfile base template"
    )
    parser.add_argument(
        "--register",
        action="store_true",
        help="Also append the validated manifest line to mcp_server/config/tools.jsonl",
    )
    parser.add_argument("--force", action="store_true", help="Overwrite existing scaffold files")
    args = parser.parse_args(argv)

    raw_name = args.name
    if not raw_name:
        raw_name = input("Tool name (e.g. whois or run_whois): ").strip()
    if not raw_name:
        print("Error: --name is required.")
        return 1

    try:
        result = scaffold_tool(
            repo_root=REPO_ROOT,
            raw_name=raw_name,
            entrypoint=args.entrypoint,
            version=args.version,
            opsec=args.opsec,
            input_type=args.input_type,
            output_format=args.output_format,
            parser=args.parser,
            description=args.description,
            rate_flag=args.rate_flag,
            base=args.base,
            register=args.register,
            force=args.force,
        )
    except (ValueError, FileExistsError) as exc:
        print(f"Error: {exc}")
        return 1

    print(f"Scaffolded {result['tool_name']}:")
    print(f"  - Dockerfile  : {result['dockerfile']}")
    print(f"  - Mock fixture: {result['fixture']}")
    print(f"  - Test file   : {result['test_file']}")
    if result["registered"]:
        print("  - tools.jsonl : appended (registered)")
    else:
        print("\nAdd this single line to mcp_server/config/tools.jsonl (or pass --register):")
        print(result["manifest_line"])
    print(f"\nNext: add \"{result['tool_name']}\" to scope.json -> mcp.allowed_tools, then run:")
    print(f"  python scripts/build_images.py --only {result['tool_name']}")
    print("  python -m mcp_server.main --check")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
