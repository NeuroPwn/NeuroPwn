"""Semantic validation rules V1-V16 for loaded tool manifests (MASTER 5.3)."""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping
from typing import Any

from mcp_server.core.manifest_loader import LoadedTool, ManifestIssue
from mcp_server.core.models import (
    ApprovalMode,
    ArgvToken,
    EachToken,
    HeadersToken,
    InputToken,
    InputType,
    OpsecLevel,
    OutputFormat,
    OutputMode,
    OutputPathToken,
    Policies,
    RateToken,
    ToolKind,
    ToolManifest,
    WhenToken,
)
from mcp_server.integrations import ADAPTERS
from mcp_server.parsers import is_parser_compatible

MAX_TOOLS = 40
_IMAGE_RE = re.compile(r"^([a-z0-9][a-z0-9._/-]*):([A-Za-z0-9][A-Za-z0-9._-]{0,127})$")


def _iter_argv_lists(manifest: ToolManifest) -> list[tuple[str | None, list[ArgvToken]]]:
    if manifest.profiles is not None:
        return [(name, prof.argv) for name, prof in manifest.profiles.items()]
    if manifest.argv is not None:
        return [(None, manifest.argv)]
    return []


def _format_issue(line_no: int, name: str | None, msg: str) -> str:
    label = name or "unknown"
    return f"line {line_no} ({label}): {msg}"


def check_v1_kind_structure(manifest: ToolManifest) -> list[str]:
    """V1: docker requires exactly one of argv/profiles; host_adapter requires adapter+operation."""
    errors: list[str] = []
    if manifest.kind == ToolKind.DOCKER:
        if (manifest.argv is None) == (manifest.profiles is None):
            errors.append("docker tool must define exactly one of argv or profiles (V1)")
        if manifest.adapter is not None or manifest.operation is not None:
            errors.append("docker tool must not set adapter or operation (V1)")
    else:
        if manifest.argv is not None or manifest.profiles is not None:
            errors.append("host_adapter tool must not define argv or profiles (V1)")
        if not manifest.adapter or not manifest.operation:
            errors.append("host_adapter tool requires adapter and operation (V1)")
    return errors


def check_v2_image(manifest: ToolManifest, policies: Policies) -> list[str]:
    """V2: image starts with allowed prefix, has a tag, and tag != latest."""
    if manifest.kind != ToolKind.DOCKER:
        return []
    image = manifest.image or ""
    match = _IMAGE_RE.match(image)
    if not match:
        return [f"invalid or untagged image {image!r} (V2)"]
    if match.group(2).lower() == "latest":
        return [f"image tag 'latest' is forbidden: {image!r} (V2)"]
    if not any(image.startswith(prefix) for prefix in policies.allowed_image_prefixes):
        return [f"image {image!r} does not start with an allowed prefix (V2)"]
    return []


def check_v3_token_references(manifest: ToolManifest) -> list[str]:
    """V3: every input/each/headers/when references declared input; pin_ip on target."""
    if manifest.kind != ToolKind.DOCKER:
        return []
    errors: list[str] = []
    by_name = {inp.name: inp for inp in manifest.inputs}
    output_mode = manifest.output.mode if manifest.output is not None else None

    def _check_leaf(tok: Any, ctx: str) -> None:
        if isinstance(tok, InputToken):
            inp = by_name.get(tok.input)
            if inp is None:
                errors.append(f"{ctx} references undeclared input {tok.input!r} (V3)")
            elif tok.pin_ip and inp.type != InputType.TARGET:
                errors.append(f"{ctx} uses pin_ip on non-target input {tok.input!r} (V3)")
        elif isinstance(tok, EachToken):
            if tok.each not in by_name:
                errors.append(f"{ctx} 'each' references undeclared input {tok.each!r} (V3)")
        elif isinstance(tok, HeadersToken):
            if tok.headers not in by_name:
                errors.append(
                    f"{ctx} 'headers' references undeclared input {tok.headers!r} (V3)"
                )

    for prof_name, argv in _iter_argv_lists(manifest):
        ctx = f"profile '{prof_name}'" if prof_name else "argv"
        for token in argv:
            if isinstance(token, WhenToken):
                if token.when not in by_name:
                    errors.append(
                        f"{ctx} 'when' references undeclared input {token.when!r} (V3)"
                    )
                for inner in token.then:
                    _check_leaf(inner, f"{ctx} 'then'")
            elif isinstance(token, OutputPathToken) and output_mode != OutputMode.FILE:
                errors.append(
                    f"{ctx} uses output_path when output.mode is not 'file' (V3)"
                )
            else:
                _check_leaf(token, ctx)
    return errors


def check_v4_literals(manifest: ToolManifest) -> list[str]:
    """V4: argv literal tokens and flags must be non-empty without whitespace or control chars."""
    if manifest.kind != ToolKind.DOCKER:
        return []
    errors: list[str] = []
    for prof_name, argv in _iter_argv_lists(manifest):
        ctx = f"profile '{prof_name}'" if prof_name else "argv"
        tokens_to_check: list[Any] = []
        for token in argv:
            if isinstance(token, str):
                tokens_to_check.append(token)
            elif isinstance(token, (EachToken, HeadersToken)):
                tokens_to_check.append(token.flag)
            elif isinstance(token, WhenToken):
                for inner in token.then:
                    if isinstance(inner, str):
                        tokens_to_check.append(inner)
                    elif isinstance(inner, (EachToken, HeadersToken)):
                        tokens_to_check.append(inner.flag)
        for lit in tokens_to_check:
            if not lit or any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in lit):
                errors.append(f"{ctx} contains empty or unsafe literal {lit!r} (V4)")
    return errors


def check_v5_no_dead_inputs(manifest: ToolManifest) -> list[str]:
    """V5: every declared non-parser-only input is used by at least one argv or profile."""
    if manifest.kind != ToolKind.DOCKER:
        return []
    used: set[str] = set()

    def _collect(tok: Any) -> None:
        if isinstance(tok, InputToken):
            used.add(tok.input)
        elif isinstance(tok, EachToken):
            used.add(tok.each)
        elif isinstance(tok, HeadersToken):
            used.add(tok.headers)

    for _prof_name, argv in _iter_argv_lists(manifest):
        for token in argv:
            if isinstance(token, WhenToken):
                used.add(token.when)
                for inner in token.then:
                    _collect(inner)
            else:
                _collect(token)
    errors: list[str] = []
    for inp in manifest.inputs:
        if inp.parser_only:
            continue
        if inp.name not in used:
            errors.append(f"input '{inp.name}' is never used by any argv/profile (V5)")
    return errors


def check_v6_limits(manifest: ToolManifest, policies: Policies) -> list[str]:
    """V6: limits and profile timeouts must not exceed policies.ceilings."""
    errors: list[str] = []
    ceil = policies.ceilings
    if manifest.limits is not None:
        lim = manifest.limits
        checks = (
            ("timeout_s", lim.timeout_s, ceil.timeout_s),
            ("memory_mb", lim.memory_mb, ceil.memory_mb),
            ("cpus", lim.cpus, ceil.cpus),
            ("pids", lim.pids, ceil.pids),
            ("max_output_bytes", lim.max_output_bytes, ceil.max_output_bytes),
        )
        for field_name, val, max_val in checks:
            if val is not None and val > max_val:
                errors.append(
                    f"limits.{field_name}={val} exceeds ceiling {max_val} (V6)"
                )
    if manifest.profiles:
        for prof_name, prof in manifest.profiles.items():
            if prof.timeout_s is not None and prof.timeout_s > ceil.timeout_s:
                errors.append(
                    f"profile '{prof_name}' timeout_s={prof.timeout_s} "
                    f"exceeds ceiling {ceil.timeout_s} (V6)"
                )
    return errors


def check_v7_capabilities(manifest: ToolManifest, policies: Policies) -> list[str]:
    """V7: manifest capabilities must be a subset of policies.allowed_capabilities."""
    if manifest.kind != ToolKind.DOCKER:
        return []
    disallowed = set(manifest.capabilities) - set(policies.allowed_capabilities)
    if disallowed:
        joined = ", ".join(sorted(disallowed))
        return [f"capabilities [{joined}] are not allowed by policy (V7)"]
    return []


def check_v8_parser(
    manifest: ToolManifest,
    parser_check: Callable[[OutputFormat, str], bool] = is_parser_compatible,
) -> list[str]:
    """V8: output.parser exists in parser registry and matches output.format."""
    if manifest.kind != ToolKind.DOCKER or manifest.output is None:
        return []
    if not parser_check(manifest.output.format, manifest.output.parser):
        return [
            f"parser '{manifest.output.parser}' is missing or incompatible "
            f"with format '{manifest.output.format.value}' (V8)"
        ]
    return []


def check_v10_inputs_and_default_profile(manifest: ToolManifest) -> list[str]:
    """V10: input names unique and != 'profile'; default_profile exists in profiles."""
    errors: list[str] = []
    seen: set[str] = set()
    for inp in manifest.inputs:
        if inp.name == "profile":
            errors.append("input name 'profile' is reserved (V10)")
        if inp.name in seen:
            errors.append(f"duplicate input name '{inp.name}' (V10)")
        seen.add(inp.name)

    if manifest.profiles is not None:
        if not manifest.default_profile or manifest.default_profile not in manifest.profiles:
            errors.append(
                f"default_profile {manifest.default_profile!r} not in profiles (V10)"
            )
    if manifest.profile_alias is not None:
        if manifest.profiles is None:
            errors.append("profile_alias requires profiles (V10)")
        if manifest.profile_alias in seen:
            errors.append(
                f"profile_alias '{manifest.profile_alias}' collides with declared input (V10)"
            )
    return errors


def check_v11_destructive_approval(manifest: ToolManifest) -> list[str]:
    """V11: destructive=true requires approval='required' (tool or effective profile)."""
    errors: list[str] = []
    if manifest.profiles is not None:
        for prof_name, prof in manifest.profiles.items():
            eff_destructive = (
                prof.destructive if prof.destructive is not None else manifest.destructive
            )
            eff_approval = prof.approval if prof.approval is not None else manifest.approval
            if eff_destructive and eff_approval != ApprovalMode.REQUIRED:
                errors.append(
                    f"destructive profile '{prof_name}' requires approval='required' (V11)"
                )
    elif manifest.destructive and manifest.approval != ApprovalMode.REQUIRED:
        errors.append("destructive tool requires approval='required' (V11)")
    return errors


def check_v12_scope_input_used(manifest: ToolManifest) -> list[str]:
    """V12: every argv/profile uses target/url input (waived for docker network='none')."""
    if manifest.kind == ToolKind.DOCKER and manifest.network == "none":
        return []
    scope_inputs = {
        inp.name for inp in manifest.inputs if inp.type in {InputType.TARGET, InputType.URL}
    }
    if not scope_inputs:
        return ["tool must declare at least one target or url input (V12)"]

    if manifest.kind == ToolKind.HOST_ADAPTER:
        return []

    errors: list[str] = []
    for prof_name, argv in _iter_argv_lists(manifest):
        used_in_argv: set[str] = set()
        for token in argv:
            if isinstance(token, InputToken):
                used_in_argv.add(token.input)
            elif isinstance(token, WhenToken):
                for inner in token.then:
                    if isinstance(inner, InputToken):
                        used_in_argv.add(inner.input)
        if not (used_in_argv & scope_inputs):
            ctx = f"profile '{prof_name}'" if prof_name else "argv"
            errors.append(f"{ctx} must use a target or url input for scope enforcement (V12)")
    return errors


def check_v13_loud_requires_rate(manifest: ToolManifest) -> list[str]:
    """V13: LOUD docker tool or profile must include a {'rate': true} token in argv."""
    if manifest.kind != ToolKind.DOCKER:
        return []
    errors: list[str] = []
    for prof_name, argv in _iter_argv_lists(manifest):
        if prof_name is not None and manifest.profiles is not None:
            prof = manifest.profiles[prof_name]
            eff_opsec = prof.opsec if prof.opsec is not None else manifest.opsec
        else:
            eff_opsec = manifest.opsec
        if eff_opsec == OpsecLevel.LOUD and not any(isinstance(t, RateToken) for t in argv):
            ctx = f"profile '{prof_name}'" if prof_name else "argv"
            errors.append(f"LOUD {ctx} must include a {{\"rate\": true}} token (V13)")
    return errors


def check_v14_input_constraints(manifest: ToolManifest) -> list[str]:
    """V14: int inputs require min/max; enum requires values; text pattern must compile."""
    errors: list[str] = []
    for inp in manifest.inputs:
        if inp.type == InputType.INT:
            if inp.min is None or inp.max is None or inp.min > inp.max:
                errors.append(f"int input '{inp.name}' requires valid min <= max (V14)")
        elif inp.type == InputType.ENUM:
            if not inp.values:
                errors.append(f"enum input '{inp.name}' requires non-empty values (V14)")
        elif inp.type == InputType.TEXT and inp.pattern is not None:
            try:
                re.compile(inp.pattern)
            except re.error as exc:
                errors.append(
                    f"text input '{inp.name}' has invalid regex pattern ({exc}) (V14)"
                )
    return errors


def check_v15_adapter_registered(
    manifest: ToolManifest,
    adapters: Mapping[str, Any] = ADAPTERS,
) -> list[str]:
    """V15: host_adapter tool must reference an adapter registered in integrations."""
    if manifest.kind != ToolKind.HOST_ADAPTER:
        return []
    if not manifest.adapter or manifest.adapter not in adapters:
        return [f"unknown or unregistered adapter {manifest.adapter!r} (V15)"]
    return []


def check_v17_flag_safety(manifest: ToolManifest) -> list[str]:
    """V17: body inputs follow a '-' literal; each/headers flags start with '-'; no pin_ip."""
    if manifest.kind != ToolKind.DOCKER:
        return []
    errors: list[str] = []
    by_name = {inp.name: inp for inp in manifest.inputs}

    def _check_seq(seq: list[Any], ctx: str) -> None:
        for idx, tok in enumerate(seq):
            if isinstance(tok, InputToken):
                inp = by_name.get(tok.input)
                if inp is not None:
                    if tok.pin_ip and inp.type in {InputType.HEADERS, InputType.BODY}:
                        errors.append(
                            f"{ctx} cannot use pin_ip on {inp.type.value} input "
                            f"'{inp.name}' (V17)"
                        )
                    if inp.type == InputType.BODY:
                        prev = seq[idx - 1] if idx > 0 else None
                        if not (isinstance(prev, str) and prev.startswith("-")):
                            errors.append(
                                f"{ctx} body input '{inp.name}' must be immediately preceded "
                                "by a literal token starting with '-' (V17)"
                            )
            elif isinstance(tok, EachToken):
                if not tok.flag.startswith("-"):
                    errors.append(
                        f"{ctx} 'each' flag {tok.flag!r} must start with '-' (V17)"
                    )
            elif isinstance(tok, HeadersToken):
                if not tok.flag.startswith("-"):
                    errors.append(
                        f"{ctx} 'headers' flag {tok.flag!r} must start with '-' (V17)"
                    )
            elif isinstance(tok, WhenToken):
                _check_seq(list(tok.then), f"{ctx} 'then'")

    for prof_name, argv in _iter_argv_lists(manifest):
        ctx = f"profile '{prof_name}'" if prof_name else "argv"
        _check_seq(list(argv), ctx)
    return errors


def check_v18_structured_token_types(manifest: ToolManifest) -> list[str]:
    """V18: join/each only on enum_list; headers token only on headers; no plain input on both."""
    if manifest.kind != ToolKind.DOCKER:
        return []
    errors: list[str] = []
    by_name = {inp.name: inp for inp in manifest.inputs}

    def _check_tok(tok: Any, ctx: str) -> None:
        if isinstance(tok, InputToken):
            inp = by_name.get(tok.input)
            if inp is None:
                return
            if tok.join is not None and inp.type != InputType.ENUM_LIST:
                errors.append(
                    f"{ctx} 'join' is only allowed on enum_list input, got "
                    f"'{inp.name}' ({inp.type.value}) (V18)"
                )
            elif tok.join is None and inp.type in {InputType.ENUM_LIST, InputType.HEADERS}:
                errors.append(
                    f"{ctx} plain input token cannot reference {inp.type.value} "
                    f"input '{inp.name}' (V18)"
                )
        elif isinstance(tok, EachToken):
            inp = by_name.get(tok.each)
            if inp is not None and inp.type != InputType.ENUM_LIST:
                errors.append(
                    f"{ctx} 'each' is only allowed on enum_list input, got "
                    f"'{inp.name}' ({inp.type.value}) (V18)"
                )
        elif isinstance(tok, HeadersToken):
            inp = by_name.get(tok.headers)
            if inp is not None and inp.type != InputType.HEADERS:
                errors.append(
                    f"{ctx} 'headers' token is only allowed on headers input, got "
                    f"'{inp.name}' ({inp.type.value}) (V18)"
                )
        elif isinstance(tok, WhenToken):
            for inner in tok.then:
                _check_tok(inner, f"{ctx} 'then'")

    for prof_name, argv in _iter_argv_lists(manifest):
        ctx = f"profile '{prof_name}'" if prof_name else "argv"
        for tok in argv:
            _check_tok(tok, ctx)
    return errors


def check_v19_bool_only_in_when(manifest: ToolManifest) -> list[str]:
    """V19: bool inputs may only appear as a 'when' condition."""
    if manifest.kind != ToolKind.DOCKER:
        return []
    errors: list[str] = []
    bool_names = {inp.name for inp in manifest.inputs if inp.type == InputType.BOOL}
    if not bool_names:
        return []

    def _check_tok(tok: Any, ctx: str) -> None:
        if isinstance(tok, InputToken) and tok.input in bool_names:
            errors.append(
                f"{ctx} bool input '{tok.input}' may only appear in 'when' (V19)"
            )
        elif isinstance(tok, EachToken) and tok.each in bool_names:
            errors.append(
                f"{ctx} bool input '{tok.each}' may only appear in 'when' (V19)"
            )
        elif isinstance(tok, HeadersToken) and tok.headers in bool_names:
            errors.append(
                f"{ctx} bool input '{tok.headers}' may only appear in 'when' (V19)"
            )
        elif isinstance(tok, WhenToken):
            for inner in tok.then:
                _check_tok(inner, f"{ctx} 'then'")

    for prof_name, argv in _iter_argv_lists(manifest):
        ctx = f"profile '{prof_name}'" if prof_name else "argv"
        for tok in argv:
            _check_tok(tok, ctx)
    return errors


def validate_tool(
    loaded: LoadedTool,
    policies: Policies,
    *,
    adapters: Mapping[str, Any] = ADAPTERS,
    parser_check: Callable[[OutputFormat, str], bool] = is_parser_compatible,
) -> list[ManifestIssue]:
    """Run single-tool semantic checks V1..V8, V10..V15, and V17..V19."""
    m = loaded.manifest
    messages: list[str] = []
    messages.extend(check_v1_kind_structure(m))
    messages.extend(check_v2_image(m, policies))
    messages.extend(check_v3_token_references(m))
    messages.extend(check_v4_literals(m))
    messages.extend(check_v5_no_dead_inputs(m))
    messages.extend(check_v6_limits(m, policies))
    messages.extend(check_v7_capabilities(m, policies))
    messages.extend(check_v8_parser(m, parser_check=parser_check))
    messages.extend(check_v10_inputs_and_default_profile(m))
    messages.extend(check_v11_destructive_approval(m))
    messages.extend(check_v12_scope_input_used(m))
    messages.extend(check_v13_loud_requires_rate(m))
    messages.extend(check_v14_input_constraints(m))
    messages.extend(check_v15_adapter_registered(m, adapters=adapters))
    messages.extend(check_v17_flag_safety(m))
    messages.extend(check_v18_structured_token_types(m))
    messages.extend(check_v19_bool_only_in_when(m))
    return [
        ManifestIssue(
            line_no=loaded.line_no,
            tool_name=m.name,
            message=_format_issue(loaded.line_no, m.name, msg),
        )
        for msg in messages
    ]


def validate_loaded_tools(
    loaded_tools: list[LoadedTool],
    policies: Policies,
    *,
    adapters: Mapping[str, Any] = ADAPTERS,
    parser_check: Callable[[OutputFormat, str], bool] = is_parser_compatible,
) -> tuple[list[LoadedTool], list[ManifestIssue]]:
    """Apply V1..V16 across loaded tools, keeping valid tools and reporting issues."""
    valid_tools: list[LoadedTool] = []
    issues: list[ManifestIssue] = []
    seen_names: dict[str, int] = {}

    for item in loaded_tools:
        name = item.manifest.name
        if name in seen_names:
            first_line = seen_names[name]
            issues.append(
                ManifestIssue(
                    line_no=item.line_no,
                    tool_name=name,
                    message=_format_issue(
                        item.line_no,
                        name,
                        f"duplicate tool name (first seen on line {first_line}) (V9)",
                    ),
                )
            )
            continue

        tool_issues = validate_tool(
            item,
            policies,
            adapters=adapters,
            parser_check=parser_check,
        )
        if tool_issues:
            issues.extend(tool_issues)
            continue

        if len(valid_tools) >= MAX_TOOLS:
            issues.append(
                ManifestIssue(
                    line_no=item.line_no,
                    tool_name=name,
                    message=_format_issue(
                        item.line_no,
                        name,
                        f"exceeds maximum allowed tools ({MAX_TOOLS}) (V9)",
                    ),
                )
            )
            continue

        seen_names[name] = item.line_no
        valid_tools.append(item)

    return valid_tools, issues
