"""Convert manifests into MCP schemas/descriptions, normalize inputs, and build argv."""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any

from mcp_server.core.errors import ErrorCode, InvalidTarget, PipelineStop, ScopeDenied, Status
from mcp_server.core.models import (
    ApprovalMode,
    ArgvToken,
    EachToken,
    HeadersToken,
    InputDef,
    InputToken,
    InputType,
    OpsecLevel,
    OutputPathToken,
    RateToken,
    ToolManifest,
    WhenToken,
)
from mcp_server.core.scope_checker import (
    MAX_HOST_LENGTH,
    MAX_URL_LENGTH,
    PORT_ITEM_RE,
    ScopeDecision,
    parse_target,
    parse_url,
    pin_ip,
)

DEFAULT_TEXT_PATTERN = r"[A-Za-z0-9_.:/=,@%+ -]*"
MAX_DESCRIPTION_CHARS = 1500
MAX_PORT_ITEMS = 100
MAX_PORT_LIST_LENGTH = 1024
MAX_HEADERS_COUNT = 10
MAX_HEADER_VALUE_LEN = 2000
DEFAULT_BODY_MAX_LENGTH = 10000

HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9-]{1,40}$")
HEADER_VALUE_PATTERN = r"^[^\r\n\x00]*$"
BODY_PATTERN = r"^[^\x00]*$"
FORBIDDEN_HEADER_NAMES_CANONICAL = (
    "Host",
    "Content-Length",
    "Transfer-Encoding",
    "Connection",
    "Upgrade",
    "Expect",
    "Proxy-Authorization",
)
FORBIDDEN_HEADER_NAMES = frozenset(name.lower() for name in FORBIDDEN_HEADER_NAMES_CANONICAL)

NormalizedValue = str | int | bool | list[str | int] | dict[str, str]


def _profile_arg_name(manifest: ToolManifest) -> str:
    return manifest.profile_alias or "profile"


def _clip_err(value: Any, limit: int = 80) -> str:
    text = repr(value)
    if len(text) <= limit:
        return text
    return text[: limit - 3] + "..."


def _used_input_names(argv: list[ArgvToken]) -> set[str]:
    used: set[str] = set()

    def _collect(tok: Any) -> None:
        if isinstance(tok, InputToken):
            used.add(tok.input)
        elif isinstance(tok, EachToken):
            used.add(tok.each)
        elif isinstance(tok, HeadersToken):
            used.add(tok.headers)

    for token in argv:
        if isinstance(token, WhenToken):
            used.add(token.when)
            for inner in token.then:
                _collect(inner)
        else:
            _collect(token)
    return used


def mcp_input_schema(manifest: ToolManifest) -> dict[str, Any]:
    """Generate strict JSON Schema for MCP Tool discovery (additionalProperties=false)."""
    properties: dict[str, dict[str, Any]] = {}
    required: list[str] = []

    if manifest.profiles is not None:
        prof_key = _profile_arg_name(manifest)
        properties[prof_key] = {
            "type": "string",
            "enum": list(manifest.profiles.keys()),
            "default": manifest.default_profile,
            "description": "Execution profile to run.",
        }

    for inp in manifest.inputs:
        if inp.type == InputType.INT:
            prop: dict[str, Any] = {
                "type": "integer",
                "minimum": inp.min,
                "maximum": inp.max,
                "description": inp.description,
            }
        elif inp.type == InputType.ENUM:
            prop = {
                "type": "string",
                "enum": list(inp.values or []),
                "description": inp.description,
            }
        elif inp.type == InputType.ENUM_LIST:
            values = list(inp.values or [])
            prop = {
                "type": "array",
                "minItems": inp.min_items if inp.min_items is not None else 1,
                "maxItems": inp.max_items if inp.max_items is not None else len(values),
                "uniqueItems": True if inp.unique is None else bool(inp.unique),
                "items": {"enum": values},
                "description": inp.description,
            }
        elif inp.type == InputType.BOOL:
            prop = {
                "type": "boolean",
                "description": inp.description,
            }
        elif inp.type == InputType.HEADERS:
            prop = {
                "type": "object",
                "maxProperties": MAX_HEADERS_COUNT,
                "propertyNames": {
                    "pattern": HEADER_NAME_RE.pattern,
                    "not": {"enum": list(FORBIDDEN_HEADER_NAMES_CANONICAL)},
                },
                "additionalProperties": {
                    "type": "string",
                    "maxLength": MAX_HEADER_VALUE_LEN,
                    "pattern": HEADER_VALUE_PATTERN,
                },
                "description": inp.description,
            }
        elif inp.type == InputType.BODY:
            prop = {
                "type": "string",
                "maxLength": inp.max_length or DEFAULT_BODY_MAX_LENGTH,
                "pattern": BODY_PATTERN,
                "description": inp.description,
            }
        elif inp.type == InputType.TARGET:
            prop = {
                "type": "string",
                "maxLength": MAX_HOST_LENGTH,
                "description": inp.description,
            }
        elif inp.type == InputType.URL:
            prop = {
                "type": "string",
                "maxLength": MAX_URL_LENGTH,
                "description": inp.description,
            }
        elif inp.type == InputType.PORT_LIST:
            prop = {
                "type": "string",
                "maxLength": MAX_PORT_LIST_LENGTH,
                "description": inp.description,
            }
        else:
            prop = {
                "type": "string",
                "maxLength": inp.max_length or 100,
                "description": inp.description,
            }
            if inp.pattern is not None:
                prop["pattern"] = inp.pattern

        if inp.default is not None:
            prop["default"] = inp.default
        if inp.required:
            required.append(inp.name)
        properties[inp.name] = prop

    return {
        "type": "object",
        "properties": properties,
        "required": required,
        "additionalProperties": False,
    }


def mcp_description(manifest: ToolManifest) -> str:
    """Build bounded (<=1500 char) LLM description including profiles, OPSEC, and approval."""
    parts = [manifest.description.strip()]

    needs_approval = manifest.approval == ApprovalMode.REQUIRED
    if manifest.profiles:
        prof_parts: list[str] = []
        for pname, prof in manifest.profiles.items():
            eff_opsec = prof.opsec or manifest.opsec
            eff_appr = prof.approval or manifest.approval
            tag = ""
            if eff_appr == ApprovalMode.REQUIRED or eff_opsec == OpsecLevel.LOUD:
                needs_approval = True
                tag = " [approval required]"
            prof_parts.append(f"- {pname}: {prof.description.strip()}{tag}")
        parts.append("Profiles:\n" + "\n".join(prof_parts))

    if manifest.opsec == OpsecLevel.LOUD:
        needs_approval = True

    footer = f"OPSEC: {manifest.opsec.value}."
    if needs_approval:
        footer += " Note: requires human approval when restricted."
    parts.append(footer)

    full = "\n\n".join(parts)
    if len(full) <= MAX_DESCRIPTION_CHARS:
        return full
    return full[: MAX_DESCRIPTION_CHARS - 3] + "..."


def _normalize_port_list(value: Any, input_name: str) -> str:
    if not isinstance(value, str) or not value.isascii():
        raise PipelineStop(
            Status.INVALID_INPUT,
            ErrorCode.INVALID_INPUT,
            f"Input '{input_name}' must be an ASCII port list string.",
        )
    if not value or value.startswith("-") or any(ch.isspace() or ord(ch) < 32 for ch in value):
        raise PipelineStop(
            Status.INVALID_INPUT,
            ErrorCode.INVALID_INPUT,
            f"Input '{input_name}' has invalid format: {_clip_err(value)}",
        )
    parts = [p.strip() for p in value.split(",")]
    if len(parts) > MAX_PORT_ITEMS or any(not p for p in parts):
        raise PipelineStop(
            Status.INVALID_INPUT,
            ErrorCode.INVALID_INPUT,
            f"Input '{input_name}' has too many or empty port items.",
        )
    parsed_items: list[tuple[int, int]] = []
    for item in parts:
        match = PORT_ITEM_RE.match(item)
        if not match:
            raise PipelineStop(
                Status.INVALID_INPUT,
                ErrorCode.INVALID_INPUT,
                f"Input '{input_name}' contains invalid port item {_clip_err(item)}.",
            )
        start = int(match.group(1))
        end = int(match.group(2) or start)
        if start < 1 or end > 65535 or start > end:
            raise PipelineStop(
                Status.INVALID_INPUT,
                ErrorCode.INVALID_INPUT,
                f"Input '{input_name}' has out-of-range port {_clip_err(item)}.",
            )
        parsed_items.append((start, end))

    unique_sorted = sorted(set(parsed_items), key=lambda pair: (pair[0], pair[1]))
    return ",".join(f"{a}" if a == b else f"{a}-{b}" for a, b in unique_sorted)


def _validate_single_input(inp: InputDef, raw: Any) -> NormalizedValue:
    if inp.type == InputType.TARGET:
        try:
            parsed = parse_target(raw, allow_cidr=bool(inp.allow_cidr))
        except (InvalidTarget, ScopeDenied) as exc:
            raise PipelineStop(
                Status.INVALID_INPUT,
                ErrorCode.INVALID_INPUT,
                f"Invalid target for '{inp.name}': {exc}",
            ) from exc
        norm = parsed.normalized
    elif inp.type == InputType.URL:
        try:
            parsed = parse_url(raw)
        except (InvalidTarget, ScopeDenied) as exc:
            raise PipelineStop(
                Status.INVALID_INPUT,
                ErrorCode.INVALID_INPUT,
                f"Invalid URL for '{inp.name}': {exc}",
            ) from exc
        norm = parsed.normalized
    elif inp.type == InputType.PORT_LIST:
        norm = _normalize_port_list(raw, inp.name)
    elif inp.type == InputType.INT:
        if not isinstance(raw, int) or isinstance(raw, bool):
            raise PipelineStop(
                Status.INVALID_INPUT,
                ErrorCode.INVALID_INPUT,
                f"Input '{inp.name}' must be an integer, got {_clip_err(raw)}.",
            )
        assert_min = inp.min if inp.min is not None else 0
        assert_max = inp.max if inp.max is not None else 0
        if raw < assert_min or raw > assert_max:
            raise PipelineStop(
                Status.INVALID_INPUT,
                ErrorCode.INVALID_INPUT,
                f"Input '{inp.name}'={raw} outside [{assert_min}, {assert_max}].",
            )
        if str(raw).startswith("-"):
            raise PipelineStop(
                Status.INVALID_INPUT,
                ErrorCode.INVALID_INPUT,
                f"Input '{inp.name}' must not start with '-'.",
            )
        return raw
    elif inp.type == InputType.ENUM:
        if not isinstance(raw, str) or raw not in (inp.values or []):
            raise PipelineStop(
                Status.INVALID_INPUT,
                ErrorCode.INVALID_INPUT,
                f"Input '{inp.name}' must be one of {inp.values}, got {_clip_err(raw)}.",
            )
        return raw
    elif inp.type == InputType.ENUM_LIST:
        if not isinstance(raw, list):
            raise PipelineStop(
                Status.INVALID_INPUT,
                ErrorCode.INVALID_INPUT,
                f"Input '{inp.name}' must be an array, got {_clip_err(raw)}.",
            )
        allowed_vals = list(inp.values or [])
        min_items = inp.min_items if inp.min_items is not None else 1
        max_items = inp.max_items if inp.max_items is not None else len(allowed_vals)
        unique = True if inp.unique is None else bool(inp.unique)
        if len(raw) < min_items or len(raw) > max_items:
            raise PipelineStop(
                Status.INVALID_INPUT,
                ErrorCode.INVALID_INPUT,
                f"Input '{inp.name}' length {len(raw)} outside [{min_items}, {max_items}].",
            )
        order_index: dict[tuple[type[Any], str | int], int] = {
            (type(v), v): idx for idx, v in enumerate(allowed_vals)
        }
        seen_keys: set[tuple[type[Any], str | int]] = set()
        validated_items: list[str | int] = []
        for item in raw:
            key = (type(item), item)
            if isinstance(item, bool) or key not in order_index:
                raise PipelineStop(
                    Status.INVALID_INPUT,
                    ErrorCode.INVALID_INPUT,
                    f"Input '{inp.name}' contains disallowed item {_clip_err(item)}.",
                )
            if unique and key in seen_keys:
                raise PipelineStop(
                    Status.INVALID_INPUT,
                    ErrorCode.INVALID_INPUT,
                    f"Input '{inp.name}' contains duplicate item {_clip_err(item)}.",
                )
            seen_keys.add(key)
            validated_items.append(item)
        validated_items.sort(key=lambda x: order_index[(type(x), x)])
        return validated_items
    elif inp.type == InputType.BOOL:
        if not isinstance(raw, bool):
            raise PipelineStop(
                Status.INVALID_INPUT,
                ErrorCode.INVALID_INPUT,
                f"Input '{inp.name}' must be a boolean, got {_clip_err(raw)}.",
            )
        return raw
    elif inp.type == InputType.HEADERS:
        if not isinstance(raw, Mapping):
            raise PipelineStop(
                Status.INVALID_INPUT,
                ErrorCode.INVALID_INPUT,
                f"Input '{inp.name}' must be a JSON object of headers.",
            )
        if len(raw) > MAX_HEADERS_COUNT:
            raise PipelineStop(
                Status.INVALID_INPUT,
                ErrorCode.INVALID_INPUT,
                f"Input '{inp.name}' exceeds max {MAX_HEADERS_COUNT} headers.",
            )
        clean_headers: dict[str, str] = {}
        seen_lower: set[str] = set()
        for raw_name, raw_val in raw.items():
            if not isinstance(raw_name, str) or not HEADER_NAME_RE.match(raw_name):
                raise PipelineStop(
                    Status.INVALID_INPUT,
                    ErrorCode.INVALID_INPUT,
                    f"Invalid header name {_clip_err(raw_name)} in '{inp.name}'.",
                )
            lower_name = raw_name.lower()
            if lower_name in FORBIDDEN_HEADER_NAMES:
                raise PipelineStop(
                    Status.INVALID_INPUT,
                    ErrorCode.INVALID_INPUT,
                    f"Header '{raw_name}' is forbidden in '{inp.name}'.",
                )
            if lower_name in seen_lower:
                raise PipelineStop(
                    Status.INVALID_INPUT,
                    ErrorCode.INVALID_INPUT,
                    f"Duplicate header name '{raw_name}' (case-insensitive) in '{inp.name}'.",
                )
            if not isinstance(raw_val, str):
                raise PipelineStop(
                    Status.INVALID_INPUT,
                    ErrorCode.INVALID_INPUT,
                    f"Header '{raw_name}' value must be a string.",
                )
            if len(raw_val) > MAX_HEADER_VALUE_LEN:
                raise PipelineStop(
                    Status.INVALID_INPUT,
                    ErrorCode.INVALID_INPUT,
                    f"Header '{raw_name}' value exceeds {MAX_HEADER_VALUE_LEN} characters.",
                )
            if "\r" in raw_val or "\n" in raw_val or "\x00" in raw_val:
                raise PipelineStop(
                    Status.INVALID_INPUT,
                    ErrorCode.INVALID_INPUT,
                    f"Header '{raw_name}' value contains forbidden CR/LF/NUL characters.",
                )
            seen_lower.add(lower_name)
            clean_headers[raw_name] = raw_val
        return clean_headers
    elif inp.type == InputType.BODY:
        if not isinstance(raw, str):
            raise PipelineStop(
                Status.INVALID_INPUT,
                ErrorCode.INVALID_INPUT,
                f"Input '{inp.name}' must be a string.",
            )
        max_len = inp.max_length or DEFAULT_BODY_MAX_LENGTH
        if len(raw) > max_len:
            raise PipelineStop(
                Status.INVALID_INPUT,
                ErrorCode.INVALID_INPUT,
                f"Input '{inp.name}' exceeds max length {max_len}.",
            )
        if "\x00" in raw:
            raise PipelineStop(
                Status.INVALID_INPUT,
                ErrorCode.INVALID_INPUT,
                f"Input '{inp.name}' must not contain NUL bytes.",
            )
        return raw
    else:
        if not isinstance(raw, str) or not raw.isascii():
            raise PipelineStop(
                Status.INVALID_INPUT,
                ErrorCode.INVALID_INPUT,
                f"Input '{inp.name}' must be an ASCII string.",
            )
        max_len = inp.max_length or 100
        if len(raw) > max_len:
            raise PipelineStop(
                Status.INVALID_INPUT,
                ErrorCode.INVALID_INPUT,
                f"Input '{inp.name}' exceeds max length {max_len}.",
            )
        pat = inp.pattern if inp.pattern is not None else DEFAULT_TEXT_PATTERN
        if not re.fullmatch(pat, raw):
            raise PipelineStop(
                Status.INVALID_INPUT,
                ErrorCode.INVALID_INPUT,
                f"Input '{inp.name}' does not match allowed pattern: {_clip_err(raw)}.",
            )
        norm = raw

    if norm.startswith("-"):
        raise PipelineStop(
            Status.INVALID_INPUT,
            ErrorCode.INVALID_INPUT,
            f"Input '{inp.name}' must not start with '-'.",
        )
    return norm


def resolve_profile(manifest: ToolManifest, arguments: Mapping[str, Any] | None) -> str | None:
    """Resolve and validate selected profile name for manifest (honoring profile_alias)."""
    args = arguments or {}
    if manifest.profiles is None:
        if "profile" in args:
            raise PipelineStop(
                Status.INVALID_INPUT,
                ErrorCode.INVALID_INPUT,
                "Unexpected input 'profile' for tool without profiles.",
            )
        return None

    alias = _profile_arg_name(manifest)
    if manifest.profile_alias is not None and "profile" in args:
        raise PipelineStop(
            Status.INVALID_INPUT,
            ErrorCode.INVALID_INPUT,
            f"Unknown input argument(s): profile (use '{alias}').",
        )

    raw_prof = args.get(alias, manifest.default_profile)
    if not isinstance(raw_prof, str) or raw_prof not in manifest.profiles:
        raise PipelineStop(
            Status.INVALID_INPUT,
            ErrorCode.INVALID_INPUT,
            f"Unknown profile {_clip_err(raw_prof)} for tool '{manifest.name}'.",
        )
    return raw_prof


def normalize_inputs(
    manifest: ToolManifest,
    profile: str | None,
    arguments: Mapping[str, Any] | None,
) -> dict[str, NormalizedValue]:
    """Validate, check profile usage, apply defaults, and normalize inputs (MASTER 5.1, A3, A4)."""
    if arguments is None:
        args: Mapping[str, Any] = {}
    elif not isinstance(arguments, Mapping):
        raise PipelineStop(
            Status.INVALID_INPUT,
            ErrorCode.INVALID_INPUT,
            "Tool arguments must be a JSON object.",
        )
    else:
        args = arguments

    declared = {inp.name: inp for inp in manifest.inputs}
    alias = _profile_arg_name(manifest)
    allowed_keys = set(declared.keys()) | ({alias} if manifest.profiles is not None else set())
    unknown = sorted(set(args.keys()) - allowed_keys)
    if unknown:
        raise PipelineStop(
            Status.INVALID_INPUT,
            ErrorCode.INVALID_INPUT,
            f"Unknown input argument(s): {', '.join(unknown)}.",
        )

    chosen_profile = profile
    if manifest.profiles is not None:
        if chosen_profile is None:
            chosen_profile = resolve_profile(manifest, args)
        elif alias in args and args[alias] != chosen_profile:
            raise PipelineStop(
                Status.INVALID_INPUT,
                ErrorCode.INVALID_INPUT,
                f"Conflicting '{alias}' argument supplied.",
            )
        if chosen_profile not in manifest.profiles:
            raise PipelineStop(
                Status.INVALID_INPUT,
                ErrorCode.INVALID_INPUT,
                f"Unknown profile {_clip_err(chosen_profile)} for tool '{manifest.name}'.",
            )
        used_in_profile = _used_input_names(manifest.profiles[chosen_profile].argv)
        for provided_key in args:
            if provided_key == alias:
                continue
            inp_def = declared.get(provided_key)
            if inp_def is not None and inp_def.parser_only:
                continue
            if provided_key not in used_in_profile:
                raw_val = args[provided_key]
                if (
                    inp_def is not None
                    and not inp_def.required
                    and inp_def.type != InputType.BODY
                    and (
                        raw_val is None
                        or raw_val == ""
                        or (inp_def.default is not None and raw_val == inp_def.default)
                    )
                ):
                    continue
                raise PipelineStop(
                    Status.INVALID_INPUT,
                    ErrorCode.INVALID_INPUT,
                    f"Input '{provided_key}' is not used by profile '{chosen_profile}'.",
                )
    else:
        if "profile" in args:
            raise PipelineStop(
                Status.INVALID_INPUT,
                ErrorCode.INVALID_INPUT,
                "Unexpected input 'profile' for tool without profiles.",
            )
        used_in_profile = set(declared.keys())

    normalized: dict[str, NormalizedValue] = {}
    if chosen_profile is not None:
        normalized["profile"] = chosen_profile

    for inp in manifest.inputs:
        if chosen_profile is not None and inp.name not in used_in_profile and not inp.parser_only:
            continue
        if inp.name in args:
            val = args[inp.name]
            if val is None:
                if inp.required:
                    raise PipelineStop(
                        Status.INVALID_INPUT,
                        ErrorCode.INVALID_INPUT,
                        f"Missing required input '{inp.name}'.",
                    )
                continue
            normalized[inp.name] = _validate_single_input(inp, val)
        elif inp.required:
            raise PipelineStop(
                Status.INVALID_INPUT,
                ErrorCode.INVALID_INPUT,
                f"Missing required input '{inp.name}'.",
            )
        elif inp.default is not None and (inp.name in used_in_profile or inp.parser_only):
            normalized[inp.name] = _validate_single_input(inp, inp.default)

    return normalized


def _resolve_input_token(
    token: InputToken,
    normalized_inputs: Mapping[str, Any],
    decisions: Mapping[str, ScopeDecision],
) -> str:
    if token.input not in normalized_inputs:
        raise PipelineStop(
            Status.INVALID_INPUT,
            ErrorCode.INVALID_INPUT,
            f"Missing value for template input '{token.input}'.",
        )
    if token.pin_ip:
        decision = decisions.get(token.input)
        if decision is None:
            raise PipelineStop(
                Status.DENIED,
                ErrorCode.SCOPE_DENIED,
                f"Missing scope decision for pinned input '{token.input}'.",
            )
        return pin_ip(decision)
    val = normalized_inputs[token.input]
    if token.join is not None:
        if not isinstance(val, list):
            raise PipelineStop(
                Status.INVALID_INPUT,
                ErrorCode.INVALID_INPUT,
                f"Template join input '{token.input}' must be a list.",
            )
        return token.join.join(str(item) for item in val)
    return str(val)


def _append_leaf_token(
    argv: list[str],
    token: Any,
    normalized_inputs: Mapping[str, Any],
    decisions: Mapping[str, ScopeDecision],
) -> None:
    if isinstance(token, str):
        argv.append(token)
    elif isinstance(token, InputToken):
        argv.append(_resolve_input_token(token, normalized_inputs, decisions))
    elif isinstance(token, EachToken):
        if token.each not in normalized_inputs:
            return
        items = normalized_inputs[token.each]
        if not isinstance(items, list):
            raise PipelineStop(
                Status.INVALID_INPUT,
                ErrorCode.INVALID_INPUT,
                f"Template each input '{token.each}' must be a list.",
            )
        for item in items:
            argv.append(token.flag)
            argv.append(str(item))
    elif isinstance(token, HeadersToken):
        if token.headers not in normalized_inputs:
            return
        hdrs = normalized_inputs[token.headers]
        if not isinstance(hdrs, Mapping):
            raise PipelineStop(
                Status.INVALID_INPUT,
                ErrorCode.INVALID_INPUT,
                f"Template headers input '{token.headers}' must be an object.",
            )
        for hdr_name, hdr_val in hdrs.items():
            argv.append(token.flag)
            argv.append(f"{hdr_name}: {hdr_val}")


def _when_condition_active(value: Any) -> bool:
    if isinstance(value, bool):
        return value is True
    return value not in (None, "", [], {})


def build_argv(
    manifest: ToolManifest,
    profile: str | None,
    normalized_inputs: Mapping[str, Any],
    decisions: Mapping[str, ScopeDecision],
    rate: int,
    out_file_name: str | None = None,
) -> list[str]:
    """Render validated argv template tokens into a discrete list[str] (MASTER 5.2, A3)."""
    if manifest.profiles is not None:
        prof_name = profile or manifest.default_profile
        if not prof_name or prof_name not in manifest.profiles:
            raise ValueError(f"Invalid profile {prof_name!r} for build_argv.")
        template = manifest.profiles[prof_name].argv
    else:
        template = manifest.argv or []

    argv: list[str] = []
    for token in template:
        if isinstance(token, WhenToken):
            if token.when in normalized_inputs and _when_condition_active(
                normalized_inputs[token.when]
            ):
                for inner in token.then:
                    _append_leaf_token(argv, inner, normalized_inputs, decisions)
        elif isinstance(token, RateToken):
            argv.append(str(int(rate)))
        elif isinstance(token, OutputPathToken):
            if not out_file_name:
                raise ValueError("out_file_name is required for output_path token.")
            argv.append(f"/out/{out_file_name}")
        else:
            _append_leaf_token(argv, token, normalized_inputs, decisions)

    if not all(isinstance(item, str) for item in argv):
        raise TypeError("build_argv must produce list[str] only.")
    return argv
