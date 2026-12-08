
from __future__ import annotations

import json
from pathlib import Path

from mcp_server.core.manifest_loader import LoadedTool, load_manifest_file
from mcp_server.core.manifest_validator import (
    MAX_TOOLS,
    check_v1_kind_structure,
    check_v4_literals,
    check_v10_inputs_and_default_profile,
    check_v14_input_constraints,
    validate_loaded_tools,
)
from mcp_server.core.models import (
    ApprovalMode,
    InputDef,
    InputToken,
    InputType,
    OpsecLevel,
    OutputFormat,
    OutputMode,
    OutputSpec,
    Policies,
    ToolKind,
    ToolManifest,
)

CONFIG_DIR = Path(__file__).resolve().parent.parent / "config"


def _policies(**overrides: object) -> Policies:
    raw = json.loads((CONFIG_DIR / "policies.json").read_text(encoding="utf-8"))
    raw.update(overrides)
    return Policies.model_validate(raw)


def _valid_docker_dict(**overrides: object) -> dict:
    base = {
        "schema_version": 1,
        "name": "valid_tool",
        "description": "Valid test docker tool description.",
        "kind": "docker",
        "enabled": True,
        "opsec": "QUIET",
        "approval": "none",
        "destructive": False,
        "image": "neuropwn/valid:1.0",
        "entrypoint": "valid",
        "inputs": [
            {"name": "target", "type": "target", "description": "Target host", "required": True}
        ],
        "argv": [{"input": "target"}],
        "output": {"mode": "stdout", "format": "json", "parser": "json"},
    }
    base.update(overrides)
    return base


def _loaded_from_dict(data: dict, line_no: int = 1) -> LoadedTool:
    m = ToolManifest.model_validate(data)
    canonical = json.dumps(data, sort_keys=True, separators=(",", ":"))
    return LoadedTool(
        manifest=m,
        line_no=line_no,
        raw_canonical_json=canonical,
        manifest_hash="a" * 64,
    )


def test_real_tools_jsonl_loads_clean() -> None:
    policies = _policies()
    loaded, load_issues = load_manifest_file(CONFIG_DIR / "tools.jsonl")
    assert load_issues == []
    valid, val_issues = validate_loaded_tools(loaded, policies)
    assert val_issues == []
    assert [t.manifest.name for t in valid] == ["run_nmap", "run_curl", "run_dig", "run_whois", "run_subfinder", "run_whatweb", "run_jwt_scan", "run_httpx", "run_ffuf", "run_cors_scan", "run_nuclei", "run_nmap_vuln", "run_nikto", "run_sqlmap", "run_dalfox"]


def test_loader_handles_bom_crlf_long_lines_and_partial_failures(tmp_path: Path) -> None:
    good = _valid_docker_dict(description="Valid tool " + ("x" * 400))
    bad_json = "{not valid json"
    bad_schema = _valid_docker_dict(name="bad_schema", image="neuropwn/bad:latest")
    good2 = _valid_docker_dict(name="second_valid")

    content = "\ufeff# comment 1\r\n\r\n" + "\r\n".join(
        [json.dumps(good), bad_json, json.dumps(bad_schema), json.dumps(good2)]
    ) + "\r\n"
    manifest_path = tmp_path / "tools.jsonl"
    manifest_path.write_bytes(content.encode("utf-8"))

    loaded, issues = load_manifest_file(manifest_path)
    assert [t.manifest.name for t in loaded] == ["valid_tool", "second_valid"]
    assert loaded[0].line_no == 3
    assert loaded[1].line_no == 6
    assert len(issues) == 2
    assert issues[0].line_no == 4
    assert issues[1].line_no == 5
    assert issues[1].tool_name == "bad_schema"


def test_v1_kind_structure() -> None:
    m = ToolManifest.model_construct(
        schema_version=1,
        name="bad_v1",
        description="Bad V1 manifest",
        kind=ToolKind.DOCKER,
        enabled=True,
        opsec=OpsecLevel.QUIET,
        approval=ApprovalMode.NONE,
        destructive=False,
        ports_agnostic=False,
        inputs=[InputDef(name="target", type=InputType.TARGET, description="Host")],
        image="neuropwn/x:1.0",
        entrypoint="x",
        argv=[InputToken(input="target")],
        profiles={"p": object()},
        output=OutputSpec(mode=OutputMode.STDOUT, format=OutputFormat.JSON, parser="json"),
        capabilities=[],
        success_exit_codes=[0],
    )
    msgs = check_v1_kind_structure(m)
    assert any("(V1)" in msg for msg in msgs)


def test_v2_disallowed_image_prefix(tmp_path: Path) -> None:
    bad = _valid_docker_dict(name="bad_v2", image="evil/tool:1.0")
    p = tmp_path / "tools.jsonl"
    p.write_text(json.dumps(bad) + "\n", encoding="utf-8")
    loaded, load_issues = load_manifest_file(p)
    assert load_issues == []
    valid, val_issues = validate_loaded_tools(loaded, _policies())
    assert valid == []
    assert len(val_issues) == 1
    assert "(bad_v2)" in val_issues[0].message
    assert "(V2)" in val_issues[0].message


def test_v3_undeclared_input_pin_ip_and_output_path(tmp_path: Path) -> None:
    bad_ref = _valid_docker_dict(name="bad_v3_ref", argv=[{"input": "target"}, {"input": "ghost"}])
    bad_pin = _valid_docker_dict(
        name="bad_v3_pin",
        inputs=[
            {"name": "target", "type": "target", "description": "Host"},
            {"name": "url", "type": "url", "description": "URL"},
        ],
        argv=[{"input": "target"}, {"input": "url", "pin_ip": True}],
    )
    bad_out = _valid_docker_dict(
        name="bad_v3_out",
        argv=[{"input": "target"}, {"output_path": True}],
    )
    p = tmp_path / "tools.jsonl"
    p.write_text(
        "\n".join([json.dumps(bad_ref), json.dumps(bad_pin), json.dumps(bad_out)]),
        encoding="utf-8",
    )
    loaded, _ = load_manifest_file(p)
    valid, issues = validate_loaded_tools(loaded, _policies())
    assert valid == []
    assert len(issues) == 3
    assert all("(V3)" in iss.message for iss in issues)


def test_v4_empty_or_whitespace_literal() -> None:
    m = ToolManifest.model_construct(
        schema_version=1,
        name="bad_v4",
        description="Bad V4 manifest",
        kind=ToolKind.DOCKER,
        enabled=True,
        opsec=OpsecLevel.QUIET,
        approval=ApprovalMode.NONE,
        destructive=False,
        ports_agnostic=False,
        inputs=[InputDef(name="target", type=InputType.TARGET, description="Host")],
        image="neuropwn/x:1.0",
        entrypoint="x",
        argv=["bad arg", InputToken(input="target")],
        profiles=None,
        output=OutputSpec(mode=OutputMode.STDOUT, format=OutputFormat.JSON, parser="json"),
        capabilities=[],
        success_exit_codes=[0],
    )
    msgs = check_v4_literals(m)
    assert any("(V4)" in msg for msg in msgs)


def test_v5_dead_input(tmp_path: Path) -> None:
    bad = _valid_docker_dict(
        name="bad_v5",
        inputs=[
            {"name": "target", "type": "target", "description": "Host"},
            {"name": "ports", "type": "port_list", "description": "Ports"},
        ],
        argv=[{"input": "target"}],
    )
    p = tmp_path / "tools.jsonl"
    p.write_text("# header\n" + json.dumps(bad) + "\n", encoding="utf-8")
    loaded, _ = load_manifest_file(p)
    valid, issues = validate_loaded_tools(loaded, _policies())
    assert valid == []
    assert (
        issues[0].message
        == "line 2 (bad_v5): input 'ports' is never used by any argv/profile (V5)"
    )


def test_v6_limits_exceed_ceilings() -> None:
    bad = _valid_docker_dict(name="bad_v6", limits={"timeout_s": 5000})
    valid, issues = validate_loaded_tools([_loaded_from_dict(bad, line_no=3)], _policies())
    assert valid == []
    assert "line 3 (bad_v6): limits.timeout_s=5000 exceeds ceiling 900 (V6)" in issues[0].message


def test_v7_disallowed_capability() -> None:
    bad = _valid_docker_dict(name="bad_v7", capabilities=["NET_RAW"])
    valid, issues = validate_loaded_tools([_loaded_from_dict(bad, line_no=4)], _policies())
    assert valid == []
    assert (
        issues[0].message
        == "line 4 (bad_v7): capabilities [NET_RAW] are not allowed by policy (V7)"
    )


def test_v8_unknown_or_incompatible_parser() -> None:
    bad_missing = _valid_docker_dict(
        name="bad_v8_a",
        output={"mode": "stdout", "format": "json", "parser": "no_such_parser"},
    )
    bad_mismatch = _valid_docker_dict(
        name="bad_v8_b",
        output={"mode": "stdout", "format": "xml", "parser": "json"},
    )
    valid, issues = validate_loaded_tools(
        [_loaded_from_dict(bad_missing, 1), _loaded_from_dict(bad_mismatch, 2)],
        _policies(),
    )
    assert valid == []
    assert len(issues) == 2
    assert all("(V8)" in iss.message for iss in issues)


def test_v9_duplicate_name_and_max_40_tools() -> None:
    first = _loaded_from_dict(_valid_docker_dict(name="dup_tool"), line_no=1)
    dup = _loaded_from_dict(_valid_docker_dict(name="dup_tool"), line_no=2)
    valid, issues = validate_loaded_tools([first, dup], _policies())
    assert [t.manifest.name for t in valid] == ["dup_tool"]
    assert issues[0].message == "line 2 (dup_tool): duplicate tool name (first seen on line 1) (V9)"

    many = [
        _loaded_from_dict(_valid_docker_dict(name=f"tool_{i:02d}"), line_no=i + 1)
        for i in range(MAX_TOOLS + 1)
    ]
    valid_many, many_issues = validate_loaded_tools(many, _policies())
    assert len(valid_many) == MAX_TOOLS
    assert "(V9)" in many_issues[0].message


def test_v10_duplicate_inputs_and_missing_default_profile() -> None:
    m = ToolManifest.model_construct(
        schema_version=1,
        name="bad_v10",
        description="Bad V10 manifest",
        kind=ToolKind.DOCKER,
        enabled=True,
        opsec=OpsecLevel.QUIET,
        approval=ApprovalMode.NONE,
        destructive=False,
        ports_agnostic=False,
        inputs=[
            InputDef(name="target", type=InputType.TARGET, description="Host"),
            InputDef(name="target", type=InputType.TARGET, description="Dup"),
        ],
        image="neuropwn/x:1.0",
        entrypoint="x",
        argv=None,
        profiles={"fast": object()},
        default_profile="missing",
        output=OutputSpec(mode=OutputMode.STDOUT, format=OutputFormat.JSON, parser="json"),
        capabilities=[],
        success_exit_codes=[0],
    )
    msgs = check_v10_inputs_and_default_profile(m)
    assert len(msgs) == 2
    assert all("(V10)" in msg for msg in msgs)


def test_v11_destructive_requires_approval() -> None:
    bad = _valid_docker_dict(name="bad_v11", destructive=True, approval="none")
    valid, issues = validate_loaded_tools([_loaded_from_dict(bad, 1)], _policies())
    assert valid == []
    assert (
        issues[0].message
        == "line 1 (bad_v11): destructive tool requires approval='required' (V11)"
    )


def test_v12_must_use_scope_target_or_url() -> None:
    bad = _valid_docker_dict(
        name="bad_v12",
        inputs=[{"name": "word", "type": "text", "description": "Word"}],
        argv=[{"input": "word"}],
    )
    valid, issues = validate_loaded_tools([_loaded_from_dict(bad, 1)], _policies())
    assert valid == []
    assert "(V12)" in issues[0].message


def test_v13_loud_docker_tool_requires_rate_token() -> None:
    bad = _valid_docker_dict(name="bad_v13", opsec="LOUD")
    valid, issues = validate_loaded_tools([_loaded_from_dict(bad, 1)], _policies())
    assert valid == []
    assert 'LOUD argv must include a {"rate": true} token (V13)' in issues[0].message


def test_v14_invalid_regex_pattern_in_text_input() -> None:
    m = ToolManifest.model_construct(
        schema_version=1,
        name="bad_v14",
        description="Bad V14 manifest",
        kind=ToolKind.DOCKER,
        enabled=True,
        opsec=OpsecLevel.QUIET,
        approval=ApprovalMode.NONE,
        destructive=False,
        ports_agnostic=False,
        inputs=[
            InputDef(name="word", type=InputType.TEXT, description="Word", pattern="[unclosed"),
        ],
        image="neuropwn/x:1.0",
        entrypoint="x",
        argv=[InputToken(input="word")],
        profiles=None,
        output=OutputSpec(mode=OutputMode.STDOUT, format=OutputFormat.JSON, parser="json"),
        capabilities=[],
        success_exit_codes=[0],
    )
    msgs = check_v14_input_constraints(m)
    assert any("(V14)" in msg for msg in msgs)


def test_v15_unregistered_host_adapter_and_v16_drops_only_bad_tool() -> None:
    good = _loaded_from_dict(_valid_docker_dict(name="good_one"), line_no=1)
    bad_adapter = _loaded_from_dict(
        {
            "schema_version": 1,
            "name": "bad_v15",
            "description": "Unregistered adapter manifest.",
            "kind": "host_adapter",
            "opsec": "QUIET",
            "adapter": "nonexistent_adapter",
            "operation": "op",
            "inputs": [{"name": "url", "type": "url", "description": "URL", "required": True}],
        },
        line_no=2,
    )
    valid, issues = validate_loaded_tools([good, bad_adapter], _policies(), adapters={})
    assert [t.manifest.name for t in valid] == ["good_one"]
    assert len(issues) == 1
    assert (
        issues[0].message
        == "line 2 (bad_v15): unknown or unregistered adapter 'nonexistent_adapter' (V15)"
    )
