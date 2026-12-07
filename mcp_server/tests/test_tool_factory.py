"""Tests for tool_factory: mcp_input_schema, mcp_description, normalize_inputs, build_argv."""

from __future__ import annotations

from ipaddress import IPv4Address
from pathlib import Path

import pytest

from mcp_server.core.errors import ErrorCode, PipelineStop
from mcp_server.core.manifest_loader import load_manifest_file
from mcp_server.core.models import ToolManifest
from mcp_server.core.scope_checker import ScopeDecision
from mcp_server.core.tool_factory import (
    build_argv,
    mcp_description,
    mcp_input_schema,
    normalize_inputs,
)

CONFIG_DIR = Path(__file__).resolve().parent.parent / "config"


def _nmap_manifest() -> ToolManifest:
    line = next(
        ln
        for ln in (CONFIG_DIR / "tools.jsonl").read_text(encoding="utf-8").splitlines()
        if ln.strip() and not ln.strip().startswith("#")
    )
    return ToolManifest.model_validate_json(line)


def test_mcp_input_schema_and_description_for_nmap() -> None:
    nmap = _nmap_manifest()
    schema = mcp_input_schema(nmap)
    assert schema["type"] == "object"
    assert schema["additionalProperties"] is False
    assert schema["required"] == ["target"]
    assert schema["properties"]["profile"]["enum"] == ["quick", "basic", "full_tcp"]
    assert schema["properties"]["profile"]["default"] == "quick"
    assert schema["properties"]["target"]["maxLength"] == 255
    assert schema["properties"]["ports"]["default"] == "1-1000"

    desc = mcp_description(nmap)
    assert len(desc) <= 1500
    assert "quick:" in desc
    assert "basic:" in desc
    assert "OPSEC: MODERATE" in desc
    assert "requires human approval" in desc


def test_normalize_inputs_positive_and_negative() -> None:
    nmap = _nmap_manifest()

    norm_quick = normalize_inputs(nmap, "quick", {"target": "JUICE.LAB.TEST."})
    assert norm_quick == {"profile": "quick", "target": "juice.lab.test"}

    norm_basic = normalize_inputs(
        nmap,
        "basic",
        {"target": "127.0.0.1", "ports": "443,80,443,8000-8010"},
    )
    assert norm_basic == {"profile": "basic", "target": "127.0.0.1", "ports": "80,443,8000-8010"}

    # Unused input provided for 'quick' must fail INVALID_INPUT
    with pytest.raises(PipelineStop) as exc_unused:
        normalize_inputs(nmap, "quick", {"target": "127.0.0.1", "ports": "80"})
    assert exc_unused.value.code == ErrorCode.INVALID_INPUT

    # MCP Inspector / UI clients auto-send schema default ('1-1000') or empty optional fields;
    # those must be ignored cleanly on 'quick' while non-default values still fail.
    norm_ui_default = normalize_inputs(
        nmap, "quick", {"target": "127.0.0.1", "ports": "1-1000"}
    )
    assert norm_ui_default == {"profile": "quick", "target": "127.0.0.1"}
    norm_ui_empty = normalize_inputs(nmap, "quick", {"target": "127.0.0.1", "ports": ""})
    assert norm_ui_empty == {"profile": "quick", "target": "127.0.0.1"}

    # Contract parity: run_curl GET + empty body must still be rejected per execution_request.json
    loaded_all, _ = load_manifest_file(CONFIG_DIR / "tools.jsonl")
    curl = next(item.manifest for item in loaded_all if item.manifest.name == "run_curl")
    with pytest.raises(PipelineStop) as exc_body:
        normalize_inputs(
            curl,
            "GET",
            {"url": "http://127.0.0.1:3000/", "method": "GET", "body": ""},
        )
    assert exc_body.value.code == ErrorCode.INVALID_INPUT

    # Unknown key
    with pytest.raises(PipelineStop):
        normalize_inputs(nmap, "quick", {"target": "127.0.0.1", "extra": "x"})

    # Leading '-' injection
    with pytest.raises(PipelineStop):
        normalize_inputs(nmap, "quick", {"target": "-oN"})


def test_normalize_inputs_type_tricks_int_bool_enum_text() -> None:
    manifest = ToolManifest.model_validate(
        {
            "schema_version": 1,
            "name": "typed_tool",
            "description": "Tool exercising int, enum, and text inputs.",
            "kind": "docker",
            "opsec": "QUIET",
            "image": "neuropwn/typed:1.0",
            "entrypoint": "typed",
            "inputs": [
                {"name": "target", "type": "target", "description": "Host", "required": True},
                {
                    "name": "threads",
                    "type": "int",
                    "description": "Threads",
                    "min": 1,
                    "max": 20,
                    "default": 5,
                },
                {
                    "name": "flag_mode",
                    "type": "enum",
                    "description": "Allowed flag enum",
                    "values": ["-fast", "-slow"],
                    "default": "-fast",
                },
                {
                    "name": "note",
                    "type": "text",
                    "description": "Note",
                    "max_length": 20,
                    "required": False,
                },
            ],
            "argv": [
                {"input": "flag_mode"},
                "-t",
                {"input": "threads"},
                {"when": "note", "then": ["--note", {"input": "note"}]},
                {"input": "target"},
            ],
            "output": {"mode": "stdout", "format": "text", "parser": "text"},
        }
    )

    ok = normalize_inputs(manifest, None, {"target": "127.0.0.1", "threads": 10, "note": "safe_1"})
    assert ok == {
        "target": "127.0.0.1",
        "threads": 10,
        "flag_mode": "-fast",
        "note": "safe_1",
    }

    # Bool True must NOT pass as int 1
    with pytest.raises(PipelineStop) as bool_exc:
        normalize_inputs(manifest, None, {"target": "127.0.0.1", "threads": True})
    assert bool_exc.value.code == ErrorCode.INVALID_INPUT

    # Text starting with '-' rejected, while enum '-fast' is allowed
    with pytest.raises(PipelineStop):
        normalize_inputs(manifest, None, {"target": "127.0.0.1", "note": "-evil"})

    # Injection payloads rejected cleanly
    for bad in ("-oN", "x;id", "line1\nline2"):
        with pytest.raises(PipelineStop):
            normalize_inputs(manifest, None, {"target": bad})


def test_build_argv_all_nmap_profiles_and_tokens() -> None:
    nmap = _nmap_manifest()
    decisions = {
        "target": ScopeDecision(
            normalized="juice.lab.test",
            host="juice.lab.test",
            port=None,
            ips=[IPv4Address("10.10.0.5")],
            is_ip=False,
        )
    }

    argv_quick = build_argv(
        nmap,
        "quick",
        {"profile": "quick", "target": "juice.lab.test"},
        decisions,
        rate=5,
    )
    assert argv_quick == [
        "-sT",
        "-Pn",
        "--open",
        "--top-ports",
        "100",
        "-T3",
        "--max-rate",
        "5",
        "-oX",
        "-",
        "10.10.0.5",
    ]

    argv_basic = build_argv(
        nmap,
        "basic",
        {"profile": "basic", "target": "juice.lab.test", "ports": "80,443"},
        decisions,
        rate=3,
    )
    assert argv_basic == [
        "-sT",
        "-sV",
        "-Pn",
        "--open",
        "-p",
        "80,443",
        "-T3",
        "--max-rate",
        "3",
        "-oX",
        "-",
        "10.10.0.5",
    ]

    argv_full = build_argv(
        nmap,
        "full_tcp",
        {"profile": "full_tcp", "target": "juice.lab.test"},
        decisions,
        rate=2,
    )
    assert argv_full == [
        "-sT", "-sV", "-Pn", "--open", "-p-", "-T3", "--max-rate", "2", "-oX", "-", "10.10.0.5"
    ]


def test_build_argv_when_then_and_output_path() -> None:
    manifest = ToolManifest.model_validate(
        {
            "schema_version": 1,
            "name": "file_tool",
            "description": "Tool using when/then and output_path tokens.",
            "kind": "docker",
            "opsec": "QUIET",
            "image": "neuropwn/filetool:1.0",
            "entrypoint": "ftool",
            "inputs": [
                {"name": "target", "type": "target", "description": "Host", "required": True},
                {"name": "tag", "type": "text", "description": "Tag", "required": False},
            ],
            "argv": [
                {"when": "tag", "then": ["--tag", {"input": "tag"}]},
                "-o",
                {"output_path": True},
                {"input": "target"},
            ],
            "output": {"mode": "file", "format": "json", "parser": "json", "file_name": "out.json"},
        }
    )
    dec = {
        "target": ScopeDecision(
            normalized="127.0.0.1",
            host="127.0.0.1",
            port=None,
            ips=[IPv4Address("127.0.0.1")],
            is_ip=True,
        )
    }
    without_tag = build_argv(
        manifest, None, {"target": "127.0.0.1"}, dec, rate=1, out_file_name="out.json"
    )
    assert without_tag == ["-o", "/out/out.json", "127.0.0.1"]

    with_tag = build_argv(
        manifest,
        None,
        {"target": "127.0.0.1", "tag": "alpha"},
        dec,
        rate=1,
        out_file_name="out.json",
    )
    assert with_tag == ["--tag", "alpha", "-o", "/out/out.json", "127.0.0.1"]
