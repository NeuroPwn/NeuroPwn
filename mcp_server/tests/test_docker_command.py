"""Unit tests for build_docker_command and resolve_user (MASTER 5.12)."""

from __future__ import annotations

import os
import shlex
import sys
from pathlib import Path

import pytest

from mcp_server.core.docker_runner import (
    DockerExecutionError,
    build_docker_command,
    resolve_user,
)
from mcp_server.core.models import (
    DockerPolicy,
    ExecutionJob,
    Limits,
    Policies,
    ToolManifest,
)

EXEC_ID = "exec-20261202T120000Z-abcdef12"


def _policies(**overrides: object) -> Policies:
    base: dict[str, object] = {
        "schema_version": 1,
        "max_concurrent_executions": 1,
        "queue_timeout_s": 30,
        "defaults": {
            "timeout_s": 120,
            "memory_mb": 512,
            "cpus": 1.0,
            "pids": 256,
            "max_output_bytes": 1_000_000,
        },
        "ceilings": {
            "timeout_s": 900,
            "memory_mb": 1024,
            "cpus": 2.0,
            "pids": 512,
            "max_output_bytes": 5_000_000,
        },
        "allowed_image_prefixes": ["neuropwn/"],
        "allowed_capabilities": [],
        "docker": {
            "bin": "docker",
            "network_mode": "bridge",
            "add_host_gateway": False,
            "user": "auto",
        },
        "evidence": {"max_bytes_per_execution": 20_000_000},
        "dedup": {"enabled": True, "window_seconds": 3600},
        "response": {"max_string_chars": 300, "max_items": 500},
        "burp": {
            "enabled": False,
            "mcp_url": "http://127.0.0.1:9876",
            "transport": "sse",
            "connect_timeout_s": 5.0,
            "call_timeout_s": 30.0,
            "history_max_entries": 50,
            "body_max_chars": 2000,
            "allowed_methods": ["GET", "HEAD", "OPTIONS"],
            "tool_map": {},
        },
    }
    base.update(overrides)
    return Policies.model_validate(base)


def _stdout_job() -> ExecutionJob:
    manifest = ToolManifest.model_validate(
        {
            "schema_version": 1,
            "name": "run_nmap",
            "description": "Scan one host for open TCP ports using nmap.",
            "kind": "docker",
            "opsec": "MODERATE",
            "image": "neuropwn/nmap:7.95-r1",
            "entrypoint": "nmap",
            "inputs": [{"name": "target", "type": "target", "description": "Host"}],
            "argv": ["-sT", "-Pn", "-oX", "-", {"input": "target", "pin_ip": True}],
            "output": {"mode": "stdout", "format": "xml", "parser": "nmap_xml"},
        }
    )
    return ExecutionJob(
        execution_id=EXEC_ID,
        engagement_id="lab-001",
        manifest=manifest,
        argv=["-sT", "-Pn", "-oX", "-", "127.0.0.1"],
        inputs={"target": "127.0.0.1"},
        limits=Limits(timeout_s=300, memory_mb=512, cpus=1.0, pids=256, max_output_bytes=1_000_000),
        out_dir=None,
        rate=5,
    )


def _file_job(out_dir: Path, *, caps: list[str] | None = None) -> ExecutionJob:
    manifest = ToolManifest.model_validate(
        {
            "schema_version": 1,
            "name": "file_tool",
            "description": "Tool writing JSON output to /out directory.",
            "kind": "docker",
            "opsec": "QUIET",
            "image": "neuropwn/filetool:1.0",
            "entrypoint": "filetool",
            "inputs": [{"name": "target", "type": "target", "description": "Host"}],
            "argv": ["-o", {"output_path": True}, {"input": "target"}],
            "capabilities": caps or [],
            "output": {
                "mode": "file",
                "format": "json",
                "parser": "json",
                "file_name": "result.json",
            },
        }
    )
    return ExecutionJob(
        execution_id=EXEC_ID,
        engagement_id="lab-001",
        manifest=manifest,
        argv=["-o", "/out/result.json", "127.0.0.1"],
        inputs={"target": "127.0.0.1"},
        limits=Limits(timeout_s=60, memory_mb=256, cpus=0.5, pids=128, max_output_bytes=500_000),
        out_dir=out_dir,
        rate=5,
    )


def test_exact_command_stdout_tool() -> None:
    policies = _policies()
    job = _stdout_job()
    cmd = build_docker_command(job, policies, EXEC_ID, "10001:10001")

    assert cmd == [
        "docker",
        "run",
        "--rm",
        "--name",
        f"neuropwn-{EXEC_ID}",
        "--label",
        "neuropwn.managed=true",
        "--label",
        f"neuropwn.execution_id={EXEC_ID}",
        "--init",
        "--pull",
        "never",
        "--entrypoint",
        "nmap",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges",
        "--read-only",
        "--tmpfs",
        "/tmp:rw,nosuid,size=64m",  # noqa: S108 - container tmpfs flag assertion
        "-e",
        "HOME=/tmp",
        "--memory",
        "512m",
        "--memory-swap",
        "512m",
        "--cpus",
        "1.0",
        "--pids-limit",
        "256",
        "--user",
        "10001:10001",
        "--network",
        "bridge",
        "neuropwn/nmap:7.95-r1",
        "-sT",
        "-Pn",
        "-oX",
        "-",
        "127.0.0.1",
    ]


def test_exact_command_file_tool_with_caps_and_gateway(tmp_path: Path) -> None:
    out_dir = tmp_path / "evidence" / "lab-001" / EXEC_ID / "out"
    policies = _policies(
        allowed_capabilities=["NET_RAW", "NET_BIND_SERVICE"],
        docker=DockerPolicy(
            bin="docker",
            network_mode="host",
            add_host_gateway=True,
            user="auto",
        ).model_dump(),
    )
    job = _file_job(out_dir, caps=["NET_RAW"])
    cmd = build_docker_command(job, policies, EXEC_ID, "1000:1000")

    assert cmd == [
        "docker",
        "run",
        "--rm",
        "--name",
        f"neuropwn-{EXEC_ID}",
        "--label",
        "neuropwn.managed=true",
        "--label",
        f"neuropwn.execution_id={EXEC_ID}",
        "--init",
        "--pull",
        "never",
        "--entrypoint",
        "filetool",
        "--cap-drop",
        "ALL",
        "--cap-add",
        "NET_RAW",
        "--security-opt",
        "no-new-privileges",
        "--read-only",
        "--tmpfs",
        "/tmp:rw,nosuid,size=64m",  # noqa: S108 - container tmpfs flag assertion
        "-e",
        "HOME=/tmp",
        "--memory",
        "256m",
        "--memory-swap",
        "256m",
        "--cpus",
        "0.5",
        "--pids-limit",
        "128",
        "--user",
        "1000:1000",
        "--network",
        "host",
        "--add-host",
        "host.docker.internal:host-gateway",
        "-v",
        f"{out_dir}:/out:rw",
        "neuropwn/filetool:1.0",
        "-o",
        "/out/result.json",
        "127.0.0.1",
    ]


def test_forbidden_flags_and_mounts_never_emitted(tmp_path: Path) -> None:
    policies = _policies()
    stdout_cmd = build_docker_command(_stdout_job(), policies, EXEC_ID, "10001:10001")
    joined = " ".join(stdout_cmd)

    assert "--privileged" not in stdout_cmd
    assert "docker.sock" not in joined
    assert "-v" not in stdout_cmd
    assert "--volume" not in stdout_cmd
    assert "--env-file" not in stdout_cmd
    assert "--pull" in stdout_cmd
    assert stdout_cmd[stdout_cmd.index("--pull") + 1] == "never"
    assert "always" not in stdout_cmd

    # Even if out_dir is set on a stdout-mode job, never mount -v
    job_with_unexpected_out = _stdout_job().model_copy(update={"out_dir": tmp_path})
    cmd_no_mount = build_docker_command(job_with_unexpected_out, policies, EXEC_ID, "10001:10001")
    assert "-v" not in cmd_no_mount


def test_entrypoint_precedes_image_and_argv_tail_preserved() -> None:
    policies = _policies()
    job = _stdout_job()
    cmd = build_docker_command(job, policies, EXEC_ID, "10001:10001")

    ep_idx = cmd.index("--entrypoint")
    img_idx = cmd.index(job.manifest.image)
    assert ep_idx < img_idx
    assert cmd[ep_idx + 1] == "nmap"
    assert cmd[img_idx + 1 :] == job.argv


def test_disallowed_capability_and_missing_out_dir_rejected(tmp_path: Path) -> None:
    policies = _policies(allowed_capabilities=[])
    job = _file_job(tmp_path / "out", caps=["NET_RAW"])
    with pytest.raises(DockerExecutionError, match="capability"):
        build_docker_command(job, policies, EXEC_ID, "10001:10001")

    no_out = _file_job(tmp_path / "out").model_copy(update={"out_dir": None})
    with pytest.raises(DockerExecutionError, match="out_dir"):
        build_docker_command(no_out, policies, EXEC_ID, "10001:10001")


def test_resolve_user_per_os_and_explicit(monkeypatch: pytest.MonkeyPatch) -> None:
    policies_auto = _policies()

    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setattr(os, "getuid", lambda: 1002, raising=False)
    monkeypatch.setattr(os, "getgid", lambda: 1003, raising=False)
    assert resolve_user(policies_auto) == "1002:1003"

    monkeypatch.setattr(sys, "platform", "win32")
    assert resolve_user(policies_auto) == "10001:10001"

    monkeypatch.setattr(sys, "platform", "darwin")
    assert resolve_user(policies_auto) == "10001:10001"

    explicit = _policies(
        docker=DockerPolicy(bin="docker", user="2000:3000").model_dump()
    )
    assert resolve_user(explicit) == "2000:3000"

    bad_docker = DockerPolicy.model_construct(
        bin="docker",
        network_mode="bridge",
        add_host_gateway=False,
        user="root",
    )
    bad_policies = _policies().model_copy(update={"docker": bad_docker})
    with pytest.raises(DockerExecutionError):
        resolve_user(bad_policies)


def test_print_exact_command_shape_for_docs(capsys: pytest.CaptureFixture[str]) -> None:
    """Print deterministic command shape so docs/docker_execution.md matches code exactly."""
    cmd = build_docker_command(_stdout_job(), _policies(), EXEC_ID, "10001:10001")
    rendered = shlex.join(cmd)
    print(rendered)
    captured = capsys.readouterr().out.strip()
    assert rendered == captured
    assert f"neuropwn-{EXEC_ID}" in captured
    assert "--pull never" in captured
    print(rendered)


def test_network_none_overrides_policy_network_mode_even_host() -> None:
    """A5: manifest network='none' forces '--network none' even if policy says 'host'."""
    offline_manifest = ToolManifest.model_validate(
        {
            "schema_version": 1,
            "name": "offline_jwt",
            "description": "Analyze a JWT offline without any container network.",
            "kind": "docker",
            "opsec": "QUIET",
            "network": "none",
            "image": "neuropwn/jwt:1.0",
            "entrypoint": "jwttool",
            "inputs": [{"name": "token", "type": "text", "description": "JWT", "required": True}],
            "argv": ["--token", {"input": "token"}],
            "output": {"mode": "stdout", "format": "text", "parser": "text"},
        }
    )
    job = ExecutionJob(
        execution_id=EXEC_ID,
        engagement_id="lab-001",
        manifest=offline_manifest,
        argv=["--token", "a.b.c"],
        inputs={"token": "a.b.c"},
        limits=Limits(timeout_s=60, memory_mb=256, cpus=1.0, pids=128, max_output_bytes=100_000),
        out_dir=None,
        rate=5,
    )
    host_policies = _policies(
        docker={
            "bin": "docker",
            "network_mode": "host",
            "add_host_gateway": False,
            "user": "auto",
        }
    )
    cmd = build_docker_command(job, host_policies, EXEC_ID, "10001:10001")
    net_idx = cmd.index("--network")
    assert cmd[net_idx + 1] == "none"
