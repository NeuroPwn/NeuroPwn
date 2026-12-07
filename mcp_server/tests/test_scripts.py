"""Unit tests for host CLI scripts: setup_host, build_images, check_images."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest

from scripts import build_images, check_images, setup_host


def _seed_config(
    tmp_path: Path,
    *,
    image_build: str | None = "docker/images/dummy",
) -> tuple[Path, Path]:
    cfg = tmp_path / "config"
    storage = tmp_path / "storage"
    cfg.mkdir(parents=True)

    policies = {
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
            "allowed_methods": ["GET"],
            "tool_map": {},
        },
    }
    (cfg / "policies.json").write_text(json.dumps(policies), encoding="utf-8")

    scope_ex = {
        "schema_version": 1,
        "engagement_id": "lab-001",
        "allowed_targets": ["127.0.0.1"],
        "excluded_targets": [],
        "allowed_ports": ["80", "443"],
        "allowed_tools": ["dummy_tool"],
        "max_rate_rps": 5,
        "passive_first": False,
        "no_destructive_actions": True,
        "allow_private_ips": True,
    }
    (cfg / "scope.example.json").write_text(json.dumps(scope_ex), encoding="utf-8")

    manifest = {
        "schema_version": 1,
        "name": "dummy_tool",
        "description": "Dummy Docker tool for host script testing.",
        "kind": "docker",
        "enabled": True,
        "opsec": "QUIET",
        "image": "neuropwn/dummy:1.0",
        "entrypoint": "dummy",
        "inputs": [{"name": "target", "type": "target", "description": "Host"}],
        "argv": [{"input": "target"}],
        "output": {"mode": "stdout", "format": "json", "parser": "json"},
        "image_build": image_build,
    }
    (cfg / "tools.jsonl").write_text(json.dumps(manifest) + "\n", encoding="utf-8")
    return cfg, storage


def test_setup_host_temp_dir_pass_and_missing_docker(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cfg, storage = _seed_config(tmp_path)
    repo_root = Path(__file__).resolve().parent.parent.parent
    pyproject_path = repo_root / "pyproject.toml"

    # Case 1: Docker missing on host -> storage created, scope.json seeded, honest FAIL
    monkeypatch.setattr(shutil, "which", lambda _name: None)
    rows, ok = setup_host.run_host_setup(
        config_dir=cfg,
        storage_dir=storage,
        pyproject_path=pyproject_path,
    )
    assert ok is False
    for sub in ("results", "evidence", "audit_logs", "state"):
        assert (storage / sub).is_dir()
    assert (cfg / "scope.json").is_file()
    by_name = {r.name: r for r in rows}
    assert by_name["Python version"].passed is True
    assert by_name["MCP SDK"].passed is True
    assert by_name["Docker binary"].passed is False

    # Case 2: Docker available -> all PASS and existing scope.json is preserved untouched
    (cfg / "scope.json").write_text('{"custom": true}', encoding="utf-8")
    monkeypatch.setattr(shutil, "which", lambda _name: "/usr/bin/docker")
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda cmd, **_kw: subprocess.CompletedProcess(cmd, 0, "27.3.1\n", ""),
    )
    rows2, ok2 = setup_host.run_host_setup(
        config_dir=cfg,
        storage_dir=storage,
        pyproject_path=pyproject_path,
    )
    assert ok2 is True
    assert (cfg / "scope.json").read_text(encoding="utf-8") == '{"custom": true}'
    assert {r.name: r for r in rows2}["Docker daemon"].passed is True


def test_build_images_args_and_missing_dockerfile(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    cfg, _ = _seed_config(tmp_path)

    # Missing Dockerfile fails before calling docker build
    rc_missing = build_images.build_images(config_dir=cfg, repo_root=tmp_path)
    assert rc_missing == 1
    assert "Missing Dockerfile" in capsys.readouterr().out

    dockerfile = tmp_path / "docker" / "images" / "dummy" / "Dockerfile"
    dockerfile.parent.mkdir(parents=True)
    dockerfile.write_text("FROM alpine:3.20\n", encoding="utf-8")

    calls: list[list[str]] = []

    def _fake_run(cmd: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
        calls.append(list(cmd))
        return subprocess.CompletedProcess(cmd, 0)

    monkeypatch.setattr(subprocess, "run", _fake_run)
    rc_ok = build_images.build_images(
        config_dir=cfg,
        repo_root=tmp_path,
        only_tool="dummy_tool",
        no_cache=True,
    )
    assert rc_ok == 0
    assert calls == [
        [
            "docker",
            "build",
            "--no-cache",
            "-t",
            "neuropwn/dummy:1.0",
            str((tmp_path / "docker" / "images" / "dummy").resolve()),
        ]
    ]
    assert "neuropwn/dummy:1.0" in capsys.readouterr().out

    rc_unknown = build_images.build_images(
        config_dir=cfg,
        repo_root=tmp_path,
        only_tool="missing_tool",
    )
    assert rc_unknown == 1


def test_check_images_present_root_warning_and_missing(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    cfg, _ = _seed_config(tmp_path)

    # 1. Present non-root user -> exit 0, no root warning
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda cmd, **_kw: subprocess.CompletedProcess(
            cmd,
            0,
            json.dumps([{"Config": {"User": "10001:10001"}}]),
            "",
        ),
    )
    assert check_images.check_images(config_dir=cfg) == 0
    out_ok = capsys.readouterr().out
    assert "[PRESENT]" in out_ok
    assert "[WARN]" not in out_ok

    # 2. Present root image (Config.User empty) -> warning printed, exit STILL 0
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda cmd, **_kw: subprocess.CompletedProcess(
            cmd,
            0,
            json.dumps([{"Config": {"User": ""}}]),
            "",
        ),
    )
    assert check_images.check_images(config_dir=cfg) == 0
    out_warn = capsys.readouterr().out
    assert "[PRESENT]" in out_warn
    assert "[WARN]" in out_warn

    # 3. Image missing -> exit 1
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda cmd, **_kw: subprocess.CompletedProcess(cmd, 1, "", "Error: No such image"),
    )
    assert check_images.check_images(config_dir=cfg) == 1
    assert "[MISSING]" in capsys.readouterr().out
