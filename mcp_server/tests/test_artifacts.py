"""Tests for ArtifactManager: path containment, redaction, symlink refusal, and size caps."""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path

import pytest

from mcp_server.core.artifact_manager import ArtifactManager, ArtifactPathError
from mcp_server.core.errors import Status
from mcp_server.core.models import ExecutionResult, OpsecLevel, Policies, ResultMetadata

CONFIG_DIR = Path(__file__).resolve().parent.parent / "config"


def _policies(max_ev_bytes: int = 20000000) -> Policies:
    raw = json.loads((CONFIG_DIR / "policies.json").read_text(encoding="utf-8"))
    raw["evidence"]["max_bytes_per_execution"] = max_ev_bytes
    return Policies.model_validate(raw)


def test_artifact_manager_rejects_hostile_ids_and_paths(tmp_path: Path) -> None:
    mgr = ArtifactManager(tmp_path / "storage", _policies())

    with pytest.raises(ArtifactPathError):
        mgr.prepare_out_dir("../etc", "exec-20260105T101500Z-1a2b3c4d")

    with pytest.raises(ArtifactPathError):
        mgr.store_text("lab-001", "exec-bad", "stdout", "hi")

    with pytest.raises(ArtifactPathError):
        mgr.store_text("lab-001", "exec-20260105T101500Z-1a2b3c4d", "../evil", "hi")


def test_artifact_manager_redacts_and_caps_size(tmp_path: Path) -> None:
    mgr = ArtifactManager(tmp_path / "storage", _policies(max_ev_bytes=80))
    exec_id = "exec-20260105T101500Z-1a2b3c4d"

    art = mgr.store_text(
        "lab-001",
        exec_id,
        "stdout",
        "Authorization: Bearer topsecret123\n" + ("X" * 500),
    )
    assert art is not None
    assert art.kind == "stdout"
    assert art.path == f"evidence/lab-001/{exec_id}/stdout.txt"
    assert art.bytes <= 80

    stored_text = (tmp_path / "storage" / art.path).read_text(encoding="utf-8")
    assert "topsecret123" not in stored_text
    assert "[REDACTED]" in stored_text

    # Budget is exhausted, next store_text returns None cleanly
    art2 = mgr.store_text("lab-001", exec_id, "stderr", "more data")
    assert art2 is None


def test_artifact_manager_ignores_symlinks_and_subdirs(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mgr = ArtifactManager(tmp_path / "storage", _policies())
    exec_id = "exec-20260105T101500Z-1a2b3c4d"
    out_dir = mgr.prepare_out_dir("lab-001", exec_id)

    secret_host_file = tmp_path / "host_secret.txt"
    secret_host_file.write_text("DO_NOT_READ_HOST", encoding="utf-8")

    valid_file = out_dir / "scan.json"
    valid_file.write_text('{"token":"secret_val"}', encoding="utf-8")

    subdir = out_dir / "nested_dir"
    subdir.mkdir()
    (subdir / "ignored.txt").write_text("nested", encoding="utf-8")

    link_path = out_dir / "evil_link.txt"
    symlink_created = False
    try:
        os.symlink(secret_host_file, link_path)
        symlink_created = True
    except OSError:
        # On Windows without Developer Mode, simulate symlink in lstat while still creating file
        link_path.write_text("simulated_symlink_target", encoding="utf-8")
        real_lstat = os.lstat

        def _fake_lstat(path: object, *args: object, **kwargs: object) -> os.stat_result:
            st = real_lstat(path, *args, **kwargs)
            if Path(os.fspath(path)).name == "evil_link.txt":
                vals = list(st)
                vals[0] = (st.st_mode & ~0o170000) | stat.S_IFLNK
                return os.stat_result(vals)
            return st

        monkeypatch.setattr(os, "lstat", _fake_lstat)

    artifacts = mgr.collect_out_files("lab-001", exec_id, out_dir)
    assert len(artifacts) == 1
    assert artifacts[0].path == f"evidence/lab-001/{exec_id}/out/scan.json"
    stored_scan = valid_file.read_text(encoding="utf-8")
    assert "secret_val" not in stored_scan
    assert "[REDACTED]" in stored_scan
    assert symlink_created or link_path.exists()


def test_store_result_redacts_and_returns_relative_path(tmp_path: Path) -> None:
    mgr = ArtifactManager(tmp_path / "storage", _policies())
    ev_path = "evidence/lab-001/exec-20260105T101500Z-1a2b3c4d/stdout.txt"
    res = ExecutionResult(
        execution_id="exec-20260105T101500Z-1a2b3c4d",
        engagement_id="lab-001",
        tool="sample_tool",
        status=Status.SUCCESS,
        success=True,
        data={"Authorization": "Bearer super_secret_99"},
        evidence_file=ev_path,
        artifacts=[
            {
                "kind": "stdout",
                "path": ev_path,
                "sha256": "a" * 64,
                "bytes": 0,
            }
        ],
        metadata=ResultMetadata(
            duration_ms=10,
            opsec=OpsecLevel.MODERATE,
            manifest_hash="b" * 64,
            started_at="2026-01-05T10:15:00Z",
        ),
    )
    rel = mgr.store_result(res)
    assert rel == "results/lab-001/exec-20260105T101500Z-1a2b3c4d.json"
    saved = (tmp_path / "storage" / rel).read_text(encoding="utf-8")
    assert "super_secret_99" not in saved
    assert "[REDACTED]" in saved
