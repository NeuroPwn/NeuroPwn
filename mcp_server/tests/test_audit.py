"""Tests for AuditLogger append-only JSONL, redaction, and safe failure handling."""

from __future__ import annotations

import json
from pathlib import Path

from mcp_server.core.audit_logger import AuditLogger
from mcp_server.core.errors import Status
from mcp_server.core.models import AuditRecord, OpsecLevel, ToolKind


def _sample_record(**overrides: object) -> AuditRecord:
    base = {
        "ts": "2026-01-05T10:15:00Z",
        "execution_id": "exec-20260105T101500Z-1a2b3c4d",
        "engagement_id": "lab-001",
        "tool": "burp_send_request",
        "kind": ToolKind.HOST_ADAPTER,
        "caller": "mcp",
        "inputs": {
            "url": "http://127.0.0.1:8080/api",
            "Authorization": "Bearer topsecret123",
            "note": "password=letmein",
        },
        "fingerprint": "a" * 64,
        "status": Status.SUCCESS,
        "error_code": None,
        "opsec": OpsecLevel.MODERATE,
        "profile": None,
        "image": None,
        "manifest_hash": None,
        "resolved_ips": ["127.0.0.1"],
        "duration_ms": 25,
        "mock": True,
    }
    base.update(overrides)
    return AuditRecord.model_validate(base)


def test_audit_logger_appends_redacted_jsonl(tmp_path: Path) -> None:
    log_file = tmp_path / "audit_logs" / "audit.jsonl"
    logger = AuditLogger(log_file)

    assert logger.write(_sample_record()) is True
    assert logger.write(_sample_record(execution_id="exec-20260105T101501Z-1a2b3c4e")) is True
    assert logger.failures == 0

    lines = log_file.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 2
    first = json.loads(lines[0])
    assert first["inputs"]["Authorization"] == "[REDACTED]"
    assert "letmein" not in first["inputs"]["note"]


def test_audit_logger_never_raises_on_io_error(tmp_path: Path) -> None:
    # Point log path at an existing directory so open() fails safely
    bad_path = tmp_path / "dir_not_file"
    bad_path.mkdir()
    logger = AuditLogger(bad_path)

    ok = logger.write(_sample_record())
    assert ok is False
    assert logger.failures == 1
