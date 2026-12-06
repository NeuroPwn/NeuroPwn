"""Shared bounded local IO; no networking."""
from __future__ import annotations

import hashlib
import json
import os
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]

def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat()

def digest(value: bytes | str) -> str:
    return hashlib.sha256(value.encode() if isinstance(value, str) else value).hexdigest()

def file_digest(path: Path) -> str:
    value = hashlib.sha256()
    with path.open("rb") as stream:
        while block := stream.read(1024 * 1024):
            value.update(block)
    return value.hexdigest()

def publish_blob(directory: Path, value: bytes) -> Path:
    """Keep existing content-addressed blobs immutable; stage every new write."""
    expected = digest(value)
    path = directory / expected
    if path.is_file() and file_digest(path) == expected:
        return path
    directory.mkdir(parents=True,exist_ok=True)
    temp = directory / (expected + '.' + uuid.uuid4().hex + '.part')
    try:
        with temp.open('xb') as stream:
            stream.write(value)
            stream.flush()
            os.fsync(stream.fileno())
        if file_digest(temp) != expected:
            raise ValueError('Staged raw blob hash mismatch')
        os.replace(temp,path)
    finally:
        temp.unlink(missing_ok=True)
    return path

def atomic_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_name(f"{path.name}.{uuid.uuid4().hex}.tmp")
    try:
        with temp.open("w", encoding="utf-8", newline="\n") as stream:
            json.dump(value, stream, indent=2, ensure_ascii=False)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp, path)
    finally:
        temp.unlink(missing_ok=True)

def disk_bytes(root: Path) -> int:
    return sum(p.stat().st_size for p in root.rglob("*") if p.is_file()) if root.exists() else 0


def implementation_digest(root: Path = ROOT) -> str:
    """Return canonical sorted-JSON SHA-256 fingerprint across all intelligence Python sources."""
    payload = {
        p.relative_to(root).as_posix(): file_digest(p)
        for p in sorted((root / "intelligence").rglob("*.py"))
    }
    return digest(json.dumps(payload, sort_keys=True))
