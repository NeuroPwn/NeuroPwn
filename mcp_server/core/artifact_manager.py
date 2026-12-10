"""Host-side artifact, evidence, and result storage with symlink and size safety (S6, S12)."""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
from pathlib import Path
from typing import Any

from mcp_server.core.models import (
    ENGAGEMENT_ID_RE,
    EXECUTION_ID_RE,
    Artifact,
    ExecutionResult,
    Policies,
)
from mcp_server.core.redaction import redact_obj, redact_text

KIND_RE = re.compile(r"^[a-z0-9_-]{1,32}$")
TEXT_EXTENSIONS = frozenset({".txt", ".json", ".jsonl", ".xml", ".csv", ".log", ".md", ".html"})


class ArtifactPathError(ValueError):
    """Raised when an artifact path or identifier violates containment rules."""


def _validate_ids(engagement_id: str, execution_id: str) -> None:
    if not ENGAGEMENT_ID_RE.match(engagement_id):
        raise ArtifactPathError(f"Unsafe engagement_id for path: {engagement_id!r}")
    if not EXECUTION_ID_RE.match(execution_id):
        raise ArtifactPathError(f"Unsafe execution_id for path: {execution_id!r}")


def _looks_like_text(file_name: str, data: bytes) -> bool:
    if b"\x00" in data:
        return False
    if Path(file_name).suffix.lower() in TEXT_EXTENSIONS:
        return True
    try:
        data.decode("utf-8")
        return True
    except UnicodeDecodeError as exc:
        # Allow a multi-byte UTF-8 sequence truncated right at the read cap boundary.
        return exc.start >= max(0, len(data) - 3)


class ArtifactManager:
    """Manages host storage under results/ and evidence/ safely outside containers."""

    def __init__(self, storage_dir: Path | str, policies: Policies) -> None:
        self.storage_dir = Path(storage_dir).resolve()
        self.storage_dir.mkdir(parents=True, exist_ok=True)
        self.max_bytes_per_execution = policies.evidence.max_bytes_per_execution

    def _safe_resolve(self, *parts: str) -> Path:
        candidate = self.storage_dir.joinpath(*parts).resolve(strict=False)
        try:
            candidate.relative_to(self.storage_dir)
        except ValueError as exc:
            raise ArtifactPathError("Resolved artifact path escaped storage directory.") from exc
        return candidate

    def _rel_posix(self, path: Path) -> str:
        return path.resolve(strict=False).relative_to(self.storage_dir).as_posix()

    def _evidence_dir(self, engagement_id: str, execution_id: str) -> Path:
        _validate_ids(engagement_id, execution_id)
        ev_dir = self._safe_resolve("evidence", engagement_id, execution_id)
        ev_dir.mkdir(parents=True, exist_ok=True)
        return ev_dir

    def _current_evidence_bytes(self, ev_dir: Path, *, exclude_out: bool = False) -> int:
        total = 0
        if not ev_dir.exists():
            return 0
        for item in ev_dir.iterdir():
            if exclude_out and item.name == "out":
                continue
            try:
                st = os.lstat(item)
            except OSError:
                continue
            if stat.S_ISREG(st.st_mode):
                total += st.st_size
            elif stat.S_ISDIR(st.st_mode) and not stat.S_ISLNK(st.st_mode):
                for sub in item.iterdir():
                    try:
                        sub_st = os.lstat(sub)
                        if stat.S_ISREG(sub_st.st_mode):
                            total += sub_st.st_size
                    except OSError:
                        continue
        return total

    def prepare_out_dir(self, engagement_id: str, execution_id: str) -> Path:
        """Create and return the host-side /out directory for file-output Docker runs."""
        ev_dir = self._evidence_dir(engagement_id, execution_id)
        out_dir = self._safe_resolve("evidence", engagement_id, execution_id, "out")
        out_dir.mkdir(parents=True, exist_ok=True)
        if os.name == "posix":
            os.chmod(ev_dir, 0o755)  # noqa: S103 - allow container uid traversal to /out
            os.chmod(out_dir, 0o777)  # noqa: S103 - container non-root uid writes to /out
        return out_dir

    def existing_out_dir(self, engagement_id: str, execution_id: str) -> Path | None:
        """Return the execution out directory if it already exists on disk (no symlinks)."""
        _validate_ids(engagement_id, execution_id)
        out_dir = self._safe_resolve("evidence", engagement_id, execution_id, "out")
        if not out_dir.exists():
            return None
        try:
            st = os.lstat(out_dir)
        except OSError:
            return None
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
            return None
        return out_dir

    def store_text(
        self,
        engagement_id: str,
        execution_id: str,
        kind: str,
        text: str,
        *,
        max_bytes: int | None = None,
    ) -> Artifact | None:
        """Redact and store a text evidence file (stdout/stderr), honoring byte cap."""
        if not KIND_RE.match(kind):
            raise ArtifactPathError(f"Invalid artifact kind: {kind!r}")
        ev_dir = self._evidence_dir(engagement_id, execution_id)
        cap = max_bytes if max_bytes is not None else self.max_bytes_per_execution
        used = self._current_evidence_bytes(ev_dir)
        remaining = cap - used
        if remaining <= 0:
            return None

        filename = f"{kind}.txt"
        file_path = self._safe_resolve("evidence", engagement_id, execution_id, filename)

        redacted = redact_text(text)
        encoded = redacted.encode("utf-8", errors="replace")
        if len(encoded) > remaining:
            encoded = encoded[:remaining].decode("utf-8", errors="ignore").encode("utf-8")

        file_path.write_bytes(encoded)
        digest = hashlib.sha256(encoded).hexdigest()
        return Artifact(
            kind=kind,
            path=self._rel_posix(file_path),
            sha256=digest,
            bytes=len(encoded),
        )

    def collect_out_files(
        self,
        engagement_id: str,
        execution_id: str,
        out_dir: Path,
        *,
        max_bytes: int | None = None,
    ) -> list[Artifact]:
        """Safely collect regular files directly inside out_dir (no symlinks or subdirs)."""
        ev_dir = self._evidence_dir(engagement_id, execution_id)
        expected_out = self._safe_resolve("evidence", engagement_id, execution_id, "out")
        resolved_out = Path(out_dir).resolve(strict=False)
        if resolved_out != expected_out:
            raise ArtifactPathError("out_dir does not match expected execution out directory.")
        if not resolved_out.exists():
            return []

        dir_stat = os.lstat(resolved_out)
        if stat.S_ISLNK(dir_stat.st_mode) or not stat.S_ISDIR(dir_stat.st_mode):
            return []

        cap = max_bytes if max_bytes is not None else self.max_bytes_per_execution
        used = self._current_evidence_bytes(ev_dir, exclude_out=True)
        artifacts: list[Artifact] = []

        with os.scandir(resolved_out) as it:
            entries = sorted(it, key=lambda e: e.name)

        for entry in entries:
            entry_path = Path(entry.path)
            try:
                st = os.lstat(entry_path)
            except OSError:
                continue

            if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                continue

            try:
                entry_path.resolve(strict=True).relative_to(resolved_out)
            except (OSError, ValueError):
                continue

            remaining = cap - used
            if remaining <= 0:
                continue

            # Never buffer an unbounded file into memory; cap streaming read.
            read_limit = min(st.st_size, remaining + 4096)
            raw_bytes = self._read_regular_file(entry_path, max_bytes=read_limit)
            if raw_bytes is None:
                continue

            if _looks_like_text(entry.name, raw_bytes):
                redacted_str = redact_text(raw_bytes)
                final_bytes = redacted_str.encode("utf-8", errors="replace")
            else:
                final_bytes = raw_bytes

            if len(final_bytes) > remaining:
                if _looks_like_text(entry.name, raw_bytes):
                    final_bytes = (
                        final_bytes[:remaining].decode("utf-8", errors="ignore").encode("utf-8")
                    )
                else:
                    final_bytes = final_bytes[:remaining]

            if final_bytes != raw_bytes or len(final_bytes) < st.st_size:
                entry_path.write_bytes(final_bytes)

            used += len(final_bytes)
            digest = hashlib.sha256(final_bytes).hexdigest()
            artifacts.append(
                Artifact(
                    kind="file",
                    path=self._rel_posix(entry_path),
                    sha256=digest,
                    bytes=len(final_bytes),
                )
            )

        return artifacts

    def _read_regular_file(
        self, path: Path, *, max_bytes: int | None = None
    ) -> bytes | None:
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
        try:
            fd = os.open(path, flags)
        except OSError:
            return None
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                return None
            if max_bytes is not None and max_bytes <= 0:
                return b""
            chunks: list[bytes] = []
            total = 0
            while True:
                to_read = 65536 if max_bytes is None else min(65536, max_bytes - total)
                if to_read <= 0:
                    break
                chunk = os.read(fd, to_read)
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)
            return b"".join(chunks)
        finally:
            os.close(fd)

    def read_artifact_text(self, artifact: Artifact) -> str | None:
        """Safely read a stored regular artifact file as UTF-8 text without following symlinks."""
        target = self._safe_resolve(*artifact.path.split("/"))
        try:
            st = os.lstat(target)
        except OSError:
            return None
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            return None
        raw = self._read_regular_file(target)
        if raw is None:
            return None
        return raw.decode("utf-8", errors="replace")

    def store_result(self, result: ExecutionResult) -> str:
        """Redact and persist ExecutionResult under results/<engagement>/<execution_id>.json."""
        _validate_ids(result.engagement_id, result.execution_id)
        out_path = self._safe_resolve(
            "results",
            result.engagement_id,
            f"{result.execution_id}.json",
        )
        out_path.parent.mkdir(parents=True, exist_ok=True)

        safe_data = redact_obj(result.data) if result.data is not None else None
        safe_error = (
            result.error.model_copy(update={"message": redact_text(result.error.message)})
            if result.error is not None
            else None
        )
        safe_result = result.model_copy(update={"data": safe_data, "error": safe_error})
        out_path.write_text(safe_result.model_dump_json(indent=2) + "\n", encoding="utf-8")
        return self._rel_posix(out_path)

    def read_result_data(self, result_rel_path: str) -> dict[str, Any] | None:
        """Read previously stored result data safely for deduplication."""
        snapshot = self.read_result_snapshot(result_rel_path)
        return snapshot[0] if snapshot is not None else None

    def read_result_snapshot(
        self,
        result_rel_path: str,
    ) -> tuple[dict[str, Any], str, list[Artifact]] | None:
        """Read stored (data, evidence_file, artifacts) safely for deduplication."""
        target = self._safe_resolve(*result_rel_path.split("/"))
        if not target.exists():
            return None
        try:
            st = os.lstat(target)
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                return None
            payload = json.loads(target.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return None
        data = payload.get("data")
        evidence_file = payload.get("evidence_file")
        raw_artifacts = payload.get("artifacts")
        if (
            not isinstance(data, dict)
            or not isinstance(evidence_file, str)
            or not isinstance(raw_artifacts, list)
            or len(raw_artifacts) < 1
        ):
            return None
        try:
            artifacts = [Artifact.model_validate(item) for item in raw_artifacts]
        except Exception:  # noqa: BLE001
            return None
        if evidence_file not in {art.path for art in artifacts}:
            return None
        return data, evidence_file, artifacts
