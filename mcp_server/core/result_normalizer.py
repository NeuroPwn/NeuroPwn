"""Output data hygiene and ExecutionResult builder (MASTER 5.8, S5, S6, S9)."""

from __future__ import annotations

import re
from typing import Any

from mcp_server.core.errors import STATUS_FOR_CODE, ErrorCode, Status
from mcp_server.core.models import (
    FALLBACK_MANIFEST_HASH,
    ApprovalInfo,
    Artifact,
    ErrorInfo,
    ExecutionResult,
    OpsecLevel,
    ResponsePolicy,
    ResultMetadata,
)
from mcp_server.core.redaction import redact_obj, redact_text

MAX_ERROR_MESSAGE_CHARS = 500
MAX_BODY_EXCERPT_CHARS = 20_000
_NO_EVIDENCE_STATUSES = frozenset(
    {
        Status.DENIED,
        Status.INVALID_INPUT,
        Status.APPROVAL_REQUIRED,
        Status.BUSY,
    }
)

RETRYABLE_ERROR_CODES = frozenset(
    {
        ErrorCode.BUSY,
        ErrorCode.RATE_LIMITED,
        ErrorCode.TIMEOUT,
        ErrorCode.BURP_UNAVAILABLE,
        ErrorCode.DOCKER_UNAVAILABLE,
    }
)

_ANSI_CSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
_ANSI_OSC_RE = re.compile(r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)")
_ANSI_OTHER_RE = re.compile(r"\x1b[@-Z\\-_]")
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def _clean_string(value: str, max_chars: int) -> tuple[str, bool]:
    cleaned = value.replace("\r\n", "\n").replace("\r", "")
    cleaned = _ANSI_OSC_RE.sub("", cleaned)
    cleaned = _ANSI_CSI_RE.sub("", cleaned)
    cleaned = _ANSI_OTHER_RE.sub("", cleaned)
    cleaned = _CONTROL_CHARS_RE.sub("", cleaned)
    cleaned = redact_text(cleaned)
    if len(cleaned) > max_chars:
        return cleaned[:max_chars], True
    return cleaned, False


def _sanitize_value(value: Any, max_chars: int, max_items: int) -> tuple[Any, bool]:
    if isinstance(value, str):
        return _clean_string(value, max_chars)
    if isinstance(value, bytes):
        return _clean_string(value.decode("utf-8", errors="replace"), max_chars)
    if isinstance(value, dict):
        redacted = redact_obj(value)
        out: dict[str, Any] = {}
        truncated = False
        extra_truncated_items = 0
        for raw_key, raw_val in redacted.items():
            key_str, key_trunc = _clean_string(str(raw_key), max_chars)
            truncated = truncated or key_trunc
            if isinstance(raw_val, list) and len(raw_val) > max_items:
                dropped = len(raw_val) - max_items
                extra_truncated_items += dropped
                truncated = True
                sliced = raw_val[:max_items]
                clean_list, list_trunc = _sanitize_value(sliced, max_chars, max_items)
                truncated = truncated or list_trunc
                out[key_str] = clean_list
            else:
                effective_max = (
                    max(max_chars, MAX_BODY_EXCERPT_CHARS)
                    if key_str == "body_excerpt" and isinstance(raw_val, (str, bytes))
                    else max_chars
                )
                clean_val, val_trunc = _sanitize_value(raw_val, effective_max, max_items)
                truncated = truncated or val_trunc
                out[key_str] = clean_val
        if extra_truncated_items > 0:
            prev = out.get("_truncated_items")
            base = prev if isinstance(prev, int) and not isinstance(prev, bool) else 0
            out["_truncated_items"] = base + extra_truncated_items
        return out, truncated
    if isinstance(value, list):
        truncated = False
        items_to_walk = value
        if len(value) > max_items:
            items_to_walk = value[:max_items]
            truncated = True
        clean_items: list[Any] = []
        for item in items_to_walk:
            clean_item, item_trunc = _sanitize_value(item, max_chars, max_items)
            truncated = truncated or item_trunc
            clean_items.append(clean_item)
        return clean_items, truncated
    return value, False


class ResultNormalizer:
    """Normalizes data hygiene and builds contract-compliant ExecutionResult instances."""

    def normalize_data(
        self,
        data: dict[str, Any],
        response_policy: ResponsePolicy,
    ) -> tuple[dict[str, Any], bool]:
        """Strip ANSI/control chars, redact secrets, clip strings, and cap lists."""
        clean, truncated = _sanitize_value(
            data,
            max_chars=response_policy.max_string_chars,
            max_items=response_policy.max_items,
        )
        if not isinstance(clean, dict):
            return {"value": clean}, truncated
        return clean, truncated

    def sanitize_message(self, message: str, max_chars: int = MAX_ERROR_MESSAGE_CHARS) -> str:
        """Sanitize an error message so no control chars or secrets leak, capped at 500 chars."""
        bounded = min(max(1, max_chars), MAX_ERROR_MESSAGE_CHARS)
        cleaned, _ = _clean_string(message, max_chars=bounded)
        return cleaned or "Execution error."

    @staticmethod
    def _pick_evidence_file(
        artifacts: list[Artifact],
        evidence_file: str | None = None,
    ) -> str | None:
        if evidence_file is not None:
            return evidence_file
        for art in artifacts:
            if art.kind == "stdout":
                return art.path
        return artifacts[0].path if artifacts else None

    def build_success(
        self,
        *,
        execution_id: str,
        engagement_id: str,
        tool: str,
        data: dict[str, Any],
        artifacts: list[Artifact],
        duration_ms: int,
        opsec: OpsecLevel,
        profile: str | None,
        image: str | None,
        truncated: bool,
        mock: bool,
        manifest_hash: str | None,
        started_at: str,
        evidence_file: str | None = None,
    ) -> ExecutionResult:
        """Build a successful ExecutionResult conforming to execution_result.json."""
        resolved_ev = self._pick_evidence_file(artifacts, evidence_file)
        return ExecutionResult(
            execution_id=execution_id,
            engagement_id=engagement_id,
            tool=tool,
            status=Status.SUCCESS,
            success=True,
            data=data,
            error=None,
            approval=None,
            deduplicated_from=None,
            evidence_file=resolved_ev,
            artifacts=artifacts,
            metadata=ResultMetadata(
                duration_ms=max(0, duration_ms),
                opsec=opsec,
                profile=profile,
                image=image,
                truncated=truncated,
                mock=mock,
                manifest_hash=manifest_hash or FALLBACK_MANIFEST_HASH,
                started_at=started_at,
                untrusted_output=True,
            ),
        )

    def build_deduplicated(
        self,
        *,
        execution_id: str,
        engagement_id: str,
        tool: str,
        data: dict[str, Any],
        deduplicated_from: str,
        evidence_file: str,
        artifacts: list[Artifact],
        duration_ms: int,
        opsec: OpsecLevel,
        profile: str | None,
        image: str | None,
        mock: bool,
        manifest_hash: str | None,
        started_at: str,
    ) -> ExecutionResult:
        """Build a deduplicated ExecutionResult copying previous data, evidence_file, artifacts."""
        return ExecutionResult(
            execution_id=execution_id,
            engagement_id=engagement_id,
            tool=tool,
            status=Status.DEDUPLICATED,
            success=True,
            data=data,
            error=None,
            approval=None,
            deduplicated_from=deduplicated_from,
            evidence_file=evidence_file,
            artifacts=artifacts,
            metadata=ResultMetadata(
                duration_ms=max(0, duration_ms),
                opsec=opsec,
                profile=profile,
                image=image,
                truncated=False,
                mock=mock,
                manifest_hash=manifest_hash or FALLBACK_MANIFEST_HASH,
                started_at=started_at,
                untrusted_output=True,
            ),
        )

    def build_error(
        self,
        *,
        execution_id: str,
        engagement_id: str,
        tool: str,
        code: ErrorCode,
        message: str,
        duration_ms: int,
        opsec: OpsecLevel,
        profile: str | None,
        image: str | None,
        mock: bool,
        manifest_hash: str | None,
        started_at: str,
        artifacts: list[Artifact] | None = None,
        evidence_file: str | None = None,
        approval: ApprovalInfo | None = None,
        retryable: bool | None = None,
        truncated: bool = False,
    ) -> ExecutionResult:
        """Build a non-success ExecutionResult mapped consistently via STATUS_FOR_CODE."""
        status = STATUS_FOR_CODE[code]
        is_retryable = (
            retryable if retryable is not None else (code in RETRYABLE_ERROR_CODES)
        )
        if status in _NO_EVIDENCE_STATUSES:
            final_artifacts: list[Artifact] = []
            final_evidence: str | None = None
        else:
            final_artifacts = list(artifacts or [])
            final_evidence = self._pick_evidence_file(final_artifacts, evidence_file)
        final_approval = approval if status == Status.APPROVAL_REQUIRED else None
        return ExecutionResult(
            execution_id=execution_id,
            engagement_id=engagement_id,
            tool=tool,
            status=status,
            success=False,
            data=None,
            error=ErrorInfo(
                code=code,
                message=self.sanitize_message(message),
                retryable=is_retryable,
            ),
            approval=final_approval,
            deduplicated_from=None,
            evidence_file=final_evidence,
            artifacts=final_artifacts,
            metadata=ResultMetadata(
                duration_ms=max(0, duration_ms),
                opsec=opsec,
                profile=profile,
                image=image,
                truncated=truncated,
                mock=mock,
                manifest_hash=manifest_hash or FALLBACK_MANIFEST_HASH,
                started_at=started_at,
                untrusted_output=True,
            ),
        )
