"""Out-of-band human approval management backed by SQLite state store (MASTER 5.11)."""

from __future__ import annotations

import json
import uuid
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

from mcp_server.core.models import ApprovalState, ScopeConfig
from mcp_server.core.redaction import redact_obj
from mcp_server.core.state_store import StateStore, default_utc_clock, parse_utc_iso


class ApprovalError(Exception):
    """Raised on invalid CLI or lifecycle operations on an approval record."""


class ApprovalManager:
    """Manages pending, approved, denied, and consumed approval records."""

    def __init__(
        self,
        state_store: StateStore,
        scope_cfg: ScopeConfig,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self.state_store = state_store
        self.scope_cfg = scope_cfg
        self._clock = clock or default_utc_clock

    def find_usable(self, engagement_id: str, fingerprint: str) -> dict[str, Any] | None:
        """Find an approved, unexpired, unconsumed approval matching fingerprint."""
        return self.state_store.find_approved_unconsumed(engagement_id, fingerprint)

    def denied_for(self, engagement_id: str, fingerprint: str) -> dict[str, Any] | None:
        """Return an unexpired denied record for (engagement_id, fingerprint), or None."""
        latest = self.state_store.latest_for_fingerprint(engagement_id, fingerprint)
        if latest is None or latest["state"] != ApprovalState.DENIED.value:
            return None
        now = self._clock().astimezone(UTC)
        if parse_utc_iso(str(latest["expires_at"])) <= now:
            return None
        return latest

    def create_pending(
        self,
        *,
        engagement_id: str,
        fingerprint: str,
        tool: str,
        inputs: dict[str, Any],
    ) -> dict[str, Any]:
        """Return an existing unexpired pending record or create a new redacted one."""
        now = self._clock().astimezone(UTC)
        latest = self.state_store.latest_for_fingerprint(engagement_id, fingerprint)
        if (
            latest is not None
            and latest["state"] == ApprovalState.PENDING.value
            and parse_utc_iso(str(latest["expires_at"])) > now
        ):
            return latest

        approval_id = f"appr-{uuid.uuid4().hex[:8]}"
        redacted_inputs = redact_obj(inputs)
        inputs_json = json.dumps(redacted_inputs, sort_keys=True, ensure_ascii=False)
        return self.state_store.create_approval(
            approval_id=approval_id,
            engagement_id=engagement_id,
            fingerprint=fingerprint,
            tool=tool,
            inputs_json=inputs_json,
            ttl_seconds=self.scope_cfg.approval.ttl_seconds,
        )

    def consume(self, approval_id: str) -> bool:
        """Atomically consume an approved record once; returns False on repeat."""
        return self.state_store.mark_consumed(approval_id)

    def list(self, *, include_all: bool = False) -> list[dict[str, Any]]:
        """List pending unexpired approvals, or all records when include_all=True."""
        return self.state_store.list_approvals(include_all=include_all)

    def show(self, approval_id: str) -> dict[str, Any] | None:
        """Return a single approval record by ID."""
        return self.state_store.get_approval(approval_id)

    def approve(self, approval_id: str, *, decided_by: str) -> dict[str, Any]:
        """Approve a pending unexpired approval record."""
        return self._decide(approval_id, ApprovalState.APPROVED, decided_by=decided_by)

    def deny(self, approval_id: str, *, decided_by: str) -> dict[str, Any]:
        """Deny a pending unexpired approval record."""
        return self._decide(approval_id, ApprovalState.DENIED, decided_by=decided_by)

    def _decide(
        self,
        approval_id: str,
        new_state: ApprovalState,
        *,
        decided_by: str,
    ) -> dict[str, Any]:
        existing = self.state_store.get_approval(approval_id)
        if existing is None:
            raise ApprovalError(f"Approval record {approval_id!r} not found.")
        if existing["state"] != ApprovalState.PENDING.value:
            raise ApprovalError(
                f"Approval {approval_id!r} already decided (state={existing['state']})."
            )
        now = self._clock().astimezone(UTC)
        if parse_utc_iso(str(existing["expires_at"])) <= now:
            raise ApprovalError(f"Approval {approval_id!r} has expired.")

        updated = self.state_store.set_state(approval_id, new_state, decided_by=decided_by)
        if updated is None:
            raise ApprovalError(
                f"Failed to update approval {approval_id!r}; it may have expired or changed."
            )
        return updated
