"""Policy enforcement: tool allowlist, effective limits, ports-honoring, passive_first."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from mcp_server.core.errors import ErrorCode, PolicyDenied
from mcp_server.core.models import (
    ApprovalMode,
    ArgvToken,
    InputToken,
    InputType,
    OpsecLevel,
    Policies,
    ScopeConfig,
    ToolKind,
    ToolManifest,
    WhenToken,
)
from mcp_server.core.rate_limiter import NO_DOS_MAX_RATE_RPS
from mcp_server.core.state_store import StateStore


@dataclass(frozen=True)
class Effective:
    """Resolved effective parameters after applying profile overrides and ceilings."""

    opsec: OpsecLevel
    approval: ApprovalMode
    timeout_s: int
    destructive: bool


@dataclass(frozen=True)
class PolicyDecision:
    """Policy evaluation result indicating whether human approval is required and why."""

    requires_approval: bool
    effective: Effective
    approval_reason: str | None = None


def _extract_used_inputs(argv: list[ArgvToken]) -> set[str]:
    used: set[str] = set()
    for token in argv:
        if isinstance(token, InputToken):
            used.add(token.input)
        elif isinstance(token, WhenToken):
            used.add(token.when)
            for inner in token.then:
                if isinstance(inner, InputToken):
                    used.add(inner.input)
    return used


class PolicyManager:
    """Evaluates scope and global policies against tool manifests and state history."""

    def __init__(
        self,
        scope_cfg: ScopeConfig,
        policies: Policies,
        state_store: StateStore,
    ) -> None:
        self.scope_cfg = scope_cfg
        self.policies = policies
        self.state_store = state_store

    def check_tool_allowed(self, name: str) -> None:
        """Raise PolicyDenied(TOOL_NOT_ALLOWED) if tool is not in scope.allowed_tools."""
        if name not in self.scope_cfg.allowed_tools:
            if not self.scope_cfg.allowed_tools:
                raise PolicyDenied(
                    ErrorCode.TOOL_NOT_ALLOWED,
                    f"Tool {name!r} is denied because scope.allowed_tools is empty "
                    "(add 'mcp.allowed_tools' in scope.json).",
                )
            allowed_str = ", ".join(self.scope_cfg.allowed_tools)
            raise PolicyDenied(
                ErrorCode.TOOL_NOT_ALLOWED,
                f"Tool {name!r} is not in scope.allowed_tools (allowed: {allowed_str}).",
            )

    def check_no_dos_rate(self, rate: int) -> None:
        """Raise PolicyDenied when no_dos is active and the rate is disabled or unsafe.

        Blocks any request/profile attempt to disable rate limiting (rate < 1)
        or exceed the safe no_dos policy ceiling (rate > NO_DOS_MAX_RATE_RPS).
        """
        if self.scope_cfg.no_dos and not (1 <= rate <= NO_DOS_MAX_RATE_RPS):
            raise PolicyDenied(
                ErrorCode.POLICY_DENIED,
                f"no_dos policy blocks rate {rate} rps; the active rate limiter must stay "
                f"within 1..{NO_DOS_MAX_RATE_RPS} rps (safe MVP bounds).",
            )

    def effective(self, manifest: ToolManifest, profile: str | None = None) -> Effective:
        """Resolve effective opsec, approval, timeout_s (clamped), and destructive."""
        opsec = manifest.opsec
        approval = manifest.approval
        timeout_s = (
            manifest.limits.timeout_s
            if manifest.limits is not None and manifest.limits.timeout_s is not None
            else self.policies.defaults.timeout_s
        )
        destructive = manifest.destructive

        if manifest.profiles is not None:
            prof_name = profile or manifest.default_profile
            if not prof_name or prof_name not in manifest.profiles:
                raise PolicyDenied(
                    ErrorCode.POLICY_DENIED,
                    f"Unknown profile {prof_name!r} for tool {manifest.name!r}.",
                )
            prof = manifest.profiles[prof_name]
            if prof.opsec is not None:
                opsec = prof.opsec
            if prof.approval is not None:
                approval = prof.approval
            if prof.timeout_s is not None:
                timeout_s = prof.timeout_s
            if prof.destructive is not None:
                destructive = prof.destructive

        clamped_timeout = min(timeout_s, self.policies.ceilings.timeout_s)
        return Effective(
            opsec=opsec,
            approval=approval,
            timeout_s=clamped_timeout,
            destructive=destructive,
        )

    def evaluate(
        self,
        manifest: ToolManifest,
        profile: str | None,
        inputs: Mapping[str, Any],
        target_key: str,
    ) -> PolicyDecision:
        """Evaluate ports-honoring, destructive, passive_first, and approval requirements."""
        eff = self.effective(manifest, profile)
        is_offline = manifest.kind == ToolKind.DOCKER and manifest.network == "none"

        if (
            not is_offline
            and self.scope_cfg.allowed_ports is not None
            and not manifest.ports_agnostic
        ):
            if not self._uses_port_list(manifest, profile):
                raise PolicyDenied(
                    ErrorCode.POLICY_DENIED,
                    f"Tool {manifest.name!r} does not honor scope.allowed_ports.",
                )

        if self.scope_cfg.no_destructive_actions and eff.destructive:
            raise PolicyDenied(
                ErrorCode.POLICY_DENIED,
                f"Destructive execution for {manifest.name!r} is blocked by policy.",
            )

        if (
            not is_offline
            and self.scope_cfg.passive_first
            and eff.opsec in {OpsecLevel.MODERATE, OpsecLevel.LOUD}
        ):
            if not target_key or not self.state_store.has_quiet_success(
                self.scope_cfg.engagement_id,
                target_key,
            ):
                raise PolicyDenied(
                    ErrorCode.POLICY_DENIED,
                    f"Blocked by passive_first policy: a QUIET tool must succeed on "
                    f"target '{target_key or 'unknown'}' before running {eff.opsec.value} "
                    f"tool {manifest.name!r}.",
                )

        reasons: list[str] = []
        chosen_prof = profile or manifest.default_profile
        if manifest.profile_alias == "method" and manifest.profiles is not None:
            if (
                chosen_prof is not None
                and chosen_prof.upper() in self.scope_cfg.blocked_http_methods_without_approval
            ):
                reasons.append(
                    f"HTTP method '{chosen_prof.upper()}' is restricted by "
                    "blocked_http_methods_without_approval"
                )

        if eff.opsec in self.scope_cfg.approval.required_for_opsec:
            label = f"profile '{chosen_prof}'" if chosen_prof else f"tool '{manifest.name}'"
            reasons.append(f"{label} has OPSEC level {eff.opsec.value}")

        if eff.approval == ApprovalMode.REQUIRED and not reasons:
            if manifest.profile_alias == "method" and chosen_prof:
                reasons.append(f"HTTP method '{chosen_prof}' requires human approval")
            elif chosen_prof:
                reasons.append(f"profile '{chosen_prof}' requires human approval")
            else:
                reasons.append(f"tool '{manifest.name}' requires human approval")

        requires_approval = len(reasons) > 0
        reason_text = "; ".join(reasons) if reasons else None
        return PolicyDecision(
            requires_approval=requires_approval,
            effective=eff,
            approval_reason=reason_text,
        )

    def _uses_port_list(self, manifest: ToolManifest, profile: str | None) -> bool:
        port_input_names = {
            inp.name for inp in manifest.inputs if inp.type == InputType.PORT_LIST
        }
        if not port_input_names:
            return False
        if manifest.kind == ToolKind.HOST_ADAPTER:
            return True
        if manifest.profiles is not None:
            prof_name = profile or manifest.default_profile
            if not prof_name or prof_name not in manifest.profiles:
                return False
            used = _extract_used_inputs(manifest.profiles[prof_name].argv)
        else:
            used = _extract_used_inputs(manifest.argv or [])
        return bool(used & port_input_names)
