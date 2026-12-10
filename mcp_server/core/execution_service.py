"""ExecutionService implementing the 13-step MASTER 5.10 pipeline and MockExecutor."""

from __future__ import annotations

import json
import logging
import re
import threading
import time
import uuid
from collections.abc import Callable, Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Protocol

from mcp_server.core.approval_manager import ApprovalManager
from mcp_server.core.artifact_manager import ArtifactManager
from mcp_server.core.audit_logger import AuditLogger
from mcp_server.core.errors import (
    STATUS_FOR_CODE,
    Busy,
    ErrorCode,
    InvalidTarget,
    PipelineStop,
    PolicyDenied,
    ScopeDenied,
    Status,
)
from mcp_server.core.fingerprint import compute as compute_fingerprint
from mcp_server.core.fingerprint import target_key
from mcp_server.core.models import (
    TOOL_NAME_RE,
    ApprovalInfo,
    ApprovalState,
    Artifact,
    AuditRecord,
    ErrorInfo,
    ExecutionJob,
    ExecutionResult,
    ExecutorOutput,
    InputType,
    Limits,
    OpsecLevel,
    OutputMode,
    Policies,
    ScopeConfig,
    ScopeConfigError,
    ToolKind,
)
from mcp_server.core.policy_manager import PolicyManager
from mcp_server.core.rate_limiter import ConcurrencyGate, TokenBucket, effective_rate
from mcp_server.core.redaction import redact_obj
from mcp_server.core.registry import Registry
from mcp_server.core.result_normalizer import ResultNormalizer
from mcp_server.core.scope_checker import (
    ResolverFn,
    ScopeChecker,
    ScopeDecision,
    default_resolver,
    parse_target,
    parse_url,
    pin_ip,
)
from mcp_server.core.state_store import (
    StateStore,
    default_utc_clock,
    format_utc_iso,
    parse_utc_iso,
)
from mcp_server.core.tool_factory import build_argv, normalize_inputs, resolve_profile
from mcp_server.parsers import ParseContext, ParseError, get_parser

logger = logging.getLogger(__name__)

FALLBACK_ENGAGEMENT_ID = "unconfigured"
FALLBACK_FINGERPRINT = "0" * 64
_PIN_EXEMPT_HOSTS = frozenset({"localhost", "host.docker.internal"})
_HOST_PATH_RE = re.compile(r"(?:[A-Za-z]:\\[^\s'\"]+|/[^\s'\"]+/[^\s'\"]+)")
CURL_EXIT_HINTS: dict[int, str] = {
    6: "could not resolve target host",
    7: "failed to connect to target host/port",
    28: "HTTP request timed out",
    35: "SSL/TLS handshake error",
    47: "redirect limit reached (redirects are disabled)",
    52: "empty reply from target server",
    56: "network receive failure",
    60: "SSL peer certificate verification failed",
}


def _format_scope_config_error(exc: Exception) -> str:
    if isinstance(exc, ScopeConfigError):
        raw = _HOST_PATH_RE.sub("<path>", str(exc)).strip()
        if raw and "could not read scope file" not in raw.lower():
            return f"Scope configuration is invalid: {raw}"
        return (
            "Scope configuration file could not be read; "
            "run 'python -m mcp_server.main --check' for details."
        )
    return (
        f"Scope or policy configuration is missing or invalid ({type(exc).__name__}); "
        "run 'python -m mcp_server.main --check' for details."
    )


class Executor(Protocol):
    """Protocol implemented by DockerExecutor, host adapters, and MockExecutor."""

    def run(self, job: ExecutionJob) -> ExecutorOutput:
        """Execute one prepared ExecutionJob and return ExecutorOutput."""


class MockExecutor:
    """Offline mock executor reading JSON payloads from tests/fixtures/mock/<tool>.json."""

    def __init__(self, fixtures_dir: Path | str) -> None:
        self.fixtures_dir = Path(fixtures_dir).resolve()

    def run(self, job: ExecutionJob) -> ExecutorOutput:
        """Return fixture data as ExecutorOutput without invoking Docker or Burp."""
        fixture_path = (self.fixtures_dir / f"{job.manifest.name}.json").resolve()
        try:
            fixture_path.relative_to(self.fixtures_dir)
        except ValueError:
            return ExecutorOutput(
                exit_code=1,
                duration_ms=1,
                error=ErrorInfo(
                    code=ErrorCode.ADAPTER_ERROR,
                    message="Invalid mock fixture path.",
                ),
            )

        if not fixture_path.exists():
            return ExecutorOutput(
                exit_code=1,
                duration_ms=1,
                error=ErrorInfo(
                    code=ErrorCode.ADAPTER_ERROR,
                    message=f"Mock fixture missing for tool '{job.manifest.name}'.",
                ),
            )

        try:
            payload = json.loads(fixture_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return ExecutorOutput(
                exit_code=1,
                duration_ms=1,
                error=ErrorInfo(
                    code=ErrorCode.ADAPTER_ERROR,
                    message=f"Mock fixture is invalid JSON for tool '{job.manifest.name}'.",
                ),
            )

        data = payload.get("data")
        if not isinstance(data, dict):
            return ExecutorOutput(
                exit_code=1,
                duration_ms=1,
                error=ErrorInfo(
                    code=ErrorCode.ADAPTER_ERROR,
                    message=f"Mock fixture missing object 'data' for '{job.manifest.name}'.",
                ),
            )

        return ExecutorOutput(stdout="", stderr="", exit_code=0, duration_ms=1, data=data)


def _merge_limits(
    manifest_limits: Limits | None,
    policies: Policies,
    effective_timeout_s: int,
) -> Limits:
    defaults = policies.defaults
    ceilings = policies.ceilings
    ml = manifest_limits or Limits()
    return Limits(
        timeout_s=min(effective_timeout_s, ceilings.timeout_s),
        memory_mb=min(ml.memory_mb or defaults.memory_mb, ceilings.memory_mb),
        cpus=min(ml.cpus or defaults.cpus, ceilings.cpus),
        pids=min(ml.pids or defaults.pids, ceilings.pids),
        max_output_bytes=min(
            ml.max_output_bytes or defaults.max_output_bytes,
            ceilings.max_output_bytes,
        ),
    )


class ExecutionService:
    """Executes tool calls strictly through the 13-step MASTER 5.10 pipeline."""

    def __init__(
        self,
        registry: Registry,
        executors: Mapping[str, Executor],
        scope_loader: Callable[[], ScopeConfig],
        policies_loader: Callable[[], Policies],
        state_store: StateStore,
        audit: AuditLogger,
        artifacts: ArtifactManager,
        normalizer: ResultNormalizer,
        *,
        clock: Callable[[], datetime] | None = None,
        monotonic_clock: Callable[[], float] = time.monotonic,
        resolver: ResolverFn = default_resolver,
        mock_mode: bool = False,
    ) -> None:
        self.registry = registry
        self.executors = dict(executors)
        self.scope_loader = scope_loader
        self.policies_loader = policies_loader
        self.state_store = state_store
        self.audit = audit
        self.artifacts = artifacts
        self.normalizer = normalizer
        self._clock = clock or default_utc_clock
        self._monotonic = monotonic_clock
        self._resolver = resolver
        self.mock_mode = mock_mode

        self._limiter_lock = threading.Lock()
        self._gate: ConcurrencyGate | None = None
        self._gate_key: tuple[int, int] | None = None
        self._bucket: TokenBucket | None = None
        self._bucket_rate: int | None = None

    def _get_limiters(
        self,
        policies: Policies,
        rate: int,
    ) -> tuple[ConcurrencyGate, TokenBucket]:
        with self._limiter_lock:
            g_key = (policies.max_concurrent_executions, policies.queue_timeout_s)
            if self._gate is None or self._gate_key != g_key:
                self._gate = ConcurrencyGate(
                    max_concurrent=policies.max_concurrent_executions,
                    queue_timeout_s=float(policies.queue_timeout_s),
                )
                self._gate_key = g_key
            if self._bucket is None or self._bucket_rate != rate:
                self._bucket = TokenBucket(rate_per_s=float(rate), clock=self._monotonic)
                self._bucket_rate = rate
            return self._gate, self._bucket

    def execute(
        self,
        tool_name: str,
        arguments: dict[str, Any] | None = None,
        caller: str = "mcp",
    ) -> ExecutionResult:
        """Run the full 13-step execution pipeline and never raise."""
        started_dt = self._clock().astimezone(UTC)
        started_at = format_utc_iso(started_dt)
        start_mono = self._monotonic()
        execution_id = f"exec-{started_dt.strftime('%Y%m%dT%H%M%SZ')}-{uuid.uuid4().hex[:8]}"

        engagement_id = FALLBACK_ENGAGEMENT_ID
        fingerprint_val = FALLBACK_FINGERPRINT
        safe_tool_name = tool_name if TOOL_NAME_RE.match(tool_name) else "unknown_tool"
        norm_inputs: dict[str, Any] = (
            dict(arguments) if isinstance(arguments, Mapping) else {}
        )
        profile: str | None = None
        manifest = None
        manifest_hash: str | None = None
        eff_opsec = OpsecLevel.MODERATE
        image: str | None = None
        t_key = ""
        resolved_ips: list[str] = []
        artifacts_list: list[Artifact] = []
        evidence_file: str | None = None
        approval_info: ApprovalInfo | None = None
        result: ExecutionResult | None = None

        try:
            # Step 1: Resolve tool in registry
            loaded = self.registry.get(tool_name)
            if loaded is None:
                avail = ", ".join(r.manifest.name for r in self.registry.enabled()) or "none"
                raise PipelineStop(
                    Status.INVALID_INPUT,
                    ErrorCode.UNKNOWN_TOOL,
                    f"Unknown tool '{tool_name[:40]}' (enabled registered tools: {avail}).",
                )
            manifest = loaded.manifest
            manifest_hash = loaded.manifest_hash
            eff_opsec = manifest.opsec
            image = manifest.image
            if not manifest.enabled:
                raise PipelineStop(
                    Status.DENIED,
                    ErrorCode.TOOL_DISABLED,
                    f"Tool '{tool_name}' is disabled in tools.jsonl (enabled=false).",
                )

            # Step 2: Load scope.json & policies.json (fail closed) + allowed_tools check
            try:
                scope_cfg = self.scope_loader()
                policies = self.policies_loader()
            except Exception as exc:
                logger.error("Failed loading scope/policies: %s", exc)
                raise PipelineStop(
                    Status.ERROR,
                    ErrorCode.SCOPE_CONFIG_ERROR,
                    _format_scope_config_error(exc),
                ) from exc

            engagement_id = scope_cfg.engagement_id
            policy_mgr = PolicyManager(scope_cfg, policies, self.state_store)
            try:
                policy_mgr.check_tool_allowed(tool_name)
            except PolicyDenied as exc:
                raise PipelineStop(Status.DENIED, exc.code, exc.message) from exc

            # Step 3: Validate + normalize inputs
            profile = resolve_profile(manifest, arguments)
            eff = policy_mgr.effective(manifest, profile)
            eff_opsec = eff.opsec
            norm_inputs = normalize_inputs(manifest, profile, arguments)

            # Step 4: Scope check (skipped for offline Docker tools with network='none')
            is_offline = manifest.kind == ToolKind.DOCKER and manifest.network == "none"
            decisions: dict[str, ScopeDecision] = {}
            dns_pins: dict[str, str] = {}
            if not is_offline:
                scope_checker = ScopeChecker(scope_cfg, resolver=self._resolver)
                for inp in manifest.inputs:
                    if inp.name not in norm_inputs:
                        continue
                    if inp.type in {InputType.TARGET, InputType.URL}:
                        try:
                            raw_val = norm_inputs[inp.name]
                            parsed = (
                                parse_url(raw_val)
                                if inp.type == InputType.URL
                                else parse_target(raw_val, allow_cidr=bool(inp.allow_cidr))
                            )
                            dec = scope_checker.check(parsed)
                        except InvalidTarget as exc:
                            raise PipelineStop(
                                Status.INVALID_INPUT,
                                ErrorCode.INVALID_INPUT,
                                f"Invalid target for '{inp.name}': {exc}",
                            ) from exc
                        except ScopeDenied as exc:
                            raise PipelineStop(Status.DENIED, exc.code, exc.message) from exc
                        decisions[inp.name] = dec
                        for ip_addr in dec.ips:
                            ip_str = str(ip_addr)
                            if ip_str not in resolved_ips:
                                resolved_ips.append(ip_str)
                        if not dec.is_ip and dec.ips:
                            host_key = dec.host.lower().rstrip(".")
                            if host_key not in _PIN_EXEMPT_HOSTS:
                                dns_pins[host_key] = str(dec.ips[0])
                    elif inp.type == InputType.PORT_LIST:
                        try:
                            checked_ports = scope_checker.check_ports(str(norm_inputs[inp.name]))
                            norm_inputs[inp.name] = checked_ports
                        except ScopeDenied as exc:
                            raise PipelineStop(Status.DENIED, exc.code, exc.message) from exc

                t_key = target_key(manifest, norm_inputs)

            # Step 5: Policy check (ports-honoring, no_destructive_actions, passive_first)
            try:
                policy_dec = policy_mgr.evaluate(manifest, profile, norm_inputs, t_key)
            except PolicyDenied as exc:
                raise PipelineStop(Status.DENIED, exc.code, exc.message) from exc

            # Step 6: Fingerprint & deduplication
            fingerprint_val = compute_fingerprint(engagement_id, tool_name, norm_inputs)
            if policies.dedup.enabled:
                recent = self.state_store.find_recent_success(
                    engagement_id,
                    fingerprint_val,
                    policies.dedup.window_seconds,
                )
                if recent is not None:
                    snapshot = self.artifacts.read_result_snapshot(str(recent["result_path"]))
                    if snapshot is not None:
                        prev_data, prev_evidence_file, prev_artifacts = snapshot
                        dur_ms = int(max(0.0, (self._monotonic() - start_mono) * 1000))
                        result = self.normalizer.build_deduplicated(
                            execution_id=execution_id,
                            engagement_id=engagement_id,
                            tool=tool_name,
                            data=prev_data,
                            deduplicated_from=str(recent["execution_id"]),
                            evidence_file=prev_evidence_file,
                            artifacts=prev_artifacts,
                            duration_ms=dur_ms,
                            opsec=eff_opsec,
                            profile=profile,
                            image=image,
                            mock=self.mock_mode,
                            manifest_hash=manifest_hash,
                            started_at=started_at,
                        )
                        return result

            # Step 7: Approval gate (MASTER 5.11)
            if policy_dec.requires_approval:
                approval_mgr = ApprovalManager(self.state_store, scope_cfg, clock=self._clock)
                denied_rec = approval_mgr.denied_for(engagement_id, fingerprint_val)
                if denied_rec is not None:
                    decider = denied_rec.get("decided_by") or "operator"
                    raise PipelineStop(
                        Status.DENIED,
                        ErrorCode.APPROVAL_DENIED,
                        f"Execution was denied by human decision "
                        f"({denied_rec['approval_id']} by {decider}).",
                    )

                reason_detail = policy_dec.approval_reason or "restricted action"
                usable = approval_mgr.find_usable(engagement_id, fingerprint_val)
                if usable is None:
                    pending = approval_mgr.create_pending(
                        engagement_id=engagement_id,
                        fingerprint=fingerprint_val,
                        tool=tool_name,
                        inputs=norm_inputs,
                    )
                    appr_id = str(pending["approval_id"])
                    approval_info = ApprovalInfo(
                        approval_id=appr_id,
                        state=ApprovalState.PENDING,
                        expires_at=format_utc_iso(parse_utc_iso(str(pending["expires_at"]))),
                    )
                    raise PipelineStop(
                        Status.APPROVAL_REQUIRED,
                        ErrorCode.APPROVAL_REQUIRED,
                        f"Human approval required ({appr_id}) because {reason_detail}. "
                        f"Approve out-of-band with 'python scripts/approve.py approve {appr_id}' "
                        "then retry the exact same call.",
                    )

                if not approval_mgr.consume(str(usable["approval_id"])):
                    pending = approval_mgr.create_pending(
                        engagement_id=engagement_id,
                        fingerprint=fingerprint_val,
                        tool=tool_name,
                        inputs=norm_inputs,
                    )
                    appr_id = str(pending["approval_id"])
                    approval_info = ApprovalInfo(
                        approval_id=appr_id,
                        state=ApprovalState.PENDING,
                        expires_at=format_utc_iso(parse_utc_iso(str(pending["expires_at"]))),
                    )
                    raise PipelineStop(
                        Status.APPROVAL_REQUIRED,
                        ErrorCode.APPROVAL_REQUIRED,
                        f"Previous approval was already consumed or expired; new approval "
                        f"required ({appr_id}) because {reason_detail}.",
                    )
                approval_info = None

            # Resolve executor before acquiring gate
            if manifest.kind == ToolKind.DOCKER:
                executor = self.executors.get("docker")
                if executor is None:
                    raise PipelineStop(
                        Status.ERROR,
                        ErrorCode.DOCKER_UNAVAILABLE,
                        "docker executor not installed",
                        retryable=True,
                    )
            else:
                adapter_key = manifest.adapter or ""
                executor = self.executors.get(adapter_key)
                if executor is None:
                    raise PipelineStop(
                        Status.ERROR,
                        ErrorCode.ADAPTER_ERROR,
                        f"Adapter '{adapter_key}' is not available.",
                    )

            # Step 8 & 9: ConcurrencyGate + TokenBucket + Execute
            rate = effective_rate(scope_cfg)
            try:
                policy_mgr.check_no_dos_rate(rate)
            except PolicyDenied as exc:
                raise PipelineStop(Status.DENIED, exc.code, exc.message) from exc
            gate, bucket = self._get_limiters(policies, rate)
            out_dir: Path | None = None
            argv: list[str] = []
            try:
                with gate:
                    if not bucket.acquire(timeout=float(policies.queue_timeout_s)):
                        raise PipelineStop(
                            Status.BUSY,
                            ErrorCode.RATE_LIMITED,
                            "Rate limit budget exhausted; retry shortly.",
                            retryable=True,
                        )
                    limits = _merge_limits(manifest.limits, policies, eff.timeout_s)
                    if manifest.kind == ToolKind.DOCKER:
                        out_file_name = (
                            manifest.output.file_name
                            if manifest.output and manifest.output.mode == OutputMode.FILE
                            else None
                        )
                        try:
                            argv = build_argv(
                                manifest,
                                profile,
                                norm_inputs,
                                decisions,
                                rate,
                                out_file_name,
                            )
                            if manifest.name == "run_curl" and not is_offline:
                                url_dec = decisions.get("url")
                                if url_dec is None:
                                    raise PipelineStop(
                                        Status.DENIED,
                                        ErrorCode.SCOPE_DENIED,
                                        "Missing scope decision for curl URL; cannot pin IP.",
                                    )
                                pinned = pin_ip(url_dec)
                                if not url_dec.is_ip:
                                    port = url_dec.port or (
                                        443
                                        if str(norm_inputs["url"]).lower().startswith("https://")
                                        else 80
                                    )
                                    ip_token = f"[{pinned}]" if ":" in pinned else pinned
                                    argv = [
                                        "--resolve",
                                        f"{url_dec.host}:{port}:{ip_token}",
                                        *argv,
                                    ]
                        except ScopeDenied as exc:
                            raise PipelineStop(Status.DENIED, exc.code, exc.message) from exc
                        except PolicyDenied as exc:
                            raise PipelineStop(Status.DENIED, exc.code, exc.message) from exc
                        if (
                            not self.mock_mode
                            and manifest.output is not None
                            and manifest.output.mode == OutputMode.FILE
                            and not getattr(executor, "manages_out_dir", False)
                        ):
                            out_dir = self.artifacts.prepare_out_dir(engagement_id, execution_id)

                    job = ExecutionJob(
                        execution_id=execution_id,
                        engagement_id=engagement_id,
                        manifest=manifest,
                        profile=profile,
                        argv=argv,
                        inputs=dict(norm_inputs),
                        limits=limits,
                        out_dir=out_dir,
                        rate=rate,
                        dns_pins=dns_pins,
                    )
                    exec_output = executor.run(job)
            except Busy as exc:
                raise PipelineStop(
                    Status.BUSY,
                    exc.code,
                    exc.message,
                    retryable=True,
                ) from exc

            # Store stdout/stderr/out artifacts safely
            max_ev_bytes = policies.evidence.max_bytes_per_execution
            should_store_stdout = (
                exec_output.error is None
                or STATUS_FOR_CODE[exec_output.error.code]
                in {Status.TOOL_FAILED, Status.TIMEOUT}
                or bool(exec_output.stdout)
                or bool(exec_output.stderr)
            )
            if should_store_stdout:
                stdout_text = exec_output.stdout
                if not stdout_text and exec_output.data is not None:
                    stdout_text = json.dumps(
                        redact_obj(exec_output.data),
                        separators=(",", ":"),
                        ensure_ascii=False,
                    )
                art = self.artifacts.store_text(
                    engagement_id,
                    execution_id,
                    "stdout",
                    stdout_text,
                    max_bytes=max_ev_bytes,
                )
                if art is not None:
                    artifacts_list.append(art)
                    evidence_file = art.path
            if exec_output.stderr:
                art = self.artifacts.store_text(
                    engagement_id,
                    execution_id,
                    "stderr",
                    exec_output.stderr,
                    max_bytes=max_ev_bytes,
                )
                if art is not None:
                    artifacts_list.append(art)
            collected_out = out_dir or self.artifacts.existing_out_dir(engagement_id, execution_id)
            if collected_out is not None:
                seen_paths = {art.path for art in artifacts_list}
                for out_art in self.artifacts.collect_out_files(
                    engagement_id,
                    execution_id,
                    collected_out,
                    max_bytes=max_ev_bytes,
                ):
                    if out_art.path not in seen_paths:
                        artifacts_list.append(out_art)
                        seen_paths.add(out_art.path)

            if exec_output.error is not None:
                raise PipelineStop(
                    STATUS_FOR_CODE[exec_output.error.code],
                    exec_output.error.code,
                    exec_output.error.message,
                    retryable=exec_output.error.retryable,
                )

            if exec_output.timed_out:
                raise PipelineStop(
                    Status.TIMEOUT,
                    ErrorCode.TIMEOUT,
                    f"Tool '{tool_name}' exceeded its {limits.timeout_s}s container timeout "
                    "and was terminated.",
                    retryable=True,
                )

            if exec_output.exit_code not in manifest.success_exit_codes:
                stderr_hint = self.normalizer.sanitize_message(
                    exec_output.stderr.strip().splitlines()[-1]
                    if exec_output.stderr.strip()
                    else "",
                    max_chars=160,
                )
                curl_hint = (
                    CURL_EXIT_HINTS.get(exec_output.exit_code, "")
                    if tool_name == "run_curl"
                    else ""
                )
                err_part = stderr_hint if exec_output.stderr.strip() else ""
                details = [p for p in (curl_hint, err_part) if p]
                msg = (
                    f"Tool '{tool_name}' exited with code {exec_output.exit_code} "
                    f"({'; '.join(details)})."
                    if details
                    else f"Tool '{tool_name}' exited with code {exec_output.exit_code}."
                )
                raise PipelineStop(Status.TOOL_FAILED, ErrorCode.TOOL_FAILED, msg)

            # Step 10: Parse + normalize
            if exec_output.data is not None:
                parsed_data = exec_output.data
            elif manifest.output is not None:
                ctx = ParseContext(tool=tool_name, profile=profile, inputs=dict(norm_inputs))
                try:
                    parser_fn = get_parser(manifest.output.parser)
                    parsed_data = parser_fn(exec_output.stdout, exec_output.stderr, ctx)
                except ParseError as exc:
                    raise PipelineStop(
                        Status.TOOL_FAILED,
                        ErrorCode.PARSE_FAILED,
                        f"Failed parsing tool output: {exc}",
                    ) from exc
            else:
                parsed_data = {}

            clean_data, data_truncated = self.normalizer.normalize_data(
                parsed_data,
                policies.response,
            )
            dur_ms = int(max(0.0, (self._monotonic() - start_mono) * 1000))
            result = self.normalizer.build_success(
                execution_id=execution_id,
                engagement_id=engagement_id,
                tool=tool_name,
                data=clean_data,
                artifacts=artifacts_list,
                evidence_file=evidence_file,
                duration_ms=dur_ms,
                opsec=eff_opsec,
                profile=profile,
                image=image,
                truncated=bool(exec_output.truncated or data_truncated),
                mock=self.mock_mode,
                manifest_hash=manifest_hash,
                started_at=started_at,
            )
            return result

        except PipelineStop as stop:
            dur_ms = int(max(0.0, (self._monotonic() - start_mono) * 1000))
            result = self.normalizer.build_error(
                execution_id=execution_id,
                engagement_id=engagement_id,
                tool=manifest.name if manifest is not None else safe_tool_name,
                code=stop.code,
                message=stop.message,
                duration_ms=dur_ms,
                opsec=eff_opsec,
                profile=profile,
                image=image,
                mock=self.mock_mode,
                manifest_hash=manifest_hash,
                started_at=started_at,
                artifacts=artifacts_list,
                evidence_file=evidence_file,
                approval=approval_info,
                retryable=stop.retryable,
            )
            return result

        except Exception as exc:  # noqa: BLE001 - S9: never leak stack trace or host paths
            logger.exception("Unhandled exception executing tool '%s'", safe_tool_name)
            dur_ms = int(max(0.0, (self._monotonic() - start_mono) * 1000))
            result = self.normalizer.build_error(
                execution_id=execution_id,
                engagement_id=engagement_id,
                tool=manifest.name if manifest is not None else safe_tool_name,
                code=ErrorCode.INTERNAL_ERROR,
                message=(
                    f"Internal execution error ({type(exc).__name__}); "
                    "check server stderr logs for details."
                ),
                duration_ms=dur_ms,
                opsec=eff_opsec,
                profile=profile,
                image=image,
                mock=self.mock_mode,
                manifest_hash=manifest_hash,
                started_at=started_at,
                artifacts=artifacts_list,
                evidence_file=evidence_file,
                approval=None,
            )
            return result

        finally:
            if result is not None:
                self._finalize_outcome(
                    result=result,
                    requested_tool=result.tool,
                    manifest_kind=manifest.kind if manifest is not None else "builtin",
                    caller=caller,
                    inputs=norm_inputs,
                    fingerprint_val=fingerprint_val,
                    target_key_val=t_key,
                    resolved_ips=resolved_ips,
                    started_at=started_at,
                )

    def _finalize_outcome(
        self,
        *,
        result: ExecutionResult,
        requested_tool: str,
        manifest_kind: ToolKind | str,
        caller: str,
        inputs: dict[str, Any],
        fingerprint_val: str,
        target_key_val: str,
        resolved_ips: list[str],
        started_at: str,
    ) -> None:
        """Execute Steps 11, 12, and 13 safely on every outcome."""
        result_path = ""
        try:
            result_path = self.artifacts.store_result(result)
        except Exception as exc:  # noqa: BLE001
            logger.error("Failed storing result JSON: %s", exc)

        finished_at = format_utc_iso(self._clock().astimezone(UTC))
        error_code_str = result.error.code.value if result.error is not None else None
        try:
            self.state_store.record_execution(
                execution_id=result.execution_id,
                engagement_id=result.engagement_id,
                tool=requested_tool,
                fingerprint=fingerprint_val,
                status=result.status,
                error_code=error_code_str,
                target_key=target_key_val,
                opsec=result.metadata.opsec,
                started_at=started_at,
                finished_at=finished_at,
                duration_ms=result.metadata.duration_ms,
                result_path=result_path,
            )
        except Exception as exc:  # noqa: BLE001
            logger.error("Failed recording state.db execution: %s", exc)

        try:
            kind_val = (
                manifest_kind
                if isinstance(manifest_kind, ToolKind)
                else "builtin"
            )
            audit_tool = (
                result.tool
                if result.error is None or result.error.code != ErrorCode.UNKNOWN_TOOL
                else result.tool
            )
            self.audit.write(
                AuditRecord(
                    ts=finished_at,
                    execution_id=result.execution_id,
                    engagement_id=result.engagement_id,
                    tool=audit_tool,
                    kind=kind_val,
                    caller=caller,
                    inputs=inputs,
                    fingerprint=fingerprint_val,
                    status=result.status,
                    error_code=result.error.code if result.error is not None else None,
                    opsec=result.metadata.opsec,
                    profile=result.metadata.profile,
                    image=result.metadata.image,
                    manifest_hash=result.metadata.manifest_hash,
                    resolved_ips=resolved_ips,
                    duration_ms=result.metadata.duration_ms,
                    mock=result.metadata.mock,
                )
            )
        except Exception as exc:  # noqa: BLE001
            logger.error("Failed writing audit record: %s", exc)
