"""Shared hardened Docker container runner and Executor implementation (MASTER 5.12)."""

from __future__ import annotations

import ipaddress
import logging
import os
import re
import subprocess
import sys
import threading
import time
import uuid
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import IO, Any

from mcp_server.core.artifact_manager import ArtifactManager
from mcp_server.core.errors import ErrorCode
from mcp_server.core.models import (
    EXECUTION_ID_RE,
    IMAGE_REF_RE,
    ErrorInfo,
    ExecutionJob,
    ExecutorOutput,
    OutputMode,
    Policies,
    ToolKind,
)
from mcp_server.core.redaction import redact_text
from mcp_server.core.registry import Registry

logger = logging.getLogger(__name__)

UID_GID_RE = re.compile(r"^\d+:\d+$")
CAPABILITY_RE = re.compile(r"^[A-Z][A-Z0-9_]{1,32}$")
ADD_HOST_NAME_RE = re.compile(
    r"^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$"
)
ADD_HOST_EXEMPT_NAMES = frozenset({"localhost", "host.docker.internal"})
DEFAULT_DESKTOP_USER = "10001:10001"
AVAILABILITY_CACHE_TTL_S = 10.0
AVAILABILITY_TIMEOUT_S = 5.0
INSPECT_TIMEOUT_S = 15.0
CLEANUP_TIMEOUT_S = 10.0
_PIPE_CHUNK_SIZE = 65536


class DockerRunnerError(Exception):
    """Base typed failure raised by DockerRunner operations."""

    code: ErrorCode = ErrorCode.INTERNAL_ERROR
    retryable: bool = False

    def __init__(self, message: str) -> None:
        super().__init__(message)
        self.message = message


class DockerUnavailableError(DockerRunnerError):
    """Raised when the Docker binary is missing or the daemon is unreachable."""

    code = ErrorCode.DOCKER_UNAVAILABLE
    retryable = True


class ImageMissingError(DockerRunnerError):
    """Raised when the required tool image does not exist locally (runtime pulls forbidden)."""

    code = ErrorCode.IMAGE_MISSING
    retryable = False


class DockerExecutionError(DockerRunnerError, ValueError):
    """Raised on invalid Docker runner arguments or unexpected internal runtime failures."""

    code = ErrorCode.INTERNAL_ERROR
    retryable = False


@dataclass(frozen=True)
class RunnerOutput:
    """Raw output and process metadata captured from a single container run."""

    stdout: str
    stderr: str
    exit_code: int
    timed_out: bool
    truncated: bool
    stdout_truncated: bool
    stderr_truncated: bool
    duration_ms: int


def _has_unsafe_chars(value: str) -> bool:
    return any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in value)


def _last_safe_line(text: str, max_chars: int = 160) -> str:
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    if not lines:
        return ""
    safe = redact_text(lines[-1])
    return safe[:max_chars]


def _is_daemon_error_text(text: str) -> bool:
    lowered = text.lower()
    markers = (
        "cannot connect to the docker daemon",
        "is the docker daemon running",
        "error during connect",
        "docker daemon",
        "connection refused",
        "pipe/docker_engine",
        "docker.sock",
    )
    return any(marker in lowered for marker in markers)


def _format_cpus(cpus: float) -> str:
    if cpus <= 0:
        raise DockerExecutionError(f"Invalid container CPU quota: {cpus!r}")
    return str(cpus)


def resolve_user(policies: Policies) -> str:
    """Resolve the non-root container user string as '<uid>:<gid>'."""
    configured = policies.docker.user
    if configured == "auto":
        if sys.platform.startswith("linux"):
            getuid = getattr(os, "getuid", None)
            getgid = getattr(os, "getgid", None)
            if getuid is None or getgid is None:
                raise DockerExecutionError("Host uid/gid unavailable on this platform.")
            uid_val = getuid()
            gid_val = getgid()
            resolved = DEFAULT_DESKTOP_USER if uid_val == 0 else f"{uid_val}:{gid_val}"
        else:
            resolved = DEFAULT_DESKTOP_USER
    else:
        resolved = configured

    if not UID_GID_RE.match(resolved):
        raise DockerExecutionError(f"Invalid resolved Docker user specification: {resolved!r}")
    if int(resolved.split(":", 1)[0]) == 0:
        raise DockerExecutionError(f"Root container user is forbidden: {resolved!r}")
    return resolved


def _build_dns_pin_args(dns_pins: Mapping[str, str]) -> list[str]:
    """Validate and render `--add-host hostname:ip` pairs (argv list only, no shell)."""
    args: list[str] = []
    for hostname in sorted(dns_pins):
        ip_str = dns_pins[hostname]
        if (
            not isinstance(hostname, str)
            or not isinstance(ip_str, str)
            or hostname.lower() in ADD_HOST_EXEMPT_NAMES
            or not ADD_HOST_NAME_RE.match(hostname)
            or _has_unsafe_chars(ip_str)
        ):
            raise DockerExecutionError(f"Invalid DNS pin entry: {hostname!r} -> {ip_str!r}")
        try:
            ipaddress.ip_address(ip_str)
        except ValueError as exc:
            raise DockerExecutionError(f"Invalid pinned IP for --add-host: {ip_str!r}") from exc
        args.extend(["--add-host", f"{hostname}:{ip_str}"])
    return args


def build_docker_command(
    job: ExecutionJob,
    policies: Policies,
    execution_id: str,
    user: str,
    *,
    instance_id: str | None = None,
    expires_at_epoch: int | None = None,
) -> list[str]:
    """Build the exact MASTER 5.12 hardened `docker run` argument vector (no shell)."""
    if not EXECUTION_ID_RE.match(execution_id):
        raise DockerExecutionError(f"Invalid execution_id for container name: {execution_id!r}")
    if not UID_GID_RE.match(user):
        raise DockerExecutionError(f"Invalid container user format: {user!r}")
    if int(user.split(":", 1)[0]) == 0:
        raise DockerExecutionError(f"Root container user is forbidden: {user!r}")

    manifest = job.manifest
    if manifest.kind != ToolKind.DOCKER:
        raise DockerExecutionError(f"Tool '{manifest.name}' is not a Docker tool.")
    if not manifest.image or not IMAGE_REF_RE.match(manifest.image):
        raise DockerExecutionError(f"Invalid or missing Docker image: {manifest.image!r}")
    if manifest.image.rsplit(":", 1)[1].lower() == "latest":
        raise DockerExecutionError(f"Docker image tag 'latest' is forbidden: {manifest.image!r}")
    if not any(manifest.image.startswith(prefix) for prefix in policies.allowed_image_prefixes):
        raise DockerExecutionError(
            f"Docker image {manifest.image!r} is outside allowed_image_prefixes."
        )
    if not manifest.entrypoint or _has_unsafe_chars(manifest.entrypoint):
        raise DockerExecutionError(f"Invalid container entrypoint: {manifest.entrypoint!r}")

    allowed_caps = set(policies.allowed_capabilities)
    for cap in manifest.capabilities:
        if not CAPABILITY_RE.match(cap) or cap not in allowed_caps:
            raise DockerExecutionError(f"Disallowed Linux capability in manifest: {cap!r}")

    docker_bin = policies.docker.bin
    if not docker_bin or _has_unsafe_chars(docker_bin):
        raise DockerExecutionError("Invalid docker binary configuration.")

    defaults = policies.defaults
    ceilings = policies.ceilings
    limits = job.limits
    memory_mb = min(
        limits.memory_mb if limits.memory_mb is not None else defaults.memory_mb,
        ceilings.memory_mb,
    )
    cpus = min(
        limits.cpus if limits.cpus is not None else defaults.cpus,
        ceilings.cpus,
    )
    pids = min(
        limits.pids if limits.pids is not None else defaults.pids,
        ceilings.pids,
    )

    cmd: list[str] = [
        docker_bin,
        "run",
        "--rm",
        "--name",
        f"neuropwn-{execution_id}",
        "--label",
        "neuropwn.managed=true",
        "--label",
        f"neuropwn.execution_id={execution_id}",
    ]
    if instance_id:
        cmd.extend(["--label", f"neuropwn.instance_id={instance_id}"])
    if expires_at_epoch is not None:
        cmd.extend(["--label", f"neuropwn.expires_at={int(expires_at_epoch)}"])
    cmd.extend([
        "--init",
        "--pull",
        "never",
        "--entrypoint",
        manifest.entrypoint,
        "--cap-drop",
        "ALL",
    ])

    for cap in manifest.capabilities:
        cmd.extend(["--cap-add", cap])

    cmd.extend(
        [
            "--security-opt",
            "no-new-privileges",
            "--read-only",
            "--tmpfs",
            "/tmp:rw,nosuid,size=64m",  # noqa: S108 - hardened container tmpfs mount
            "-e",
            "HOME=/tmp",
            "--memory",
            f"{memory_mb}m",
            "--memory-swap",
            f"{memory_mb}m",
            "--cpus",
            _format_cpus(cpus),
            "--pids-limit",
            str(pids),
            "--user",
            user,
            "--network",
            "none" if manifest.network == "none" else policies.docker.network_mode,
        ]
    )

    if policies.docker.add_host_gateway:
        cmd.extend(["--add-host", "host.docker.internal:host-gateway"])

    if manifest.network != "none" and policies.docker.egress_proxy:
        proxy_url = policies.docker.egress_proxy
        if _has_unsafe_chars(proxy_url):
            raise DockerExecutionError("Unsafe control characters in docker.egress_proxy.")
        for env_key in (
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "ALL_PROXY",
            "http_proxy",
            "https_proxy",
            "all_proxy",
        ):
            cmd.extend(["-e", f"{env_key}={proxy_url}"])

    if job.dns_pins:
        cmd.extend(_build_dns_pin_args(job.dns_pins))

    if manifest.output is not None and manifest.output.mode == OutputMode.FILE:
        if job.out_dir is None:
            raise DockerExecutionError("File-mode Docker execution requires job.out_dir.")
        out_path = Path(job.out_dir)
        host_out = str(out_path if out_path.is_absolute() else out_path.resolve())
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in host_out):
            raise DockerExecutionError("Unsafe control characters in out_dir path.")
        cmd.extend(["-v", f"{host_out}:/out:rw"])

    cmd.append(manifest.image)
    cmd.extend(job.argv)
    return cmd


def _drain_pipe(pipe: IO[Any] | None, max_bytes: int, result_box: list[Any]) -> None:
    """Drain one process pipe completely while capturing up to max_bytes bytes."""
    if pipe is None:
        result_box.extend([b"", False])
        return

    chunks: list[bytes] = []
    collected = 0
    truncated = False
    try:
        while True:
            chunk = pipe.read(_PIPE_CHUNK_SIZE)
            if not chunk:
                break
            if isinstance(chunk, str):
                chunk = chunk.encode("utf-8", errors="replace")
            if collected < max_bytes:
                remaining = max_bytes - collected
                if len(chunk) > remaining:
                    chunks.append(chunk[:remaining])
                    collected += remaining
                    truncated = True
                else:
                    chunks.append(chunk)
                    collected += len(chunk)
            else:
                truncated = True
    except OSError:
        pass
    finally:
        try:
            pipe.close()
        except OSError:
            pass
    result_box.extend([b"".join(chunks), truncated])


class DockerRunner:
    """Manages Docker availability checks, image inspection, execution, and orphan cleanup."""

    def __init__(
        self,
        policies: Policies | Callable[[], Policies],
        docker_bin: str | None = None,
        *,
        clock: Callable[[], float] = time.monotonic,
        wall_clock: Callable[[], float] = time.time,
        cache_ttl_s: float = AVAILABILITY_CACHE_TTL_S,
        instance_id: str | None = None,
    ) -> None:
        self._policies_source = policies
        self._docker_bin_override = docker_bin
        self._clock = clock
        self._wall_clock = wall_clock
        self._cache_ttl_s = cache_ttl_s
        self.instance_id = instance_id or f"inst-{uuid.uuid4().hex[:12]}"
        self._active_lock = threading.Lock()
        self._active_containers: set[str] = set()
        self._cache_lock = threading.Lock()
        self._avail_ts: float | None = None
        self._avail_result: tuple[bool, str] | None = None

    @property
    def policies(self) -> Policies:
        """Return active global Policies (reloaded if initialized with a callable)."""
        if callable(self._policies_source):
            return self._policies_source()
        return self._policies_source

    @property
    def docker_bin(self) -> str:
        """Return configured Docker CLI binary name or explicit override."""
        if self._docker_bin_override is not None:
            return self._docker_bin_override
        return self.policies.docker.bin

    def available(self) -> tuple[bool, str]:
        """Check whether Docker CLI and daemon are reachable (cached for 10s)."""
        now = self._clock()
        with self._cache_lock:
            if (
                self._avail_result is not None
                and self._avail_ts is not None
                and (now - self._avail_ts) < self._cache_ttl_s
            ):
                return self._avail_result

        binary = self.docker_bin
        cmd = [binary, "version", "--format", "{{.Server.Version}}"]
        result: tuple[bool, str]
        try:
            proc = subprocess.run(  # noqa: S603
                cmd,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=AVAILABILITY_TIMEOUT_S,
                check=False,
            )
            if proc.returncode == 0:
                version = proc.stdout.strip() or "unknown"
                result = (True, f"Docker server {version}")
            else:
                hint = _last_safe_line(proc.stderr or proc.stdout)
                reason = (
                    f"Docker daemon unreachable ({hint})"
                    if hint
                    else "Docker daemon unreachable"
                )
                result = (False, reason)
        except FileNotFoundError:
            result = (False, f"Docker binary not found: {Path(binary).name}")
        except subprocess.TimeoutExpired:
            result = (False, "Docker daemon timed out during availability check")
        except (OSError, subprocess.SubprocessError) as exc:
            logger.warning("Unexpected Docker availability check error: %s", exc)
            result = (False, "Docker daemon check failed")

        with self._cache_lock:
            self._avail_ts = self._clock()
            self._avail_result = result
        return result

    def image_exists(self, image: str) -> bool:
        """Inspect whether image is present locally (never pulls)."""
        if not image or _has_unsafe_chars(image):
            raise DockerExecutionError(f"Invalid Docker image reference: {image!r}")

        cmd = [self.docker_bin, "image", "inspect", image]
        try:
            proc = subprocess.run(  # noqa: S603
                cmd,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=INSPECT_TIMEOUT_S,
                check=False,
            )
        except FileNotFoundError as exc:
            raise DockerUnavailableError("Docker binary is missing.") from exc
        except subprocess.TimeoutExpired as exc:
            raise DockerUnavailableError("Docker daemon timed out inspecting image.") from exc
        except (OSError, subprocess.SubprocessError) as exc:
            logger.exception("Internal error invoking docker image inspect")
            raise DockerExecutionError("Failed inspecting Docker image.") from exc

        if proc.returncode == 0:
            return True

        combined = f"{proc.stderr}\n{proc.stdout}"
        if _is_daemon_error_text(combined):
            raise DockerUnavailableError("Docker daemon is unreachable.")
        return False

    def cleanup_orphans(self) -> list[str]:
        """Best-effort ownership-aware removal of genuinely orphaned containers.

        Only removes containers that:
        1) belong to this instance_id and are NOT currently in self._active_containers, OR
        2) have an expired `neuropwn.expires_at` lease (past execution timeout + grace).
        Never removes an active container owned by another live instance.
        """
        binary = self.docker_bin
        ps_format = (
            '{{.ID}}\t{{.Names}}\t'
            '{{.Label "neuropwn.instance_id"}}\t{{.Label "neuropwn.expires_at"}}'
        )
        list_cmd = [
            binary,
            "ps",
            "-a",
            "--filter",
            "label=neuropwn.managed=true",
            "--format",
            ps_format,
        ]
        try:
            listed = subprocess.run(  # noqa: S603
                list_cmd,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=AVAILABILITY_TIMEOUT_S,
                check=False,
            )
        except (FileNotFoundError, OSError, subprocess.SubprocessError) as exc:
            logger.debug("Skipping orphan container cleanup: %s", exc)
            return []

        if listed.returncode != 0:
            logger.debug("Orphan container listing exited %d", listed.returncode)
            return []

        now_epoch = int(self._wall_clock())
        with self._active_lock:
            active_names = set(self._active_containers)

        ids: list[str] = []
        for raw_line in listed.stdout.splitlines():
            line = raw_line.strip()
            if not line:
                continue
            parts = line.split("\t")
            cid = parts[0].strip()
            cname = parts[1].strip() if len(parts) > 1 else ""
            c_inst = parts[2].strip() if len(parts) > 2 else ""
            c_exp_raw = parts[3].strip() if len(parts) > 3 else ""
            if not cid or cname in active_names:
                continue
            owned_by_us = bool(c_inst and c_inst == self.instance_id)
            expired = False
            if c_exp_raw.isdigit():
                expired = int(c_exp_raw) <= now_epoch
            if owned_by_us or expired:
                ids.append(cid)

        if not ids:
            return []

        rm_cmd = [binary, "rm", "-f", *ids]
        try:
            removed = subprocess.run(  # noqa: S603
                rm_cmd,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=CLEANUP_TIMEOUT_S,
                check=False,
            )
            if removed.returncode == 0:
                logger.info("Removed %d orphan neuropwn container(s)", len(ids))
                return ids
            logger.warning("Orphan container cleanup exited %d", removed.returncode)
        except (OSError, subprocess.SubprocessError) as exc:
            logger.warning("Orphan container cleanup failed: %s", exc)
        return []

    def _force_kill_container(self, binary: str, container_name: str) -> None:
        for action in ("kill", "rm"):
            cmd = (
                [binary, "kill", container_name]
                if action == "kill"
                else [binary, "rm", "-f", container_name]
            )
            try:
                subprocess.run(  # noqa: S603
                    cmd,
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    text=True,
                    timeout=AVAILABILITY_TIMEOUT_S,
                    check=False,
                )
            except (OSError, subprocess.SubprocessError) as exc:
                logger.warning("Failed to %s container %s: %s", action, container_name, exc)

    def run(self, job: ExecutionJob) -> RunnerOutput:
        """Execute one hardened container with separate bounded stdout/stderr pipes."""
        policies = self.policies
        binary = self.docker_bin
        user = resolve_user(policies)
        timeout_s = min(
            job.limits.timeout_s
            if job.limits.timeout_s is not None
            else policies.defaults.timeout_s,
            policies.ceilings.timeout_s,
        )
        expires_at_epoch = int(self._wall_clock()) + int(timeout_s) + 30
        cmd = build_docker_command(
            job,
            policies,
            job.execution_id,
            user,
            instance_id=self.instance_id,
            expires_at_epoch=expires_at_epoch,
        )
        if binary != policies.docker.bin:
            cmd[0] = binary
        max_output_bytes = min(
            job.limits.max_output_bytes
            if job.limits.max_output_bytes is not None
            else policies.defaults.max_output_bytes,
            policies.ceilings.max_output_bytes,
        )
        container_name = f"neuropwn-{job.execution_id}"

        start = self._clock()
        with self._active_lock:
            self._active_containers.add(container_name)
        try:
            try:
                proc = subprocess.Popen(  # noqa: S603
                    cmd,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                )
            except FileNotFoundError as exc:
                raise DockerUnavailableError("Docker binary not found.") from exc
            except OSError as exc:
                logger.exception("OS failure launching Docker container %s", container_name)
                raise DockerExecutionError("Failed to start Docker container process.") from exc

            stdout_box: list[Any] = []
            stderr_box: list[Any] = []
            t_out = threading.Thread(
                target=_drain_pipe,
                args=(proc.stdout, max_output_bytes, stdout_box),
                daemon=True,
            )
            t_err = threading.Thread(
                target=_drain_pipe,
                args=(proc.stderr, max_output_bytes, stderr_box),
                daemon=True,
            )
            t_out.start()
            t_err.start()

            timed_out = False
            exit_code = 1
            try:
                exit_code = int(proc.wait(timeout=float(timeout_s)))
            except subprocess.TimeoutExpired:
                timed_out = True
                logger.warning(
                    "Container %s exceeded %ds timeout; killing", container_name, timeout_s
                )
                self._force_kill_container(binary, container_name)
                if proc.poll() is None:
                    try:
                        proc.kill()
                    except OSError:
                        pass
                try:
                    exit_code = int(proc.wait(timeout=5.0))
                except (subprocess.TimeoutExpired, OSError):
                    exit_code = 137
            except (OSError, subprocess.SubprocessError) as exc:
                logger.exception("Failure waiting on container %s", container_name)
                self._force_kill_container(binary, container_name)
                if proc.poll() is None:
                    try:
                        proc.kill()
                    except OSError:
                        pass
                raise DockerExecutionError("Docker process wait failed.") from exc
            finally:
                t_out.join(timeout=5.0)
                t_err.join(timeout=5.0)
        finally:
            with self._active_lock:
                self._active_containers.discard(container_name)
        duration_ms = int(max(0.0, (self._clock() - start) * 1000))

        stdout_bytes = stdout_box[0] if len(stdout_box) >= 2 else b""
        stdout_trunc = bool(stdout_box[1]) if len(stdout_box) >= 2 else False
        stderr_bytes = stderr_box[0] if len(stderr_box) >= 2 else b""
        stderr_trunc = bool(stderr_box[1]) if len(stderr_box) >= 2 else False

        stdout_str = stdout_bytes.decode("utf-8", errors="replace")
        stderr_str = stderr_bytes.decode("utf-8", errors="replace")

        if not timed_out and exit_code != 0:
            if _is_daemon_error_text(stderr_str):
                raise DockerUnavailableError("Docker daemon connection lost during execution.")
            if exit_code == 125 and "no such image" in stderr_str.lower():
                raise ImageMissingError(f"Docker image missing locally: {job.manifest.image}")

        return RunnerOutput(
            stdout=stdout_str,
            stderr=stderr_str,
            exit_code=exit_code,
            timed_out=timed_out,
            truncated=bool(stdout_trunc or stderr_trunc),
            stdout_truncated=stdout_trunc,
            stderr_truncated=stderr_trunc,
            duration_ms=duration_ms,
        )


class DockerExecutor:
    """Executor implementation wrapping DockerRunner and host ArtifactManager."""

    manages_out_dir: bool = True

    def __init__(
        self,
        runner: DockerRunner,
        artifacts: ArtifactManager | None = None,
    ) -> None:
        self.runner = runner
        self.artifacts = artifacts

    def run(self, job: ExecutionJob) -> ExecutorOutput:
        """Validate Docker/image readiness, prepare out_dir if needed, run, and collect files."""
        start = time.monotonic()
        available, reason = self.runner.available()
        if not available:
            return ExecutorOutput(
                exit_code=1,
                duration_ms=int(max(0.0, (time.monotonic() - start) * 1000)),
                error=ErrorInfo(
                    code=ErrorCode.DOCKER_UNAVAILABLE,
                    message=reason or "Docker daemon unavailable.",
                    retryable=True,
                ),
            )

        image = job.manifest.image or ""
        try:
            exists = self.runner.image_exists(image)
        except DockerRunnerError as exc:
            return ExecutorOutput(
                exit_code=1,
                duration_ms=int(max(0.0, (time.monotonic() - start) * 1000)),
                error=ErrorInfo(
                    code=exc.code,
                    message=exc.message,
                    retryable=exc.retryable,
                ),
            )

        if not exists:
            return ExecutorOutput(
                exit_code=1,
                duration_ms=int(max(0.0, (time.monotonic() - start) * 1000)),
                error=ErrorInfo(
                    code=ErrorCode.IMAGE_MISSING,
                    message=(
                        f"Docker image '{image}' is not built locally (runtime pulls disabled); "
                        f"run 'python scripts/build_images.py --only {job.manifest.name}'."
                    ),
                    retryable=False,
                ),
            )

        job_to_run = job
        out_dir: Path | None = job.out_dir
        is_file_mode = (
            job.manifest.output is not None and job.manifest.output.mode == OutputMode.FILE
        )
        if is_file_mode and out_dir is None:
            if self.artifacts is None:
                return ExecutorOutput(
                    exit_code=1,
                    duration_ms=int(max(0.0, (time.monotonic() - start) * 1000)),
                    error=ErrorInfo(
                        code=ErrorCode.INTERNAL_ERROR,
                        message="ArtifactManager required for file-output Docker tools.",
                        retryable=False,
                    ),
                )
            out_dir = self.artifacts.prepare_out_dir(job.engagement_id, job.execution_id)
            job_to_run = job.model_copy(update={"out_dir": out_dir})

        try:
            runner_out = self.runner.run(job_to_run)
        except DockerRunnerError as exc:
            return ExecutorOutput(
                exit_code=1,
                duration_ms=int(max(0.0, (time.monotonic() - start) * 1000)),
                error=ErrorInfo(
                    code=exc.code,
                    message=exc.message,
                    retryable=exc.retryable,
                ),
            )
        except Exception:  # noqa: BLE001 - map unexpected failures safely to INTERNAL_ERROR
            logger.exception("Unexpected error in DockerExecutor.run for '%s'", job.manifest.name)
            return ExecutorOutput(
                exit_code=1,
                duration_ms=int(max(0.0, (time.monotonic() - start) * 1000)),
                error=ErrorInfo(
                    code=ErrorCode.INTERNAL_ERROR,
                    message="Internal Docker execution error.",
                    retryable=False,
                ),
            )

        stdout_text = runner_out.stdout
        if (
            not runner_out.timed_out
            and is_file_mode
            and out_dir is not None
            and self.artifacts is not None
            and job.manifest.output is not None
            and job.manifest.output.file_name is not None
        ):
            max_ev_bytes = self.runner.policies.evidence.max_bytes_per_execution
            artifacts = self.artifacts.collect_out_files(
                job.engagement_id,
                job.execution_id,
                out_dir,
                max_bytes=max_ev_bytes,
            )
            expected_name = job.manifest.output.file_name
            for artifact in artifacts:
                if artifact.path.rsplit("/", 1)[-1] == expected_name:
                    content = self.artifacts.read_artifact_text(artifact)
                    if content is not None and content.strip():
                        stdout_text = content
                    break

        return ExecutorOutput(
            stdout=stdout_text,
            stderr=runner_out.stderr,
            exit_code=runner_out.exit_code,
            timed_out=runner_out.timed_out,
            truncated=runner_out.truncated,
            duration_ms=runner_out.duration_ms,
        )


def build_docker_health_status(runner: DockerRunner, registry: Registry) -> dict[str, Any]:
    """Build status dict for neuropwn_status (Docker reachability + missing enabled images)."""
    available, reason = runner.available()
    missing_images: list[str] = []
    if available:
        seen: set[str] = set()
        for item in registry.enabled():
            manifest = item.manifest
            if manifest.kind != ToolKind.DOCKER or not manifest.image:
                continue
            if manifest.image in seen:
                continue
            seen.add(manifest.image)
            try:
                if not runner.image_exists(manifest.image):
                    missing_images.append(manifest.image)
            except DockerRunnerError:
                missing_images.append(manifest.image)

    return {
        "healthy": available and len(missing_images) == 0,
        "available": available,
        "reason": reason,
        "missing_images": missing_images,
    }
