"""Status enums, error codes, code-to-status mapping, and NeuroPwn exceptions."""

from __future__ import annotations

from enum import StrEnum


class Status(StrEnum):
    """Canonical execution status values (MASTER 5.8)."""

    SUCCESS = "success"
    DEDUPLICATED = "deduplicated"
    INVALID_INPUT = "invalid_input"
    DENIED = "denied"
    APPROVAL_REQUIRED = "approval_required"
    BUSY = "busy"
    TOOL_FAILED = "tool_failed"
    TIMEOUT = "timeout"
    ERROR = "error"


class ErrorCode(StrEnum):
    """Canonical error codes across the NeuroPwn pipeline (MASTER 5.8)."""

    INVALID_INPUT = "INVALID_INPUT"
    UNKNOWN_TOOL = "UNKNOWN_TOOL"
    TOOL_DISABLED = "TOOL_DISABLED"
    TOOL_NOT_ALLOWED = "TOOL_NOT_ALLOWED"
    SCOPE_DENIED = "SCOPE_DENIED"
    PORT_DENIED = "PORT_DENIED"
    POLICY_DENIED = "POLICY_DENIED"
    APPROVAL_DENIED = "APPROVAL_DENIED"
    APPROVAL_REQUIRED = "APPROVAL_REQUIRED"
    BUSY = "BUSY"
    RATE_LIMITED = "RATE_LIMITED"
    TOOL_FAILED = "TOOL_FAILED"
    PARSE_FAILED = "PARSE_FAILED"
    TIMEOUT = "TIMEOUT"
    DOCKER_UNAVAILABLE = "DOCKER_UNAVAILABLE"
    IMAGE_MISSING = "IMAGE_MISSING"
    BURP_UNAVAILABLE = "BURP_UNAVAILABLE"
    DOWNSTREAM_DENIED = "DOWNSTREAM_DENIED"
    ADAPTER_ERROR = "ADAPTER_ERROR"
    SCOPE_CONFIG_ERROR = "SCOPE_CONFIG_ERROR"
    INTERNAL_ERROR = "INTERNAL_ERROR"


STATUS_FOR_CODE: dict[ErrorCode, Status] = {
    ErrorCode.INVALID_INPUT: Status.INVALID_INPUT,
    ErrorCode.UNKNOWN_TOOL: Status.INVALID_INPUT,
    ErrorCode.TOOL_DISABLED: Status.DENIED,
    ErrorCode.TOOL_NOT_ALLOWED: Status.DENIED,
    ErrorCode.SCOPE_DENIED: Status.DENIED,
    ErrorCode.PORT_DENIED: Status.DENIED,
    ErrorCode.POLICY_DENIED: Status.DENIED,
    ErrorCode.APPROVAL_DENIED: Status.DENIED,
    ErrorCode.APPROVAL_REQUIRED: Status.APPROVAL_REQUIRED,
    ErrorCode.BUSY: Status.BUSY,
    ErrorCode.RATE_LIMITED: Status.BUSY,
    ErrorCode.TOOL_FAILED: Status.TOOL_FAILED,
    ErrorCode.PARSE_FAILED: Status.TOOL_FAILED,
    ErrorCode.TIMEOUT: Status.TIMEOUT,
    ErrorCode.DOCKER_UNAVAILABLE: Status.ERROR,
    ErrorCode.IMAGE_MISSING: Status.ERROR,
    ErrorCode.BURP_UNAVAILABLE: Status.ERROR,
    ErrorCode.DOWNSTREAM_DENIED: Status.ERROR,
    ErrorCode.ADAPTER_ERROR: Status.ERROR,
    ErrorCode.SCOPE_CONFIG_ERROR: Status.ERROR,
    ErrorCode.INTERNAL_ERROR: Status.ERROR,
}


class InvalidTarget(Exception):
    """Raised when a target or URL fails pure syntax validation."""


class ScopeDenied(Exception):
    """Raised when a target, IP, or port falls outside authorized scope."""

    def __init__(self, code: ErrorCode, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


class PolicyDenied(Exception):
    """Raised when execution violates a policy rule (OPSEC, passive_first, destructive)."""

    def __init__(
        self,
        code_or_message: ErrorCode | str,
        message: str | None = None,
    ) -> None:
        if message is None:
            self.code = ErrorCode.POLICY_DENIED
            self.message = str(code_or_message)
        else:
            self.code = ErrorCode(code_or_message)
            self.message = message
        super().__init__(self.message)


class Busy(Exception):
    """Raised when execution concurrency or rate gate rejects a call."""

    def __init__(
        self,
        message: str = "Execution concurrency limit reached.",
        code: ErrorCode = ErrorCode.BUSY,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


class PipelineStop(Exception):
    """Control-flow exception halting pipeline execution with a normalized status."""

    def __init__(
        self,
        status: Status,
        code: ErrorCode,
        message: str,
        *,
        retryable: bool = False,
    ) -> None:
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message
        self.retryable = retryable
