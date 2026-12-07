"""Parser for `curl -i` / `curl -I` stdout producing CurlData (S5 / Amendment A8)."""

from __future__ import annotations

import hashlib
import re
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from mcp_server.parsers import ParseContext

_STATUS_LINE_RE = re.compile(
    r"^HTTP/(?:1\.0|1\.1|2(?:\.0)?|3(?:\.0)?)\s+([1-5][0-9]{2})(?:\s[^\r\n]*)?$"
)
_SECRET_HEADER_EXACT = frozenset(
    {
        "set-cookie",
        "authorization",
        "proxy-authenticate",
        "proxy-authorization",
        "cookie",
        "x-api-key",
    }
)
_SECRET_HEADER_SUBSTRINGS = ("token", "secret", "key", "pass")
_REDACTED = "[REDACTED]"


def _is_secret_response_header(lower_name: str) -> bool:
    if lower_name in _SECRET_HEADER_EXACT:
        return True
    return any(sub in lower_name for sub in _SECRET_HEADER_SUBSTRINGS)


def _split_first_block(text: str) -> tuple[str, str]:
    """Split text into (header_block, remainder_after_blank_line) handling CRLF and LF."""
    crlf_idx = text.find("\r\n\r\n")
    lf_idx = text.find("\n\n")
    if crlf_idx != -1 and (lf_idx == -1 or crlf_idx < lf_idx):
        return text[:crlf_idx], text[crlf_idx + 4 :]
    if lf_idx != -1:
        return text[:lf_idx], text[lf_idx + 2 :]
    return text, ""


def _parse_status_code(first_line: str) -> int | None:
    match = _STATUS_LINE_RE.match(first_line.rstrip("\r"))
    if not match:
        return None
    return int(match.group(1))


def parse_http_response(stdout: str, stderr: str, ctx: ParseContext) -> dict[str, Any]:
    """Parse raw `curl -i`/`-I` HTTP response into strict `curl_data` shape."""
    from mcp_server.parsers import ParseError

    _ = stderr
    if not stdout or not stdout.strip():
        raise ParseError("Empty HTTP response output from curl.")

    remaining = stdout
    header_block, body_str = _split_first_block(remaining)
    lines = header_block.splitlines()
    if not lines:
        raise ParseError("Missing HTTP status line in curl output.")

    status_code = _parse_status_code(lines[0])
    if status_code is None:
        raise ParseError(f"Output does not start with a valid HTTP status line: {lines[0][:60]!r}")

    # Skip interim 1xx blocks (e.g. HTTP/1.1 100 Continue) and take the final response block.
    while 100 <= status_code < 200 and body_str:
        next_block, next_body = _split_first_block(body_str)
        next_lines = next_block.splitlines()
        if not next_lines:
            break
        next_code = _parse_status_code(next_lines[0])
        if next_code is None:
            break
        lines = next_lines
        status_code = next_code
        body_str = next_body

    response_headers: dict[str, str] = {}
    for raw_line in lines[1:]:
        cleaned = raw_line.rstrip("\r")
        if not cleaned or ":" not in cleaned:
            continue
        raw_name, raw_val = cleaned.split(":", 1)
        name = raw_name.strip().lower()
        if not name:
            continue
        val = _REDACTED if _is_secret_response_header(name) else raw_val.strip()
        if name in response_headers:
            if response_headers[name] == _REDACTED and val == _REDACTED:
                continue
            response_headers[name] = f"{response_headers[name]}, {val}"
        else:
            response_headers[name] = val

    redirect_raw = response_headers.get("location")
    redirect_location = redirect_raw if redirect_raw else None

    method = str(ctx.profile or ctx.inputs.get("profile") or "GET").upper()
    url = str(ctx.inputs.get("url", ""))
    include_body = bool(ctx.inputs.get("include_body", True))
    max_body_bytes = int(ctx.inputs.get("max_body_bytes", 20000))

    body_raw_bytes = body_str.encode("utf-8", errors="replace")
    body_bytes = len(body_raw_bytes)
    response_sha256 = hashlib.sha256(body_raw_bytes).hexdigest()

    runner_truncated = False
    cl_header = response_headers.get("content-length")
    if (
        cl_header is not None
        and method != "HEAD"
        and status_code not in {204, 304}
        and cl_header.isdigit()
        and int(cl_header) > body_bytes
    ):
        runner_truncated = True

    if not include_body:
        body_excerpt = ""
        body_truncated = runner_truncated
    elif body_bytes > max_body_bytes:
        body_excerpt = body_raw_bytes[:max_body_bytes].decode("utf-8", errors="ignore")
        body_truncated = True
    else:
        body_excerpt = body_str
        body_truncated = runner_truncated

    return {
        "request_summary": {"method": method, "url": url},
        "status_code": status_code,
        "response_headers": response_headers,
        "body_excerpt": body_excerpt,
        "body_truncated": body_truncated,
        "body_bytes": body_bytes,
        "response_sha256": response_sha256,
        "redirect_location": redirect_location,
    }
