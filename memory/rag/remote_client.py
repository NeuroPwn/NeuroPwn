"""Standard-library client/dispatcher. Importing this module never loads native RAG."""

from __future__ import annotations

import http.client
import json
import math
import os
import socket
import ssl
import threading
import time
from urllib.parse import urlsplit

from .contracts import STRICT_RESULT_CAP, TOOL_NAME, validate_tool_call

MAX_REQUEST_BYTES = 16 * 1024
MAX_RESPONSE_BYTES = 4 * 1024 * 1024
_slots = threading.BoundedSemaphore(4)


class RemoteFailure(Exception):
    pass


def error(code):
    return {
        "tool": TOOL_NAME,
        "status": "error",
        "error": "remote RAG: " + code,
        "result": {},
        "meta": {"transport_error": code},
    }


def validate_response(value):
    """Validate the existing envelope, never transform its substantive payload."""
    if (
        not isinstance(value, dict)
        or value.get("tool") != TOOL_NAME
        or value.get("status") not in ("success", "no_data", "error")
    ):
        raise RemoteFailure("invalid_response")
    expected = {"tool", "status", "result", "meta"}
    if value["status"] == "error":
        expected.add("error")
    if (
        set(value) != expected
        or not isinstance(value["result"], dict)
        or not isinstance(value["meta"], dict)
    ):
        raise RemoteFailure("invalid_response")
    if value["status"] != "error":
        result = value["result"]
        rows = result.get("vulnerabilities")
        exploits = result.get("exploits")
        if (
            set(result) != {"vulnerabilities", "exploits"}
            or not isinstance(rows, list)
            or not isinstance(exploits, list)
            or len(rows) > STRICT_RESULT_CAP
            or any(not isinstance(x, dict) for x in rows + exploits)
        ):
            raise RemoteFailure("invalid_response")
        if (
            value["meta"].get("result_limit") != STRICT_RESULT_CAP
            or value["meta"].get("total_vulnerabilities") != len(rows)
            or value["meta"].get("total_exploits") != len(exploits)
        ):
            raise RemoteFailure("invalid_response")
        if (value["status"] == "success") != bool(rows):
            raise RemoteFailure("invalid_response")
    elif not isinstance(value["error"], str):
        raise RemoteFailure("invalid_response")
    return value


def _configuration():
    raw = os.environ.get("RAG_API_URL", "").strip()
    key = os.environ.get("RAG_API_KEY", "")
    if not raw or not key or any(c in key for c in "\r\n") or len(key) > 256:
        raise RemoteFailure("missing_or_invalid_remote_configuration")
    try:
        url = urlsplit(raw)
        _ = url.port  # Validate malformed ports without changing the parsed URL.
        timeout = float(os.environ.get("RAG_REQUEST_TIMEOUT", "30"))
        if not math.isfinite(timeout) or not 0.05 <= timeout <= 600:
            raise ValueError()
    except (ValueError, TypeError):
        raise RemoteFailure("invalid_remote_configuration") from None
    if (
        url.username
        or url.password
        or url.query
        or url.fragment
        or not url.hostname
        or url.scheme not in ("http", "https")
    ):
        raise RemoteFailure("invalid_remote_configuration")
    if url.scheme == "http" and url.hostname not in ("localhost", "127.0.0.1", "::1"):
        raise RemoteFailure("https_required")
    return url, key, timeout


def remote_search(tool_call):
    """Total caller waiting budget, including DNS/connect/read; zero retries.

    At most four client network workers. A timed-out worker retains its slot
    until it actually exits; DNS/native socket cancellation is not guaranteed.
    """
    try:
        call = validate_tool_call(tool_call)
        url, key, timeout = _configuration()
        body = json.dumps(call, ensure_ascii=False, allow_nan=False).encode("utf-8")
        if len(body) > MAX_REQUEST_BYTES:
            raise RemoteFailure("request_too_large")
    except RemoteFailure as exc:
        return error(str(exc))
    except Exception:
        return error("invalid_request")
    if not _slots.acquire(blocking=False):
        return error("client_capacity_exhausted")
    done = threading.Event()
    abandoned = threading.Event()
    state = {}
    deadline = time.monotonic() + timeout

    def remaining():
        value = deadline - time.monotonic()
        if value <= 0 or abandoned.is_set():
            raise RemoteFailure("client_wait_timeout")
        return value

    def worker():
        connection = None
        try:
            cls = (
                http.client.HTTPSConnection
                if url.scheme == "https"
                else http.client.HTTPConnection
            )
            kwargs = {"timeout": min(3.0, remaining())}
            if url.scheme == "https":
                kwargs["context"] = ssl.create_default_context()
            connection = cls(url.hostname, url.port, **kwargs)
            state["connection"] = connection
            connection.connect()
            if connection.sock:
                connection.sock.settimeout(remaining())
            connection.request(
                "POST",
                url.path.rstrip("/") + "/v1/search",
                body,
                {
                    "Authorization": "Bearer " + key,
                    "Content-Type": "application/json",
                    "Accept": "application/json",
                    "Connection": "close",
                },
            )
            if connection.sock:
                connection.sock.settimeout(remaining())
            reply = connection.getresponse()
            if reply.status != 200:
                names = {
                    401: "authentication_failed",
                    403: "authentication_failed",
                    413: "request_too_large",
                    422: "invalid_request",
                    429: "rate_or_capacity_limit",
                    503: "backend_unavailable",
                    504: "host_execution_timeout",
                    502: "invalid_or_oversized_response",
                }
                raise RemoteFailure(
                    names.get(reply.status, "http_" + str(reply.status))
                )
            if (
                reply.getheader("Content-Type", "").split(";")[0].strip().lower()
                != "application/json"
            ):
                raise RemoteFailure("invalid_response")
            size = reply.getheader("Content-Length")
            if size is not None and (
                not size.isdecimal() or int(size) > MAX_RESPONSE_BYTES
            ):
                raise RemoteFailure("response_too_large")
            chunks = []
            count = 0
            while True:
                if connection.sock:
                    connection.sock.settimeout(remaining())
                chunk = reply.read1(min(65536, MAX_RESPONSE_BYTES + 1 - count))
                if not chunk:
                    break
                chunks.append(chunk)
                count += len(chunk)
                if count > MAX_RESPONSE_BYTES:
                    raise RemoteFailure("response_too_large")
            remaining()
            result = validate_response(json.loads(b"".join(chunks)))
            if not abandoned.is_set():
                state["result"] = result
        except RemoteFailure as exc:
            if not abandoned.is_set():
                state["result"] = error(str(exc))
        except (TimeoutError, socket.timeout):
            if not abandoned.is_set():
                state["result"] = error("client_wait_timeout")
        except (json.JSONDecodeError, UnicodeError):
            if not abandoned.is_set():
                state["result"] = error("invalid_response")
        except Exception:
            if not abandoned.is_set():
                state["result"] = error("host_unavailable")
        finally:
            if connection is not None:
                connection.close()
            state.pop("connection", None)
            _slots.release()
            done.set()

    try:
        threading.Thread(target=worker, name="rag-remote-request", daemon=True).start()
    except Exception:
        _slots.release()
        return error("client_unavailable")
    if not done.wait(max(0, deadline - time.monotonic())):
        abandoned.set()
        connection = state.get("connection")
        if connection is not None:
            try:
                connection.close()
            except Exception:
                pass
        state.pop("result", None)
        return error("client_wait_timeout")
    return state.pop("result", error("host_unavailable"))


def execute_tool_call(tool_call, db_path=None):
    mode = os.environ.get("RAG_MODE", "local").strip().lower()
    if mode == "remote":
        if db_path is not None:
            return error("database_override_not_supported_in_remote_mode")
        return remote_search(tool_call)
    if mode == "local":
        # Host-only imports and config are deliberately lazy.
        try:
            from .rag_engine import execute_tool_call as native

            return native(tool_call, db_path)
        except Exception:
            return error("local_backend_unavailable")
    return error("invalid_rag_mode")
