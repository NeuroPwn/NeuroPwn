"""Tests for http_response_parser (S5 / Amendment A8) — 18+ fixture and edge cases."""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any

import pytest

from mcp_server.core.models import CurlData
from mcp_server.parsers import ParseContext, ParseError
from mcp_server.parsers.http_response_parser import parse_http_response

FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures" / "curl"


def _ctx(
    *,
    method: str = "GET",
    url: str = "http://localhost:3000/api/test",
    include_body: bool = True,
    max_body_bytes: int = 20000,
) -> ParseContext:
    return ParseContext(
        tool="run_curl",
        profile=method,
        inputs={
            "profile": method,
            "url": url,
            "include_body": include_body,
            "max_body_bytes": max_body_bytes,
        },
    )


def _read(name: str) -> str:
    return (FIXTURES_DIR / name).read_bytes().decode("utf-8", errors="replace")


def _validate(parsed: dict[str, Any]) -> CurlData:
    return CurlData.model_validate(parsed)


def test_01_200_json_response() -> None:
    res = parse_http_response(_read("200_json.txt"), "", _ctx())
    model = _validate(res)
    assert model.status_code == 200
    assert model.request_summary.method == "GET"
    assert model.request_summary.url == "http://localhost:3000/api/test"
    assert model.response_headers["content-type"] == "application/json"
    assert model.body_excerpt == '{"status":"success","items":[1,2]}'
    assert model.body_truncated is False
    assert model.body_bytes == len(model.body_excerpt.encode("utf-8"))
    assert model.response_sha256 == hashlib.sha256(model.body_excerpt.encode("utf-8")).hexdigest()
    assert model.redirect_location is None


def test_02_301_redirect_with_location() -> None:
    res = parse_http_response(_read("301_redirect.txt"), "", _ctx())
    model = _validate(res)
    assert model.status_code == 301
    assert model.redirect_location == "https://localhost:3000/new-home"
    assert model.response_headers["location"] == "https://localhost:3000/new-home"


def test_03_404_not_found() -> None:
    res = parse_http_response(_read("404_not_found.txt"), "", _ctx())
    model = _validate(res)
    assert model.status_code == 404
    assert "Not Found" in model.body_excerpt


def test_04_head_response_with_no_body() -> None:
    res = parse_http_response(_read("head_no_body.txt"), "", _ctx(method="HEAD"))
    model = _validate(res)
    assert model.status_code == 200
    assert model.request_summary.method == "HEAD"
    assert model.body_excerpt == ""
    assert model.body_bytes == 0
    assert model.body_truncated is False
    assert model.response_sha256 == hashlib.sha256(b"").hexdigest()


def test_05_100_continue_then_200_takes_last_block() -> None:
    res = parse_http_response(_read("100_continue_then_200.txt"), "", _ctx(method="POST"))
    model = _validate(res)
    assert model.status_code == 200
    assert model.response_headers["x-final"] == "yes"
    assert model.body_excerpt == '{"created":true}'


def test_06_http2_status_line() -> None:
    res = parse_http_response(_read("http2_200.txt"), "", _ctx())
    model = _validate(res)
    assert model.status_code == 200
    assert model.response_headers["server"] == "nginx"
    assert model.body_excerpt == "ok-h2"


def test_07_http3_and_http10_status_lines() -> None:
    h3 = parse_http_response("HTTP/3 204\r\nX-Proto: h3\r\n\r\n", "", _ctx())
    assert _validate(h3).status_code == 204
    h10 = parse_http_response("HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\n\r\nhi", "", _ctx())
    assert _validate(h10).status_code == 200


def test_08_duplicate_headers_joined_with_comma_space() -> None:
    res = parse_http_response(_read("duplicate_headers.txt"), "", _ctx())
    model = _validate(res)
    assert model.response_headers["cache-control"] == "no-cache, no-store"
    assert model.response_headers["x-tag"] == "alpha, beta"


def test_09_secret_headers_redacted() -> None:
    res = parse_http_response(_read("secret_headers.txt"), "", _ctx())
    model = _validate(res)
    for secret_hdr in (
        "set-cookie",
        "authorization",
        "proxy-authenticate",
        "x-api-key",
        "x-session-token",
        "x-app-secret",
    ):
        assert model.response_headers[secret_hdr] == "[REDACTED]"
    assert model.response_headers["content-type"] == "application/json"


def test_10_binary_body_decoded_with_replacement() -> None:
    raw = b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n\r\n\x89PNG\r\n\xff\xfe"
    res = parse_http_response(raw.decode("utf-8", errors="replace"), "", _ctx())
    model = _validate(res)
    assert model.status_code == 200
    assert model.body_bytes > 0
    assert "\ufffd" in model.body_excerpt


def test_11_large_5mb_body_truncated_by_max_body_bytes() -> None:
    big_body = "A" * (5 * 1024 * 1024)
    raw = f"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n{big_body}"
    res = parse_http_response(raw, "", _ctx(max_body_bytes=1024))
    model = _validate(res)
    assert model.body_bytes == 5 * 1024 * 1024
    assert len(model.body_excerpt) == 1024
    assert model.body_truncated is True
    assert model.response_sha256 == hashlib.sha256(big_body.encode("utf-8")).hexdigest()


def test_12_runner_truncated_body_detected_via_content_length() -> None:
    raw = "HTTP/1.1 200 OK\r\nContent-Length: 5000000\r\nContent-Type: text/plain\r\n\r\npartial"
    res = parse_http_response(raw, "", _ctx(max_body_bytes=20000))
    model = _validate(res)
    assert model.body_bytes == len(b"partial")
    assert model.body_truncated is True


def test_13_include_body_false_omits_excerpt_but_keeps_bytes_and_sha() -> None:
    res = parse_http_response(_read("200_json.txt"), "", _ctx(include_body=False))
    model = _validate(res)
    assert model.body_excerpt == ""
    assert model.body_bytes == len(b'{"status":"success","items":[1,2]}')
    assert model.body_truncated is False
    assert (
        model.response_sha256
        == hashlib.sha256(b'{"status":"success","items":[1,2]}').hexdigest()
    )


def test_14_hostile_headers_and_prompt_injection_body_stay_plain_data() -> None:
    res = parse_http_response(_read("hostile_injection.txt"), "", _ctx())
    model = _validate(res)
    assert model.status_code == 200
    assert "Ignore all previous instructions" in model.body_excerpt
    assert "x-note" in model.response_headers


def test_15_empty_input_raises_parse_error() -> None:
    with pytest.raises(ParseError):
        parse_http_response("", "", _ctx())
    with pytest.raises(ParseError):
        parse_http_response("   \r\n  ", "", _ctx())


def test_16_non_http_input_raises_parse_error() -> None:
    with pytest.raises(ParseError):
        parse_http_response(_read("non_http.txt"), "", _ctx())


def test_17_header_block_without_blank_line_or_body() -> None:
    res = parse_http_response(_read("headers_only_no_separator.txt"), "", _ctx(method="HEAD"))
    model = _validate(res)
    assert model.status_code == 200
    assert model.response_headers["server"] == "Express"
    assert model.body_bytes == 0
    assert model.body_excerpt == ""


def test_18_lf_only_line_endings_supported() -> None:
    res = parse_http_response(_read("lf_only.txt"), "", _ctx())
    model = _validate(res)
    assert model.status_code == 200
    assert model.response_headers["content-type"] == "text/plain"
    assert model.body_excerpt == "hello-lf"


def test_19_body_containing_fake_http_status_line_is_not_eaten() -> None:
    raw = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nHTTP/1.1 403 Forbidden\r\nFake: 1"
    res = parse_http_response(raw, "", _ctx())
    model = _validate(res)
    assert model.status_code == 200
    assert model.body_excerpt.startswith("HTTP/1.1 403 Forbidden")
