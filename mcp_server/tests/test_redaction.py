"""Tests for secret redaction across strings, bytes, headers, JWTs, and nested objects."""

from __future__ import annotations

from mcp_server.core.redaction import REDACTED, redact_obj, redact_text

SAMPLE_JWT = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTYifQ.signaturePart123"  # noqa: S105


def test_redact_text_headers_bearer_kv_and_jwt() -> None:
    raw = (
        "GET /api HTTP/1.1\n"
        "Authorization: Bearer super_secret_token_999\n"
        "Cookie: sessionid=abc123; csrftoken=xyz\n"
        "Set-Cookie: sid=deadbeef; HttpOnly\n"
        "Proxy-Authorization: Basic dXNlcjpwYXNz\n"
        "password=myPass123\n"
        f"jwt={SAMPLE_JWT}\n"
    )
    redacted = redact_text(raw)
    assert "super_secret_token_999" not in redacted
    assert "abc123" not in redacted
    assert "deadbeef" not in redacted
    assert "dXNlcjpwYXNz" not in redacted
    assert "myPass123" not in redacted
    assert SAMPLE_JWT not in redacted
    assert f"Authorization: {REDACTED}" in redacted
    assert f"Cookie: {REDACTED}" in redacted
    assert f"password={REDACTED}" in redacted


def test_redact_text_handles_bytes_and_is_idempotent() -> None:
    raw_bytes = b"\xff\xfeAuthorization: Bearer secret123\ntoken=abc999"
    first = redact_text(raw_bytes)
    second = redact_text(first)
    assert "secret123" not in first
    assert "abc999" not in first
    assert first == second


def test_redact_obj_nested_dicts_lists_and_idempotence() -> None:
    payload = {
        "url": "http://127.0.0.1/api",
        "headers": {
            "Authorization": "Bearer secret_abc",
            "X-API-Key": "key-12345",
            "Accept": "application/json",
        },
        "nested": [
            {"password": "hunter2", "user": "alice"},
            f"raw_jwt={SAMPLE_JWT}",
            ("token", "secret=value123"),
        ],
    }
    once = redact_obj(payload)
    twice = redact_obj(once)
    assert once == twice
    assert once["headers"]["Authorization"] == REDACTED
    assert once["headers"]["X-API-Key"] == REDACTED
    assert once["headers"]["Accept"] == "application/json"
    assert once["nested"][0]["password"] == REDACTED
    assert once["nested"][0]["user"] == "alice"
    assert SAMPLE_JWT not in once["nested"][1]
    assert "value123" not in once["nested"][2][1]


def test_redact_text_json_quoted_secrets() -> None:
    raw = '{"token":"secret_val","password": "pw123","user":"alice"}'
    once = redact_text(raw)
    twice = redact_text(once)
    assert once == twice
    assert "secret_val" not in once
    assert "pw123" not in once
    assert f'"token":"{REDACTED}"' in once
    assert f'"password": "{REDACTED}"' in once
    assert '"user":"alice"' in once


def test_redact_custom_header_substrings_and_body_secrets() -> None:
    """A3: header names containing token/secret/key/pass and body secrets are redacted."""
    payload = {
        "headers": {
            "X-Session-Token": "tok_999",
            "X-Client-Secret": "sec_888",
            "X-Custom-Key": "key_777",
            "X-User-Pass": "pass_666",
            "Content-Type": "application/json",
        },
        "body": '{"username":"admin","password":"body_pw_555","api_key":"body_key_444"}',
    }
    redacted = redact_obj(payload)
    assert redacted["headers"]["X-Session-Token"] == REDACTED
    assert redacted["headers"]["X-Client-Secret"] == REDACTED
    assert redacted["headers"]["X-Custom-Key"] == REDACTED
    assert redacted["headers"]["X-User-Pass"] == REDACTED
    assert redacted["headers"]["Content-Type"] == "application/json"
    assert "body_pw_555" not in redacted["body"]
    assert "body_key_444" not in redacted["body"]

    raw_hdr_text = (
        "X-Auth-Token: live_tok_123\n"
        "X-My-Secret: live_sec_456\n"
        "X-Custom-Key: live_key_789\n"
        "X-Pass-Header: live_pass_000\n"
        "Accept: application/json\n"
    )
    redacted_text = redact_text(raw_hdr_text)
    for leaked in ("live_tok_123", "live_sec_456", "live_key_789", "live_pass_000"):
        assert leaked not in redacted_text
    assert "Accept: application/json" in redacted_text
