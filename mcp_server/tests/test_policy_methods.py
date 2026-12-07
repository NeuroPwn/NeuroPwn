"""Tests for S4 (Amendment A6 policy): HTTP method approval via profile_alias='method'."""

from __future__ import annotations

import json
from pathlib import Path

from mcp_server.core.models import Policies, ScopeConfig, ToolManifest
from mcp_server.core.policy_manager import PolicyManager
from mcp_server.core.state_store import StateStore

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
CONFIG_DIR = REPO_ROOT / "mcp_server" / "config"
LEGACY_SCOPE_PATH = REPO_ROOT / "mcp_server" / "tests" / "fixtures" / "scope_legacy.json"


def _policies() -> Policies:
    return Policies.model_validate(
        json.loads((CONFIG_DIR / "policies.json").read_text(encoding="utf-8"))
    )


def _scope(**overrides: object) -> ScopeConfig:
    raw = json.loads(LEGACY_SCOPE_PATH.read_text(encoding="utf-8"))
    raw.update(overrides)
    return ScopeConfig.model_validate(raw)


def _http_manifest(*, use_alias: bool = True) -> ToolManifest:
    data: dict[str, object] = {
        "schema_version": 1,
        "name": "test_curl_policy",
        "description": "Test-only tool verifying A6 method approval policy.",
        "kind": "docker",
        "opsec": "MODERATE",
        "image": "neuropwn/curl:1.0",
        "entrypoint": "curl",
        "default_profile": "GET",
        "inputs": [{"name": "url", "type": "url", "description": "URL", "required": True}],
        "profiles": {
            "GET": {"description": "GET request", "argv": ["-X", "GET", {"input": "url"}]},
            "HEAD": {"description": "HEAD request", "argv": ["-I", {"input": "url"}]},
            "POST": {"description": "POST request", "argv": ["-X", "POST", {"input": "url"}]},
            "PUT": {"description": "PUT request", "argv": ["-X", "PUT", {"input": "url"}]},
            "PATCH": {"description": "PATCH request", "argv": ["-X", "PATCH", {"input": "url"}]},
            "DELETE": {"description": "DELETE request", "argv": ["-X", "DELETE", {"input": "url"}]},
            "delete_lower": {
                "description": "lowercase put check",
                "argv": ["-X", "PUT", {"input": "url"}],
            },
            "put": {"description": "lowercase put", "argv": ["-X", "PUT", {"input": "url"}]},
        },
        "output": {"mode": "stdout", "format": "text", "parser": "text"},
    }
    if use_alias:
        data["profile_alias"] = "method"
    return ToolManifest.model_validate(data)


def test_a6_blocked_methods_require_approval_with_method_alias(tmp_path: Path) -> None:
    store = StateStore(tmp_path / "state.db")
    try:
        scope = _scope(allowed_tools=["test_curl_policy"])
        mgr = PolicyManager(scope, _policies(), store)
        manifest = _http_manifest(use_alias=True)

        inputs = {"url": "http://127.0.0.1/"}
        # Default scope blocked_http_methods_without_approval = ["PUT", "DELETE", "PATCH"]
        assert mgr.evaluate(manifest, "GET", inputs, "127.0.0.1").requires_approval is False
        assert mgr.evaluate(manifest, "HEAD", inputs, "127.0.0.1").requires_approval is False
        assert mgr.evaluate(manifest, "PUT", inputs, "127.0.0.1").requires_approval is True
        assert mgr.evaluate(manifest, "DELETE", inputs, "127.0.0.1").requires_approval is True
        assert mgr.evaluate(manifest, "PATCH", inputs, "127.0.0.1").requires_approval is True
        # Case-insensitive match (lowercase profile 'put' upper-cased matches 'PUT')
        assert mgr.evaluate(manifest, "put", inputs, "127.0.0.1").requires_approval is True

        # Custom list in scope is honored (e.g. block POST too, allow PATCH)
        custom_scope = _scope(
            allowed_tools=["test_curl_policy"],
            blocked_http_methods_without_approval=["POST", "DELETE"],
        )
        custom_mgr = PolicyManager(custom_scope, _policies(), store)
        assert custom_mgr.evaluate(manifest, "POST", inputs, "127.0.0.1").requires_approval is True
        assert (
            custom_mgr.evaluate(manifest, "DELETE", inputs, "127.0.0.1").requires_approval is True
        )
        assert (
            custom_mgr.evaluate(manifest, "PATCH", inputs, "127.0.0.1").requires_approval is False
        )
    finally:
        store.close()


def test_a6_has_no_effect_without_method_profile_alias(tmp_path: Path) -> None:
    store = StateStore(tmp_path / "state.db")
    try:
        scope = _scope(allowed_tools=["test_curl_policy"])
        mgr = PolicyManager(scope, _policies(), store)
        manifest = _http_manifest(use_alias=False)
        inputs = {"url": "http://127.0.0.1/"}

        assert mgr.evaluate(manifest, "PUT", inputs, "127.0.0.1").requires_approval is False
        assert mgr.evaluate(manifest, "DELETE", inputs, "127.0.0.1").requires_approval is False
    finally:
        store.close()
