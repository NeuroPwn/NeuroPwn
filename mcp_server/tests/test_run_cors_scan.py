from __future__ import annotations

import importlib.util
import ipaddress
import json
import os
import re
import shutil
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from mcp_server.core.approval_manager import ApprovalManager
from mcp_server.core.artifact_manager import ArtifactManager
from mcp_server.core.audit_logger import AuditLogger
from mcp_server.core.errors import ErrorCode, PipelineStop
from mcp_server.core.execution_service import ExecutionService
from mcp_server.core.manifest_loader import load_manifest_file
from mcp_server.core.manifest_validator import validate_loaded_tools
from mcp_server.core.models import ExecutionJob, ExecutorOutput, Policies, load_scope
from mcp_server.core.registry import Registry
from mcp_server.core.result_normalizer import ResultNormalizer
from mcp_server.core.state_store import StateStore
from mcp_server.core.tool_factory import build_argv, normalize_inputs, resolve_profile
from mcp_server.integrations import ADAPTERS
from mcp_server.parsers import PARSERS, ParseContext

TOOL_NAME = "run_cors_scan"
VALID_ARGS: dict[str, Any] = {'url': 'http://127.0.0.1:3000/', 'profile': 'basic', 'origin': 'https://evil.example'}
HOSTILE_ARGS: dict[str, Any] = {'url': 'http://127.0.0.1:3000/', 'profile': 'basic', 'origin': 'https://evil.example/x?y'}
EXPECTED_ARGV = ['--origin', 'https://evil.example', 'http://127.0.0.1:3000/']
PARSER_NAME = "json"

REPO_ROOT = Path(__file__).resolve().parents[2]
CONFIG_DIR = REPO_ROOT / "mcp_server" / "config"
MOCK_FIXTURE = REPO_ROOT / "mcp_server" / "tests" / "fixtures" / "mock" / f"{TOOL_NAME}.json"
RAW_SAMPLE = r"""{"url": "http://127.0.0.1:3000/", "checks": [{"method": "GET", "origin": "https://evil.example", "status": 200, "acao": "https://evil.example", "acac": "true", "acah": null, "acam": null, "reflected": true, "wildcard": false, "credentialed_reflection": true}, {"method": "GET", "origin": "null", "status": 200, "acao": "null", "acac": null, "acah": null, "acam": null, "reflected": true, "wildcard": false, "credentialed_reflection": false}], "summary": {"reflection": true, "wildcard": false, "null_origin": true, "credentialed": true}}"""


def _load_item() -> tuple[Any, Policies]:
    policies = Policies.model_validate_json((CONFIG_DIR / "policies.json").read_text("utf-8"))
    loaded, load_errors = load_manifest_file(CONFIG_DIR / "tools.jsonl")
    assert load_errors == []
    valid, issues = validate_loaded_tools(loaded, policies, adapters=ADAPTERS)
    assert issues == []
    return next(v for v in valid if v.manifest.name == TOOL_NAME), policies


class _FakeDockerExecutor:
    def __init__(self, stdout: str) -> None:
        self._stdout = stdout
        self.last_argv: list[str] = []

    def run(self, job: ExecutionJob) -> ExecutorOutput:
        self.last_argv = list(job.argv)
        return ExecutorOutput(stdout=self._stdout, stderr="", exit_code=0, duration_ms=42)


def test_manifest_and_image_tag() -> None:
    item, _ = _load_item()
    manifest = item.manifest
    assert manifest.image == "neuropwn/cors_scan:1.0.0-r1"
    dockerfile = (REPO_ROOT / manifest.image_build / "Dockerfile").read_text("utf-8")
    assert 'org.opencontainers.image.version="1.0.0-r1"' in dockerfile


def test_argv_and_hostile_rejection() -> None:
    item, _ = _load_item()
    manifest = item.manifest
    profile = resolve_profile(manifest, VALID_ARGS)
    normalized = normalize_inputs(manifest, profile, VALID_ARGS)
    argv = build_argv(manifest, profile, normalized, {}, rate=2, out_file_name="result")
    assert argv == EXPECTED_ARGV
    args2 = dict(VALID_ARGS)
    args2.update({'url': 'http://127.0.0.1:3000/', 'profile': 'credentialed', 'origin': 'https://evil.example'})
    profile2 = resolve_profile(manifest, args2)
    normalized2 = normalize_inputs(manifest, profile2, args2)
    argv2 = build_argv(manifest, profile2, normalized2, {}, rate=2, out_file_name='result')
    assert argv2 == ['--origin', 'https://evil.example', '--credentialed', 'http://127.0.0.1:3000/']
    with pytest.raises(PipelineStop):
        hostile_profile = resolve_profile(manifest, HOSTILE_ARGS)
        normalize_inputs(manifest, hostile_profile, HOSTILE_ARGS)


def test_parser_matches_mock_fixture() -> None:
    fixture = json.loads(MOCK_FIXTURE.read_text("utf-8"))
    parsed = PARSERS[PARSER_NAME](RAW_SAMPLE, "", ParseContext(tool=TOOL_NAME))
    assert parsed == fixture["data"]


def test_pipeline_with_fake_docker(tmp_path: Path) -> None:
    item, policies = _load_item()
    scope_cfg = load_scope(CONFIG_DIR / "scope.example.json")
    fake = _FakeDockerExecutor(RAW_SAMPLE)
    storage = tmp_path / "storage"
    state = StateStore(storage / "state.db")
    service = ExecutionService(
        registry=Registry([item]),
        executors={"docker": fake},
        scope_loader=lambda: scope_cfg,
        policies_loader=lambda: policies,
        state_store=state,
        audit=AuditLogger(storage / "audit.jsonl"),
        artifacts=ArtifactManager(storage, policies),
        normalizer=ResultNormalizer(),
        resolver=lambda _host: [ipaddress.ip_address("127.0.0.1")],
        mock_mode=False,
    )
    try:
        result = _execute_with_approval(service, state, scope_cfg)
        assert result.status.value == "success"
        assert result.success is True
        assert result.evidence_file is not None
        assert (storage / result.evidence_file).is_file()
        assert result.data == json.loads(MOCK_FIXTURE.read_text("utf-8"))["data"]
    finally:
        state.close()


def _execute_with_approval(service: ExecutionService, state: StateStore, scope_cfg: Any) -> Any:
    return service.execute(TOOL_NAME, dict(VALID_ARGS))

@pytest.mark.anyio
async def test_mcp_mock_discovery_and_call(tmp_path: Path) -> None:
    pytest.importorskip("mcp")
    from mcp import ClientSession, StdioServerParameters
    from mcp.client.stdio import stdio_client

    config = tmp_path / "config"
    storage = tmp_path / "storage"
    config.mkdir()
    shutil.copy(CONFIG_DIR / "tools.jsonl", config / "tools.jsonl")
    shutil.copy(CONFIG_DIR / "policies.json", config / "policies.json")
    shutil.copy(CONFIG_DIR / "scope.example.json", config / "scope.json")

    env = os.environ.copy()
    env["NEUROPWN_CONFIG_DIR"] = str(config)
    env["NEUROPWN_STORAGE_DIR"] = str(storage)
    env["NEUROPWN_LOG_LEVEL"] = "WARNING"
    env.pop("NEUROPWN_SCOPE_FILE", None)

    params = StdioServerParameters(
        command=sys.executable,
        args=["-m", "mcp_server.main", "--mock", "--transport", "stdio"],
        env=env,
        cwd=str(REPO_ROOT),
    )
    async with stdio_client(params) as (read_stream, write_stream):
        async with ClientSession(read_stream, write_stream) as session:
            await session.initialize()
            listed = await session.list_tools()
            assert TOOL_NAME in {tool.name for tool in listed.tools}
            resp = await session.call_tool(TOOL_NAME, dict(VALID_ARGS))
            payload = json.loads(resp.content[0].text)
            assert payload["status"] == "success"
            assert payload["evidence_file"] is not None
            assert payload["data"] == json.loads(MOCK_FIXTURE.read_text("utf-8"))["data"]


# ---------------------------------------------------------------------------
# HTTP redirect bypass tests (local server; the tool must never follow redirects)
# ---------------------------------------------------------------------------

_CORS_SCAN_PATH = (
    Path(__file__).resolve().parents[2] / "docker" / "images" / "cors_scan" / "cors_scan.py"
)
_spec = importlib.util.spec_from_file_location("cors_scan_tool", _CORS_SCAN_PATH)
assert _spec is not None and _spec.loader is not None
cors_scan = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(cors_scan)


class _CorsHarness:
    """Two local servers: primary (SUT target) and secondary (out-of-scope lander)."""

    def __init__(self) -> None:
        self.primary_hits: list[str] = []
        self.evil_hits: list[str] = []
        self.evil_port = 0
        harness = self

        class Primary(BaseHTTPRequestHandler):
            def log_message(self, *args: Any) -> None:
                pass

            def _send(self, code: int, headers: dict[str, str], body: bytes = b"") -> None:
                self.send_response(code)
                for k, v in headers.items():
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                if body:
                    self.wfile.write(body)

            def do_GET(self) -> None:
                harness.primary_hits.append(self.path)
                origin = self.headers.get("Origin") or ""
                if self.path == "/reflect":
                    self._send(
                        200,
                        {
                            "Access-Control-Allow-Origin": origin,
                            "Access-Control-Allow-Credentials": "true",
                        },
                        b"ok",
                    )
                elif self.path == "/wildcard":
                    self._send(200, {"Access-Control-Allow-Origin": "*"}, b"ok")
                elif self.path == "/err-reflected":
                    self._send(
                        500,
                        {
                            "Access-Control-Allow-Origin": origin,
                            "Access-Control-Allow-Credentials": "true",
                        },
                        b"boom",
                    )
                elif self.path == "/target":
                    self._send(200, {"Access-Control-Allow-Origin": "*"}, b"landed")
                elif self.path == "/redirect":
                    self._send(302, {"Location": "/target"})
                elif self.path == "/loop":
                    self._send(302, {"Location": "/loop"})
                elif self.path == "/redirect-external":
                    self._send(
                        302,
                        {"Location": f"http://127.0.0.1:{harness.evil_port}/landed"},
                    )
                elif self.path == "/redirect-scheme":
                    self._send(302, {"Location": f"https://127.0.0.1:{self.server.server_port}/landed"})
                elif self.path == "/redirect-port":
                    self._send(
                        307,
                        {"Location": f"http://127.0.0.1:{harness.evil_port}/landed"},
                    )
                else:
                    self._send(404, {}, b"nope")

        class Evil(BaseHTTPRequestHandler):
            def log_message(self, *args: Any) -> None:
                pass

            def do_GET(self) -> None:
                harness.evil_hits.append(self.path)
                self.send_response(200)
                self.send_header("Access-Control-Allow-Origin", "*")
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"ok")

        self.evil = ThreadingHTTPServer(("127.0.0.1", 0), Evil)
        self.evil_port = self.evil.server_address[1]
        self.primary = ThreadingHTTPServer(("127.0.0.1", 0), Primary)
        self.primary_url = f"http://127.0.0.1:{self.primary.server_address[1]}"
        self.evil_url = f"http://127.0.0.1:{self.evil_port}"
        self._threads = [
            threading.Thread(target=self.primary.serve_forever, daemon=True),
            threading.Thread(target=self.evil.serve_forever, daemon=True),
        ]
        for th in self._threads:
            th.start()

    def close(self) -> None:
        self.primary.shutdown()
        self.evil.shutdown()
        self.primary.server_close()
        self.evil.server_close()


@pytest.fixture()
def cors_harness() -> Any:
    h = _CorsHarness()
    yield h
    h.close()


def test_redirect_not_followed_reported_blocked(cors_harness: _CorsHarness) -> None:
    probe = cors_scan._probe(
        cors_harness.primary_url + "/redirect", "GET", "https://evil.example", {}
    )
    assert probe["status"] == 302
    assert probe["redirect_blocked"] is True
    assert probe["redirect_location"] == "/target"
    assert "/target" not in cors_harness.primary_hits, "redirect target must never be requested"


def test_out_of_scope_redirect_not_followed(cors_harness: _CorsHarness) -> None:
    probe = cors_scan._probe(
        cors_harness.primary_url + "/redirect-external", "GET", "https://evil.example", {}
    )
    assert probe["status"] == 302
    assert probe["redirect_blocked"] is True
    assert probe["redirect_location"] == f"{cors_harness.evil_url}/landed"
    assert cors_harness.evil_hits == [], "out-of-scope redirect target must never be requested"


def test_redirect_loop_terminates_immediately(cors_harness: _CorsHarness) -> None:
    probe = cors_scan._probe(cors_harness.primary_url + "/loop", "GET", "https://evil.example", {})
    assert probe["status"] == 302
    assert probe["redirect_blocked"] is True
    assert probe["redirect_location"] == "/loop"
    assert cors_harness.primary_hits.count("/loop") == 1, "exactly one request, no follow-up"


def test_scheme_changing_redirect_not_followed(cors_harness: _CorsHarness) -> None:
    probe = cors_scan._probe(
        cors_harness.primary_url + "/redirect-scheme", "GET", "https://evil.example", {}
    )
    assert probe["status"] == 302
    assert probe["redirect_blocked"] is True
    assert str(probe["redirect_location"]).startswith("https://")
    assert "/landed" not in cors_harness.primary_hits


def test_port_changing_redirect_not_followed(cors_harness: _CorsHarness) -> None:
    probe = cors_scan._probe(
        cors_harness.primary_url + "/redirect-port", "GET", "https://evil.example", {}
    )
    assert probe["status"] == 307
    assert probe["redirect_blocked"] is True
    assert cors_harness.evil_hits == []


def test_normal_200_responses_still_classified(cors_harness: _CorsHarness) -> None:
    probe = cors_scan._probe(
        cors_harness.primary_url + "/reflect", "GET", "https://evil.example", {}
    )
    assert probe["status"] == 200
    assert "redirect_blocked" not in probe, "non-redirect JSON must stay backward compatible"
    out = cors_scan._classify(probe, "https://evil.example")
    assert out["reflected"] is True
    assert out["wildcard"] is False
    assert out["credentialed_reflection"] is True

    probe_w = cors_scan._probe(
        cors_harness.primary_url + "/wildcard", "GET", "https://evil.example", {}
    )
    out_w = cors_scan._classify(probe_w, "https://evil.example")
    assert out_w["wildcard"] is True
    assert out_w["reflected"] is False


def test_error_responses_still_classified(cors_harness: _CorsHarness) -> None:
    probe = cors_scan._probe(
        cors_harness.primary_url + "/err-reflected", "GET", "https://evil.example", {}
    )
    assert probe["status"] == 500
    out = cors_scan._classify(probe, "https://evil.example")
    assert out["reflected"] is True
    assert out["credentialed_reflection"] is True


def test_cli_output_shape_backward_compatible(
    cors_harness: _CorsHarness,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        sys,
        "argv",
        ["cors_scan", "--origin", "https://evil.example", f"{cors_harness.primary_url}/reflect"],
    )
    rc = cors_scan.main()
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert set(payload.keys()) == {"url", "checks", "summary"}
    assert len(payload["checks"]) == 3
    for entry in payload["checks"]:
        for key in ("method", "origin", "status", "acao", "acac", "acah", "acam"):
            assert key in entry
    assert payload["summary"]["reflection"] is True
