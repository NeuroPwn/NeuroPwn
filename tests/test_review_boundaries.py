"""Controlled regressions for reconciled peer findings; no native startup or corpus."""

import builtins
import hashlib
import importlib
import json
import os
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(
    os.environ.get(
        "NEUROPWN_REGRESSION_SOURCE_ROOT", Path(__file__).resolve().parents[1]
    )
)
sys.path.insert(0, str(ROOT))
agent = importlib.import_module(
    "memory.rag.neuropwn_agent_adapter"
    if (ROOT / "memory/rag/neuropwn_agent_adapter.py").exists()
    else "memory.rag.cve_agent_interface"
)
rag = importlib.import_module("memory.rag.rag_engine")
contracts = importlib.import_module("memory.rag.contracts")


def test_recon_context_does_not_change_product_query():
    plain = agent.plan_tool_call(agent.parse_target("Apache 2.4.49"))["arguments"]
    context = agent.plan_tool_call(agent.parse_target("Apache 2.4.49 Ubuntu mod_ssl"))[
        "arguments"
    ]
    assert context["query"] == plain["query"]
    assert context["dynamic_context"] == ["Ubuntu", "mod_ssl"]
    assert rag._product_inventory(
        context["query"], context["technology"], context["version"], {"identifiers": []}
    )


@pytest.mark.parametrize(
    "target,version,canonical",
    [
        ("Apache CVE-2021-41773", "", "Apache HTTP Server"),
        ("CVE-2021-41773 Apache 2.4.49", "2.4.49", "Apache HTTP Server"),
        ("Apache Log4j 2 2.14.1", "2.14.1", "Apache Log4j 2"),
        ("CWE-79", "", "CWE-79"),
        ("springboot 3.1.0", "3.1.0", "Springboot"),
    ],
)
def test_target_identity_and_version(target, version, canonical):
    parsed = agent.parse_target(target)
    assert parsed["version"] == version and parsed["canonical"] == canonical
    if "CVE-" in target:
        assert "CVE-2021-41773" in parsed["query"].upper()


def test_invalid_planner_options_and_long_fallback_are_structured():
    wrapper = agent.CVEAgentInterface(llm=agent.MockLLM())
    invalid = wrapper.generate_tool_call("Apache 2.4.49", {"max_results": None})
    assert invalid["error"] and invalid["tool_call"] is None
    long = wrapper.generate_tool_call("Z" * 81)
    assert long["error"] and long["tool_call"] is None
    assert isinstance(wrapper.generate_tool_call("Apache " + "mod_ssl " * 30), dict)
    call = agent.plan_tool_call(
        agent.parse_target("Apache"), {"include_exploits": "false"}
    )
    assert call["arguments"]["include_exploits"] is False


def test_missing_optional_npm_parser_degrades_to_unknown(monkeypatch):
    applicability = importlib.import_module("intelligence.normalize.applicability")
    real = builtins.__import__

    def missing(name, *args, **kwargs):
        if name == "semantic_version":
            raise ImportError("controlled optional dependency absence")
        return real(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", missing)
    assert (
        applicability.evaluate_cve5_versions(
            [{"status": "affected", "version": "^1.2.3", "versionType": "semver"}],
            "1.2.5",
            ecosystem="npm",
        )
        == "unknown"
    )


def test_package_advisory_scoped_range_preserved():
    ranges = [
        {"type": "SEMVER", "events": [{"introduced": "1.0.0"}, {"fixed": "1.2.0"}]}
    ]
    row, _ = rag._scoped_projection(
        {"id": "CVE-2021-41773", "assertions": []},
        "example",
        [
            {
                "record_type": "package_advisory",
                "product": "example",
                "conditions": {"ranges": ranges},
            }
        ],
        True,
    )
    assert json.loads(row["affected_versions"]) == ranges


def envelope(vm):
    return {
        "tool": "cve_rag_search",
        "status": "success",
        "result": {
            "vulnerabilities": [{"cve_id": "CVE-2021-41773", "version_match": vm}],
            "exploits": [],
        },
        "meta": {"search_mode": "broad"},
    }


@pytest.mark.parametrize("vm", [None, False, "unverified"])
def test_agent_does_not_affirm_nonpositive_applicability(monkeypatch, vm):
    monkeypatch.setattr(
        agent,
        "_load_mcp_tool",
        lambda: SimpleNamespace(execute_tool_call=lambda *a, **kw: envelope(vm)),
    )
    out = agent.CVEAgentInterface(llm=agent.MockLLM()).run("Apache 2.4.49")
    assert out["confidence"] != "tool-verified" and "action_required" not in out
    assert out["findings"][0]["version_match"] == vm


def test_agent_errors_are_explicit(monkeypatch):
    error = {
        "tool": "cve_rag_search",
        "status": "error",
        "error": "controlled failure",
        "result": {},
        "meta": {},
    }
    monkeypatch.setattr(
        agent,
        "_load_mcp_tool",
        lambda: SimpleNamespace(execute_tool_call=lambda *a, **kw: error),
    )
    out = agent.CVEAgentInterface(llm=agent.MockLLM()).run("Apache")
    assert (
        out["status"] == "failed"
        and out["confidence"] == "none"
        and out["errors"] == ["controlled failure"]
    )


def test_remote_projection_redacts_path_without_mutating_local_envelope(monkeypatch):
    api = importlib.import_module("memory.rag.remote_api")
    local = envelope(True)
    local["meta"]["db"] = "D:/private-host/assets/database.sqlite"
    monkeypatch.setattr(rag, "execute_tool_call", lambda *a, **kw: local)
    backend = api.NativeBackend()
    backend.engine = object()
    out = backend.search({})
    assert out["meta"]["db"] == "configured-native-store"
    assert local["meta"]["db"] == "D:/private-host/assets/database.sqlite"
    assert out["result"] == local["result"]


@pytest.mark.parametrize(
    "arguments",
    [
        {"include_exploits": 1},
        {"include_exploits": "invalid"},
        {"version": "a" * 41},
        {"max_results": True},
    ],
)
def test_agent_uses_pinned_tool_validation_policy(arguments):
    call = {
        "tool": "cve_rag_search",
        "arguments": {"technology": "Apache", "query": " Apache ", **arguments},
    }
    assert agent.validate_tool_call(call) == contracts.validate_tool_call(call)


def test_client_sends_canonical_bounded_payload(monkeypatch):
    client = importlib.import_module("memory.rag.remote_client")
    sent = []
    reply = envelope(True)
    reply["meta"].update(result_limit=5, total_vulnerabilities=1, total_exploits=0)

    class Reply:
        status = 200

        def __init__(self):
            self.raw = json.dumps(reply).encode()

        def getheader(self, key, default=None):
            return "application/json" if key == "Content-Type" else default

        def read1(self, size):
            value = self.raw[:size]
            self.raw = self.raw[size:]
            return value

    class Connection:
        sock = None

        def __init__(self, *args, **kwargs):
            pass

        def connect(self):
            pass

        def request(self, method, path, body, headers):
            sent.append(json.loads(body))

        def getresponse(self):
            return Reply()

        def close(self):
            pass

    monkeypatch.setattr(client.http.client, "HTTPConnection", Connection)
    monkeypatch.setenv("RAG_API_URL", "http://127.0.0.1:8765")
    monkeypatch.setenv("RAG_API_KEY", "synthetic-not-a-real-key")
    call = {
        "tool": "cve_rag_search",
        "arguments": {"technology": " Apache ", "query": " " * 20000 + " OpenSSL "},
    }
    assert client.remote_search(call)["status"] == "success"
    assert (
        sent[0]["arguments"]["query"] == "openssl"
        and sent[0]["arguments"]["technology"] == "Apache"
    )


def test_api_queues_canonical_payload_and_keeps_raw_wire_bound(tmp_path):
    api = importlib.import_module("memory.rag.remote_api")
    import asyncio

    seen = []
    reply = envelope(True)
    reply["meta"].update(result_limit=5, total_vulnerabilities=1, total_exploits=0)

    class Backend:
        def start(self):
            pass

        def available(self):
            return True

        def search(self, payload):
            seen.append(payload)
            return reply

        def close(self):
            pass

    key = "synthetic-only"
    path = tmp_path / "keys.json"
    path.write_text(
        json.dumps({"keys": {"fixture": hashlib.sha256(key.encode()).hexdigest()}})
    )
    app = api.create_app(key_file=path, backend=Backend())
    endpoint = next(
        route.endpoint for route in app.routes if route.path == "/v1/search"
    )

    class Request:
        def __init__(self, payload):
            self.body = json.dumps(payload).encode()
            self.headers = {
                "authorization": "Bearer " + key,
                "content-type": "application/json",
                "content-length": str(len(self.body)),
            }

        async def stream(self):
            yield self.body

        async def is_disconnected(self):
            return False

    def submit(payload):
        seen.append(payload)
        loop = asyncio.get_running_loop()
        started = loop.create_future()
        result = loop.create_future()
        started.set_result(None)
        result.set_result(api.encode_bounded(reply, 4194304))
        return api.Job(payload, started, result)

    app.state.scheduler.submit = submit
    try:
        response = asyncio.run(
            endpoint(
                Request(
                    {
                        "tool": "cve_rag_search",
                        "arguments": {"technology": " Apache ", "query": " OpenSSL "},
                    }
                )
            )
        )
        assert (
            response.status_code == 200 and seen[0]["arguments"]["query"] == "openssl"
        )
        with pytest.raises(api.TransportError) as error:
            asyncio.run(
                endpoint(
                    Request(
                        {
                            "tool": "cve_rag_search",
                            "arguments": {
                                "technology": "Apache",
                                "query": " " * 20000 + "openssl",
                            },
                        }
                    )
                )
            )
        assert error.value.status == 413
    finally:
        app.state.scheduler.pool.shutdown(wait=True)
