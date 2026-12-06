"""Unit tests use fake native payloads; no corpus/evaluation-bank access."""

import ast
import threading
from pathlib import Path
from types import SimpleNamespace

import pytest

from memory.rag.contracts import (
    INPUT_SCHEMA,
    validate_tool_call,
)
from memory.rag.rag_engine import RagEngine, _project_record
from memory.rag.server import handle_rpc

R = Path(__file__).resolve().parents[1]


def args(query="CVE-2021-44228", version="1.0", cap=5):
    return validate_tool_call(
        {
            "tool": "cve_rag_search",
            "arguments": {
                "technology": "example",
                "query": query,
                "version": version,
                "max_results": cap,
                "include_exploits": False,
            },
        }
    )["arguments"]


class FakeEngine(RagEngine):
    def __init__(
        self, statuses=(), truncated=False, evidence=None, valid=True, discovered=None
    ):
        self._local = threading.local()
        self.statuses = statuses
        self.truncated = truncated
        self.evidence = evidence or []
        self.valid = valid
        self.discovered = discovered

    def cve_lookup(self, ident):
        return {"vulnerability": {"id": ident, "assertions": []}}

    def product_evidence(self, *a, **kw):
        return {
            "matches": [
                {"cve_id": "CVE-2021-44228", "applicability": s} for s in self.statuses
            ],
            "candidate_limit_reached": self.truncated,
        }

    def query(self, text, **kwargs):
        candidates = (
            [] if self.discovered is None else [{"cve_id": i} for i in self.discovered]
        )
        return {
            "evidence": self.evidence,
            "vulnerability": {"discovery": {"candidates": candidates}},
        }

    def resolve_citation(self, ev):
        return {"valid": self.valid}


@pytest.mark.parametrize(
    "states,expected",
    [
        ([], "unverified"),
        (["unknown"], "unverified"),
        (["potentially_affected"], "unverified"),
        (["affected"], True),
        (["not_affected"], False),
        (["affected", "not_affected"], "unverified"),
        (["affected", "unknown"], "unverified"),
        (["not_affected", "unknown"], "unverified"),
    ],
)
def test_qualified_applicability(states, expected):
    rows = FakeEngine(states).search(args())["vulnerabilities"]
    if not states:
        assert rows == []  # No supplied real-product evidence is not an affected row.
    else:
        assert rows[0]["version_match"] == expected


@pytest.mark.parametrize("state", ["affected", "not_affected"])
def test_truncation_not_definitive(state):
    assert (
        FakeEngine([state], truncated=True).search(args())["vulnerabilities"][0][
            "version_match"
        ]
        == "unverified"
    )


def test_missing_version_never_affirmed():
    assert (
        FakeEngine(["affected"]).search(args(version=""))["vulnerabilities"][0][
            "version_match"
        ]
        is None
    )


def test_known_unaffected_excluded_from_product_findings():
    assert (
        FakeEngine(["not_affected"]).search(args(query="example"))["vulnerabilities"]
        == []
    )


def test_no_unrelated_cve_substitution():
    assert (
        FakeEngine(["affected"], discovered=["CVE-2099-9999"]).search(
            args(query="example")
        )["vulnerabilities"]
        == []
    )


def test_invalid_citation_fails_closed():
    with pytest.raises(RuntimeError, match="citation"):
        FakeEngine(evidence=[{"chunk_id": "x"}], valid=False).search(
            args(query="knowledge")
        )


def test_projection_preserves_null_and_does_not_guess_fix():
    row, detail = _project_record(
        {
            "id": "CVE-2021-44228",
            "assertions": [
                {"source_id": "nvd", "affected": [{"version_expression": "<2.15.0"}]}
            ],
        },
        "example",
        [],
        "unverified",
    )
    assert (
        row["cvss_score"] is None
        and row["severity"] == "UNKNOWN"
        and row["fixed_version"] == ""
    )
    assert row["affected_product"] == ""


def test_requested_product_not_invented():
    row, _ = _project_record(
        {
            "id": "CVE-2021-44228",
            "assertions": [{"affected": [{"product": "recorded-product"}]}],
        },
        "unverified-request",
        [],
        None,
    )
    assert row["affected_product"] == "recorded-product"


def test_rejected_record_not_a_vulnerability_row():
    engine = FakeEngine()
    engine.cve_lookup = lambda ident: {
        "vulnerability": {"id": ident, "status": "REJECTED"},
        "evidence_state": "partial_evidence",
    }
    result = engine.search(args())
    assert result["vulnerabilities"] == [] and any(
        "REJECTED" in n for n in result["notes"]
    )


def test_projection_uses_recorded_score_not_maximum():
    row, detail = _project_record(
        {
            "id": "CVE-2021-44228",
            "assertions": [
                {"source_id": "nvd", "metrics": [{"score": 7.2, "vector": "recorded"}]},
                {"source_id": "z", "metrics": [{"score": 10.0}]},
            ],
        },
        "example",
        [],
        None,
    )
    assert row["cvss_score"] == 7.2 and row["cvss_vector"] == "recorded"
    assert len(detail["all_assertion_metrics"]) == 2


def test_validator_identical_ast_to_pinned_team():
    old = ast.parse((R / "memory/rag/cve_mcp_tool.py").read_text(encoding="utf-8"))
    new = ast.parse((R / "memory/rag/contracts.py").read_text(encoding="utf-8"))

    def extract(tree):
        return ast.dump(
            next(
                n
                for n in tree.body
                if isinstance(n, ast.FunctionDef) and n.name == "validate_tool_call"
            ),
            include_attributes=False,
        )

    assert extract(old) == extract(new)


def test_input_schema_identical():
    from memory.rag.cve_mcp_tool import INPUT_SCHEMA as team_schema

    assert INPUT_SCHEMA == team_schema


def test_team_normalization_preserved():
    assert args(query="  MIXED Case  ")["query"] == "mixed case"


@pytest.mark.parametrize(
    "req,code",
    [
        (None, -32600),
        ([], -32600),
        ({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": []}, -32602),
        ({"jsonrpc": "2.0", "id": 1, "method": "unknown"}, -32601),
    ],
)
def test_transport_invalid_request(req, code):
    assert handle_rpc(req)["error"]["code"] == code


def test_only_one_team_tool():
    tools = handle_rpc({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})["result"][
        "tools"
    ]
    assert [t["name"] for t in tools] == ["cve_rag_search"]


def test_agent_propagates_backend_error(monkeypatch):
    import importlib.util

    spec = importlib.util.spec_from_file_location(
        "review_agent_unit", R / "memory/rag/neuropwn_agent_adapter.py"
    )
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    mock_mcp = SimpleNamespace(
        execute_tool_call=lambda *a, **kw: {
            "tool": "cve_rag_search",
            "status": "error",
            "error": "missing real runtime",
            "result": {},
            "meta": {},
        }
    )
    monkeypatch.setattr(mod, "_load_mcp_tool", lambda: mock_mcp)
    agent = mod.CVEAgentInterface(
        llm=mod.MockLLM(),
        persona_path=R / "agents/cve_rag_agent.md",
        skill_path=R / "memory/rag/rag_query_skill.md",
    )
    result = agent.handle_orchestrator_request({"target": "CVE-2021-44228"})
    assert (
        result["status"] == "failed"
        and result["findings"] == []
        and result["tool_response"]["status"] == "error"
    )
