"""Controlled payload unit tests, not real-runtime retrieval or Agent execution."""

import threading

import pytest

from memory.rag.contracts import validate_tool_call
from memory.rag.rag_engine import RagEngine

A = "CVE-2021-41773"
B = "CVE-2021-42013"


def args(q=A, version="2.4.49", technology="Apache HTTP Server"):
    return validate_tool_call(
        {
            "tool": "cve_rag_search",
            "arguments": {"technology": technology, "version": version, "query": q},
        }
    )["arguments"]


def record(ident=A):
    return {
        "id": ident,
        "status": "PUBLISHED",
        "assertions": [
            {
                "id": "a",
                "source_id": "nvd",
                "affected": [
                    {
                        "product": "http_server",
                        "version_expression": "relevant-expression",
                        "raw_json": '{"row":"relevant"}',
                    },
                    {
                        "product": "other",
                        "version_expression": "OTHER-PRODUCT-RANGE",
                        "raw_json": '{"row":"other"}',
                    },
                ],
            }
        ],
    }


class Controlled(RagEngine):
    def __init__(
        self,
        states=("affected",),
        truncated=False,
        broad_truncated=False,
        vendors=("apache",),
        state="supported",
        record_status="PUBLISHED",
        payload=None,
    ):
        self._local = threading.local()
        self.states = states
        self.truncated = truncated
        self.broad_truncated = broad_truncated
        self.vendors = vendors
        self.state = state
        self.record_status = record_status
        self.payload = payload or {"evidence": [], "vulnerability": None, "routing": {}}
        self.calls = []

    def cve_lookup(self, ident):
        self.calls.append(("lookup", ident))
        value = record(ident)
        value["status"] = self.record_status
        return {
            "vulnerability": value if ident in (A, B) else None,
            "evidence_state": self.state,
            "exposure": "unknown",
        }

    def product_evidence(self, product, **kw):
        self.calls.append(("product", product, kw))
        ident = kw.get("cve_id", A)
        matches = []
        if product == "Apache HTTP Server":
            for i, status in enumerate(self.states):
                matches.append(
                    {
                        "cve_id": ident,
                        "product": "http_server",
                        "vendor": self.vendors[i % len(self.vendors)],
                        "applicability": status,
                        "assertion_id": "a",
                        "conditions": {"row": "relevant"},
                        "source_id": "nvd",
                    }
                )
        return {
            "cve_filter": kw.get("cve_id"),
            "matches": matches,
            "candidate_limit_reached": self.truncated
            if kw.get("cve_id")
            else self.broad_truncated,
            "exposure": "unknown",
        }

    def query(self, q, **kw):
        self.calls.append(("query", q, kw))
        return self.payload

    def resolve_citation(self, ev):
        return {"valid": ev.get("valid", True)}


def test_bare_and_prose_canonical_identity():
    e = Controlled()
    one = e.search(args())
    two = e.search(args("Find information about " + A))
    assert one["vulnerabilities"] == two["vulnerabilities"] and [
        r["cve_id"] for r in two["vulnerabilities"]
    ] == [A]


def test_unknown_explicit_does_not_call_product_fallback():
    e = Controlled()
    out = e.search(args("Find information about CVE-2099-9999999"))
    assert out["vulnerabilities"] == [] and all(c[0] != "product" for c in e.calls)


def test_no_requested_technology_evidence_excludes_row():
    e = Controlled()
    out = e.search(args(technology="OpenSSL"))
    assert out["vulnerabilities"] == [] and any(
        "no selected local evidence" in n for n in out["notes"]
    )


def test_scoped_completeness_overrides_broad_truncation():
    e = Controlled(broad_truncated=True)
    out = e.search(args("Known vulnerabilities affecting this version"))
    assert out["vulnerabilities"][0]["version_match"] is True


@pytest.mark.parametrize(
    "states,truncated,lookup_state,vendors,expected",
    [
        (("affected",), False, "supported", ("apache",), True),
        (("not_affected",), False, "supported", ("apache",), False),
        (("unknown",), False, "supported", ("apache",), "unverified"),
        (("affected", "not_affected"), False, "supported", ("apache",), "unverified"),
        (("affected",), True, "supported", ("apache",), "unverified"),
        (("affected",), False, "conflicting_evidence", ("apache",), "unverified"),
        (
            ("affected", "affected"),
            False,
            "supported",
            ("apache", "other-vendor"),
            "unverified",
        ),
    ],
)
def test_scoped_native_qualifications(
    states, truncated, lookup_state, vendors, expected
):
    out = Controlled(
        states=states, truncated=truncated, state=lookup_state, vendors=vendors
    ).search(args())
    assert out["vulnerabilities"][0]["version_match"] == expected


def test_missing_version_is_not_affirmed():
    assert (
        Controlled().search(args(version=""))["vulnerabilities"][0]["version_match"]
        is None
    )


def test_product_scoped_ranges_only():
    row = Controlled().search(args())["vulnerabilities"][0]
    assert (
        row["affected_versions"] == "relevant-expression"
        and row["affected_product"] == "http_server"
        and row["severity"] == "UNKNOWN"
        and row["cvss_score"] is None
        and row["fixed_version"] == ""
    )


def test_rejected_is_qualified_without_row():
    out = Controlled(record_status="REJECTED").search(args())
    assert out["vulnerabilities"] == [] and any("REJECTED" in n for n in out["notes"])


@pytest.mark.parametrize(
    "question",
    [
        "Security weaknesses related to improper handling of user input",
        "Does this version have authentication bypass on a login page?",
    ],
)
def test_weakness_does_not_use_inventory(question):
    e = Controlled(
        payload={
            "evidence": [{"chunk_id": "controlled", "valid": True}],
            "routing": {},
            "vulnerability": None,
        }
    )
    out = e.search(args(question))
    assert (
        out["vulnerabilities"] == []
        and out["evidence"]
        and not any(c[0] == "product" for c in e.calls)
    )


def test_invalid_citation_still_fails_closed():
    with pytest.raises(RuntimeError, match="citation"):
        Controlled(payload={"evidence": [{"valid": False}]}).search(
            args("SQL injection prevention")
        )


def test_multi_without_comparison_preserves_native_abstention():
    e = Controlled(
        payload={
            "evidence": [],
            "routing": {"effective_mode": "abstain_multi_identifier"},
            "vulnerability": None,
        }
    )
    out = e.search(args(A + " " + B))
    assert out["vulnerabilities"] == [] and not any(c[0] == "lookup" for c in e.calls)


def test_multi_comparison_preserves_all_native_requested_records():
    e = Controlled(
        payload={
            "evidence": [],
            "routing": {"effective_mode": "multi_identifier"},
            "vulnerability": {**record(A), "related_vulnerabilities": [record(B)]},
        }
    )
    out = e.search(args("Compare " + A + " and " + B))
    assert [r["cve_id"] for r in out["vulnerabilities"]] == [A, B]


def test_existing_native_discovery_can_supply_weakness_cve_candidates():
    e = Controlled(
        payload={
            "evidence": [],
            "routing": {"discovery": "native"},
            "vulnerability": {"discovery": {"candidates": [{"cve_id": A}]}},
        }
    )
    out = e.search(args("path traversal on observed endpoint"))
    assert [r["cve_id"] for r in out["vulnerabilities"]] == [A]


def test_native_discovery_still_requires_product_scope():
    e = Controlled(
        payload={
            "evidence": [],
            "vulnerability": {"discovery": {"candidates": [{"cve_id": A}]}},
        }
    )
    out = e.search(args("path traversal on observed endpoint", technology="OpenSSL"))
    assert out["vulnerabilities"] == []


@pytest.mark.parametrize("technology", [A, "unknown", "unspecified"])
@pytest.mark.parametrize("version,expected", [("", None), ("2.4.49", "unverified")])
def test_unknown_observed_technology_informational_id(technology, version, expected):
    e = Controlled()
    out = e.search(args(technology=technology, version=version))
    row = out["vulnerabilities"][0]
    assert (
        row["cve_id"] == A
        and row["affected_product"] == ""
        and row["affected_versions"] == ""
        and row["version_match"] == expected
    )
    assert not any(c[0] == "product" for c in e.calls)


def test_actual_team_planner_payload_uses_id_placeholder():
    from memory.rag.cve_agent_interface import parse_target, plan_tool_call

    call = plan_tool_call(parse_target(A))
    assert (
        call["arguments"]["technology"] == A
        and call["arguments"]["version"] == ""
        and call["arguments"]["query"] == A
    )
    out = Controlled().search(validate_tool_call(call)["arguments"])
    assert [r["cve_id"] for r in out["vulnerabilities"]] == [A]


def test_unknown_id_with_placeholder_never_substitutes():
    e = Controlled()
    out = e.search(args("CVE-2099-9999999", technology="CVE-2099-9999999"))
    assert out["vulnerabilities"] == [] and not any(c[0] == "product" for c in e.calls)
