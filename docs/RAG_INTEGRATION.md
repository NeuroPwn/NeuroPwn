> Consolidated deployment (2026-12-06): current source is `D:\NeuroPwn-Rag\project`, assets `D:\NeuroPwn-Rag\runtime`, Python `D:\NeuroPwn-Rag\environment\Scripts\python.exe`, private binding `D:\NeuroPwn-Rag\private\HOST_BINDING.json`, state `D:\NeuroPwn-Rag\state\serving`. Start/stop via the parent `maintenance/start.ps1` and `stop.ps1`. The former trial/host paths below are historical; use the parent README and maintenance/MIGRATION_PATH_MAP.json for relocation, not archived bootstrap commands. Service8765 now runs the same tested66-source latest revision. Private HTTPS and credentials are unchanged.

# Existing backend and team interface

The latest-clone trial adds `neuropwn_local_gateway.LocalRagGateway`, an explicit
owned subclass of the unchanged Team ToolGateway. Its local RAG/Memory flow has
real acceptance evidence; original default CLI wiring remains an owner boundary.
See `LATEST_LOCAL_INTEGRATION.md`. No original Team entry point was replaced.

`memory/rag/ingest.py`, `cve_db.py`, and `rag_engine.py` are naming-compatible
adapters. All 44 existing Intelligence modules are retained. The only native-source
change is two optional-import error handlers in applicability.py; missing optional
parsers now remain unknown. No version parser, ranking or model is replaced.
`_native_adapter.py` retains the original adapter byte-identically, with its SHA256
checked before loading. The public adapter extends this sibling base, never a
source file in an older workspace. Original source/model/ranking/index assets and
retrieval defaults are unchanged. Ingestion is disabled at the serving boundary;
native ingestion modules remain available for separately authorized maintenance.

`neuropwn_mcp_adapter.execute_tool_call` and its JSON-RPC entry points delegate to the
existing local/remote dispatcher. This owned public path bypasses the protected
team's legacy SQLite helpers; no claim is made that their resolver was changed.
Our runtime binding is fail-closed/read-only and never writes Agent audit into RAG.
The NEW `neuropwn_agent_adapter` supplies deterministic parsing and error
qualification; the protected team cve_agent_interface remains unchanged. Old
proposed protected-file patches are historical and excluded from delivery.

One explicit CVE with an ID technology placeholder, `unknown` or `unspecified`
is an informational record lookup: observed product/affected versions are blank,
version_match is null without a version and unverified with a version. Record facts
do not establish target exposure. Explicit real-product mismatch has no projected
row; absent product evidence is not an unaffected verdict. Unknown/rejected IDs
cannot substitute unrelated records. Prose IDs, native comparisons, scoped source
applicability and citation resolution retain Phase 2 behavior.

The legacy contract is preserved, including normalization, result limits, null
unknown scores and severity UNKNOWN. Rich native knowledge/citations/provenance
are serialized in meta_message rather than new schema fields. Exploits remain []
when no compatible structured exploit channel exists. Dynamic context remains
metadata; it does not silently alter native ranking. A compact schema proposal
is not activated.

All seven native functions remain on RagEngine: query, cve_lookup,
product_evidence, related_evidence, resolve_citation, source_coverage, health.
The active generation lacks a CVE discovery index. Source-backed positive knowledge
retrieval and product inventory are distinct from arbitrary weakness-to-CVE discovery.
Correct abstention alone does not prove positive semantic discovery or quality gates.

HTTP /health and /ready are unauthenticated status endpoints. POST /v1/search uses
the existing hashed credential registry and unchanged admission, rate, execution,
response and offline protections. Remote MCP is local JSON-RPC stdio bridged over
authenticated HTTPS; it is not an MCP-over-HTTPS server. No live generative Agent
or full scan/orchestrator flow is claimed.

The authoritative regression updates one obsolete assertion: empty scoped evidence
for the real product 'example' now requires no CVE row. The historical failure
receipt is preserved outside Git. Coverage remains, with separate unknown product
placeholder and unknown source-applicability tests; no blanket skips or xfails.

The team playbook/persona describes older BM25 boosting/fix/PoC behavior. Those files are protected. The authoritative behavior of our adapter is metadata-only dynamic_context, recorded/null/unverified applicability, no invented fixed_version or exploit rows, and one unchanged cve_rag_search schema. Team-owner wiring to the newly implemented orchestrator remains blocked as documented in RAG_DELIVERY_README.md.
