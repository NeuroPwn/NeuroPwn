# NeuroPwn RAG and Memory: Technical Handoff

**Date:** 6 December 2026  
**Scope:** Our RAG backend adapters, private API, lightweight client, and separate Memory component.  
**Team guide:** [Quick start](01_TEAM_RAG_QUICKSTART.md).

This file describes implemented behavior, test evidence, and remaining integration work. It does not mark the full Team application or all database records as accepted.

## 1. The delivery in one view

The host keeps the approved knowledge stores, indexes, and local model. A small authenticated API serves searches. Team members use a standard-library client instead of moving the large host asset bundle.

The current public RAG tool is `cve_rag_search`. Seven native functions remain available internally: `query`, `cve_lookup`, `product_evidence`, `related_evidence`, `resolve_citation`, `source_coverage`, and `health`.

```mermaid
flowchart LR
    C[Team client or owned gateway] --> M[Local MCP stdio or Python call]
    M --> H[Private HTTPS API through Tailscale]
    H --> A[Loopback API: auth and resource limits]
    A --> R[RagEngine and native Intelligence backend]
    R --> S[Structured CVE stores and graph links]
    R --> L[SQLite FTS5 lexical search]
    R --> V[BGE embeddings and FAISS search]
    L --> E[Source-backed evidence and citations]
    V --> E
    S --> E
    E --> C
    C -. explicit LocalRagGateway only .-> D[Separate findings SQLite DB]
```

The lightweight client alone does not persist findings. Durable Memory is part of the explicitly selected gateway/consumer path.

## 2. Canonical layout and path status

The parent folder is `D:\NeuroPwn-Rag`:

| Folder | Purpose |
|---|---|
| `project` | The actual Git checkout, Team source, and our allowlisted source. |
| `runtime` | Approved read-only databases, indexes, models, manifests, and runtime configuration. |
| `environment` | Existing host Python environment. |
| `dependencies` | Required local API/test dependencies and retained recovery material. |
| `private` | Private host binding, source sidecar, and restricted credentials. |
| `state` | Writable host state and service records. |
| `releases` | Approved source/client archives. |
| `maintenance` | Current migration map, verification, and cleanup records. |
| `archives` | Necessary historical evidence and unique material. Historical paths in these files are not current launch commands. |
| `docs` | These team documents and the separate owner document. |

Read `maintenance/CANONICAL_PATHS.json` for the exact current paths and `migration_status`. At this documentation checkpoint, operation from the new parent was verified. Full filesystem consolidation was still partial: Windows held the original `D:\NeuroPwn` directory open, so it stayed in place. Active serving no longer depends on that held directory. The root README and maintenance report record the remaining hold; do not force-delete it.

Only the source contribution belongs in Git. Runtime assets, credentials, findings databases, environments, and private bindings remain outside the `project` Git root.

## 3. Technology choices and actual use

| Part | Actual use | Practical reason |
|---|---|---|
| Python 3.12 | Host adapters, API, clients, and Memory. Windows x64 was tested. | One language across the local integration. The client and Memory can use the standard library. |
| SQLite | Structured knowledge, source links, and a different writable findings DB. | A local store with transactions and no separate database service. |
| SQLite FTS5/BM25 | Word-based evidence search. | Useful for exact technical terms alongside semantic search. [FTS5 documentation](https://www.sqlite.org/fts5.html). |
| BGE small English v1.5 | Local text embeddings, 384 dimensions and a 512-token input bound. | A compact existing encoder that can run locally. It is not a generative model. [Model card](https://huggingface.co/BAAI/bge-small-en-v1.5). |
| FAISS | Search over dense vectors. | Provides vector similarity search for the existing index. [Official repository](https://github.com/facebookresearch/faiss). |
| Hybrid retrieval/RRF | Combine lexical and semantic candidate rankings. | Both exact names and different wording can matter. Existing settings were retained. |
| FastAPI/Uvicorn | The private HTTP service. | Provides one controlled service boundary around the native backend. |
| MCP stdio | Expose one tool to a local tool-calling application. | The client can bridge tool calls to the host without local RAG assets. |
| Tailscale and trusted HTTPS | Private host access. | Team use without uploading the host databases or creating a public listener. |
| Separate Memory SQLite | Execution history, findings, leads, and audit. | Assessment state can change without changing the RAG knowledge store. |

The reason column explains engineering fit. It is not a claim that this project benchmarked every alternative or proved this stack is best.

The registry contains supported sources such as CVE, NVD, CWE, KEV, and advisory/knowledge sources. A source listed as enabled is not proof that its complete latest dataset was ingested. The active generation and native source-coverage evidence define actual coverage.

## 4. Source and ownership boundaries

Our assigned existing stubs are:

- `memory/schema.sql`, `db_manager.py`, `lead_board.py`, and `audit_log.py`.
- `memory/rag/ingest.py`, `cve_db.py`, and `rag_engine.py`.

`memory/_common.py` is also required. It holds shared validation/error code. Include it with the four Memory files.

The latest local acceptance overlay had 89 files: 82 new owned paths and seven assigned stubs. The Team's 43 protected paths, current `core`, personas, playbooks, contracts, root README/requirements/ignore file, and original `cve_agent_interface`/`cve_mcp_tool` remained unchanged. Its small tracked demo DB stayed in Git. It is separate from our approved runtime data.

The supported owned entry points are:

- MCP: `memory.rag.neuropwn_mcp_adapter`.
- Deterministic target parsing: `memory.rag.neuropwn_agent_adapter`.
- Explicit Team gateway integration: `memory.rag.neuropwn_local_gateway.LocalRagGateway`.

The deterministic adapter calls no generative model and creates no autonomous Agent loop. Protected legacy modules retain their own behavior; our fixes are not a claim that those originals were changed.

The master documents live in the parent's `docs` folder. Copies of the two team guides are included under the source checkout's `docs/team` folder. The owner file stays outside Git and public delivery. Writing documentation alone does not authorize publication.

The publication candidate has 94 contribution paths: the 89-file tested overlay, these two team guides, and three scoped `.gitattributes` files. The scoped rules preserve reviewed Python and prepared-manifest bytes where the Team's root LF policy would otherwise change hashes on a fresh clone. They do not change the Team's root attributes or any protected Team file. Text-only docs and other unpinned text follow the existing root line-ending policy. No runtime algorithm, asset content, or source pin is changed by these rules.

## 5. RAG request and response contract

Example tool request:

```json
{
  "tool": "cve_rag_search",
  "arguments": {
    "technology": "Apache HTTP Server",
    "query": "Tell me about CVE-2021-41773",
    "version": "",
    "max_results": 5,
    "include_exploits": false
  }
}
```

Use a real observed product/version when available. A bare explicit CVE can use the existing ID placeholder as unknown observed technology. That lookup returns record facts, not evidence that the target uses that product.

The existing envelope has `tool`, `status`, `result`, and `meta`. Projected CVE rows are under `result.vulnerabilities`; `result.exploits` stays empty when no supported recorded exploit output exists. The public cap is five rows. Knowledge, source qualification, and richer provenance can appear in `meta.meta_message` rather than a new typed public field.

`success` means projected CVE rows were returned. `no_data` can still carry knowledge passages; it does not mean every search route found nothing. `error` is separate from a successful empty answer.

`version_match` is `null` without an observed version, `true`/`false` when the scoped evidence supports a decision, or `"unverified"` when it does not. Unknown scores remain unknown, severity can stay `UNKNOWN`, and missing fixed versions stay blank. Do not invent values to make a report look complete.

Unknown/rejected IDs and real product mismatches must not fall back to unrelated product CVEs. Context such as Ubuntu or mod_ssl is retained as metadata in this owned path; no new ranking boost was activated.

## 6. Host operation after consolidation

Host operation is for the service owner. It needs approved assets, private credentials, and reviewed source/asset pins. A bare Git clone cannot run native retrieval on its own.

Use the canonical map instead of old `D:\NeuroPwn-*` workspace paths:

```powershell
$RagPaths = Get-Content -LiteralPath 'D:\NeuroPwn-Rag\maintenance\CANONICAL_PATHS.json' -Raw | ConvertFrom-Json
$RagPaths.migration_status
$RagHostPython = $RagPaths.host_python
$RagPrivateBinding = $RagPaths.private_binding
Set-Location -LiteralPath $RagPaths.source_root

# Run only after the owner confirms migration status and that no instance is running.
& $RagHostPython -B .\host_bootstrap.py --binding $RagPrivateBinding
```

The documented live API uses loopback port 8765. The private HTTPS endpoint forwards to it through the existing Tailscale configuration. Port 8767 was a temporary acceptance candidate and was stopped. Do not make 8767 a teammate's default URL.

Use the root operational README and the exact scripts below. The owner maintenance scripts use PowerShell 7; in particular, the stop script uses UTF-8 without a BOM. The lightweight client's commands do not depend on those host scripts.

```powershell
# Owner only, in PowerShell 7. Start only when the service is stopped.
& 'D:\NeuroPwn-Rag\maintenance\start.ps1'

# Owner only. The script checks process identity and listener ownership.
& 'D:\NeuroPwn-Rag\maintenance\stop.ps1'
```

Do not run start and stop as one sequence. Choose the action you need. Never stop every Python process. The host is a manually managed process unless a separate autostart/recovery setup is explicitly installed and tested. Use the explicit environment interpreter; old generated activation/console wrappers can contain old paths.

The private binding requires the reviewed source sidecar and its expected hash. The shipped candidate is `config/reviewed_source_manifest.json`; the provisioned name beside the private binding is `SOURCE_BINDING_MANIFEST.json`. Missing, invalid, changed, or incomplete source binding fails before listening. Preserve the four base/config/asset/contract pins too. A new hash alone is not approval of arbitrary changed source.

Current recorded limits include two native workers, a queue of four, 5-second admission/body limits, a 30-second execution limit, a 4 MiB response bound, and per-key rate settings of 60/minute with burst 10. The request wire bound is 16 KiB. Read actual configuration before changing these values; these are settings, not a performance guarantee.

API requirements are in `requirements-api.txt`; the host closure uses `requirements-neuropwn-rag.txt` and frozen retrieval pins. The standard-library client does not need these host packages. The existing host uses separately retained API additions. Tests that import the API need that dependency closure too; a missing FastAPI import in generic Python is not evidence that the running host failed.

## 7. Memory and the explicit local gateway

RAG knowledge is read-only. Memory is a separately initialized, writable SQLite findings database. Set its path explicitly outside the source checkout. Initialization refuses a nonempty foreign schema, including a view-only database. Reads never initialize missing state.

The core tables are `memory_metadata`, `executed_actions`, `findings`, `leads`, and `audit_log`. Schema identity uses an application ID, version, and component marker. There is no automatic migration of unknown databases.

Actual executions keep canonical argument hashes and stable identity when supplied. Denied or pre-dispatch/transport failures must not be recorded as executed scans. Findings and source evidence remain distinct from a verified target vulnerability. Supported verdicts are `PROVEN`, `REFUTED`, `UNPROVEN`, and `INCONCLUSIVE`.

Lead states are `open`, `investigating`, `killed`, and `reported`. Terminal leads are not reopened. Killing a lead needs a reason. Duplicate target/title entries keep their identity and state. Business writes and their audit event share a transaction. Normal SQL updates/deletes of audit records are blocked; database administrators are outside this application-level guarantee. Secret redaction is best effort.

The internal tools are `query_findings_db`, `get_leads`, and `update_lead_status`. Caller roles come from trusted application context, not model-supplied arguments. The CVE role does not gain access to findings Memory simply because it can call RAG. The public RAG tool list stays unchanged.

The selected `LocalRagGateway` requires an explicit engagement target and an absolute path to an already initialized Memory database. It keeps the Team gateway's permission/state/approval gates, uses an explicit tool allowlist, and persists real successful/no_data retrievals as `UNPROVEN` intelligence. It does not run scans or a model.

Example for a trusted application, from the full matching checkout:

```python
import getpass
import os
from pathlib import Path

from core.orchestrator import ToolContext
from memory.db_manager import DatabaseManager
from memory.rag.neuropwn_local_gateway import LocalRagGateway

os.environ["RAG_MODE"] = "remote"
os.environ["RAG_API_URL"] = "https://titan.tailf07a8e.ts.net:8443"
os.environ["RAG_API_KEY"] = getpass.getpass("RAG API key: ")

# Synthetic engagement name; this performs a knowledge lookup, not a target scan.
findings_path = Path(r"D:\NeuroPwn-Rag\state\examples\handoff-findings.db")
DatabaseManager(findings_path).initialize()
gateway = LocalRagGateway(
    target="handoff-fixture.invalid", findings_db=findings_path
)
context = ToolContext(agent_name="operator", allowed_tools=tuple(gateway.TOOLS))
state = gateway.execute("query_findings_db", {"target": gateway.target}, context)
assert state["status"] == "success"
result = gateway.execute("cve_rag_search", {
    "technology": "CVE-2021-41773", "query": "CVE-2021-41773"
}, context)
assert result["status"] == "success"
```

Use a new clearly named example DB. Do not point it at a RAG store or silently reuse production state. Real caller identity and scope must be supplied by trusted code.

## 8. Completed fixes

| Problem found | Correction in our delivery |
|---|---|
| CVE inside a sentence returned broad unrelated product rows. | Canonical explicit-ID routing; no unrelated fallback. |
| CVE-ID technology placeholder lost a known record. | Informational lookup with unknown observed product/version. |
| Generic weakness questions received misleading inventory rows. | Evidence-qualified projection or explicit abstention. |
| Global truncation and mixed product ranges obscured applicability. | Per-CVE scoped qualification and source-bound ranges. |
| OSV/GHSA `package_advisory` ranges disappeared. | Correct recorded advisory type is projected. |
| Missing optional version parser raised an import error. | Preserve unknown through narrow error handling; no invented range evaluator. |
| Parser consumed a CVE year or product number as a version. | Owned explicit parsing adapter; protected original unchanged. |
| Windows cp1252 pipes crashed on valid Unicode. | Owned entry points configure UTF-8 input/output. |
| View-only foreign SQLite file was treated as empty. | Check non-internal persistent schema objects before initialization. |
| Normalized input was discarded by the transport. | Forward the normalized payload while preserving the raw HTTP size bound. |
| Remote output exposed a local DB path. | Owned HTTP projection uses `configured-native-store`. |
| Source sidecar could be missing and silently skipped. | Ship a portable map and require a reviewed pinned sidecar at startup. |
| An old delivery plan touched Team files and removed its demo DB entry. | Restore protected files/data and deliver only owned paths. |

These fixes do not rewrite protected Team implementations or claim every free-text field is secret-proof.

## 9. Test evidence and exact limits

| Evidence set | Recorded result | What it proves |
|---|---|---|
| Earlier component regression pass | 159 tests plus 9 subtests | Controlled code and temporary SQLite behavior before the new gateway acceptance. |
| Earlier extracted overlay | 50 focused tests | Those changed boundaries work from the package. |
| Latest fresh main clone | 12 real RAG queries passed their predeclared rules | Actual approved data was queried through the selected gateway/API/native path. |
| Latest focused suite | 33 passed on checkout; same 33 passed from extraction | Gateway gates and source provisioning work in both layouts. |
| Memory acceptance | 12 retrieval records reopened; 17 checks passed | Durable selected-path records, scope/roles, refusal behavior, leads, and audit. |
| Citation checks | 10 unique passages and 27 source assertions verified; forged content hash refused | Selected returned sources resolve against real stores. |
| Client | Real stdio initialize/call/shutdown with raw and escaped Unicode | Packaged client worked from the same host over candidate HTTP and existing trusted HTTPS. |
| Team preservation | 43 protected paths unchanged; zero deletions | The trial did not replace Team work. |
| Later path consolidation | 8 real same-host HTTPS queries, packaged Unicode MCP, and 8 reopened retrieval records | The relocated operational paths worked. Read the migration report for the exact run and remaining original-directory hold. |

The sets overlap. Do not add them up as unique tests. The 12-query rules allowed qualified uncertainty. Apache versions `2.4.49` and `2.4.51` both returned `unverified` because recorded conflicts/vendor ambiguity remained. This was not a decisive affected/patched classifier result.

OpenSSL 3.0.6 returned five CVEs. Two had positive scoped applicability and three stayed unverified. Plain/context queries agreed. The CWE-79 knowledge request returned five genuine passages but no projected CVE. Its envelope therefore used `no_data`. Negative and unknown requests did not substitute unrelated rows.

All network evidence was same-host. At the latest-clone acceptance stage, candidate HTTP used the new clone, while HTTPS still forwarded to the prior validated 8765 process. It was not proof of candidate HTTPS routing. Consolidation has its own later verification records in `maintenance`; do not relabel earlier evidence as a new test.

No exhaustive database audit, independent human relevance study, statistical retrieval-quality gate, full live model/Agent loop, second-device acceptance, or production stress/soak certification is claimed.

## 10. Remaining Team-owner integration

The selected gateway works. The default Team CLI is not automatically wired to it.

At Team main `aee7880`:

- The default RAG route imports the protected legacy `cve_mcp_tool`.
- Default Memory bridges look for other module-level APIs and fall back to process memory.
- Execution callbacks omit arguments, real outcome, and per-instance DB context. Some calls can represent denied/failed requests.
- Lead callbacks omit required metadata/context.

The owner must explicitly choose a composition/factory for the owned route, keep the Team's other tool routes, and pass trusted target/caller/initialized DB and actual outcomes. Do not add a hidden global DB, invent arguments/status, or double-record RAG just to make guards pass. `LocalRagGateway` intentionally allows only its four tools; it is not a drop-in replacement for every orchestrator operation.

The owner-change proposal is retained with the latest-clone acceptance evidence. It was not applied. Until that decision is implemented and tested, full default application acceptance is blocked even though our bounded selected path works.

## 11. Handoff checklist

- [ ] Confirm current consolidation status and canonical paths.
- [ ] Use the final source/client packages and their current hashes.
- [ ] Stage only the final approved source allowlist against the latest remote baseline.
- [ ] Keep all Team-owned files and its existing tracked data intact.
- [ ] Exclude private state, credentials, models, databases, environments, and the owner document.
- [ ] Give the Team the approved URL and its key through separate private handling.
- [ ] Complete an actual other-device smoke and record its origin.
- [ ] Have the Team owner select the intended gateway and test the default application if that is the release goal.
- [ ] Keep a known working source/config/assets rollback pair.

The historical detailed evidence is under `archives/NeuroPwn-Latest-Clone-Acceptance-20261206` and `archives/NeuroPwn-Final-Review-20261206`. These are owner-host evidence paths, not prerequisites that teammates must download.
