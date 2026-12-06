> Consolidated deployment (2026-12-06): current source is `D:\NeuroPwn-Rag\project`, assets `D:\NeuroPwn-Rag\runtime`, Python `D:\NeuroPwn-Rag\environment\Scripts\python.exe`, private binding `D:\NeuroPwn-Rag\private\HOST_BINDING.json`, state `D:\NeuroPwn-Rag\state\serving`. Start/stop via the parent `maintenance/start.ps1` and `stop.ps1`. The former trial/host paths below are historical; use the parent README and maintenance/MIGRATION_PATH_MAP.json for relocation, not archived bootstrap commands. Service8765 now runs the same tested66-source latest revision. Private HTTPS and credentials are unchanged.

# Explicit local integration on Team main aee7880

This is an **opt-in ToolGateway integration**, not a replacement orchestrator or
an automatic change to the Team CLI. The unchanged `core.orchestrator.ToolGateway`
still imports the protected legacy MCP module and its default bridges still use
in-process fallback. Those defaults are not accepted as the approved native flow.

The new `memory.rag.neuropwn_local_gateway.LocalRagGateway` subclasses the Team
gateway and retains its execute permission, approval and state-check gates. It
adds an explicit tool allowlist and engagement scope. It selects the existing
owned remote client and records actual successful authenticated retrievals into
an explicit initialized findings DB. Transport failures and denied requests are
not claimed executed. Findings are UNPROVEN intelligence, not target exposure.
All native retrieval/defaults/assets and the five-row tool schema are unchanged.

## Already executed on the owner host

The source-only checkout is `D:\NeuroPwn-Integration-Latest-20261206`, main at
`aee7880890cfdc171f3e7f62fdbce574bfb7eb90`. A separate candidate bound only
`127.0.0.1:8767`, using the original assets at `D:\NeuroPwn-Team-Delivery-V1`.
The existing 8765 service and Tailscale mapping were preserved. The candidate is
stopped after acceptance, not activated for production. See the external
`D:\NeuroPwn-Latest-Clone-Acceptance-20261206\ACCEPTANCE_REPORT.md` for exact
results and the final state. All network checks are SAME_HOST; device two is
unavailable/NOT VERIFIED.

The safe portable manifest contains 66 serving hashes: the previous reviewed 65
are unchanged and the explicitly reviewed new gateway is added. Its expected
SHA256 is `38b32a07388d6d18a4e4e846e024cf6d74fe2e6040753e5e2ecc7b434aec502e`.
This identifies this tested candidate, not implicit owner production approval.
Provision that exact manifest next to the private host binding. Preserve the four
original base/asset/config/contract pins. Never accept arbitrary rehashed code.

## Host startup used for acceptance

```powershell
Set-Location D:\NeuroPwn-Integration-Latest-20261206
$HostPython = 'D:\NeuroPwn-Team-Delivery-Validation-20261205\environment\Scripts\python.exe'
$PrivateBinding = 'D:\NeuroPwn-Latest-Clone-Acceptance-20261206\private\HOST_BINDING.json'
& $HostPython -B .\host_bootstrap.py --binding $PrivateBinding
```

The private candidate binding uses port 8767 and isolated service state; it is
not distributed. Do not start duplicate services or overwrite the 8765 binding.
On another host supply its approved asset/environment paths and reviewed pins;
a bare clone intentionally contains neither real serving assets nor credentials.

## Explicit trusted application call

Run from the matching Team checkout with the overlay applied. Supply the target,
DB path and caller identity from trusted application code, never model JSON.
The following engagement name is a synthetic local acceptance fixture, not a scan.

```python
import getpass, os
from pathlib import Path
from core.orchestrator import ToolContext
from memory.db_manager import DatabaseManager
from memory.rag.neuropwn_local_gateway import LocalRagGateway

os.environ['RAG_MODE'] = 'remote'
os.environ['RAG_API_URL'] = 'http://127.0.0.1:8767'  # started candidate only
os.environ['RAG_API_KEY'] = getpass.getpass('Existing API key: ')
db = Path(r'D:\NeuroPwn-Latest-Clone-Acceptance-20261206\private\manual-findings.db')
DatabaseManager(db).initialize()  # explicit separate Memory initialization
gateway = LocalRagGateway(target='acceptance-fixture.invalid', findings_db=db)
ctx = ToolContext(agent_name='operator', allowed_tools=tuple(gateway.TOOLS))
state = gateway.execute('query_findings_db', {'target': gateway.target}, ctx)
assert state['status'] == 'success'
result = gateway.execute('cve_rag_search', {
    'technology': 'CVE-2021-41773', 'query': 'CVE-2021-41773'
}, ctx)
assert result['status'] == 'success'
```

Every instance owns an explicit Memory path and engagement target. Constructor
reads never create state. Reads and lead updates use existing Memory role gates;
cross-target requests are rejected. Lead ingestion requires the real producer,
target/title/priority/suggested_agent supplied explicitly. No invented execution
arguments/outcomes, guessed lead metadata or hidden global DB is used.

This narrow integration does not run the Team LLM loop or external scans. The
smallest Team-owner action for default application use is to select this explicit
gateway/factory with a trusted target and initialized DB, and reconcile the
orchestrator's separate summary-only recorder and lead callbacks so they do not
duplicate or fabricate records. The protected core is implemented and preserved.
No protected implementation/persona/contract/data change is included here.

## Lightweight client

The existing eight-file client ZIP is unchanged. `python -B -m
memory.rag.neuropwn_mcp_adapter --serve` is local UTF-8 JSON-RPC stdio bridged over
HTTP(S), not an MCP-over-HTTPS server. Candidate HTTP and existing trusted private
HTTPS were tested from a fresh extraction, including raw Unicode with UTF-8
process mode disabled. HTTPS still targets the original 8765 service; the latest
clone candidate has no new Tailscale route. Never disable TLS verification.

This compact acceptance is not statistical quality, second-device, full live
generative-Agent, arbitrary weakness-to-CVE discovery or production certification.
