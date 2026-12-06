> Consolidated deployment (2026-12-06): current source is `D:\NeuroPwn-Rag\project`, assets `D:\NeuroPwn-Rag\runtime`, Python `D:\NeuroPwn-Rag\environment\Scripts\python.exe`, private binding `D:\NeuroPwn-Rag\private\HOST_BINDING.json`, state `D:\NeuroPwn-Rag\state\serving`. Start/stop via the parent `maintenance/start.ps1` and `stop.ps1`. The former trial/host paths below are historical; use the parent README and maintenance/MIGRATION_PATH_MAP.json for relocation, not archived bootstrap commands. Service8765 now runs the same tested66-source latest revision. Private HTTPS and credentials are unchanged.

# NeuroPwn RAG, private remote client and Memory

Latest-clone opt-in gateway and durable Memory acceptance is documented in
`docs/LATEST_LOCAL_INTEGRATION.md`. It uses a new explicit subclass; the protected
Team CLI/default gateway and bridge implementations remain unchanged. This
candidate source package has a new reviewed 66-file source manifest. Prior
86-member delivery/evidence remains historical and is not overwritten.

Python 3.12, verified on Windows x64. This source package delegates to the existing
multi-source Intelligence backend: SQLite/FTS5/BM25, FAISS/BGE, hybrid retrieval,
structured vulnerability and graph evidence. The seven native functions remain
internal; the only public RAG MCP tool is `cve_rag_search`, with the existing schema
and five-row cap. No extra generative model is required for retrieval.

## Host

Use the approved existing Python environment and assets. `requirements-neuropwn-rag.txt`
combines the frozen retrieval and API pins; no installation or downloads are needed
on the validated owner host. Assets are provisioned separately and are not in Git.
Copy `config/host_binding.example.json` to a private location, supply reviewed
paths/hashes. This package ships `config/reviewed_source_manifest.json`, containing
only portable source paths and hashes. Review the exact source revision and this
manifest's SHA256 against the delivery records before accepting it; a generated
candidate is not implicit owner approval. Provision that exact file next to the
private host binding, named `SOURCE_BINDING_MANIFEST.json`, and set the binding's
`expected_source_manifest_sha256` to its owner-reviewed SHA256:

```powershell
$SourceManifest = Join-Path $PWD 'config/reviewed_source_manifest.json'
$ExpectedSourceManifestSha256 = '<owner-reviewed SHA256 from delivery records>'
if ((Get-FileHash -LiteralPath $SourceManifest -Algorithm SHA256).Hash.ToLowerInvariant() -ne $ExpectedSourceManifestSha256) { throw 'Unreviewed source manifest' }
$Sidecar = Join-Path (Split-Path -Parent $PrivateBinding) 'SOURCE_BINDING_MANIFEST.json'
Copy-Item -LiteralPath $SourceManifest -Destination $Sidecar
if ((Get-FileHash -LiteralPath $Sidecar -Algorithm SHA256).Hash.ToLowerInvariant() -ne $ExpectedSourceManifestSha256) { throw 'Provisioned manifest differs' }
```

Do not substitute a freshly computed hash for the separately reviewed expected
value or regenerate the source map to bless modified code. Missing/invalid manifests,
incorrect pins, incomplete coverage and changed sources fail before listening or
native initialization. The four existing runtime-config/asset-manifest/base-adapter/
contract pins still run. The approved asset bundle must retain
its `config/runtime.json`, manifest, active pointer, stores, indexes and local BGE.

```powershell
& $HostPython -B .\host_bootstrap.py --binding $PrivateBinding
```

The API binds loopback only. Reuse the existing private Tailscale Serve mapping;
no Funnel or public listener. Credentials and writable service state stay outside
the repository. See `docs/RAG_INTEGRATION.md` for component boundaries and limitations.

## Lightweight client

Extract the separate client ZIP on an authorized tailnet computer. Python 3.12
and its standard library suffice; no databases, models, host dependencies or
credentials are bundled.

Supported MCP/Agent CLI entry points configure stdin/stdout as UTF-8 automatically,
including Windows pipes in legacy locale mode; diagnostics remain on stderr.

```powershell
$env:RAG_MODE='remote'
$env:RAG_API_URL='https://titan.tailf07a8e.ts.net:8443'
python -B .\smoke_remote.py  # hidden key prompt; never paste the key into chat
python -B -m memory.rag.neuropwn_mcp_adapter --serve
```

For noninteractive MCP, securely supply `RAG_API_KEY` to the child process; never
put it into checked-in configuration. Remote TLS trust and hostname validation
remain enabled. `RAG_MODE=local` uses explicit `NEUROPWN_RAG_CONFIG` and fails closed
when the real approved generation is unavailable.

## Memory

Memory is a separate standard-library SQLite component, explicitly initialized in
writable application state. It never writes the RAG knowledge store.

```powershell
python -B -m memory.db_manager --init --db $FindingsDb
python -B .\examples\memory_synthetic.py --db $SyntheticExampleDb
```

Use distinct fresh paths outside this checkout. The example is synthetic and
executes no scan. See `docs/MEMORY_INTEGRATION.md` for actual consumer calls.

## Validation and acceptance

`python -m pytest tests -p no:cacheprovider` runs controlled RAG regressions and
real temporary-SQLite Memory tests. These do not constitute live AI Agent integration.
The fetched team now has its own orchestrator; it is protected and has not been live-integrated with these components. Same-host connectivity, independent-device
connectivity, retrieval quality and production stress/soak acceptance are separate
gates. Protected evaluation banks are not consumed by this delivery.

## Ownership and consuming-Team boundary

This is an owned source overlay. It replaces only the seven assigned empty Memory/RAG stubs and adds the explicitly listed new files. It does not change the team's cve_mcp_tool.py, cve_agent_interface.py, personas, playbook, schemas, root README/requirements/.gitignore, or tracked demo database. Use memory.rag.neuropwn_mcp_adapter (or memory.rag.server) explicitly. The protected original entry points retain their original behavior.

The optional memory.rag.neuropwn_agent_adapter is a deterministic compatibility component using the team's alias map and pure finding projection; it calls no LLM and creates no AI/orchestrator loop. It corrects target parsing/qualification only when explicitly selected. On a full team checkout its protected dependency files remain byte-identical.

At fetched main aee7880890cfdc171f3e7f62fdbce574bfb7eb90, core/orchestrator.py hardcodes the protected cve_mcp_tool import and expects different Memory module APIs. Those paths cannot be transparently wired to our adapters without a Team-owner change. No monkey-patching is supplied. End-to-end Team integration is BLOCKED on owner-controlled wiring/API agreement; working standalone RAG/remote/Memory components do not establish it. Do not rename/reclassify unknown execution arguments to force the Memory bridge to bind.

The legacy Agent output shape differs from config/output_schemas.json's future enriched_cves/common envelope. Our adapter documents its actual legacy fields and does not silently rewrite that protected contract. HTTP meta.db is the stable string configured-native-store; local-native calls retain the local store path. No evidence fields or applicability flags are changed by this transport redaction.
