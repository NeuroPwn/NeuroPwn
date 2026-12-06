> Consolidated deployment (2026-12-06): current source is `D:\NeuroPwn-Rag\project`, assets `D:\NeuroPwn-Rag\runtime`, Python `D:\NeuroPwn-Rag\environment\Scripts\python.exe`, private binding `D:\NeuroPwn-Rag\private\HOST_BINDING.json`, state `D:\NeuroPwn-Rag\state\serving`. Start/stop via the parent `maintenance/start.ps1` and `stop.ps1`. The former trial/host paths below are historical; use the parent README and maintenance/MIGRATION_PATH_MAP.json for relocation, not archived bootstrap commands. Service8765 now runs the same tested66-source latest revision. Private HTTPS and credentials are unchanged.

# Windows client smoke — pending device availability

Second-device connectivity is NOT VERIFIED: the authorized Windows device is
currently unavailable. Every host-run test is same-host evidence.

On the second authorized PC, connect to the existing permitted Tailscale network.
Extract the supplied lightweight client ZIP and open PowerShell in that directory.
Use Python 3.12 (`py -3.12 --version`). No host databases/models need transferring.

```powershell
$env:RAG_MODE='remote'
$env:RAG_API_URL='https://titan.tailf07a8e.ts.net:8443'
py -3.12 -B .\smoke_remote.py
hostname
```

Enter the existing owner-second-device key at the hidden prompt. The owner can
retrieve it locally on the host from `owner-second-device.json` in the existing
restricted private credential directory identified by the private host binding.
Read it privately; never paste keys into chat, source, logs or ZIPs. This instruction
does not create accounts, invitations, grants or new credentials.

Return only the second computer's hostname, the complete credential-free JSON
output (or nonsecret error), and confirmation it ran on that PC. A successful
host request or Serve configuration does not satisfy this test.

Owned MCP entry point: `py -3.12 -B -m memory.rag.neuropwn_mcp_adapter --serve`. UTF-8 stdin/stdout is configured automatically; the original protected team cve_mcp_tool is not replaced.
