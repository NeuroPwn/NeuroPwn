# NeuroPwn RAG: Team Quick Start

**Date:** 6 December 2026  
**For:** Team members who want to use the shared RAG service.  
**Tested client:** Windows x64 and Python 3.12.

This guide uses the lightweight remote client. You do not need to download the owner's databases, models, indexes, or host Python environment.

The service owner must keep the RAG host, its internet connection, and Tailscale online. GitHub stores our source code. It does not run this host for us.

## 1. What to get from the owner

Ask for:

- The approved `NeuroPwn-Lightweight-Team-Client.zip`.
- Permission to reach the host through the team's Tailscale network.
- Your approved RAG API key, through a private channel.
- The current private service URL. The URL used in our tests was `https://titan.tailf07a8e.ts.net:8443`.

Your Tailscale login and your RAG API key are two different things. Network access alone does not replace the API key. Use the account and device access approved by the owner. Do not share the owner's login.

See the [official Tailscale Windows guide](https://tailscale.com/docs/install/windows) for installation and sign-in. This document does not create accounts, invite users, or grant access.

## 2. Check Python

Open PowerShell:

```powershell
py -3.12 --version
```

The output must show Python 3.12. The lightweight client uses the Python standard library. It does not need `pip install`, FastAPI, FAISS, PyTorch, or local RAG data.

## 3. Extract the client into a new folder

Put the ZIP in Downloads. Then run:

```powershell
$RagClientZip = Join-Path $env:USERPROFILE 'Downloads\NeuroPwn-Lightweight-Team-Client.zip'
$RagClientDir = Join-Path $env:USERPROFILE 'NeuroPwn-Rag-Client'

if (Test-Path -LiteralPath $RagClientDir) {
    throw 'Choose a new empty client folder. Do not overwrite an existing checkout.'
}

Expand-Archive -LiteralPath $RagClientZip -DestinationPath $RagClientDir
Set-Location -LiteralPath $RagClientDir
```

Keep this client folder separate from the full Team repository. The client ZIP has its own small package layout.

## 4. Run the real search smoke test

Connect to the approved Tailscale network first. Then run:

```powershell
$env:RAG_MODE = 'remote'
$env:RAG_API_URL = 'https://titan.tailf07a8e.ts.net:8443'
$env:RAG_REQUEST_TIMEOUT = '30'
Remove-Item Env:RAG_API_KEY -ErrorAction SilentlyContinue

hostname
py -3.12 -B .\smoke_remote.py
$LASTEXITCODE
```

Enter your API key at the hidden prompt. It is not shown on screen. Do not put the key in a command, a screenshot, chat, a source file, or Git.

The script searches for `CVE-2021-44228` with Log4j version `2.14.1`. A successful result includes:

```json
{
  "tool": "cve_rag_search",
  "status": "success",
  "cves": ["CVE-2021-44228"],
  "transport_error": null
}
```

This is a shortened example of the expected shape, not proof that your device has already passed. The script also prints a note. Success requires exit code `0`, status `success`, and the expected CVE in the list.

Send the owner your hostname and the complete credential-free JSON result. Say whether you ran it on a different computer from the host. A host test does not count as a second-device test.

## 5. Try your own query

Stay in the extracted client folder. Keep `RAG_MODE` and `RAG_API_URL` set as above. Create a new file named `manual_rag_query.py` in that folder. Put this code in it. It asks for one known CVE and prints a small result:

```python
import getpass
import json
import os
from memory.rag.remote_client import execute_tool_call

os.environ["RAG_API_KEY"] = getpass.getpass("RAG API key (hidden): ")
response = execute_tool_call({
    "tool": "cve_rag_search",
    "arguments": {
        "technology": "Apache HTTP Server",
        "query": "Tell me about CVE-2021-41773",
        "version": ""
    }
})
rows = response.get("result", {}).get("vulnerabilities", [])
print(json.dumps({
    "status": response.get("status"),
    "cves": [row.get("cve_id") for row in rows],
    "version_matches": [row.get("version_match") for row in rows],
    "transport_error": response.get("meta", {}).get("transport_error")
}, indent=2, ensure_ascii=True))
```

Then run it from PowerShell:

```powershell
py -3.12 -B .\manual_rag_query.py
```

Change the query, technology, and version together when needed. Finding a CVE record does not prove that a target is vulnerable.

## 6. Use the MCP client

For a tool-calling application, the owned entry point is:

```powershell
py -3.12 -B -m memory.rag.neuropwn_mcp_adapter --serve
```

The calling application must:

- Start this process in the client directory.
- Supply `RAG_MODE=remote` and the approved `RAG_API_URL`.
- Supply `RAG_API_KEY` privately to that child process.
- Use stdin/stdout for JSON-RPC messages and keep stderr separate.

The smoke test's hidden key belongs to that smoke process. It does not set the key in a later MCP process.

This is local MCP stdio connected to a private HTTP/HTTPS API. The URL is not an MCP-over-HTTPS server. The tool name is `cve_rag_search`. The protected Team module `memory.rag.cve_mcp_tool` is a different, unchanged entry point.

## 7. Read the results correctly

| Value | Meaning |
|---|---|
| `success` | The request completed and returned projected CVE rows. It is not a verified target vulnerability. |
| `no_data` | No CVE rows were projected for this request. Knowledge passages may still exist in metadata. It does not prove a target is safe. |
| `error` | Check the reported transport/configuration error. Do not treat it as an empty successful search. |
| `version_match: null` | No observed version was provided. |
| `version_match: true` | Source-backed applicability matched under the current rules. Target exposure still needs verification. |
| `version_match: false` | The recorded scoped evidence does not match that version. This is not a claim about every other vulnerability. |
| `version_match: "unverified"` | The available evidence or version format does not support a firm answer. |

The public tool returns at most five CVE rows. A larger native result set is not proof that the first five cover every relevant CVE.

## 8. Common problems

| Problem | What to check |
|---|---|
| `missing_or_invalid_remote_configuration` | Set remote mode and the approved URL. Give the current process its key. |
| `authentication_failed` | Ask the owner to check the key and revocation status. Do not send the key in the error report. |
| A timeout or connection failure | Check the host is running, both devices are online, and Tailscale access permits this device. |
| TLS/certificate failure | Check hostname, device time, and trust. Keep TLS verification enabled. |
| `No module named memory.rag.neuropwn_mcp_adapter` | Use the complete approved client ZIP and its directory. A Team checkout without our published overlay will not have this module. |
| An empty CVE list | Read status and metadata. Product mismatch, unknown ID, or insufficient evidence can cause a valid empty result. |

For help, share the hostname, exact command without secrets, Python version, and credential-free output. Source-backed uncertainty is not fixed by adding a random product or version.

## 9. What is still separate

The opt-in RAG/Memory gateway passed local integration tests. The Team application's default CLI does not automatically select it. A Team owner must choose the supported integration path. See [the technical handoff](02_TECHNICAL_HANDOFF.md).

At the last acceptance checkpoint, all network tests were on the owner host. An independent second-device result and formal production acceptance were still open. A new successful device test should be recorded with its real origin.
