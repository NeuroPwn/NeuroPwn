<p align="center">
  <img src="docs/assets/banner.svg" alt="NeuroPwn — Autonomous Multi-Agent Penetration Testing Platform" width="100%" />
</p>

<p align="center">
  <img alt="Python 3.11+" src="https://img.shields.io/badge/Python-3.11%2B-ef4444?style=for-the-badge&logo=python&logoColor=white&labelColor=18181b" />
  <img alt="MCP 2.3.0" src="https://img.shields.io/badge/MCP-2.3.0-dc2626?style=for-the-badge&labelColor=18181b" />
  <img alt="Docker Sandboxed" src="https://img.shields.io/badge/Docker-Sandboxed-ef4444?style=for-the-badge&logo=docker&logoColor=white&labelColor=18181b" />
  <img alt="Agents" src="https://img.shields.io/badge/Agents-8-dc2626?style=for-the-badge&labelColor=18181b" />
  <img alt="Tools" src="https://img.shields.io/badge/MCP%20Tools-15-ef4444?style=for-the-badge&labelColor=18181b" />
  <img alt="RAG Modes" src="https://img.shields.io/badge/RAG-Optional%20%7C%20Tailscale-a1a1aa?style=for-the-badge&labelColor=18181b" />
</p>

<p align="center">
  <strong>
    <a href="#-web-ui">Web UI</a> •
    <a href="#-architecture">Architecture</a> •
    <a href="#-specialized-agents">Agents</a> •
    <a href="#-sandboxed-mcp-tools">Tools</a> •
    <a href="#-security--trust-boundaries">Security</a> •
    <a href="#-quickstart">Quickstart</a> •
    <a href="#-documentation">Docs</a>
  </strong>
</p>

---

**NeuroPwn** is a local-first, AI-driven, multi-agent penetration-testing platform. Instead of relying on a single model to plan, run commands, and self-grade findings, work is divided across **8 specialized prompt-driven agents** operating under binding JSON contracts (`CONTRACTS.md`) — while real tool execution, scope enforcement, rate limiting, human approval gating, and evidence replay all happen **outside the model**.

> [!IMPORTANT]
> **Authorized testing only.** NeuroPwn enforces fail-closed scope rules and out-of-band human approval gates for noisy or state-changing actions. Always run engagements strictly against systems you own or have explicit written authorization to assess.

---

## 🖥️ Web UI

NeuroPwn ships with a zero-CDN, loopback-bound (`127.0.0.1`), black-and-red local web console featuring a brand landing page, live run launcher, direct MCP tool runner, human approval inbox, and Markdown report viewer.

<p align="center">
  <img src="docs/assets/landing-page.png" alt="NeuroPwn Black-and-Red Web UI Landing Page" width="94%" />
</p>

```powershell
# Launch the local console at http://127.0.0.1:8787
python -m ui --host 127.0.0.1 --port 8787
```

| Console View | Route | What It Does |
|---|---|---|
| **Landing Page** | `#home` | Brand entry screen with live Docker / LLM status pill, stats bar, and quick launch buttons |
| **Launch & Live Console** | `#launch` | Start full multi-agent runs with selectable LLM provider, target, scope, and RAG mode |
| **Quick Scan Tools** | `#tools` | Execute individual Docker-sandboxed MCP tools directly against in-scope targets |
| **Engagement Reports** | `#reports` | Browse and inspect generated executive and secondary Markdown reports |

---

## 🏗️ Architecture

```mermaid
flowchart TD
    U["Operator / User (Web UI or CLI)"] --> O["Orchestrator & operator Agent"]

    subgraph Agents["Specialized Prompt-Driven Agents (agents/)"]
        R["recon_agent"]
        V["vuln_scanner_agent"]
        W["web_pentest_agent"]
        A["api_security_agent"]
        C["cve_rag_agent (Optional)"]
        VF["verifier_agent"]
        RP["report_agent"]
    end

    O --> R
    O --> V
    O --> W
    O --> A
    O --> C
    O --> VF
    O --> RP

    subgraph MCP["MCP Security Boundary (mcp_server/)"]
        SC["scope_checker.py (Fail-Closed)"]
        AM["approval_manager.py (Out-of-Band Human)"]
        RL["Policy & Rate Limiter"]
        DR["Docker Runner (Non-Root, Read-Only FS)"]
        RN["Normalizer & Secret Redaction"]
    end

    R & V & W & A --> SC
    SC --> AM
    AM --> RL
    RL --> DR
    DR --> RN
    RN --> DB[("findings.db & Lead Board")]

    C -.->|"disabled / sqlite / remote / local"| RAG["CVE Knowledge Base"]
    VF -->|"Capture + Replay (Prove-or-Suppress)"| DB
    DB --> RP
    RP --> OUT["Dual Markdown Reports (data/reports/)"]

    classDef core fill:#18181b,stroke:#dc2626,stroke-width:2px,color:#f4f4f5
    classDef gate fill:#1c0b0e,stroke:#ef4444,stroke-width:1.5px,color:#fecaca
    classDef store fill:#09090b,stroke:#a1a1aa,stroke-width:1.5px,color:#e4e4e7
    class O,U,OUT core
    class SC,AM,RL,DR,RN gate
    class DB,RAG store
```

### Design Principles

| Principle | How It Is Enforced |
|---|---|
| **Separation of Reasoning & Execution** | Agents emit structured JSON intents validated against `config/output_schemas.json`; Python and MCP perform all execution. |
| **Fail-Closed Scope** | Targets are checked outside the LLM against `out_of_scope` and `in_scope` before any container spawns. |
| **Human-Only Approvals** | No agent can pass an approval flag. `LOUD` tools and write HTTP methods always stop with `approval_required`. |
| **Prove-or-Suppress Gate** | Candidate findings must be captured, redacted, and independently replayed before entering the executive report. |
| **Local-First & Reproducible** | Runs with local Ollama, cloud APIs, or offline `--mock-llm`, with zero external UI CDN dependencies. |

---

## 🤖 Specialized Agents

All 8 agent personas live as YAML-fronted Markdown prompts in [`agents/`](agents/), automatically inheriting shared guardrails from [`agents/_shared_guardrails.md`](agents/_shared_guardrails.md).

| Agent | Role | Responsibility | Allowed Tools |
|---|---|---|---|
| `operator` | Orchestrator | Plans engagements, manages leads, delegates work, and enforces end-to-end flow | `delegate_to_agent`, `query_findings_db`, `get_leads`, `update_lead_status` |
| `recon_agent` | Subagent | Attack-surface discovery, DNS/WHOIS/subdomains, live probing, port & version fingerprinting | `run_dig`, `run_whois`, `run_subfinder`, `run_httpx`, `run_whatweb`, `run_nmap`, `run_curl`, `query_findings_db`, `get_leads` |
| `vuln_scanner_agent` | Subagent | Rate-limited template, NSE, and web-server misconfiguration scanning & triage | `run_nuclei`, `run_nmap_vuln`, `run_nikto`, `query_findings_db`, `get_leads` |
| `web_pentest_agent` | Subagent | Content/parameter discovery, tech profiling, CORS/JWT analysis, and authorized web assessment | `run_ffuf`, `run_whatweb`, `run_httpx`, `run_subfinder`, `run_curl`, `run_sqlmap`, `run_dalfox`, `run_cors_scan`, `run_jwt_scan`, `query_findings_db`, `get_leads` |
| `api_security_agent` | Subagent | REST, GraphQL & WebSocket assessment aligned to OWASP API Security Top 10 (2023) | `run_ffuf`, `run_curl`, `run_sqlmap`, `run_cors_scan`, `run_jwt_scan`, `query_findings_db` |
| `cve_rag_agent` | Subagent | Retrieves grounded CVE IDs, CVSS, CWEs, and detection guidance (skipped when `RAG_MODE=disabled`) | `cve_rag_search` |
| `verifier_agent` | Subagent | Applies `always_rejected` rules & 7-Question Gate; bundles and replays PoCs (`PROVEN` / `REFUTED` / `UNPROVEN` / `INCONCLUSIVE`) | `capture_poc_bundle`, `verify_poc_bundle`, `query_findings_db`, `update_lead_status` |
| `report_agent` | Subagent | Compiles `critical_executive_report.md` and `secondary_findings_archive.md` | `query_findings_db`, `generate_reports` |

---

## 🧰 Sandboxed MCP Tools

All **15 external tools** are declared in [`mcp_server/config/tools.jsonl`](mcp_server/config/tools.jsonl) and execute inside pinned Docker images with non-root users, read-only root filesystems, dropped capabilities, and strict per-tool resource limits.

### 🟢 `QUIET` — Passive & Offline Analysis
| Tool | Image | Purpose | Approval |
|---|---|---|---|
| `run_dig` | `neuropwn/dig:9.18.50-r1` | Clean DNS record lookups (`A`, `AAAA`, `MX`, `NS`, `TXT`, `SOA`, `ANY`) | None |
| `run_whois` | `neuropwn/whois:5.5.23-r1` | Public WHOIS registration record retrieval | None |
| `run_subfinder` | `neuropwn/subfinder:2.6.6-r1` | Passive subdomain enumeration | None |
| `run_whatweb` | `neuropwn/whatweb:0.5.5-r1` | Low-noise web technology fingerprinting | None |
| `run_jwt_scan` | `neuropwn/jwt_scan:1.0.0-r1` | Offline JWT analysis (`network: none`; no live traffic) | None |

### 🟡 `MODERATE` — Active Probing & Discovery
| Tool | Image | Purpose | Approval |
|---|---|---|---|
| `run_nmap` | `neuropwn/nmap:7.95-r1` | TCP connect scan & service versioning (`full_tcp` escalates to `LOUD`) | None (`full_tcp`: Required) |
| `run_curl` | `neuropwn/curl:8.14.1-r1` | Bounded single HTTP/HTTPS request with secret-redacted headers & 20 KB body excerpt | GET/HEAD/OPTIONS: None · Write methods: Required |
| `run_httpx` | `neuropwn/httpx:1.13.0-r1` | HTTP metadata probe and optional technology detection | None |
| `run_ffuf` | `neuropwn/ffuf:2.1.0-r1` | Bounded directory, GET parameter, and virtual-host discovery | None |
| `run_cors_scan` | `neuropwn/cors_scan:1.0.0-r1` | Read-only CORS reflection, null-origin, and credentialed preflight checks | None |

### 🔴 `LOUD` — Intrusive Vulnerability Scanning
| Tool | Image | Purpose | Approval |
|---|---|---|---|
| `run_nuclei` | `neuropwn/nuclei:3.3.8-r1` | Pinned Nuclei template categories (`pids: 512`, `memory_mb: 1024`) | **Human Required** |
| `run_nmap_vuln` | `neuropwn/nmap_vuln:7.95-r1` | Curated NSE vulnerability script sets (`safe_vuln`, `http_vuln`, `ssl`, `smb_vuln`) | **Human Required** |
| `run_nikto` | `neuropwn/nikto:2.5.0-r1` | Non-DoS web-server misconfiguration scan with patched JSON reporting | **Human Required** |
| `run_sqlmap` | `neuropwn/sqlmap:1.8.2-r1` | Locked `level 1 / risk 1` batch-mode SQLi check on a single named parameter | **Human Required** |
| `run_dalfox` | `neuropwn/dalfox:2.9.0-r1` | Rate-limited reflected XSS check outputting JSONL | **Human Required** |

---

## 🛡️ Security & Trust Boundaries

```mermaid
sequenceDiagram
    participant Agent as Agent (LLM)
    participant MCP as MCP Server
    participant Human as Human Operator
    participant Docker as Sandboxed Container

    Agent->>MCP: tool call (no approval field accepted)
    MCP->>MCP: Validate schema + scope_checker.py
    alt OPSEC = LOUD or HTTP Write Method
        MCP-->>Agent: status: "approval_required" + approval_id
        Agent-->>Human: Surface blocked task + approval_id
        Human->>MCP: Approve out-of-band (scripts/approve.py or UI)
        Human->>MCP: Retry approved call
    end
    MCP->>Docker: Spawn non-root, read-only, rate-limited container
    Docker-->>MCP: Raw output
    MCP->>MCP: Parse, strip ANSI/control chars & redact secrets
    MCP-->>Agent: Normalized JSON result + evidence hash
```

### Unified Scope Resolution Precedence
Every entrypoint (`core/cli.py`, `mcp_server/main.py`, `mcp_server/client.py`, `scripts/approve.py`, and `ui/server.py`) resolves the active scope file in the exact same order:

1. Explicit `--scope <path>`
2. `$NEUROPWN_SCOPE_FILE` *(fails closed if set but missing)*
3. `mcp_server/config/scope.json` *(git-ignored local active scope)*
4. `config/scope.json`
5. `mcp_server/config/scope.example.json`

> [!NOTE]
> `core/cli.py --approve-all` only auto-confirms approvals during offline `--mock-llm` runs. It **never** bypasses live MCP approval enforcement (`CONTRACTS.md` §4).

---

## ⚡ Quickstart

### 1. Install Dependencies

Choose the footprint that matches your workflow:

```powershell
# Lightweight install (Core, MCP, Verification, Reporting, Web UI & Dev — no PyTorch/FAISS)
pip install -e ".[dev,api]"

# Full install including optional RAG dependencies
pip install -e ".[dev,api,rag]"
# Or consolidated: pip install -r requirements.txt
```

Copy `.env.example` to `.env` in the repository root (`python -m core.cli` and `python -m ui` load `.env` automatically).

### 2. Verify MCP Health

```powershell
python -m mcp_server.main --check
```

### 3. Pick Your Mode

| Mode | Command |
|---|---|
| **Black-and-Red Web UI** *(Recommended)* | `python -m ui --host 127.0.0.1 --port 8787` |
| **Local LLM (Ollama) + No RAG** | `python -m core.cli --llm-mode local --llm-base-url http://localhost:11434/v1 --llm-model qwen2.5:7b --rag-mode disabled` |
| **Cloud API LLM** *(OpenAI, Gemini, OpenRouter, Groq, DeepSeek, NVIDIA, Anthropic)* | `python -m core.cli --llm-mode api --rag-mode disabled` |
| **Team Run via Tailscale Remote RAG** | `python -m core.cli --llm-mode api --rag-mode remote --rag-api-url https://<rag-host>.<tailnet>.ts.net:8443` |
| **Offline Local SQLite CVE Cache** | `python -m core.cli --llm-mode local --rag-mode sqlite` |
| **Deterministic Offline Dry Run** *(no LLM / Docker)* | `$env:NEUROPWN_MOCK = "1"; python -m core.cli --mock-llm --approve-all` |

### Optional: Tailscale Remote RAG Setup

When collaborating with a teammate hosting the CVE RAG service over Tailscale:

```powershell
tailscale status
$env:RAG_MODE = "remote"
$env:RAG_API_URL = "https://<rag-host>.<tailnet>.ts.net:8443"
$env:RAG_API_KEY = "<your-per-client-api-key>"
python smoke_remote.py
```

When running standalone without Tailscale or heavy RAG indexes, keep `RAG_MODE=disabled` (default in `.env.example` and `config/config.json`) — the orchestrator cleanly short-circuits CVE/RAG calls and informs `operator`.

---

## 📁 Project Layout

| Path | Description |
|---|---|
| [`agents/`](agents/) | 8 specialized agent personas + `_shared_guardrails.md` |
| [`core/`](core/) | Orchestrator, agent loader, multi-provider LLM client (`brain.py`), and CLI |
| [`mcp_server/`](mcp_server/) | Docker-sandboxed MCP server, scope checker, approvals, policy engine, and normalizers |
| [`ui/`](ui/) | Loopback-only FastAPI backend & zero-CDN black-and-red web UI (landing page + console) |
| [`docker/`](docker/) | Dockerfiles for all 15 pinned security tool images |
| [`verification/`](verification/) | Independent PoC capture & replay engine (Prove-or-Suppress gate) |
| [`reporting/`](reporting/) | Dual Markdown report generator (`critical_executive_report.md` & `secondary_findings_archive.md`) |
| [`memory/`](memory/) & [`intelligence/`](intelligence/) | Findings DB, lead tracking, and CVE knowledge base / RAG engine |
| [`config/`](config/) | Default config, output schemas, and internal tool schemas |
| [`scripts/`](scripts/) | Image build scripts (`build_images.py`) and out-of-band approval CLI (`approve.py`) |
| [`docs/`](docs/) | Runbooks, architecture guides, contracts, and assets |
| [`tests/`](tests/) & [`mcp_server/tests/`](mcp_server/tests/) | Tiered unit, mock, regression, UI, and live Docker test suites |
| [`CONTRACTS.md`](CONTRACTS.md) | Binding specification governing every agent and tool call |

---

## 🧪 Testing

Tests are tiered so you can verify logic without Docker or heavy RAG dependencies:

```powershell
# UI & regression tests
pytest -q tests/test_ui.py tests/test_fixes_and_rag_disabled.py

# Unit/Mock tier (no Docker, no optional RAG packages)
pytest -q --ignore=mcp_server/tests/test_docker_live.py `
  --ignore=tests/test_rag_controlled.py `
  --ignore=tests/test_rag_regressions.py `
  -k "not test_missing_optional_npm_parser_degrades_to_unknown"

# Live Docker tier (requires running Docker Engine + built neuropwn/* images)
$env:NEUROPWN_LIVE_TESTS = "1"
pytest -m docker
```

---

## 📚 Documentation

| Guide | Purpose |
|---|---|
| [`docs/DEMO_RUNBOOK.md`](docs/DEMO_RUNBOOK.md) | Step-by-step instructions to run a live demo |
| [`docs/PROJECT_HANDBOOK.md`](docs/PROJECT_HANDBOOK.md) | Deep dive into full platform architecture |
| [`CONTRACTS.md`](CONTRACTS.md) | Binding agent, approval, and tool-call contracts |
| [`docs/tool_inputs_for_agents.md`](docs/tool_inputs_for_agents.md) | Exact input schemas for all 15 MCP tools |
| [`docs/adding_new_tool.md`](docs/adding_new_tool.md) | Guide to adding and sandboxing a new MCP tool |
| [`docs/security_policies.md`](docs/security_policies.md) | Policy ceilings, OPSEC tiers, and guardrails |
| [`docs/docker_execution.md`](docs/docker_execution.md) | Docker isolation settings and container lifecycle |
| [`docs/PROGRESS.md`](docs/PROGRESS.md) | Track-by-track integration status |
| [`docs/WINDOWS_SECOND_DEVICE.md`](docs/WINDOWS_SECOND_DEVICE.md) | Windows setup & secondary-device notes |

<details>
<summary><strong>Recent Updates & Stabilization Highlights</strong></summary>

- **Black-and-Red Web UI (`ui/`)**: Added a loopback-bound FastAPI + vanilla HTML/CSS/JS console with a brand landing page (`#home`), live scan launcher (`#launch`), direct MCP tool runner (`#tools`), report viewer (`#reports`), and CSRF-protected approval actions.
- **First-class `RAG_MODE=disabled`**: Added `disabled` / `none` / `off` support across `config/config.json`, `.env.example`, `core/cli.py`, and `core/orchestrator.py` so runs work cleanly without Tailscale or heavy ML dependencies.
- **Nikto 2.5.0 JSON Output Fix**: Patched `nikto_report_json.plugin` in `docker/images/nikto/Dockerfile` to use `JSON::PP->new->allow_nonref->encode($msg)` so `run_nikto` emits valid JSON.
- **Nuclei Stability Limits**: Set `pids: 512` and `memory_mb: 1024` for `run_nuclei` in `mcp_server/config/tools.jsonl` to prevent Go thread exhaustion inside containers.
- **Full HTTP Body Excerpts**: Preserved up to `20,000` characters for `run_curl`'s `body_excerpt` while keeping all other normalized strings capped and secret-redacted.
- **Multi-Provider Hardening**: Added NVIDIA NIM provider support, `<think>...</think>` block stripping in JSON extraction, safer DB/reporting edge-case handling, and confined optional `output_dir` support under `data/reports/`.

</details>

---

<p align="center">
  <sub>Built for authorized, reproducible, evidence-backed security assessments • Local-first by design</sub>
</p>
