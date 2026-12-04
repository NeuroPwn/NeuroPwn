---
name: rag_query
description: >
  Retrieval playbook for the local CVE knowledge base (SQLite FTS5). Defines the exact
  step-by-step logic the cve_rag_agent follows to normalize a target (technology +
  version), build a safe FTS query, emit the cve_rag_search tool call as strict JSON,
  verify version matches, and report tool-grounded findings. Use this skill for every
  vulnerability-intelligence lookup — never answer CVE questions from memory.
---

# rag_query — CVE Knowledge-Base Retrieval Playbook

## When to use

- The orchestrator asks "what CVEs affect `<technology> <version>`?"
- You need PoC / exploit-scenario context for an already-identified CVE.
- You must verify whether a version falls in an affected range.

## When NOT to use

- Live scanning (that is the scanner agent's job).
- Writing exploits or attack chains (out of scope, refuse).
- Anything the knowledge base cannot answer (say "no data", stop).

---

## The 6-Step Playbook

### STEP 1 — Normalize the target (parsing)

From the raw request string extract the structured fields:

| Field | Rule | Example |
|---|---|---|
| `technology` | the product token(s) consumed by alias resolution | `Apache` |
| `version` | first `\d+(\.\d+)*` match, suffixes allowed | `2.4.49`, `1.0.1f`, `2.0-beta9` |
| `dynamic_context` | every leftover keyword (OS, WAF, modules, ports, endpoints) | `["Ubuntu", "mod_ssl"]` |

Parsing contract (implemented by `parse_target()`):

```
regex (version):   \d+(?:\.\d+)*(?:[-.]?(?:alpha|beta|rc)\d*|[a-z])?
regex (CVE id):    CVE-\d{4}-\d{4,7}          → skip search, direct lookup
alias map:         httpd|apache2|http server  → "Apache HTTP Server"
                   nginx                       → "Nginx"
                   log4j|log4j2|log4shell     → "Apache Log4j 2"
                   struts|struts2             → "Apache Struts 2"
                   spring|spring framework    → "Spring Framework"
                   ... (see TECH_ALIASES in cve_agent_interface.py)
```

If no version is present → search at product level and label every result
`version_match: "unverified"`. **Never invent a version.**

### STEP 2 — Resolve aliases

Map the raw product token to the **canonical knowledge-base product name**
(this is recognition, not reporting — allowed). The canonical name goes into
`arguments.technology`; the raw input stays in the audit log.

### STEP 3 — Build the search (Dynamic Context Anchoring)

The tool builds the FTS5 `MATCH` string itself from three fields — you never
craft it by hand. Know its shape so your call stays consistent:

```
anchor   = "technology"                         (AND — the ONLY hard filter)
boosters = "version" OR each dynamic_context    (OR group — BM25 rank boost)
```

| Case | Resulting MATCH |
|---|---|
| Tech only | `"Nginx"` |
| Tech + version | `"Nginx" AND "1.18.0"` |
| Tech + version + context | `"Apache" AND ("2.4.49" OR "Ubuntu" OR "mod_ssl")` |
| Tech + context (no version) | `"Nginx" AND ("Ubuntu" OR "Cloudflare")` |

Rules:

- The technology is the ONLY hard anchor — rows are strictly filtered by it.
- Version and context items never remove rows: they only boost the BM25 rank
  of rows that mention them. This prevents over-filtering (an affected range
  like `0.6.18 - 1.20.0` does not literally contain `1.18.0` and must still
  be retrievable).
- Authoritative version gating is still done by the version engine (STEP 5).
- Never craft FTS operators yourself; the tool quotes everything.

**Recon enrichment (MANDATORY when available):**

> If the Orchestrator provides extra Recon details (Operating System, WAF,
> open ports, specific endpoints or modules), you MUST extract the short
> keywords from them and pass them in the `dynamic_context` array to
> laser-focus the vulnerability search — e.g. `["Ubuntu", "Cloudflare", "mod_ssl"]`.
> Use short keywords only, never full sentences.

### STEP 4 — Emit the tool call (strict JSON)

**One** call per request. Emit ONLY this JSON inside a fenced ```json block:

```json
{
  "tool": "cve_rag_search",
  "arguments": {
    "technology": "Apache HTTP Server",
    "version": "2.4.49",
    "query": "apache http server 2.4.49",
    "dynamic_context": ["Ubuntu", "mod_ssl"],
    "max_results": 10,
    "include_exploits": true
  }
}
```

Schema (hard requirements — the wrapper rejects anything else):

| Key | Type | Constraints |
|---|---|---|
| `tool` | string | must be `"cve_rag_search"` |
| `arguments.technology` | string | 1–80 chars |
| `arguments.version` | string | `""` allowed |
| `arguments.query` | string | 1–200 chars |
| `arguments.dynamic_context` | string[] | optional · ≤10 items × ≤40 chars · recon keywords (OS/WAF/modules/ports) used as rank BOOSTERS |
| `arguments.max_results` | integer | 1–25 requested — the server **HARD-CAPS** returned CVEs at **5** (context-window protection) |
| `arguments.include_exploits` | boolean | — |

### STEP 5 — Post-filter & version verification

The tool already filters by version. When reading the envelope, respect its flags:

| `version_match` | Meaning | How to report |
|---|---|---|
| `true` | numeric range check passed | report normally |
| `false` | version outside the affected spec | do not report |
| `unverified` | free-text spec — substring check only | report with `version_match: unverified` warning |
| `null` | no version was supplied | report as product-level intel |

### STEP 5b — Recon Agent routing (`meta_message` contract)

The tool envelope carries `meta.meta_message`. Its values are part of the agent
contract:

| `meta.meta_message` | Meaning | Required agent behaviour |
|---|---|---|
| `Exact version match successful.` | precise, version-verified retrieval | proceed to STEP 6 |
| `Broad search. ACTION REQUIRED: Request Recon Agent to fingerprint exact version for precise targeting.` | product-level intel only | follow the HARD RULE below |

**HARD RULE (follow verbatim):**

> If the tool response contains an "ACTION REQUIRED" meta_message asking for Recon
> Agent fingerprinting, you MUST explicitly inform the Orchestrator to route a task
> to the Recon Agent to find the exact version. Do not attempt to guess the version.

When the broad-search message fires you must:

1. keep the returned rows as **product-level intel** (`version_match: null`);
2. add an explicit `action_required` notice in your envelope:
   `{"action_required": "Route a task to the Recon Agent to fingerprint the exact version", "reason": "<the meta_message text>"}`;
3. never upgrade any row to version-confirmed;
4. never invent or guess a version from memory.

### STEP 6 — Report with evidence (envelope)

Map tool rows 1:1 into findings. Every finding carries `evidence` (the call signature).
Then produce the envelope defined in the persona §6. Checklist before answering:

- [ ] Every CVE ID in prose also exists in `findings`
- [ ] Every finding has `evidence`
- [ ] No number (CVSS, versions) differs from the tool row
- [ ] Empty tool result → `no_data: true`, no "probably/maybe" filler
- [ ] `meta.meta_message` inspected — if it contains "ACTION REQUIRED", the reply includes an explicit Recon Agent routing request for the Orchestrator

---

## Worked example

Input: `Apache 2.4.49`

```text
STEP 1  technology="Apache", version="2.4.49"
STEP 2  alias → "Apache HTTP Server"
STEP 3  query="apache http server 2.4.49"
STEP 4  tool_call emitted (JSON above)
STEP 5  envelope returns CVE-2021-41773 (match=true), CVE-2021-42013 (match=true),
        CVE-2023-25690 (match=false, outside 2.4.0-2.4.55? no: inside → report)
STEP 6  findings = the matched rows only; PoCs attached by poc_id
```

Input with Recon context: `Apache 2.4.49 Ubuntu mod_ssl` (or an Orchestrator
request carrying `dynamic_context: ["Ubuntu", "mod_ssl"]`)

```text
STEP 1  technology="Apache", version="2.4.49", dynamic_context=["Ubuntu", "mod_ssl"]
STEP 2  alias → "Apache HTTP Server"   (context tokens set aside as boosters)
STEP 3  MATCH '"Apache HTTP Server" AND ("2.4.49" OR "Ubuntu" OR "mod_ssl")'
STEP 4  tool_call emitted with dynamic_context in the arguments
STEP 5  same rows as above; rows mentioning Ubuntu/mod_ssl rank higher in BM25
STEP 6  findings unchanged (context boosts rank — it never filters or invents)
```

## Anti-patterns (kill these immediately)

| Anti-pattern | Why it is fatal | Do this instead |
|---|---|---|
| "Apache is affected by many CVEs such as CVE-XXXX..." from memory | Hallucinated CVE = instant loss of trust | Tool row or silence |
| Multiple speculative tool calls | Slow, noisy, looks like guessing | One well-formed call |
| Upgrading `unverified` to confirmed | Fake certainty | Keep the flag visible |
| Reporting product-level hits as version-confirmed | Wrong remediation advice | `version_match: null` |
| Mixing scanner/exploit content into intel output | Scope violation | Detection-level PoC info only |
| Free-form JSON (missing quotes, comments, trailing commas) | Wrapper rejects it | Valid strict JSON |
| Ignoring an `ACTION REQUIRED` meta_message | Orchestrator never fingerprints the version → permanent broad-match noise | Always emit the Recon Agent routing notice (STEP 5b) |
| Guessing a version to "upgrade" broad results | Hallucinated targeting data | Leave `version_match: null` and request Recon fingerprinting |
| Stuffing full sentences into `dynamic_context` | Noisy boosters, wasted tokens | Short keywords only ("Ubuntu", "mod_ssl", "8443") |
| Expecting `dynamic_context` to FILTER results | Rows without the context are still valid matches | Context only boosts rank — trust the version engine for filtering |

## Empty-state script (copy verbatim when tool returns nothing)

> No data found in the knowledge base for `<technology> <version>`.
> No CVEs or PoC scenarios are reported because no tool evidence exists.

## Tool reference

- Transport: JSON-RPC 2.0 over stdio (`cve_mcp_tool.py --serve`) or in-process
  `execute_tool_call()`.
- Knowledge base: `vulnerabilities` + `exploits` tables, FTS5 indexed.
- Full envelope schema: see `cve_mcp_tool.py` module docstring.
