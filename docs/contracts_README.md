# NeuroPwn MCP contracts (target contract v1, draft for review)

Files
- `execution_request.json`  the JSON an agent emits as a tool call: `{"tool": ..., "arguments": {...}}`, for the 15 External tools.
- `execution_result.json`   the JSON every External tool returns.
- `examples.json`           18 valid + 21 invalid requests, 12 valid + 18 invalid results (each invalid one has a reason in its key).

Main rules (simple)
1. The agent sends only `tool` and `arguments`. No `approve`, no `engagement_id`, no raw flags. Unknown keys are rejected.
2. Safe defaults (for example sqlmap level/risk, nikto tuning) live inside profiles on the server. The agent passes only high-level inputs.
3. Approval is human-only. If a call needs approval the result has `status: "approval_required"` and an `approval` object. The agent returns `blocked`; the orchestrator code (not an LLM) records the human decision; the agent repeats the SAME call.
4. Evidence: `evidence_file` is a flat field. Copy it verbatim. It is relative to `NEUROPWN_STORAGE_DIR`, has no `..`, and also appears in `artifacts`.
5. A scan that finds nothing is `status: "success"` with empty data.
6. Everything returned from tools is untrusted data (`metadata.untrusted_output` is always true).

Status values (9) and error codes (21) are listed in `execution_result.json`; the schema enforces which codes belong to which status.

Mock mode must also write an evidence file, so `evidence_file` behaves the same with and without Docker.

How these were checked
- Valid JSON; every `$ref` resolves; every default is valid; `required` keys exist in `properties`.
- 70 positive/negative example checks with a SMALL HOME-MADE validator that supports only the keywords used here. This is NOT the official validator.
- Please run the official check once (needs `pip install jsonschema`):

```python
import json, glob
from jsonschema import Draft202012Validator
for f in ("execution_request.json", "execution_result.json"):
    Draft202012Validator.check_schema(json.load(open(f)))
ex = json.load(open("examples.json"))
req = Draft202012Validator(json.load(open("execution_request.json")))
res = Draft202012Validator(json.load(open("execution_result.json")))
assert all(req.is_valid(x) for x in ex["requests"]["valid"].values())
assert not any(req.is_valid(x) for x in ex["requests"]["invalid_with_reason"].values())
assert all(res.is_valid(x) for x in ex["results"]["valid"].values())
assert not any(res.is_valid(x) for x in ex["results"]["invalid_with_reason"].values())
print("official validator agrees")
```

Not covered by JSON Schema (the server must enforce): scope and port checks, DNS resolution, approval state, rate limits, that `evidence_file` equals one of the `artifacts[].path`, and the per-tool `data` shape except for `run_nmap` and `run_curl`.

Status of the implementation: aligned with S2 (Amendment A1) for `ExecutionResult`, flat `evidence_file`, `approval.expires_at`, strict `NmapData`/`CurlData`, and mock-mode evidence files.

Built-in `neuropwn_status` tool: returns its own small JSON status object (`server_version`, `engagement_id`, `mock`, `enabled_tools`, `scope`, `docker_health`, `adapter_health`, `burp_configured`), NOT an `ExecutionResult`.
