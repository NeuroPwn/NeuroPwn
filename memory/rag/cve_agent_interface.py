#!/usr/bin/env python3
"""
cve_agent_interface.py — NeuroPwn :: CVE & RAG Agent :: Agent Wrapper
======================================================================

Role
----
This module is the ONLY surface the NeuroPwn Orchestrator talks to. It:

  1. loads the agent persona    (agents/cve_rag_agent.md)
  2. loads the skill playbook   (memory/rag/rag_query_skill.md)
  3. accepts a task (technology + version) from the orchestrator
  4. builds the exact prompt sent to the LLM
  5. produces the `tool_call` JSON for the MCP tool   <- parsing / JSON logic
  6. executes the tool call via cve_mcp_tool.py and returns a tool-grounded envelope

Anti-hallucination design (mirrors the Agentic-Bug-Hunter "deterministic oracle"
philosophy — the model emits leads, tools emit facts):

  * the LLM may produce ONE strict-JSON tool call; nothing else is trusted;
  * every LLM output goes through extract_json_block() then validate_tool_call()
    (schema-as-code, like bughunter/memory/schemas.py);
  * if parsing/validation fails we fall back to a DETERMINISTIC plan — never to
    free-form model text;
  * findings are built exclusively from tool rows (build_findings()), each row
    carrying an `evidence` field that points at the tool call which produced it.

Decoupling: standard library only, plus an optional import of NeuroPwn's own
`core.brain` when running inside the full NeuroPwn tree (NEUROPWN_LLM_MODE=brain).

CLI
---
    python cve_agent_interface.py --target "Apache 2.4.49"
    python cve_agent_interface.py --target "Nginx 1.18.0" --tool-call-only
    python cve_agent_interface.py --request '{"task_id":"T-1","target":"log4j 2.14.1"}'
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import logging
import os
import re
import sys
import time
import urllib.error
import urllib.request
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

BASE_DIR = Path(__file__).resolve().parent          # NeuroPwn/memory/rag
PROJECT_ROOT = BASE_DIR.parent.parent               # NeuroPwn/
PERSONA_PATH = PROJECT_ROOT / "agents" / "cve_rag_agent.md"
SKILL_PATH = BASE_DIR / "rag_query_skill.md"

TOOL_NAME = "cve_rag_search"
DEFAULT_MAX_RESULTS = 10
MAX_RESULTS_CAP = 25
MAX_CONTEXT_ITEMS = 10
MAX_CONTEXT_ITEM_LEN = 40

log = logging.getLogger("neuropwn.cve_agent")


class ToolCallValidationError(ValueError):
    """Raised when the produced tool-call JSON violates the hard schema."""


class LLMConnectionError(RuntimeError):
    """Raised when a configured local LLM endpoint is unreachable."""


VERSION_RE = re.compile(
    r"(?<![A-Za-z0-9])"
    r"\d+(?:\.\d+)*"
    r"(?:[-.]?(?:alpha|beta|rc)\d*|[a-z])?"
    r"(?![A-Za-z0-9])",
    re.IGNORECASE,
)
CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)

TECH_ALIASES: Dict[str, str] = {
    "apache struts": "Apache Struts 2",
    "struts2": "Apache Struts 2",
    "struts": "Apache Struts 2",
    "apache log4j": "Apache Log4j 2",
    "log4shell": "Apache Log4j 2",
    "log4j2": "Apache Log4j 2",
    "log4j": "Apache Log4j 2",
    "apache http server": "Apache HTTP Server",
    "apache http": "Apache HTTP Server",
    "httpd": "Apache HTTP Server",
    "apache2": "Apache HTTP Server",
    "apache": "Apache HTTP Server",
    "nginx": "Nginx",
    "spring framework": "Spring Framework",
    "spring4shell": "Spring Framework",
    "spring": "Spring Framework",
    "microsoft exchange": "Microsoft Exchange Server",
    "proxylogon": "Microsoft Exchange Server",
    "exchange": "Microsoft Exchange Server",
    "confluence": "Atlassian Confluence",
    "moveit": "Progress MOVEit Transfer",
    "big-ip": "F5 BIG-IP",
    "bigip": "F5 BIG-IP",
    "f5": "F5 BIG-IP",
    "netscaler": "NetScaler ADC / Gateway",
    "citrix blead": "NetScaler ADC / Gateway",
    "citrix adc": "Citrix ADC / Gateway",
    "citrix": "Citrix ADC / Gateway",
    "pan-os": "Palo Alto PAN-OS",
    "globalprotect": "Palo Alto PAN-OS",
    "palo alto": "Palo Alto PAN-OS",
    "ios xe": "Cisco IOS XE",
    "cisco": "Cisco IOS XE",
    "heartbleed": "OpenSSL",
    "openssl": "OpenSSL",
    "shellshock": "GNU Bash",
    "bash": "GNU Bash",
    "pwnkit": "polkit pkexec",
    "pkexec": "polkit pkexec",
    "polkit": "polkit pkexec",
    "dirty pipe": "Linux Kernel",
    "linux kernel": "Linux Kernel",
    "kernel": "Linux Kernel",
    "eternalblue": "Windows SMBv1 (EternalBlue)",
    "smbv1": "Windows SMBv1 (EternalBlue)",
}

_NOISE_WORDS = {
    "version", "ver", "v", "the", "on", "for", "target", "product",
    "with", "using", "running", "behind", "via", "and", "or", "in", "at",
    "port", "ports", "served", "a", "an",
}


def parse_target(raw_target: str) -> Dict[str, Any]:
    """
    Parse the raw orchestrator target string into structured fields.

        "Apache 2.4.49"      -> technology='Apache', version='2.4.49'
        "log4j 2.14.1"       -> technology='log4j',  version='2.14.1'
        "CVE-2021-41773"     -> cve lookup short-circuit
        "Nginx"              -> technology='Nginx',  version=''
        "1.18.0"             -> REJECTED: version without technology (error)
        "Apache 2.4.49 Ubuntu mod_ssl"
                           -> technology='Apache', version='2.4.49',
                              dynamic_context=['Ubuntu', 'mod_ssl']

    Returns a dict:
        raw, technology (as typed), version (as typed), canonical (alias-resolved),
        query (FTS string), dynamic_context (recon boosters extracted from input),
        is_cve_lookup, cve_id, error (None on success)

    This function is the most safety-critical parser in the wrapper: a wrong parse
    yields a wrong query, and the whole pipeline downstream is only as good as it.
    """
    raw = (raw_target or "").strip()
    result: Dict[str, Any] = {
        "raw": raw,
        "technology": "",
        "version": "",
        "canonical": "",
        "query": "",
        "dynamic_context": [],
        "is_cve_lookup": False,
        "cve_id": None,
        "error": None,
    }
    if not raw:
        result["error"] = "empty_target: the orchestrator must supply 'technology [version]'"
        return result

    if re.match(r"^[vV](?=\d)", raw) and VERSION_RE.fullmatch(raw[1:]):
        raw = raw[1:]

    if VERSION_RE.fullmatch(raw):
        result["error"] = (
            "Missing Context: Technology name is mandatory. "
            "Cannot perform a search with only a version."
        )
        return result

    cve_m = CVE_RE.search(raw)
    if cve_m and len(CVE_RE.findall(raw)) == 1:
        cve_upper = cve_m.group(0).upper()
        remainder = (raw[: cve_m.start()] + " " + raw[cve_m.end() :]).strip()
        rem_tokens = [
            re.sub(r"^[^A-Za-z0-9]+|[^A-Za-z0-9]+$", "", t)
            for t in re.split(r"\s+", remainder)
            if t.strip()
        ]
        lookup_noise = _NOISE_WORDS | {
            "lookup", "check", "search", "find", "query", "cve", "details", "info", "about",
        }
        meaningful_rem = [t for t in rem_tokens if t and t.lower() not in lookup_noise]
        if raw.upper().startswith("CVE-") or not meaningful_rem:
            result["is_cve_lookup"] = True
            result["cve_id"] = cve_upper
            result["query"] = cve_upper
            result["canonical"] = cve_upper
            return result
        # A technology name accompanies the CVE ID (e.g. "Apache CVE-2021-41773"):
        # strip the CVE token before version extraction so the CVE year isn't parsed as a version.
        ver_m = VERSION_RE.search(remainder)
        version = ver_m.group(0) if ver_m else ""
        result["version"] = version
        result["cve_id"] = cve_upper
        product_part = (
            remainder[: ver_m.start()] + " " + remainder[ver_m.end() :]
            if ver_m
            else remainder
        )
    else:
        ver_m = VERSION_RE.search(raw)
        version = ver_m.group(0) if ver_m else ""
        result["version"] = version

        product_part = raw
        if ver_m:
            product_part = raw[: ver_m.start()] + " " + raw[ver_m.end():]
    words = []
    for tok in re.split(r"\s+", product_part):
        tok = re.sub(r"^[^A-Za-z0-9]+|[^A-Za-z0-9]+$", "", tok)
        if tok and tok.lower() not in _NOISE_WORDS:
            words.append(tok)
    if not any(re.search(r"[A-Za-z]", w) for w in words):
        if version:
            result["error"] = (
                "Missing Context: Technology name is mandatory. "
                "Cannot perform a search with only a version."
            )
        else:
            result["error"] = (
                "Missing Context: Technology name is mandatory. "
                "Cannot perform a search without a technology name."
            )
        return result

    probe = " ".join(words).lower()
    canonical, alias_key = "", ""
    for key in sorted(TECH_ALIASES, key=len, reverse=True):
        if re.search(rf"(?<![a-z0-9]){re.escape(key)}(?![a-z0-9])", probe):
            canonical = TECH_ALIASES[key]
            alias_key = key
            break

    consumed: List[str] = list(alias_key.split()) if alias_key else [words[0].lower()]
    tech_tokens: List[str] = []
    context_tokens: List[str] = []
    for w in words:
        if w.lower() in consumed:
            consumed.remove(w.lower())
            tech_tokens.append(w)
        else:
            context_tokens.append(w)
    technology = " ".join(tech_tokens).strip()
    result["technology"] = technology
    result["canonical"] = canonical or technology.title()
    result["dynamic_context"] = context_tokens

    query_bits = [result["canonical"]]
    if version:
        query_bits.append(version)
    if result.get("cve_id"):
        query_bits.append(str(result["cve_id"]))
    query_bits.extend(context_tokens)
    result["query"] = " ".join(query_bits).lower()
    return result


def extract_json_block(text: str) -> Optional[Dict[str, Any]]:
    """
    Extract the FIRST JSON object from model output, tolerating the usual
    LLM habits:

      1. fenced  ```json { ... } ```  blocks   (preferred — what we ask for)
      2. fenced  ``` { ... } ```  blocks       (model forgot the language tag)
      3. a bare  { ... }  object anywhere      (last resort, brace-balanced scan)

    The brace scanner is string-aware: braces inside "..." do not count,
    and \" escapes are honoured, so payloads like {"a": "}{ "} stay intact.

    Returns the parsed dict, or None when no valid JSON object exists.
    """
    if not text:
        return None

    m = re.search(r"```json\s*(\{.*?\})\s*```", text, re.DOTALL | re.IGNORECASE)
    if m:
        try:
            return json.loads(m.group(1))
        except json.JSONDecodeError:
            pass

    m = re.search(r"```\s*(\{.*?\})\s*```", text, re.DOTALL)
    if m:
        try:
            return json.loads(m.group(1))
        except json.JSONDecodeError:
            pass

    start = text.find("{")
    while start != -1:
        depth, in_str, esc, end = 0, False, False, -1
        for i in range(start, len(text)):
            ch = text[i]
            if in_str:
                if esc:
                    esc = False
                elif ch == "\\":
                    esc = True
                elif ch == '"':
                    in_str = False
            else:
                if ch == '"':
                    in_str = True
                elif ch == "{":
                    depth += 1
                elif ch == "}":
                    depth -= 1
                    if depth == 0:
                        end = i
                        break
        if end != -1:
            try:
                return json.loads(text[start : end + 1])
            except json.JSONDecodeError:
                pass
        start = text.find("{", start + 1)
    return None


TOOL_CALL_SCHEMA_DOC = """
{
  "tool": "cve_rag_search",                  // exactly this string
  "arguments": {
    "technology": "Apache HTTP Server",      // string, 1..80 chars   (required)
    "version": "2.4.49",                     // string, "" allowed
    "query": "apache http server 2.4.49",    // string, 1..200 chars  (required)
    "dynamic_context": ["Ubuntu", "mod_ssl"],// optional: short recon keywords
                                             // (OS, WAF, modules, ports) used as
                                             // FTS rank BOOSTERS, never filters
    "max_results": 10,                       // integer 1..25
    "include_exploits": true                 // boolean
  }
}
""".strip()


def validate_tool_call(call: Any) -> Dict[str, Any]:
    """
    Validate + normalize a tool call against the hard schema.

    * raises ToolCallValidationError with a human-readable reason on violation;
    * returns a NORMALIZED copy (types coerced, optional keys defaulted), so the
      MCP layer always receives a clean structure regardless of LLM quirks
      (e.g. "10" -> 10, "true" -> True).
    """
    if not isinstance(call, dict):
        raise ToolCallValidationError(f"tool_call must be a JSON object, got {type(call).__name__}")

    tool = call.get("tool")
    if tool != TOOL_NAME:
        raise ToolCallValidationError(f"'tool' must be '{TOOL_NAME}', got {tool!r}")

    args = call.get("arguments")
    if not isinstance(args, dict):
        raise ToolCallValidationError("'arguments' must be a JSON object")

    technology = args.get("technology")
    if not isinstance(technology, str) or not (1 <= len(technology.strip()) <= 80):
        raise ToolCallValidationError("'arguments.technology' must be a 1..80 char string")

    query = args.get("query")
    if not isinstance(query, str) or not (1 <= len(query.strip()) <= 200):
        raise ToolCallValidationError("'arguments.query' must be a 1..200 char string")

    version = args.get("version", "")
    if version is None:
        version = ""
    if not isinstance(version, str) or len(version) > 40:
        raise ToolCallValidationError("'arguments.version' must be a string (<= 40 chars)")

    mr_raw = args.get("max_results", DEFAULT_MAX_RESULTS)
    try:
        max_results = int(mr_raw)
    except (TypeError, ValueError):
        raise ToolCallValidationError("'arguments.max_results' must be an integer")
    if not (1 <= max_results <= MAX_RESULTS_CAP):
        raise ToolCallValidationError(f"'arguments.max_results' must be 1..{MAX_RESULTS_CAP}")

    ie_raw = args.get("include_exploits", True)
    if isinstance(ie_raw, bool):
        include_exploits = ie_raw
    elif isinstance(ie_raw, (int, float)) and ie_raw in (0, 1):
        include_exploits = bool(ie_raw)
    elif isinstance(ie_raw, str) and ie_raw.strip().lower() in ("true", "false"):
        include_exploits = ie_raw.strip().lower() == "true"
    else:
        raise ToolCallValidationError("'arguments.include_exploits' must be a boolean")

    dc_raw = args.get("dynamic_context", []) or []
    if isinstance(dc_raw, str):
        dc_raw = [dc_raw]
    if not isinstance(dc_raw, (list, tuple)):
        raise ToolCallValidationError("'arguments.dynamic_context' must be a list of strings")
    dynamic_context: List[str] = []
    for item in dc_raw:
        if isinstance(item, (dict, list, tuple)):
            raise ToolCallValidationError("'arguments.dynamic_context' items must be strings")
        s = str(item).strip()
        if not s:
            continue
        if len(s) > MAX_CONTEXT_ITEM_LEN:
            raise ToolCallValidationError(
                f"'arguments.dynamic_context' item exceeds {MAX_CONTEXT_ITEM_LEN} chars: {s[:20]!r}...")
        if s not in dynamic_context:
            dynamic_context.append(s)
        if len(dynamic_context) > MAX_CONTEXT_ITEMS:
            raise ToolCallValidationError(
                f"'arguments.dynamic_context' allows at most {MAX_CONTEXT_ITEMS} items")

    return {
        "tool": TOOL_NAME,
        "arguments": {
            "technology": technology.strip(),
            "version": version.strip(),
            "query": query.strip().lower(),
            "dynamic_context": dynamic_context,
            "max_results": max_results,
            "include_exploits": include_exploits,
        },
    }


def plan_tool_call(parsed: Dict[str, Any], options: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """
    Build the canonical tool call for a parsed target — fully deterministic.
    Used (a) as the mock model's plan, (b) as the fallback when a real model
    output cannot be parsed/validated. Determinism == reproducibility == trust.

    Dynamic Context Anchoring: recon boosters are merged from BOTH sources —
    tokens parsed out of the raw target ("Apache 2.4.49 Ubuntu") and explicit
    `options["dynamic_context"]` supplied by the Orchestrator.
    """
    options = options or {}
    merged_context: List[str] = []
    for item in list(parsed.get("dynamic_context") or []) + list(options.get("dynamic_context") or []):
        s = str(item).strip()
        if s and s not in merged_context and len(s) <= MAX_CONTEXT_ITEM_LEN:
            merged_context.append(s)
    raw_mr = options.get("max_results")
    max_results_val = DEFAULT_MAX_RESULTS if raw_mr is None else int(raw_mr)
    raw_ie = options.get("include_exploits")
    include_exploits_val = True if raw_ie is None else bool(raw_ie)
    return {
        "tool": TOOL_NAME,
        "arguments": {
            "technology": parsed.get("canonical") or parsed.get("technology", ""),
            "version": parsed.get("version", ""),
            "query": parsed.get("query", ""),
            "dynamic_context": merged_context[:MAX_CONTEXT_ITEMS],
            "max_results": max_results_val,
            "include_exploits": include_exploits_val,
        },
    }


class MockLLM:
    """
    Deterministic offline 'model'. Emits the same observable shape as a chat LLM
    (reasoning text + fenced ```json tool_call```) so the full parsing pipeline —
    extract_json_block() + validate_tool_call() — is exercised on every run.
    """

    name = "mock"

    def generate(self, system_prompt: str, user_prompt: str, parsed: Dict[str, Any],
                 options: Optional[Dict[str, Any]] = None) -> str:
        call = plan_tool_call(parsed, options)
        tech = parsed.get("canonical") or parsed.get("technology", "?")
        ver = parsed.get("version", "") or "(no version supplied)"
        ctx = call["arguments"].get("dynamic_context") or []
        reasoning = (
            f"Reasoning trace (deterministic mock):\n"
            f"1. Parsed input  -> technology='{tech}', version='{ver}'\n"
            f"2. Persona gate  -> reporting is allowed ONLY from tool rows.\n"
            f"3. Skill STEP 3  -> query='{call['arguments']['query']}'\n"
            f"4. Dynamic context boosters -> {ctx}\n"
            f"5. Emitting one strict-JSON tool_call for '{TOOL_NAME}'.\n"
        )
        return (
            f"I will consult the local CVE knowledge base; tool output is the only "
            f"admissible evidence.\n\n{reasoning}\n"
            f"```json\n{json.dumps(call, indent=2)}\n```"
        )


class LocalLLMClient:
    """
    Minimal OpenAI-compatible chat client over the standard library (urllib).
    Works against ANY local server exposing /v1/chat/completions:
    Ollama (http://localhost:11434/v1), LM Studio (http://localhost:1234/v1),
    llama.cpp server, vLLM, TGI, etc. No API key required for local servers.

    Environment contract (shared with agent_simulation_env/llm_simulator.py):
        NEUROPWN_LLM_MODE      = mock | local | brain  (default: mock)
        NEUROPWN_LLM_BASE_URL  = http://localhost:11434/v1
        NEUROPWN_LLM_MODEL     = qwen2.5:14b           (any local tag)
        NEUROPWN_LLM_API_KEY   = (optional, defaults to 'local')
    """

    name = "local"

    def __init__(self, base_url: Optional[str] = None, model: Optional[str] = None,
                 api_key: Optional[str] = None, timeout: int = 90) -> None:
        self.base_url = (base_url or os.environ.get("NEUROPWN_LLM_BASE_URL")
                         or "http://localhost:11434/v1").rstrip("/")
        self.model = model or os.environ.get("NEUROPWN_LLM_MODEL") or "qwen2.5:14b"
        self.api_key = api_key or os.environ.get("NEUROPWN_LLM_API_KEY") or "local"
        self.timeout = timeout

    def generate(self, system_prompt: str, user_prompt: str, parsed: Dict[str, Any],
                 options: Optional[Dict[str, Any]] = None) -> str:
        url = self.base_url + "/chat/completions"
        body = {
            "model": self.model,
            "temperature": 0.0,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
        }
        req = urllib.request.Request(
            url,
            data=json.dumps(body).encode("utf-8"),
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {self.api_key}",
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                payload = json.loads(resp.read().decode("utf-8"))
        except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, OSError) as exc:
            raise LLMConnectionError(
                f"local LLM endpoint unreachable ({url}): {exc}. "
                f"Start your model server or set NEUROPWN_LLM_MODE=mock."
            ) from exc
        try:
            return payload["choices"][0]["message"]["content"]
        except (KeyError, IndexError, TypeError) as exc:
            raise LLMConnectionError(f"unexpected /chat/completions response shape: {exc}")


class BrainLLMAdapter:
    """
    Adapter onto NeuroPwn's shared `core.brain.call_llm()`, so cve_rag_agent uses
    the exact same LLM call path (and therefore the same model, retries, and
    logging) as every other NeuroPwn agent instead of its own HTTP client.

    Only usable when this module lives inside the full NeuroPwn tree
    (memory/rag/cve_agent_interface.py), since it imports `core.brain` by
    inserting PROJECT_ROOT onto sys.path. In the standalone/decoupled layout
    this adapter is simply never selected (see get_llm()).
    """

    name = "brain"

    def __init__(self) -> None:
        root = str(PROJECT_ROOT)
        if root not in sys.path:
            sys.path.insert(0, root)
        try:
            from core.brain import call_llm  # local import: optional dependency
        except ImportError as exc:
            raise LLMConnectionError(
                "NEUROPWN_LLM_MODE=brain requires core/brain.py to be importable "
                f"from {PROJECT_ROOT} (core.brain.call_llm). Original error: {exc}"
            ) from exc
        self._call_llm = call_llm

    def generate(self, system_prompt: str, user_prompt: str, parsed: Dict[str, Any],
                 options: Optional[Dict[str, Any]] = None) -> str:
        result = self._call_llm(
            system_prompt=system_prompt,
            messages=[{"role": "user", "content": user_prompt}],
            tools=None,
            temperature=0.0,
            response_format="json",
        )
        if not isinstance(result, dict) or "content" not in result:
            raise LLMConnectionError(
                f"core.brain.call_llm() returned an unexpected shape: {result!r}"
            )
        return result["content"]


def get_llm(mode: Optional[str] = None):
    """Factory: 'mock' (default), 'local', or 'brain' — driven by NEUROPWN_LLM_MODE."""
    mode = (mode or os.environ.get("NEUROPWN_LLM_MODE") or "mock").strip().lower()
    if mode == "local":
        return LocalLLMClient()
    if mode == "brain":
        return BrainLLMAdapter()
    return MockLLM()


def _load_mcp_tool():
    """
    Import cve_mcp_tool.py from this folder. Handles both execution modes:
    plain script (import works) and package-style import from elsewhere
    (importlib fallback). Keeps the two files decoupled from PYTHONPATH.
    """
    try:
        import cve_mcp_tool
        return cve_mcp_tool
    except ImportError:
        spec = importlib.util.spec_from_file_location(
            "cve_mcp_tool", BASE_DIR / "cve_mcp_tool.py"
        )
        if spec is None or spec.loader is None:
            raise RuntimeError("cve_mcp_tool.py not found next to cve_agent_interface.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class CVEAgentInterface:
    """
    Agent wrapper. Lifecycle:

        agent = CVEAgentInterface()
        result = agent.handle_orchestrator_request({"task_id": "...", "target": "Apache 2.4.49"})

    Every call returns a JSON-serializable envelope (see handle_orchestrator_request).
    """

    def __init__(self, llm: Any = None, persona_path: Path = PERSONA_PATH,
                 skill_path: Path = SKILL_PATH, db_path: Optional[str] = None) -> None:
        """
        llm: optional model adapter injected by the Integrator (e.g. a thin
        wrapper around core/brain.py exposing .generate(system_prompt,
        user_prompt, parsed, options) -> str). Bound verbatim to self.llm.
        When None, generation falls back to the built-in factory: MockLLM
        (offline), LocalLLMClient (NEUROPWN_LLM_MODE=local), or BrainLLMAdapter
        (NEUROPWN_LLM_MODE=brain, routes through core/brain.py).
        """
        self.persona_path = Path(persona_path)
        self.skill_path = Path(skill_path)
        self.db_path = db_path
        self.llm = llm
        self._context: Optional[Dict[str, str]] = None

    def load_context(self) -> Dict[str, str]:
        """Read the persona + skill markdown (cached). Missing files degrade to
        a minimal inline stub so the wrapper never hard-crashes in integration."""
        if self._context is not None:
            return self._context

        def _read(path: Path, fallback: str) -> str:
            try:
                return path.read_text(encoding="utf-8")
            except OSError:
                log.warning("asset missing (%s) — using inline stub", path)
                return fallback

        self._context = {
            "persona": _read(self.persona_path, "# Persona stub (file missing)\n"),
            "skill": _read(self.skill_path, "# Skill stub (file missing)\n"),
        }
        return self._context

    def build_system_prompt(self) -> str:
        """
        Compose the system prompt = persona + skill + machine output contract.
        The persona holds the anti-hallucination rules; the skill holds the
        retrieval playbook. Both are appended verbatim (single source of truth:
        editing the .md files changes behaviour with zero code changes).
        """
        ctx = self.load_context()
        contract = (
            "\n\n---\n## MACHINE OUTPUT CONTRACT (enforced by the wrapper)\n"
            "Respond with a short reasoning summary followed by EXACTLY one fenced "
            "```json code block containing the tool_call object.\n"
            "Schema:\n```\n" + TOOL_CALL_SCHEMA_DOC + "\n```\n"
            "Anything outside that JSON block is ignored by the wrapper.\n"
        )
        return (
            "<persona>\n" + ctx["persona"] + "\n</persona>\n\n"
            "<skill_playbook>\n" + ctx["skill"] + "\n</skill_playbook>\n" + contract
        )

    def build_user_prompt(self, target: str, options: Optional[Dict[str, Any]] = None) -> str:
        """Build the user message the orchestrator's task is wrapped into."""
        options = options or {}
        return (
            "ORCHESTRATOR TASK\n"
            f"target   : {target}\n"
            f"max_results      : {options.get('max_results', DEFAULT_MAX_RESULTS)}\n"
            f"include_exploits : {options.get('include_exploits', True)}\n"
            f"recon_context    : {options.get('dynamic_context') or []}\n\n"
            "Identify known CVEs and public PoC scenarios for this technology/version "
            "using the rag_query playbook. If recon_context (OS, WAF, ports, endpoints) "
            "is present, extract its keywords into the dynamic_context array of the tool "
            "call (rank boosters only). Remember: tool rows are the only evidence."
        )

    def generate_tool_call(self, target: str, options: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """
        Full generation pipeline (this is the function the Orchestrator cares about):

            parse_target -> build prompts -> LLM -> extract_json_block
                        -> validate_tool_call  (or deterministic fallback)

        Returns a record with every intermediate artifact, so the simulation UI /
        audit log can display exactly what happened:
            {system_prompt, user_prompt, raw_output, tool_call, generation_source, parsed}
        """
        options = options or {}
        parsed = parse_target(target)
        record: Dict[str, Any] = {
            "system_prompt": self.build_system_prompt(),
            "user_prompt": self.build_user_prompt(target, options),
            "raw_output": "",
            "tool_call": None,
            "generation_source": "",
            "parsed": parsed,
            "error": parsed.get("error"),
        }
        if parsed.get("error"):
            return record

        try:
            llm = self.llm if self.llm is not None else get_llm()
            raw = llm.generate(record["system_prompt"], record["user_prompt"], parsed, options)
            record["raw_output"] = raw
            record["generation_source"] = getattr(llm, "name", "llm")
        except LLMConnectionError as exc:
            log.warning("LLM unavailable (%s) — deterministic fallback", exc)
            record["raw_output"] = f"[LLM unavailable: {exc}]"
            record["generation_source"] = "deterministic-fallback"

        call = extract_json_block(record["raw_output"]) if record["raw_output"] else None

        if call is not None:
            try:
                call = validate_tool_call(call)
            except ToolCallValidationError as exc:
                log.warning("tool_call failed schema validation (%s) — deterministic fallback", exc)
                call = None
                record["generation_source"] = "deterministic-fallback (schema reject)"
        if call is None:
            call = validate_tool_call(plan_tool_call(parsed, options))
            if not record["generation_source"].startswith("deterministic"):
                record["generation_source"] = "deterministic-fallback (no JSON in output)"

        record["tool_call"] = call
        return record

    @staticmethod
    def build_findings(tool_response: Dict[str, Any]) -> List[Dict[str, Any]]:
        """
        Map tool rows 1:1 into orchestrator findings. NOTHING is added here —
        no summarization model, no memory, no heuristics. Row in => finding out,
        with `evidence` stamped on every entry (persona rule #5).
        """
        findings: List[Dict[str, Any]] = []
        result = tool_response.get("result") or {}
        exploits_by_cve: Dict[str, List[str]] = {}
        for poc in result.get("exploits", []) or []:
            exploits_by_cve.setdefault(poc.get("cve_id", ""), []).append(poc.get("poc_id", ""))

        for row in result.get("vulnerabilities", []) or []:
            cve_id = row.get("cve_id", "")
            published_date = row.get("published_date") or ""
            findings.append({
                "cve_id": cve_id,
                "title": row.get("title", ""),
                "severity": row.get("severity", ""),
                "cvss": row.get("cvss_score"),
                "summary": row.get("description", ""),
                "affected": row.get("affected_versions", ""),
                "fixed_version": row.get("fixed_version", ""),
                "cwe_id": row.get("cwe_id", ""),
                "published_date": published_date,
                "published_year": int(published_date[:4]) if published_date[:4].isdigit() else None,
                "version_match": row.get("version_match"),
                "evidence": tool_response.get("meta", {}).get(
                    "request_signature",
                    f"{TOOL_NAME}()",
                ),
                "exploits": exploits_by_cve.get(cve_id, []),
            })
        return findings

    def run(self, target: str, options: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """One complete agent turn: generation + tool execution + envelope."""
        return self.handle_orchestrator_request({"target": target, "options": options or {}})

    def handle_orchestrator_request(self, request: Dict[str, Any]) -> Dict[str, Any]:
        """
        Orchestrator entrypoint.

        Request : {"task_id": "T-1", "target": "Apache 2.4.49",
                   "options": {"max_results": 10, "include_exploits": true}}
        Response: {"agent", "task_id", "status", "tool_call", "tool_response",
                   "findings", "no_data", "confidence", "sources", "audit", "timings",
                   "action_required", "recommended_next_agent" (broad searches only)}
        """
        t0 = time.time()
        task_id = request.get("task_id") or f"TASK-{uuid.uuid4().hex[:8]}"
        target = request.get("target", "")
        options = dict(request.get("options") or {})
        if request.get("dynamic_context") and not options.get("dynamic_context"):
            options["dynamic_context"] = request["dynamic_context"]
        audit: List[Dict[str, Any]] = []

        def _step(phase: str, message: str) -> None:
            audit.append({"step": len(audit) + 1, "phase": phase,
                          "message": message, "ts": _utc_now()})

        _step("receive_task", f"task_id={task_id} target={target!r}")

        gen = self.generate_tool_call(target, options)
        parsed = gen["parsed"]
        _step("parse_target",
              f"technology={parsed.get('technology')!r} version={parsed.get('version')!r} "
              f"canonical={parsed.get('canonical')!r}")
        _step("build_prompts", "system prompt (persona+skill) and user prompt assembled")
        _step("llm_generation", f"source={gen['generation_source']}")

        if gen.get("error") or gen.get("tool_call") is None:
            _step("failed", gen.get("error") or "no tool_call produced")
            return {
                "agent": "cve_rag_agent", "task_id": task_id, "status": "failed",
                "error": gen.get("error") or "tool_call generation failed",
                "tool_call": None, "tool_response": None, "findings": [],
                "no_data": True, "confidence": "none", "sources": [],
                "audit": audit, "timings": {"total_ms": round((time.time() - t0) * 1000, 2)},
            }

        _step("json_parse_validate",
              f"tool_call validated (source={gen['generation_source']})")

        mcp = _load_mcp_tool()
        tool_response = mcp.execute_tool_call(gen["tool_call"], db_path=self.db_path)
        _step("tool_execution",
              f"status={tool_response.get('status')} "
              f"vulns={tool_response.get('meta', {}).get('total_vulnerabilities', 0)} "
              f"exploits={tool_response.get('meta', {}).get('total_exploits', 0)}")

        findings = self.build_findings(tool_response)
        _step("envelope_build", f"{len(findings)} finding(s) mapped 1:1 from tool rows")

        unverified = any(f.get("version_match") == "unverified" for f in findings)
        if not findings:
            confidence = "no_data"
        elif unverified:
            confidence = "version-unverified"
        else:
            confidence = "tool-verified"

        meta = tool_response.get("meta") or {}
        broad_search = (meta.get("search_mode") == "broad"
                        or "ACTION REQUIRED" in (meta.get("meta_message") or ""))

        envelope: Dict[str, Any] = {
            "agent": "cve_rag_agent",
            "task_id": task_id,
            "status": "completed",
            "target": target,
            "tool_call": gen["tool_call"],
            "tool_response": tool_response,
            "findings": findings,
            "no_data": len(findings) == 0,
            "confidence": confidence,
            "sources": ["knowledge-base:vulnerabilities", "knowledge-base:exploits"],
            "audit": audit,
            "timings": {"total_ms": round((time.time() - t0) * 1000, 2)},
        }
        if broad_search:
            envelope["action_required"] = "Request Recon Agent to fingerprint exact version"
            envelope["recommended_next_agent"] = "recon_agent"
        return envelope


def main() -> int:
    parser = argparse.ArgumentParser(description="NeuroPwn CVE & RAG Agent — agent wrapper")
    parser.add_argument("--target", help='e.g. "Apache 2.4.49" or "Nginx 1.18.0"')
    parser.add_argument("--request", help="full orchestrator request as JSON string")
    parser.add_argument("--db", help="path to the SQLite knowledge base")
    parser.add_argument("--llm", choices=["mock", "local", "brain"], help="override NEUROPWN_LLM_MODE")
    parser.add_argument("--tool-call-only", action="store_true",
                        help="print only the generated tool_call JSON")
    parser.add_argument("--verbose", action="store_true")
    args = parser.parse_args()

    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s")

    if args.request:
        request = json.loads(args.request)
    elif args.target:
        request = {"target": args.target}
    else:
        parser.error("provide --target or --request")

    agent = CVEAgentInterface(llm=get_llm(args.llm) if args.llm else None, db_path=args.db)

    if args.tool_call_only:
        gen = agent.generate_tool_call(request.get("target", ""), request.get("options"))
        print(json.dumps(gen.get("tool_call"), indent=2))
        return 0

    result = agent.handle_orchestrator_request(request)
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return 0 if result.get("status") == "completed" else 1


if __name__ == "__main__":
    sys.exit(main())
