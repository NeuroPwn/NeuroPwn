from __future__ import annotations

import json
import logging
import os
import re
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

_LOGGER = logging.getLogger(__name__)

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_SCHEMA_PATH = PROJECT_ROOT / "config" / "output_schemas.json"

TOOL_CALL_KEYS = frozenset({"tool", "arguments"})


class LLMError(RuntimeError):
    pass


class LLMConnectionError(LLMError):
    pass


class LLMOutputError(LLMError):
    pass


# --------------------------------------------------------------------------- #
# JSON extraction
# --------------------------------------------------------------------------- #

def _balanced_json_objects(text: str) -> List[str]:
    objs: List[str] = []
    depth = 0
    start: Optional[int] = None
    in_str = False
    esc = False
    for i, ch in enumerate(text):
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch == "{":
            if depth == 0:
                start = i
            depth += 1
        elif ch == "}":
            if depth > 0:
                depth -= 1
                if depth == 0 and start is not None:
                    objs.append(text[start:i + 1])
                    start = None
    return objs


def extract_json(text: str) -> Optional[Dict[str, Any]]:
    """Return the first decodable JSON object in `text` (fenced block first), else None."""
    if not text or "{" not in text:
        return None
    candidates: List[str] = []
    for fence in re.finditer(r"```(?:json)?\s*(\{.*?\})\s*```", text, re.S):
        candidates.append(fence.group(1))
    candidates.extend(_balanced_json_objects(text))
    for cand in candidates:
        try:
            obj = json.loads(cand)
        except (json.JSONDecodeError, ValueError):
            continue
        if isinstance(obj, dict):
            return obj
    return None


# --------------------------------------------------------------------------- #
# Output-schema registry (config/output_schemas.json lightweight notation)
# --------------------------------------------------------------------------- #

_TYPE_NAMES = {"string", "integer", "number", "boolean", "object", "array", "null"}


def _strip_note(spec: str) -> str:
    if "(" in spec:
        head = spec.split("(", 1)[0]
        if re.match(r"^\s*(string|integer|number|boolean|object|array)\b", head):
            return head
    return spec


def _check_value(spec: Any, value: Any, path: str, errors: List[str]) -> None:
    if isinstance(spec, dict):
        if not isinstance(value, dict):
            errors.append(f"{path}: expected an object")
            return
        for key, sub in spec.items():
            if key in value:
                _check_value(sub, value[key], f"{path}.{key}", errors)
        return
    if isinstance(spec, list):
        if not isinstance(value, list):
            errors.append(f"{path}: expected an array")
            return
        if spec:
            for idx, item in enumerate(value):
                _check_value(spec[0], item, f"{path}[{idx}]", errors)
        return
    if not isinstance(spec, str):
        return
    text = _strip_note(spec)
    for token in (t.strip() for t in text.split("|")):
        if not token:
            continue
        low = token.lower()
        if low in _TYPE_NAMES:
            if low == "null" and value is None:
                return
            if low == "string" and isinstance(value, str):
                return
            if low == "integer" and isinstance(value, int) and not isinstance(value, bool):
                return
            if low == "number" and isinstance(value, (int, float)) and not isinstance(value, bool):
                return
            if low == "boolean" and isinstance(value, bool):
                return
            if low == "object" and isinstance(value, dict):
                return
            if low == "array" and isinstance(value, list):
                return
        else:
            if value == token:
                return
            if isinstance(value, str) and value.lower() == token.lower():
                return
    errors.append(f"{path}: value {value!r} does not match spec {spec!r}")


class SchemaRegistry:
    """Loads config/output_schemas.json and validates final-answer envelopes."""

    def __init__(self, path: Optional[Any] = None):
        self.path = Path(path) if path else DEFAULT_SCHEMA_PATH
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise LLMError(f"cannot load output schemas from {self.path}: {exc}") from exc
        self.common: Dict[str, Any] = raw.get("common_envelope") or {}
        self.schemas: Dict[str, Any] = raw.get("schemas") or {}
        if not self.common or not self.schemas:
            raise LLMError(f"{self.path} must define 'common_envelope' and 'schemas'")

    def known(self) -> List[str]:
        return sorted(self.schemas)

    def validate(self, schema_key: str, obj: Any) -> Tuple[List[str], List[str]]:
        """Return (errors, warnings). Errors block acceptance; warnings are advisory."""
        errors: List[str] = []
        warnings: List[str] = []
        if schema_key not in self.schemas:
            return [f"unknown output schema '{schema_key}'"], warnings
        if not isinstance(obj, dict):
            return ["final answer must be a JSON object"], warnings

        common_props: Dict[str, Any] = dict(self.common.get("properties") or {})
        for key in self.common.get("required") or []:
            if key not in obj:
                errors.append(f"missing required field '{key}'")

        fields: Dict[str, Any] = dict(self.schemas[schema_key].get("fields") or {})
        for key in fields:
            if key not in obj:
                warnings.append(f"schema '{schema_key}' field '{key}' not present")

        for key, sub in list(common_props.items()) + list(fields.items()):
            if key in obj:
                _check_value(sub, obj[key], key, errors)
        for key in obj:
            if key not in common_props and key not in fields:
                warnings.append(f"unknown field '{key}' (not in schema '{schema_key}')")
        return errors, warnings


# --------------------------------------------------------------------------- #
# LLM transport
# --------------------------------------------------------------------------- #

Transport = Callable[..., Dict[str, Any]]


def _default_mock_envelope(schema_key: str) -> Dict[str, Any]:
    return {
        "agent": schema_key,
        "status": "blocked",
        "target": "",
        "opsec_level": "QUIET",
        "summary": "mock LLM: no live model configured (NEUROPWN_LLM_MODE=mock)",
        "recommended_next_agent": None,
        "errors": ["mock mode — set NEUROPWN_LLM_MODE=local and start a model server"],
    }


class LLMClient:
    """Shared LLM client. mode: 'mock' (offline/deterministic) or 'local' (OpenAI-compatible
    endpoint: Ollama / LM Studio / vLLM). 'brain' resolves to 'local' here — mode 'brain'
    belongs to callers routing through this module."""

    def __init__(
        self,
        mode: Optional[str] = None,
        base_url: Optional[str] = None,
        model: Optional[str] = None,
        api_key: Optional[str] = None,
        timeout: int = 90,
        schema_registry: Optional[SchemaRegistry] = None,
        transport: Optional[Transport] = None,
        mock_responses: Optional[Sequence[Any]] = None,
    ):
        resolved = (mode or os.environ.get("NEUROPWN_LLM_MODE") or "mock").strip().lower()
        if resolved not in ("mock", "local", "brain"):
            raise LLMError(f"unknown NEUROPWN_LLM_MODE '{resolved}' (expected mock|local|brain)")
        self.mode = "mock" if resolved == "mock" else "local"
        self.base_url = (base_url or os.environ.get("NEUROPWN_LLM_BASE_URL")
                         or "http://localhost:11434/v1").rstrip("/")
        self.model = model or os.environ.get("NEUROPWN_LLM_MODEL") or "qwen2.5:14b"
        self.api_key = api_key or os.environ.get("NEUROPWN_LLM_API_KEY") or "local"
        self.timeout = timeout
        self.schemas = schema_registry or SchemaRegistry()
        self.transport = transport
        self._mock_queue: List[Any] = list(mock_responses or [])
        self.last_warnings: List[str] = []

    # -- low-level completion -------------------------------------------- #

    def _complete(self, system_prompt: str, messages: List[Dict[str, str]],
                  temperature: float, json_mode: bool,
                  hint: Optional[Dict[str, Any]] = None) -> Tuple[str, Dict[str, Any]]:
        if self.transport is not None:
            out = self.transport(system_prompt=system_prompt, messages=messages,
                                 temperature=temperature, json_mode=json_mode,
                                 hint=hint or {})
            if not isinstance(out, dict) or "content" not in out:
                raise LLMConnectionError(f"transport returned unexpected shape: {out!r}")
            return str(out.get("content") or ""), dict(out.get("usage") or {})
        if self.mode == "mock":
            return self._mock(hint or {})
        return self._http(system_prompt, messages, temperature, json_mode)

    def _mock(self, hint: Dict[str, Any]) -> Tuple[str, Dict[str, Any]]:
        if self._mock_queue:
            item = self._mock_queue.pop(0)
            if isinstance(item, dict):
                return json.dumps(item, ensure_ascii=False), {"mock": True}
            return str(item), {"mock": True}
        schema_key = str(hint.get("schema_key") or "operator")
        return json.dumps(_default_mock_envelope(schema_key)), {"mock": True}

    def _http(self, system_prompt: str, messages: List[Dict[str, str]],
              temperature: float, json_mode: bool) -> Tuple[str, Dict[str, Any]]:
        parsed_url = urllib.parse.urlsplit(self.base_url)
        if parsed_url.scheme not in ("http", "https") or not parsed_url.netloc:
            raise LLMError(f"invalid NEUROPWN_LLM_BASE_URL scheme or host: {self.base_url!r}")
        body: Dict[str, Any] = {
            "model": self.model,
            "temperature": temperature,
            "messages": [{"role": "system", "content": system_prompt}] + messages,
        }
        if json_mode:
            body["response_format"] = {"type": "json_object"}
        req = urllib.request.Request(
            self.base_url + "/chat/completions",
            data=json.dumps(body).encode("utf-8"),
            headers={"Content-Type": "application/json",
                     "Authorization": f"Bearer {self.api_key}"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                payload = json.loads(resp.read().decode("utf-8"))
        except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, OSError) as exc:
            raise LLMConnectionError(
                f"local LLM endpoint unreachable ({self.base_url}): {exc}. "
                f"Start the model server or set NEUROPWN_LLM_MODE=mock."
            ) from exc
        try:
            content = payload["choices"][0]["message"]["content"] or ""
        except (KeyError, IndexError, TypeError) as exc:
            raise LLMConnectionError(f"unexpected /chat/completions response: {exc}") from exc
        return content, dict(payload.get("usage") or {})

    # -- public generation APIs ------------------------------------------ #

    def call_llm(self, system_prompt: str, messages: Sequence[Dict[str, str]],
                 tools: Optional[list] = None, temperature: float = 0.1,
                 response_format: str = "json") -> Dict[str, Any]:
        """Compatibility API (see module docstring). `tools` is accepted and ignored —
        NeuroPwn tool calls are emitted as strict JSON, not provider tool-calls."""
        msgs = [dict(m) for m in messages]
        content, usage = self._complete(system_prompt, msgs, temperature,
                                        json_mode=(response_format == "json"),
                                        hint={})
        tool_calls: List[Dict[str, Any]] = []
        obj = extract_json(content)
        if isinstance(obj, dict) and TOOL_CALL_KEYS == frozenset(obj):
            tool_calls.append({"name": obj.get("tool"), "arguments": obj.get("arguments") or {}})
        return {"content": content, "tool_calls": tool_calls, "usage": usage}

    def generate_agent_turn(
        self,
        schema_key: str,
        system_prompt: str,
        messages: Sequence[Dict[str, str]],
        temperature: float = 0.1,
        max_repairs: int = 1,
        allowed_tools: Optional[Sequence[str]] = None,
    ) -> Tuple[str, Dict[str, Any]]:
        """Generate one agent turn and enforce contract: exactly one JSON object, either
        a tool call {"tool", "arguments"} or a final answer validated against
        `config/output_schemas.json[schema_key]`. On validation failure the error is fed
        back to the model for self-correction, up to `max_repairs` times."""
        transcript = [dict(m) for m in messages]
        problems: List[str] = ["no output produced"]
        for _attempt in range(max_repairs + 1):
            content, _usage = self._complete(system_prompt, transcript, temperature,
                                             json_mode=True, hint={"schema_key": schema_key})
            problems = self._validate_turn(content, schema_key, allowed_tools)
            if not problems:
                obj = extract_json(content) or {}
                kind = "tool_call" if TOOL_CALL_KEYS == frozenset(obj) else "final_answer"
                return kind, obj
            transcript.append({"role": "assistant", "content": content or ""})
            transcript.append({"role": "user", "content": _repair_message(problems)})
        raise LLMOutputError(
            f"turn for '{schema_key}' failed validation after {max_repairs + 1} attempt(s): "
            + "; ".join(problems)
        )

    def _validate_turn(self, content: str, schema_key: str,
                       allowed_tools: Optional[Sequence[str]]) -> List[str]:
        obj = extract_json(content)
        if obj is None:
            return ["response contains no parseable JSON object"]
        if TOOL_CALL_KEYS == frozenset(obj):
            if not isinstance(obj.get("tool"), str) or not obj["tool"]:
                return ["tool call: 'tool' must be a non-empty string"]
            if not isinstance(obj.get("arguments"), dict):
                return ["tool call: 'arguments' must be an object"]
            if allowed_tools is not None and obj["tool"] not in set(allowed_tools):
                return [f"tool '{obj['tool']}' is not in allowed_tools {sorted(allowed_tools)}"]
            return []
        agent = obj.get("agent")
        if not isinstance(agent, str) or not agent:
            return ["final answer must carry a string 'agent' key"]
        if agent != schema_key:
            return [f"final answer 'agent' is '{agent}' but this agent's schema is '{schema_key}'"]
        errors, warnings = self.schemas.validate(schema_key, obj)
        self.last_warnings = list(warnings)
        for warning in warnings:
            _LOGGER.warning("schema warning (%s): %s", schema_key, warning)
        return errors


def _repair_message(problems: List[str]) -> str:
    lines = "\n".join(f"- {p}" for p in problems)
    return (
        "Your previous response was rejected by output validation:\n"
        f"{lines}\n"
        "Return ONLY one corrected JSON object — either a tool call "
        '{"tool": "<name>", "arguments": {...}} or your final answer JSON. '
        "No prose, no markdown fences."
    )


# --------------------------------------------------------------------------- #
# Module-level compatibility function (signature fixed by memory/rag/cve_agent_interface.py)
# --------------------------------------------------------------------------- #

_default_client: Optional[LLMClient] = None


def _get_default_client() -> LLMClient:
    global _default_client
    if _default_client is None:
        _default_client = LLMClient()
    return _default_client


def call_llm(
    system_prompt: str,
    messages: list,
    tools: Optional[list] = None,
    temperature: float = 0.1,
    response_format: str = "json",
) -> Dict[str, Any]:
    """Returns {'content': str, 'tool_calls': list[dict], 'usage': dict}."""
    return _get_default_client().call_llm(
        system_prompt, messages, tools=tools,
        temperature=temperature, response_format=response_format,
    )
