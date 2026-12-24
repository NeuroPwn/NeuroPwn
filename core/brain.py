from __future__ import annotations

import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_SCHEMA_PATH = PROJECT_ROOT / "config" / "output_schemas.json"

TOOL_CALL_KEYS = frozenset({"tool", "arguments"})
_TRANSIENT_HTTP_CODES = frozenset({408, 429, 500, 502, 503, 504})
_HTTP_MAX_RETRIES = 2


def _urlopen_json_with_retries(
    make_req: Callable[[], urllib.request.Request],
    timeout: int,
    *,
    max_retries: int = _HTTP_MAX_RETRIES,
) -> Dict[str, Any]:
    """Execute one JSON HTTP request with bounded retry on transient failures.

    Takes a zero-arg request factory because ``urllib.request`` handlers mutate a
    ``Request`` instance in place (for example when forwarding over an HTTPS
    proxy), so reusing the same ``Request`` on retry sends an invalid selector.
    """
    for attempt in range(max_retries + 1):
        req = make_req()
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            if exc.code in _TRANSIENT_HTTP_CODES and attempt < max_retries:
                time.sleep(1.5 * (attempt + 1))
                continue
            raise
        except (urllib.error.URLError, TimeoutError, OSError):
            if attempt < max_retries:
                time.sleep(1.5 * (attempt + 1))
                continue
            raise
    raise AssertionError("unreachable")  # pragma: no cover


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


_THINK_BLOCK_RE = re.compile(r"<think>.*?</think>", re.S | re.I)


def extract_json(text: str) -> Optional[Dict[str, Any]]:
    """Return the first decodable JSON object in `text` (fenced block first), else None."""
    if not text or "{" not in text:
        return None
    cleaned = _THINK_BLOCK_RE.sub("", text).strip()
    source = cleaned if "{" in cleaned else text
    candidates: List[str] = []
    for fence in re.finditer(r"```(?:json)?\s*(\{.*?\})\s*```", source, re.S):
        candidates.append(fence.group(1))
    candidates.extend(_balanced_json_objects(source))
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
_RANGE_TOKEN_RE = re.compile(
    r"^([A-Za-z_][A-Za-z0-9_-]*?)(\d+)(:[A-Za-z0-9_.-]+)?\s*\.\.\s*"
    r"([A-Za-z_][A-Za-z0-9_-]*?)(\d+)(:[A-Za-z0-9_.-]+)?$"
)


def _strip_note(spec: str) -> str:
    if "(" in spec:
        head = spec.split("(", 1)[0]
        if re.match(r"^\s*(string|integer|number|boolean|object|array)\b", head):
            return head
    return spec


def _matches_range_token(token: str, value: Any) -> bool:
    if not isinstance(value, str):
        return False
    m = _RANGE_TOKEN_RE.match(token.strip())
    if not m:
        return False
    p1, n1, s1, p2, n2, s2 = m.groups()
    s1 = s1 or ""
    s2 = s2 or ""
    if p1.lower() != p2.lower() or s1.lower() != s2.lower():
        return False
    lo, hi = int(n1), int(n2)
    if lo > hi:
        lo, hi = hi, lo
    vm = re.match(
        r"^" + re.escape(p1) + r"(\d+)" + re.escape(s1) + r"$",
        value.strip(),
        re.IGNORECASE,
    )
    if not vm:
        return False
    return lo <= int(vm.group(1)) <= hi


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
            if _matches_range_token(token, value):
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
        optional_fields: Dict[str, Any] = dict(self.schemas[schema_key].get("optional_fields") or {})
        for key in fields:
            if key not in obj:
                warnings.append(f"schema '{schema_key}' field '{key}' not present")

        for key, sub in list(common_props.items()) + list(fields.items()) + list(optional_fields.items()):
            if key in obj:
                _check_value(sub, obj[key], key, errors)
        for key in obj:
            if key not in common_props and key not in fields and key not in optional_fields:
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


_PROVIDER_DEFAULTS: Dict[str, Tuple[str, str, Tuple[str, ...]]] = {
    "openai": ("https://api.openai.com/v1", "gpt-4o-mini", ("OPENAI_API_KEY",)),
    "gemini": (
        "https://generativelanguage.googleapis.com/v1beta/openai",
        "gemini-3.5-flash-lite",
        ("GEMINI_API_KEY", "GOOGLE_API_KEY"),
    ),
    "openrouter": (
        "https://openrouter.ai/api/v1",
        "z-ai/glm-5.3",
        ("OPENROUTER_API_KEY",),
    ),
    "groq": ("https://api.groq.com/openai/v1", "openai/gpt-oss-120b", ("GROQ_API_KEY",)),
    "deepseek": ("https://api.deepseek.com/v1", "deepseek-chat", ("DEEPSEEK_API_KEY",)),
    "nvidia": (
        "https://integrate.api.nvidia.com/v1",
        "meta/llama-3.3-70b-instruct",
        ("NVIDIA_API_KEY",),
    ),
    "anthropic": ("https://api.anthropic.com/v1", "claude-3-5-sonnet-latest", ("ANTHROPIC_API_KEY",)),
}
_LOCAL_MODES = ("local", "brain", "ollama", "lmstudio", "vllm")
_API_MODES = ("api", *_PROVIDER_DEFAULTS.keys())


def _resolve_api_provider(mode: str) -> Tuple[str, str, Optional[str]]:
    """Resolve (base_url, default_model, env_api_key) for cloud API modes."""
    if mode in _PROVIDER_DEFAULTS:
        url, default_model, key_vars = _PROVIDER_DEFAULTS[mode]
        for var in key_vars:
            val = os.environ.get(var, "").strip()
            if val:
                return url, default_model, val
        return url, default_model, None

    # Generic 'api' mode: auto-detect from whichever provider API key is set.
    for _prov, (url, default_model, key_vars) in _PROVIDER_DEFAULTS.items():
        for var in key_vars:
            val = os.environ.get(var, "").strip()
            if val:
                return url, default_model, val
    return "https://api.openai.com/v1", "gpt-4o-mini", None


class LLMClient:
    """Shared LLM client supporting:
    - 'mock': offline deterministic mode
    - 'local' (or 'brain'/'ollama'/'lmstudio'/'vllm'): local OpenAI-compatible server
    - 'api' (or 'openai'/'gemini'/'openrouter'/'groq'/'deepseek'/'anthropic'): cloud API models
    """

    def __init__(
        self,
        mode: Optional[str] = None,
        base_url: Optional[str] = None,
        model: Optional[str] = None,
        api_key: Optional[str] = None,
        timeout: Optional[int] = None,
        schema_registry: Optional[SchemaRegistry] = None,
        transport: Optional[Transport] = None,
        mock_responses: Optional[Sequence[Any]] = None,
    ):
        resolved = (mode or os.environ.get("NEUROPWN_LLM_MODE") or "mock").strip().lower()
        allowed_modes = ("mock", *_LOCAL_MODES, *_API_MODES)
        if resolved not in allowed_modes:
            raise LLMError(
                f"unknown NEUROPWN_LLM_MODE '{resolved}' "
                "(expected mock|local|api|openai|gemini|openrouter|groq|deepseek|nvidia|anthropic)"
            )
        self.provider = resolved
        if resolved == "mock":
            self.mode = "mock"
            default_url = "http://localhost:11434/v1"
            default_model = "qwen2.5:14b"
            resolved_key: Optional[str] = "local"
        elif resolved in _LOCAL_MODES:
            self.mode = "local"
            default_url = (
                "http://localhost:1234/v1" if resolved == "lmstudio"
                else "http://localhost:8000/v1" if resolved == "vllm"
                else "http://localhost:11434/v1"
            )
            default_model = "qwen2.5:14b"
            resolved_key = "local"
        else:
            self.mode = "api"
            default_url, default_model, env_key = _resolve_api_provider(resolved)
            resolved_key = env_key

        raw_url = (
            base_url or os.environ.get("NEUROPWN_LLM_BASE_URL") or default_url
        ).rstrip("/")
        if raw_url.endswith("/chat/completions"):
            raw_url = raw_url[: -len("/chat/completions")].rstrip("/")
        self.base_url = raw_url
        self.model = model or os.environ.get("NEUROPWN_LLM_MODEL") or default_model
        explicit_key = (api_key or os.environ.get("NEUROPWN_LLM_API_KEY") or "").strip()
        self.api_key = explicit_key or (resolved_key or "")
        if self.mode == "api" and not self.api_key and transport is None:
            raise LLMError(
                f"API key required for NEUROPWN_LLM_MODE='{resolved}'. "
                "Set NEUROPWN_LLM_API_KEY (or OPENAI_API_KEY / GEMINI_API_KEY / "
                "OPENROUTER_API_KEY / GROQ_API_KEY / DEEPSEEK_API_KEY / "
                "NVIDIA_API_KEY / ANTHROPIC_API_KEY)."
            )
        if timeout is None:
            raw_timeout = os.environ.get("NEUROPWN_LLM_TIMEOUT", "").strip()
            if raw_timeout:
                try:
                    timeout = int(raw_timeout)
                except ValueError as exc:
                    raise LLMError(
                        f"invalid NEUROPWN_LLM_TIMEOUT {raw_timeout!r}: must be an integer"
                    ) from exc
            else:
                timeout = 90
        if int(timeout) < 1:
            raise LLMError(f"invalid LLM timeout {timeout!r}: must be >= 1")
        self.timeout = int(timeout)
        self.schemas = schema_registry or SchemaRegistry()
        self.transport = transport
        self._mock_queue: List[Any] = list(mock_responses or [])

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
        is_anthropic = (
            self.provider == "anthropic"
            or "api.anthropic.com" in self.base_url.lower()
        )
        if is_anthropic:
            return self._http_anthropic(system_prompt, messages, temperature)

        def _send(use_json_format: bool) -> Dict[str, Any]:
            body: Dict[str, Any] = {
                "model": self.model,
                "temperature": temperature,
                "messages": [{"role": "system", "content": system_prompt}] + messages,
            }
            raw_max_tokens = os.environ.get("NEUROPWN_LLM_MAX_TOKENS", "").strip()
            if raw_max_tokens.isdigit() and int(raw_max_tokens) > 0:
                body["max_tokens"] = int(raw_max_tokens)
            elif "openrouter.ai" in self.base_url.lower():
                body["max_tokens"] = 4096
            if use_json_format:
                body["response_format"] = {"type": "json_object"}
            headers = {
                "Content-Type": "application/json",
                "User-Agent": "NeuroPwn/0.1",
            }
            if self.api_key:
                headers["Authorization"] = f"Bearer {self.api_key}"
            raw_body = json.dumps(body).encode("utf-8")
            url = self.base_url + "/chat/completions"
            return _urlopen_json_with_retries(
                lambda: urllib.request.Request(
                    url, data=raw_body, headers=dict(headers), method="POST"
                ),
                timeout=self.timeout,
            )

        try:
            payload = _send(json_mode)
        except urllib.error.HTTPError as exc:
            err_body = ""
            try:
                err_body = exc.read().decode("utf-8", errors="replace")[:300]
            except (OSError, ValueError):
                err_body = ""
            err_low = err_body.lower()
            if json_mode and exc.code == 400 and (
                "response_format" in err_low or "json" in err_low
            ):
                try:
                    payload = _send(False)
                except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, OSError) as exc2:
                    raise LLMConnectionError(
                        f"{self.mode} LLM endpoint error ({self.base_url}): {exc2}"
                    ) from exc2
            else:
                detail = f" — {err_body}" if err_body else ""
                raise LLMConnectionError(
                    f"{self.mode} LLM HTTP {exc.code} ({self.base_url}): {exc.reason}{detail}"
                ) from exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise LLMConnectionError(
                f"{self.mode} LLM endpoint unreachable ({self.base_url}): {exc}. "
                f"Verify the endpoint/API key or set NEUROPWN_LLM_MODE=mock."
            ) from exc
        try:
            content = payload["choices"][0]["message"]["content"] or ""
        except (KeyError, IndexError, TypeError) as exc:
            raise LLMConnectionError(f"unexpected /chat/completions response: {exc}") from exc
        return content, dict(payload.get("usage") or {})

    def _http_anthropic(self, system_prompt: str, messages: List[Dict[str, str]],
                        temperature: float) -> Tuple[str, Dict[str, Any]]:
        endpoint = (
            self.base_url + "/messages"
            if self.base_url.endswith("/v1")
            else self.base_url + "/v1/messages"
        )
        body = {
            "model": self.model,
            "max_tokens": 4096,
            "temperature": temperature,
            "system": system_prompt,
            "messages": messages,
        }
        raw_body = json.dumps(body).encode("utf-8")
        headers = {
            "Content-Type": "application/json",
            "User-Agent": "NeuroPwn/0.1",
            "x-api-key": self.api_key,
            "anthropic-version": "2023-06-01",
        }
        try:
            payload = _urlopen_json_with_retries(
                lambda: urllib.request.Request(
                    endpoint, data=raw_body, headers=dict(headers), method="POST"
                ),
                timeout=self.timeout,
            )
        except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, OSError) as exc:
            raise LLMConnectionError(
                f"Anthropic API error ({endpoint}): {exc}"
            ) from exc
        try:
            blocks = payload.get("content") or []
            content = "".join(
                str(b.get("text") or "") for b in blocks if isinstance(b, dict)
            )
        except (AttributeError, TypeError) as exc:
            raise LLMConnectionError(f"unexpected Anthropic response: {exc}") from exc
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
        errors, _warnings = self.schemas.validate(schema_key, obj)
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
