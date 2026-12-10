from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .brain import LLMOutputError, extract_json  # noqa: F401  (re-exported contract)

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_AGENTS_DIR = PROJECT_ROOT / "agents"
GUARDRAILS_FILE = "_shared_guardrails.md"

VALID_ROLES = {"orchestrator", "subagent"}


class AgentLoadError(RuntimeError):
    pass


class TurnParseError(LLMOutputError):
    pass


@dataclass
class AgentSpec:
    name: str
    role: str
    description: str
    allowed_tools: List[str]
    output_schema: str
    temperature: float = 0.1
    max_iterations: int = 8
    body: str = ""
    path: Optional[Path] = None
    raw_frontmatter: Dict[str, Any] = field(default_factory=dict)

    @property
    def is_orchestrator(self) -> bool:
        return self.role == "orchestrator"


def _parse_frontmatter(text: str, path: Path) -> Tuple[Dict[str, Any], str]:
    """Split `--- yaml ---\nbody` and parse the restricted YAML subset used by
    CONTRACTS.md section 1: scalar values, folded/literal block scalars, block
    sequences, and inline [a, b] sequences."""
    lines = text.splitlines()
    if not lines or lines[0].strip() != "---":
        raise AgentLoadError(f"{path}: file must start with YAML frontmatter '---'")
    end = None
    for i in range(1, len(lines)):
        if lines[i].strip() == "---":
            end = i
            break
    if end is None:
        raise AgentLoadError(f"{path}: unterminated YAML frontmatter")

    data: Dict[str, Any] = {}
    i = 1
    while i < end:
        line = lines[i]
        if not line.strip() or line.lstrip().startswith("#"):
            i += 1
            continue
        if line[:1].isspace():
            raise AgentLoadError(f"{path}:{i + 1}: unexpected indented line outside a block")
        m = re.match(r"^([A-Za-z_][\w-]*)\s*:\s*(.*)$", line)
        if not m:
            raise AgentLoadError(f"{path}:{i + 1}: cannot parse frontmatter line {line!r}")
        key, rest = m.group(1), m.group(2).strip()
        i += 1

        if rest in (">-", ">", "|-", "|"):
            block: List[str] = []
            while i < end and (lines[i][:1].isspace() or not lines[i].strip()):
                block.append(lines[i].strip() if lines[i].strip() else "")
                i += 1
            joined = " ".join(part for part in (b.strip() for b in block) if part)
            if rest.startswith(">"):
                data[key] = joined
            else:
                data[key] = "\n".join(block).strip("\n")
            continue

        if rest == "":
            items: List[str] = []
            saw_inline = False
            while i < end:
                nxt = lines[i]
                if not nxt.strip():
                    i += 1
                    continue
                if not nxt[:1].isspace():
                    break
                item = nxt.strip()
                if item.startswith("- "):
                    items.append(item[2:].strip().strip("\"'"))
                elif item.startswith("[") and item.endswith("]"):
                    items.extend(_inline_seq(item))
                    saw_inline = True
                else:
                    raise AgentLoadError(f"{path}:{i + 1}: cannot parse list item {item!r}")
                i += 1
            data[key] = items if (items or not saw_inline) else items
            continue

        if rest.startswith("[") and rest.endswith("]"):
            data[key] = _inline_seq(rest)
            continue

        data[key] = rest.strip("\"'")
    body = "\n".join(lines[end + 1:]).strip("\n")
    return data, body


def _inline_seq(raw: str) -> List[str]:
    inner = raw.strip()[1:-1]
    return [p.strip().strip("\"'") for p in inner.split(",") if p.strip()]


class AgentLoader:
    """Loads agent markdown files into AgentSpec and builds their system prompts."""

    def __init__(self, agents_dir: Any = DEFAULT_AGENTS_DIR,
                 guardrails_file: str = GUARDRAILS_FILE):
        self.agents_dir = Path(agents_dir)
        if not self.agents_dir.is_dir():
            raise AgentLoadError(f"agents directory not found: {self.agents_dir}")
        self.guardrails_path = self.agents_dir / guardrails_file
        try:
            self.guardrails = self.guardrails_path.read_text(encoding="utf-8").strip("\n")
        except OSError as exc:
            raise AgentLoadError(
                f"shared guardrails missing ({self.guardrails_path}): {exc}"
            ) from exc
        if not self.guardrails:
            raise AgentLoadError(f"{self.guardrails_path} is empty")
        self._cache: Dict[str, AgentSpec] = {}
        self._tool_schemas: Optional[Dict[str, Dict[str, Any]]] = None

    def list_agents(self) -> List[str]:
        names = []
        for p in sorted(self.agents_dir.glob("*.md")):
            if p.name.startswith("_") or p.name == GUARDRAILS_FILE:
                continue
            names.append(p.stem)
        return names

    def load(self, name: str) -> AgentSpec:
        if name in self._cache:
            return self._cache[name]
        path = self.agents_dir / f"{name}.md"
        if not path.is_file():
            raise AgentLoadError(f"agent definition not found: {path}")
        try:
            text = path.read_text(encoding="utf-8")
        except OSError as exc:
            raise AgentLoadError(f"cannot read {path}: {exc}") from exc
        fm, body = _parse_frontmatter(text, path)
        spec = self._build_spec(name, fm, body, path)
        self._cache[name] = spec
        return spec

    def _build_spec(self, name: str, fm: Dict[str, Any], body: str, path: Path) -> AgentSpec:
        missing = [k for k in ("name", "role", "description", "allowed_tools", "output_schema")
                   if not fm.get(k)]
        if missing:
            raise AgentLoadError(f"{path}: frontmatter missing {missing}")
        role = str(fm["role"])
        if role not in VALID_ROLES:
            raise AgentLoadError(f"{path}: role '{role}' not in {sorted(VALID_ROLES)}")
        tools = fm["allowed_tools"]
        if not isinstance(tools, list) or not all(isinstance(t, str) and t for t in tools):
            raise AgentLoadError(f"{path}: allowed_tools must be a list of non-empty strings")
        try:
            temperature = float(fm.get("temperature", 0.1))
        except (TypeError, ValueError) as exc:
            raise AgentLoadError(f"{path}: temperature must be a number") from exc
        try:
            max_iterations = int(fm.get("max_iterations", 8))
        except (TypeError, ValueError) as exc:
            raise AgentLoadError(f"{path}: max_iterations must be an integer") from exc
        if max_iterations < 1:
            raise AgentLoadError(f"{path}: max_iterations must be >= 1")
        if not body.strip():
            raise AgentLoadError(f"{path}: empty system prompt body")
        return AgentSpec(
            name=str(fm["name"]),
            role=role,
            description=str(fm["description"]).strip(),
            allowed_tools=list(tools),
            output_schema=str(fm["output_schema"]),
            temperature=temperature,
            max_iterations=max_iterations,
            body=body.strip("\n"),
            path=path,
            raw_frontmatter=dict(fm),
        )

    def _load_tool_schemas(self) -> Dict[str, Dict[str, Any]]:
        """Load compact parameter schemas for internal and MCP tools from repo configs."""
        if self._tool_schemas is not None:
            return self._tool_schemas
        schemas: Dict[str, Dict[str, Any]] = {}
        root = self.agents_dir.parent

        internal_path = root / "config" / "internal_tool_schemas.json"
        if internal_path.is_file():
            try:
                raw = json.loads(internal_path.read_text(encoding="utf-8"))
                for name, entry in (raw.get("tools") or {}).items():
                    if not isinstance(entry, dict):
                        continue
                    req = entry.get("request")
                    if isinstance(req, dict):
                        schemas[name] = req
            except (OSError, ValueError, TypeError):
                pass

        manifest_path = root / "mcp_server" / "config" / "tools.jsonl"
        if manifest_path.is_file():
            try:
                for raw_line in manifest_path.read_text(encoding="utf-8").splitlines():
                    line = raw_line.strip()
                    if not line or line.startswith("#"):
                        continue
                    tool_def = json.loads(line)
                    name = tool_def.get("name")
                    if not isinstance(name, str) or not name or tool_def.get("enabled") is False:
                        continue
                    props: Dict[str, Any] = {}
                    required: List[str] = []
                    if isinstance(tool_def.get("profiles"), dict) and tool_def["profiles"]:
                        prof_key = str(tool_def.get("profile_alias") or "profile")
                        props[prof_key] = {
                            "type": "enum",
                            "values": list(tool_def["profiles"].keys()),
                            "default": tool_def.get("default_profile"),
                        }
                    for inp in tool_def.get("inputs") or []:
                        if not isinstance(inp, dict) or not inp.get("name"):
                            continue
                        iname = str(inp["name"])
                        if inp.get("required"):
                            required.append(iname)
                        p: Dict[str, Any] = {"type": inp.get("type")}
                        for opt in ("values", "default", "min", "max", "max_length", "description"):
                            if inp.get(opt) is not None:
                                p[opt] = inp[opt]
                        props[iname] = p
                    schemas[name] = {"required": required, "properties": props}
            except (OSError, ValueError, TypeError):
                pass

        self._tool_schemas = schemas
        return schemas

    def _build_tool_schemas_block(self, allowed_tools: List[str]) -> Optional[str]:
        all_schemas = self._load_tool_schemas()
        matched = [t for t in allowed_tools if t in all_schemas]
        if not matched:
            return None
        lines = ["{"]
        for idx, tool_name in enumerate(matched):
            comma = "," if idx + 1 < len(matched) else ""
            lines.append(
                f"  {json.dumps(tool_name)}: {json.dumps(all_schemas[tool_name], ensure_ascii=False)}{comma}"
            )
        lines.append("}")
        return "\n".join(lines)

    def build_system_prompt(self, spec: AgentSpec) -> str:
        parts = [
            "<system_guardrails>\n"
            f"{self.guardrails}\n"
            "</system_guardrails>",
            "<agent_definition>\n"
            f"{spec.body}\n"
            "</agent_definition>",
        ]
        tool_schemas_block = self._build_tool_schemas_block(spec.allowed_tools)
        if tool_schemas_block:
            parts.append(
                "<allowed_tool_schemas>\n"
                "Exact argument schemas for your allowed_tools (use ONLY these keys):\n"
                f"{tool_schemas_block}\n"
                "</allowed_tool_schemas>"
            )
        if spec.name == "verifier_agent":
            rules_path = self.agents_dir.parent / "verification" / "rules" / "always_rejected.md"
            if rules_path.is_file():
                try:
                    rules_text = rules_path.read_text(encoding="utf-8").strip("\n")
                    if rules_text:
                        parts.append(
                            "<always_rejected_rules>\n"
                            f"{rules_text}\n"
                            "</always_rejected_rules>"
                        )
                except OSError:
                    pass
        return "\n\n".join(parts)


# --------------------------------------------------------------------------- #
# Turn-shape validation (CONTRACTS.md section 2)
# --------------------------------------------------------------------------- #

TOOL_CALL_KEYS = frozenset({"tool", "arguments"})


def parse_turn(text: str, allowed_tools: Optional[List[str]] = None) -> Tuple[str, Dict[str, Any]]:
    """Classify one agent turn. Returns ('tool_call', obj) or ('final_answer', obj);
    raises TurnParseError for anything else (CONTRACTS.md section 2)."""
    obj = extract_json(text or "")
    if obj is None:
        raise TurnParseError("turn contains no parseable JSON object")
    keys = frozenset(obj)
    if keys == TOOL_CALL_KEYS:
        if not isinstance(obj.get("tool"), str) or not obj["tool"]:
            raise TurnParseError("tool call: 'tool' must be a non-empty string")
        if not isinstance(obj.get("arguments"), dict):
            raise TurnParseError("tool call: 'arguments' must be an object")
        if allowed_tools is not None and obj["tool"] not in set(allowed_tools):
            raise TurnParseError(
                f"tool '{obj['tool']}' is not in this agent's allowed_tools "
                f"{sorted(allowed_tools)}"
            )
        return "tool_call", obj
    if isinstance(obj.get("agent"), str) and obj["agent"]:
        return "final_answer", obj
    raise TurnParseError(
        "turn must be exactly one JSON object: a tool call "
        '{"tool": "<name>", "arguments": {...}} or a final answer with an "agent" key'
    )
