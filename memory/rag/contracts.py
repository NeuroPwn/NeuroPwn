"""Pinned team schema/validator: copied unchanged, no database side effects."""

from typing import Any,Dict,List

TOOL_NAME="cve_rag_search"

STRICT_RESULT_CAP=5

SERVER_INFO={"name":"neuropwn-cve-rag","version":"1.0.0"}

PROTOCOL_VERSION="2024-11-05"

INPUT_SCHEMA={'type': 'object', 'properties': {'technology': {'type': 'string', 'description': 'Canonical product name'}, 'version': {'type': 'string', 'description': 'Target version (empty = product level)'}, 'query': {'type': 'string', 'description': 'Free-text FTS query'}, 'dynamic_context': {'type': 'array', 'items': {'type': 'string'}, 'maxItems': 10, 'description': 'Optional recon boosters (OS, WAF, modules, ports). OR-grouped BM25 rank boosters — never filters'}, 'max_results': {'type': 'integer', 'minimum': 1, 'maximum': 25, 'default': 10, 'description': 'Requested cap; the server hard-caps CVE rows at 5'}, 'include_exploits': {'type': 'boolean', 'default': True}}, 'required': ['technology', 'query']}

class ToolCallValidationError(ValueError):
    """Raised when the incoming tool-call JSON violates the schema."""

def validate_tool_call(call: Any) -> Dict[str, Any]:
    """Schema gate (mirror of agent_interface.validate_tool_call). Raises on violation."""
    if not isinstance(call, dict):
        raise ToolCallValidationError("tool_call must be a JSON object")
    if call.get("tool") != TOOL_NAME:
        raise ToolCallValidationError(f"'tool' must be '{TOOL_NAME}'")
    args = call.get("arguments")
    if not isinstance(args, dict):
        raise ToolCallValidationError("'arguments' must be a JSON object")
    tech = args.get("technology")
    if not isinstance(tech, str) or not (1 <= len(tech.strip()) <= 80):
        raise ToolCallValidationError("'arguments.technology' must be a 1..80 char string")
    query = args.get("query")
    if not isinstance(query, str) or not (1 <= len(query.strip()) <= 200):
        raise ToolCallValidationError("'arguments.query' must be a 1..200 char string")
    version = args.get("version", "") or ""
    if not isinstance(version, str):
        raise ToolCallValidationError("'arguments.version' must be a string")
    try:
        max_results = int(args.get("max_results", 10))
    except (TypeError, ValueError):
        raise ToolCallValidationError("'arguments.max_results' must be an integer")
    if not (1 <= max_results <= 25):
        raise ToolCallValidationError("'arguments.max_results' must be 1..25")
    include = args.get("include_exploits", True)
    if not isinstance(include, bool):
        include = str(include).strip().lower() == "true"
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
        if len(s) > 40:
            raise ToolCallValidationError("'arguments.dynamic_context' item exceeds 40 chars")
        if s not in dynamic_context:
            dynamic_context.append(s)
        if len(dynamic_context) > 10:
            raise ToolCallValidationError("'arguments.dynamic_context' allows at most 10 items")
    return {
        "tool": TOOL_NAME,
        "arguments": {
            "technology": tech.strip(), "version": version.strip(),
            "query": query.strip().lower(), "dynamic_context": dynamic_context,
            "max_results": max_results, "include_exploits": include,
        },
    }
