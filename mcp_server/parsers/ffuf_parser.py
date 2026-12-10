
from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from mcp_server.parsers import ParseContext

MAX_RESULTS = 500
MAX_RAW_CHARS = 5_000_000

_ALLOWED_RESULT_FIELDS = (
    "input", "url", "host", "port", "status", "length", "words", "lines",
    "redirectlocation", "content-type",
)
_ALLOWED_CONFIG_FIELDS = (
    "method", "url", "wordlist", "matchcodes", "filtercodes", "extensions",
)


def parse_ffuf_output(stdout: str, stderr: str, context: ParseContext) -> dict[str, Any]:
    from mcp_server.parsers import ParseError

    raw = stdout.strip()
    if not raw:
        raise ParseError("Empty output where ffuf JSON was expected.")
    if len(raw) > MAX_RAW_CHARS:
        raw = raw[:MAX_RAW_CHARS]
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ParseError(f"Invalid ffuf JSON output: {exc.msg}") from exc
    if not isinstance(parsed, dict):
        raise ParseError("ffuf output must be a JSON object.")

    raw_results = parsed.get("results") or []
    if not isinstance(raw_results, list):
        raise ParseError("ffuf results must be a list.")

    results: list[dict[str, Any]] = []
    for item in raw_results[:MAX_RESULTS]:
        if not isinstance(item, dict):
            continue
        entry: dict[str, Any] = {}
        for key in _ALLOWED_RESULT_FIELDS:
            if key not in item:
                continue
            val = item[key]
            if isinstance(val, (str, int, float)) and not isinstance(val, bool):
                entry[key] = val
            elif key == "input" and isinstance(val, dict):
                clean_input = {
                    str(k): v
                    for k, v in list(val.items())[:10]
                    if isinstance(k, str)
                    and isinstance(v, (str, int, float))
                    and not isinstance(v, bool)
                }
                if clean_input:
                    entry[key] = clean_input
        if entry:
            results.append(entry)

    data: dict[str, Any] = {"results": results, "count": len(raw_results)}

    raw_config = parsed.get("config")
    if isinstance(raw_config, dict):
        config: dict[str, Any] = {}
        for key in _ALLOWED_CONFIG_FIELDS:
            value = raw_config.get(key)
            if isinstance(value, (str, int, float)):
                config[key] = value
            elif isinstance(value, list) and all(isinstance(v, (str, int, float)) for v in value):
                config[key] = value[:20]
        if config:
            data["config"] = config

    return data


__all__ = ["parse_ffuf_output"]
