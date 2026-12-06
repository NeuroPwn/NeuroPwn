"""Read-only Model Context Protocol (MCP) JSON-RPC 2.0 adapter over PersistentIntelligenceService."""
from __future__ import annotations

import json
import math
import re
import sys
from typing import Any, TextIO

from . import __version__
from .validation import QUERY_MODES
from .retrieval.query import Evidence
from .service import PersistentIntelligenceService

_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")

TOOLS: list[dict[str, Any]] = [
    {
        "name": "intelligence_query",
        "description": (
            "Read-only hybrid/weighted/adaptive/keyword/semantic retrieval over offline authoritative cybersecurity sources "
            "(MITRE CWE, OWASP ASVS, OWASP Cheat Sheets, CVE, NVD, CISA KEV). Returns sufficiency-gated provenance-bearing "
            "excerpts with exposure always marked 'unknown'."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "text": {"type": "string", "minLength": 1, "maxLength": 16384},
                "source_ids": {"type": "array", "items": {"type": "string"}},
                "types": {"type": "array", "items": {"type": "string"}},
                "mode": {"type": "string", "enum": ["fts", "semantic", "hybrid", "weighted_hybrid", "adaptive"]},
                "top_k": {"type": "integer", "minimum": 1, "maximum": 20},
                "trust_tiers": {"type": "array", "items": {"type": "string"}},
                "rerank": {"type": "boolean"},
            },
            "required": ["text"],
            "additionalProperties": False,
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "intelligence_cve_lookup",
        "description": (
            "Read-only exact CVE identifier lookup returning independent source assertions, CVSS metrics, "
            "weaknesses, affected CPE/version evidence, KEV status, and explicit limitations."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "cve_id": {"type": "string", "pattern": r"^CVE-\d{4}-\d{4,}$"},
                "source_ids": {"type": "array", "items": {"type": "string"}},
            },
            "required": ["cve_id"],
            "additionalProperties": False,
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "intelligence_resolve_citation",
        "description": (
            "Verify that an Evidence item matches the active frozen snapshot text, SHA-256 hash, "
            "document ID, snapshot ID, license, source URL, and revision."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "evidence": {
                    "type": "object",
                    "properties": {
                        "document_id": {"type": "string"},
                        "chunk_id": {"type": "string"},
                        "title": {"type": "string"},
                        "source_url": {"type": "string"},
                        "source_revision": {"type": "string"},
                        "excerpt": {"type": "string"},
                        "rank": {"type": "integer"},
                        "retrieval_method": {"type": "string"},
                        "license": {"type": "string"},
                        "content_hash": {"type": "string"},
                        "snapshot_id": {"type": "string"},
                        "section": {"type": "string"},
                        "source_id": {"type": "string"},
                        "rrf_score": {"type": ["number", "null"]},
                        "trust_tier": {"type": "string"},
                        "rerank_score": {"type": ["number", "null"]},
                        "provenance": {"type": "object"},
                    },
                    "required": [
                        "document_id",
                        "chunk_id",
                        "title",
                        "source_url",
                        "source_revision",
                        "excerpt",
                        "rank",
                        "retrieval_method",
                        "license",
                        "content_hash",
                        "snapshot_id",
                        "section",
                        "source_id",
                    ],
                    "additionalProperties": False,
                }
            },
            "required": ["evidence"],
            "additionalProperties": False,
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "intelligence_health",
        "description": "Inspect read-only service health, active index generation, memory footprint, and counters.",
        "inputSchema": {
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "intelligence_product_evidence",
        "description": (
            "Read-only structured product and version applicability lookup against CVE/NVD/OSV/GHSA ranges. "
            "Distinguishes affected, not_affected, potentially_affected, and unknown without asserting target exposure."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "product": {"type": "string", "minLength": 1, "maxLength": 256},
                "version": {"type": "string", "minLength": 1, "maxLength": 128},
                "cve_id": {"type": "string", "pattern": r"^CVE-\d{4}-\d{4,}$"},
                "ecosystem": {"type": "string", "minLength": 1, "maxLength": 64},
                "limit": {"type": "integer", "minimum": 1, "maximum": 50},
            },
            "required": ["product"],
            "additionalProperties": False,
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "intelligence_related_evidence",
        "description": (
            "Read-only bounded traversal over documented evidence graph relationships (CVE, CWE, CAPEC, ATT&CK, KEV, "
            "product, advisory, control, guidance) with source provenance. Never infers edges from similarity."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "identifier": {"type": "string", "minLength": 1, "maxLength": 256},
                "depth": {"type": "integer", "minimum": 1, "maximum": 3},
                "limit": {"type": "integer", "minimum": 1, "maximum": 100},
            },
            "required": ["identifier"],
            "additionalProperties": False,
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "intelligence_source_coverage",
        "description": (
            "Inspect read-only active snapshot versions, document/CVE/KEV/EPSS/advisory/graph counts, "
            "and disabled source status."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
]

_ALLOWED_TOOL_NAMES = {tool["name"] for tool in TOOLS}


def _jsonrpc_error(request_id: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": request_id, "error": {"code": code, "message": message}}


def _tool_result(payload: dict[str, Any], is_error: bool = False) -> dict[str, Any]:
    return {
        "content": [{"type": "text", "text": json.dumps(payload, ensure_ascii=True)}],
        "structuredContent": payload,
        "isError": is_error,
    }


def _validate_str_list(value: Any, name: str) -> list[str] | None:
    if value is None:
        return None
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise InvalidToolArguments(f"{name} must be a list of strings")
    return value


_STR_EVIDENCE_FIELDS = (
    "document_id",
    "chunk_id",
    "title",
    "source_url",
    "source_revision",
    "excerpt",
    "retrieval_method",
    "license",
    "content_hash",
    "snapshot_id",
    "section",
    "source_id",
)


def _validate_evidence_payload(raw_ev: dict[str, Any]) -> Evidence:
    allowed_fields = set(Evidence.__dataclass_fields__)
    required_fields = allowed_fields - {"rrf_score", "trust_tier", "rerank_score", "provenance"}
    if set(raw_ev) - allowed_fields or not required_fields.issubset(raw_ev):
        raise InvalidToolArguments("Invalid Evidence fields")
    for field_name in _STR_EVIDENCE_FIELDS:
        if not isinstance(raw_ev[field_name], str):
            raise InvalidToolArguments(f"Evidence.{field_name} must be a string")
    if "trust_tier" in raw_ev and not isinstance(raw_ev["trust_tier"], str):
        raise InvalidToolArguments("Evidence.trust_tier must be a string")
    rank_val = raw_ev["rank"]
    if "provenance" in raw_ev and not isinstance(raw_ev["provenance"], dict):
        raise InvalidToolArguments("Evidence.provenance must be an object")
    if isinstance(rank_val, bool) or not isinstance(rank_val, int):
        raise InvalidToolArguments("Evidence.rank must be an integer")
    for score_field in ("rrf_score", "rerank_score"):
        if score_field in raw_ev and raw_ev[score_field] is not None:
            score_val = raw_ev[score_field]
            if isinstance(score_val, bool) or not isinstance(score_val, (int, float)) or not math.isfinite(float(score_val)):
                raise InvalidToolArguments(f"Evidence.{score_field} must be a finite number or null")
    return Evidence(**raw_ev)


class InvalidToolArguments(ValueError):
    """A client argument failure, distinct from an operational backend failure."""


class ReadOnlyMCPServer:
    """Strictly read-only MCP tool router backed by PersistentIntelligenceService."""

    def __init__(self, service: PersistentIntelligenceService, *, owns_service: bool = False) -> None:
        self._service = service
        self._owns_service = owns_service
        self._shutdown_complete = False
        self.protocol_version: str | None = None
        self.initialized = False

    @property
    def tools(self) -> list[dict[str, Any]]:
        return TOOLS

    def _wait_ready(self) -> None:
        wait_ready = getattr(self._service, "wait_until_ready", None)
        if callable(wait_ready):
            wait_ready()

    def call_tool(self, name: str, arguments: dict[str, Any] | None) -> dict[str, Any]:
        if name not in _ALLOWED_TOOL_NAMES:
            raise KeyError(f"Unknown or forbidden tool: {name}")
        args = {} if arguments is None else arguments
        if not isinstance(args, dict):
            raise InvalidToolArguments("Tool arguments must be a JSON object")

        if name == "intelligence_health":
            if args:
                raise InvalidToolArguments("intelligence_health accepts no arguments")
            return self._service.health()

        if name == "intelligence_query":
            unexpected = set(args) - {"text", "source_ids", "types", "mode", "top_k", "trust_tiers", "rerank"}
            text_val = args.get("text")
            if unexpected or not isinstance(text_val, str) or not text_val.strip() or len(text_val.encode("utf-8")) > 16384:
                raise InvalidToolArguments("Invalid intelligence_query arguments")
            source_ids = _validate_str_list(args.get("source_ids"), "source_ids")
            types = _validate_str_list(args.get("types"), "types")
            trust_tiers = _validate_str_list(args.get("trust_tiers"), "trust_tiers")
            mode = args.get("mode", "hybrid")
            top_k = args.get("top_k", 5)
            rerank = args.get("rerank")
            if not isinstance(mode, str) or mode not in QUERY_MODES or isinstance(top_k, bool) or not isinstance(top_k, int) or not 1 <= top_k <= 20:
                raise InvalidToolArguments("Invalid mode or top_k")
            if rerank is not None and not isinstance(rerank, bool):
                raise InvalidToolArguments("rerank must be boolean")
            self._wait_ready()
            return self._service.query(
                text_val,
                source_ids=source_ids,
                types=types,
                mode=mode,
                top_k=top_k,
                trust_tiers=trust_tiers,
                rerank=rerank,
            ).to_dict()

        if name == "intelligence_cve_lookup":
            unexpected = set(args) - {"cve_id", "source_ids"}
            cve_id = args.get("cve_id")
            if unexpected or not isinstance(cve_id, str) or not _CVE_RE.fullmatch(cve_id.strip().upper()):
                raise InvalidToolArguments("Valid CVE identifier required (CVE-YYYY-NNNN)")
            source_ids = _validate_str_list(args.get("source_ids"), "source_ids")
            self._wait_ready()
            return self._service.lookup_cve(cve_id, source_ids=source_ids).to_dict()

        if name == "intelligence_resolve_citation":
            unexpected = set(args) - {"evidence"}
            raw_ev = args.get("evidence")
            if unexpected or not isinstance(raw_ev, dict):
                raise InvalidToolArguments("Invalid intelligence_resolve_citation arguments")
            ev = _validate_evidence_payload(raw_ev)
            self._wait_ready()
            return {"valid": self._service.resolve(ev), "chunk_id": ev.chunk_id}

        if name == "intelligence_product_evidence":
            unexpected = set(args) - {"product", "version", "cve_id", "ecosystem", "limit"}
            product = args.get("product")
            if unexpected or not isinstance(product, str) or not product.strip() or len(product) > 256:
                raise InvalidToolArguments("Valid product name (1..256 chars) required")
            version = args.get("version")
            cve_id = args.get("cve_id")
            ecosystem = args.get("ecosystem")
            limit = args.get("limit", 20)
            if version is not None and (not isinstance(version, str) or not version.strip() or len(version) > 128):
                raise InvalidToolArguments("version must be a non-empty string (<=128 chars)")
            if cve_id is not None and (not isinstance(cve_id, str) or not _CVE_RE.fullmatch(cve_id.strip().upper())):
                raise InvalidToolArguments("Invalid cve_id format")
            if ecosystem is not None and (not isinstance(ecosystem, str) or not ecosystem.strip() or len(ecosystem) > 64):
                raise InvalidToolArguments("ecosystem must be a non-empty string (<=64 chars)")
            if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 50:
                raise InvalidToolArguments("limit must be an integer between 1 and 50")
            self._wait_ready()
            return self._service.product_evidence(
                product, version=version, cve_id=cve_id, ecosystem=ecosystem, limit=limit
            )

        if name == "intelligence_related_evidence":
            unexpected = set(args) - {"identifier", "depth", "limit"}
            identifier = args.get("identifier")
            if unexpected or not isinstance(identifier, str) or not identifier.strip() or len(identifier) > 256:
                raise InvalidToolArguments("Valid identifier (1..256 chars) required")
            depth = args.get("depth", 1)
            limit = args.get("limit", 25)
            if isinstance(depth, bool) or not isinstance(depth, int) or isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= depth <= 3 or not 1 <= limit <= 100:
                raise InvalidToolArguments("depth and limit must be bounded integers")
            self._wait_ready()
            return self._service.related_evidence(identifier, depth=depth, limit=limit)

        if name == "intelligence_source_coverage":
            if args:
                raise InvalidToolArguments("intelligence_source_coverage accepts no arguments")
            self._wait_ready()
            return self._service.source_coverage()

        raise KeyError(f"Unknown or forbidden tool: {name}")

    def handle_jsonrpc(self, request: dict[str, Any]) -> dict[str, Any] | None:
        if not isinstance(request, dict) or request.get("jsonrpc") != "2.0" or not isinstance(request.get("method"), str):
            return _jsonrpc_error(request.get("id") if isinstance(request, dict) else None, -32600, "Invalid Request")
        req_id = request.get("id")
        method = request["method"]
        # JSON-RPC notifications never receive responses, including unknown methods.
        if "id" not in request:
            if method == "notifications/initialized" and self.protocol_version is not None:
                self.initialized = True
            return None
        if isinstance(req_id, bool) or not isinstance(req_id, (str, int)):
            return _jsonrpc_error(None, -32600, "Invalid Request id")
        params = request.get("params", {})
        if not isinstance(params, dict):
            return _jsonrpc_error(req_id, -32602, "Invalid params")

        if method.startswith("notifications/"):
            return _jsonrpc_error(req_id, -32600, "Notifications must not include an id")
        if method == "initialize":
            self.protocol_version = params.get("protocolVersion") if params.get("protocolVersion") in ("2024-11-05", "2025-03-26", "2025-06-18") else "2025-06-18"
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": self.protocol_version,
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {"name": "neuropwn-intelligence-readonly", "version": __version__},
                },
            }
        if method == "ping":
            return {"jsonrpc": "2.0", "id": req_id, "result": {}}
        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}
        if method == "tools/call":
            if not isinstance(params, dict) or not isinstance(params.get("name"), str):
                return _jsonrpc_error(req_id, -32602, "Invalid params")
            tool_name = params["name"]
            if tool_name not in _ALLOWED_TOOL_NAMES:
                return _jsonrpc_error(req_id, -32601, "Tool not found or disabled by read-only policy")
            try:
                payload = self.call_tool(tool_name, params.get("arguments"))
                return {"jsonrpc": "2.0", "id": req_id, "result": _tool_result(payload, is_error=False)}
            except InvalidToolArguments as exc:
                return _jsonrpc_error(req_id, -32602, str(exc))
            except (ValueError, RuntimeError, TimeoutError, KeyError, TypeError, OSError) as exc:
                payload = {"error": {"type": type(exc).__name__, "message": str(exc)}}
                return {"jsonrpc": "2.0", "id": req_id, "result": _tool_result(payload, is_error=True)}
        if method == "shutdown":
            result = self._service.shutdown()
            self._shutdown_complete = True
            return {"jsonrpc": "2.0", "id": req_id, "result": result}
        return _jsonrpc_error(req_id, -32601, "Method not found or disabled by read-only policy")

    def _serve_stdio(self, stdin: TextIO = sys.stdin, stdout: TextIO = sys.stdout) -> None:
        """Process line-delimited JSON-RPC requests until EOF or shutdown."""
        for line in iter(lambda: stdin.readline(1048577), ""):
            if len(line) > 1048576 or len(line.encode("utf-8")) > 1048576:
                while line and not line.endswith("\n"):
                    line = stdin.readline(1048577)
                stdout.write(json.dumps(_jsonrpc_error(None, -32600, "Request byte ceiling exceeded")) + "\n")
                stdout.flush()
                continue
            raw = line.strip()
            if not raw:
                continue
            response: dict[str, Any] | None = None
            try:
                request = json.loads(raw, parse_constant=_reject_constant)
            except (ValueError, RecursionError):
                request = None
                response = _jsonrpc_error(None, -32700, "Parse error")
            else:
                response = self.handle_jsonrpc(request)
            if response is not None:
                stdout.write(json.dumps(response, ensure_ascii=True) + "\n")
                stdout.flush()
            if (
                isinstance(request, dict)
                and request.get("jsonrpc") == "2.0"
                and "id" in request
                and request.get("method") == "shutdown"
                and isinstance(response, dict)
                and "result" in response
            ):
                break


    def serve_stdio(self, stdin: TextIO = sys.stdin, stdout: TextIO = sys.stdout) -> None:
        """Serve one bounded serial session and always release backend resources."""
        try:
            self._serve_stdio(stdin, stdout)
        finally:
            if self._owns_service and not self._shutdown_complete:
                self._service.shutdown()
                self._shutdown_complete = True


def _reject_constant(value: str) -> None:
    raise ValueError(f"Non-JSON number: {value}")
