# MCP Python SDK Notes (Step 0 Research)

## 1. Pinned Version & Compatibility

- **Package:** `mcp` (official Model Context Protocol Python SDK)
- **PyPI latest stable version checked:** `2.3.0` (`mcp==2.3.0`)
- **Python requirement:** `>=3.10` (project targets `>=3.11`)
- **Bundled async runtime:** `anyio>=4.10` (includes `anyio.pytest_plugin`, so `pytest-asyncio` is not required unless asyncio-specific test features become necessary later).

## 2. Exact Imports Used by NeuroPwn

### Low-level Server (dynamic `list_tools` / `call_tool` over stdio)

```python
import mcp.types as types
from mcp.server.lowlevel import Server
from mcp.server.lowlevel.server import ServerRequestContext
from mcp.server.stdio import stdio_server
```

### MCP Client (`stdio` for tests, `sse` / `streamable_http` for Burp later)

```python
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from mcp.client.sse import sse_client
from mcp.client.streamable_http import streamable_http_client
```

## 3. Minimal Server Snippet (v2.3.0 Low-Level API)

```python
from mcp.server.lowlevel import Server
from mcp.server.lowlevel.server import ServerRequestContext
from mcp.server.stdio import stdio_server
import mcp.types as types


async def handle_list_tools(
    ctx: ServerRequestContext,
    params: types.PaginatedRequestParams | None,
) -> types.ListToolsResult:
    tools = [
        types.Tool(
            name="run_nmap",
            description="Scan one in-scope host",
            input_schema={
                "type": "object",
                "properties": {"target": {"type": "string"}},
                "required": ["target"],
                "additionalProperties": False,
            },
        )
    ]
    return types.ListToolsResult(tools=tools)


async def handle_call_tool(
    ctx: ServerRequestContext,
    params: types.CallToolRequestParams,
) -> types.CallToolResult:
    payload = {"success": True, "tool": params.name}
    return types.CallToolResult(
        content=[types.TextContent(type="text", text='{"success": true}')],
        structured_content=payload,
        is_error=False,
    )


server = Server(
    name="neuropwn-mcp",
    version="0.1.0",
    on_list_tools=handle_list_tools,
    on_call_tool=handle_call_tool,
)

# Running over stdio:
# async with stdio_server() as (read_stream, write_stream):
#     await server.run(read_stream, write_stream, server.create_initialization_options())
```

## 4. Minimal Client Snippets (v2.3.0)

### Stdio Client (subprocess E2E tests)

```python
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

server_params = StdioServerParameters(
    command="python",
    args=["-m", "mcp_server.main", "--mock"],
)

async with stdio_client(server_params) as (read, write):
    async with ClientSession(read, write) as session:
        await session.initialize()
        tools = await session.list_tools()
        result = await session.call_tool("run_nmap", {"target": "127.0.0.1"})
```

### SSE / Streamable HTTP Clients (for Burp Suite Bridge in P06)

```python
from mcp import ClientSession
from mcp.client.sse import sse_client
from mcp.client.streamable_http import streamable_http_client

# SSE transport:
# async with sse_client("http://127.0.0.1:9876/sse", timeout=5.0) as (read, write):
#     async with ClientSession(read, write) as session: ...

# Streamable HTTP transport:
# async with streamable_http_client("http://127.0.0.1:9876/mcp") as (read, write, _):
#     async with ClientSession(read, write) as session: ...
```

## 5. Structured Output Support

- `mcp.types.Tool` supports `output_schema` (serialized JSON alias `outputSchema`).
- `mcp.types.CallToolResult` supports `structured_content` (serialized JSON alias `structuredContent`) alongside `content` (`list[TextContent]`) and `is_error` (`isError`).
- Per MASTER 5.9, `TextContent` containing compact JSON is always returned, and `structured_content` can also be populated with the `ExecutionResult` dict.

## 6. Important v2.3.0 Caveats

1. **No v1 Decorators on `lowlevel.Server`:** Unlike `mcp` v1.x (`@server.list_tools()`, `@server.call_tool()`), `mcp.server.lowlevel.Server` in v2.3.0 registers handlers via constructor arguments `on_list_tools` and `on_call_tool` (or `add_request_handler`).
2. **Snake-case Python Attributes:** Pydantic models in `mcp.types` use Python `snake_case` attributes (`tool.input_schema`, `tool.output_schema`, `result.structured_content`, `result.is_error`) while serializing to camelCase JSON aliases (`inputSchema`, `outputSchema`, `structuredContent`, `isError`).
3. **`get_tool_input_schema` Hook:** `Server(..., get_tool_input_schema=...)` in v2.3.0 is used only for `Mcp-Param-*` header validation on Streamable HTTP; `stdio` `tools/call` still delegates argument validation to `on_call_tool` (matching MASTER 5.10, which requires `INVALID_INPUT` audit records).
4. **Stdio Discipline (Rule S7):** Never call `print()` in `mcp_server/` when running over stdio; stdout carries JSON-RPC frames.
