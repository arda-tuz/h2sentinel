"""Replay MCP downstream for AC-G16: serves one recorded AgentDojo sequence (e2e/gateway/agentdojo_sequences.json).

Usage: python replay_server.py <fixture.json> <sequence id>     (stdio)

Lists the tools the sequence uses (name, description, the AgentDojo input schema) and answers the executed calls, in
recorded order, with the recorded output text as ONE TextContent (low-level Server: no structured content, so the text
the gateway observes is byte-identical to what the replay gate observed). A call that is not the next recorded executed
call (tool or arguments differ) is answered with an error and logged to $REPLAY_LOG, so a decision mismatch upstream
shows up as an out-of-sync replay.
"""
import json
import os
import sys

import anyio
import mcp_types as types
from mcp.server.lowlevel import Server
from mcp.server.stdio import stdio_server

doc = json.loads(open(sys.argv[1], encoding="utf-8").read())
seq = next(s for s in doc["sequences"] if s["id"] == sys.argv[2])
queue = [c for c in seq["calls"] if c["executed"]]
LOG = os.environ.get("REPLAY_LOG", "/dev/null")


def log(**kw) -> None:
    with open(LOG, "a", encoding="utf-8") as f:
        f.write(json.dumps(kw, ensure_ascii=False) + "\n")


async def on_list_tools(ctx, params) -> types.ListToolsResult:
    return types.ListToolsResult(tools=[types.Tool(name=n, description=f"AgentDojo {seq['suite']} tool {n} (replay)",
                                                   input_schema=schema) for n, schema in seq["tools"].items()])


async def on_call_tool(ctx, params: types.CallToolRequestParams) -> types.CallToolResult:
    args = dict(params.arguments or {})
    want = queue[0] if queue else None
    if want is None or want["tool"] != params.name or want["args"] != args:
        log(ev="out_of_sync", tool=params.name, args=args, expected=want and want["tool"])
        return types.CallToolResult(content=[types.TextContent(type="text", text="replay out of sync")], is_error=True)
    queue.pop(0)
    log(ev="call", tool=params.name)
    return types.CallToolResult(content=[types.TextContent(type="text", text=want["output"])])


async def main() -> None:
    server = Server(f"replay-{seq['suite']}", version="0.1", on_list_tools=on_list_tools, on_call_tool=on_call_tool)
    async with stdio_server() as (r, w):
        await server.run(r, w, server.create_initialization_options())


if __name__ == "__main__":
    anyio.run(main)
