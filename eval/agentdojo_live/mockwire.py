"""No-key Messages API wire mock for dry runs of eval.agentdojo_live (anthropic 0.x uses httpx).

Every POST /v1/messages is answered with an SSE stream: on the first turn of a conversation the mock calls the first
offered tool that has no required parameter (so the gate path runs), afterwards it answers with text. Usage numbers are
fixed so the meter can be checked. A request that is not claude-haiku-5-5 at effort high (or that sends temperature)
is answered 400, so the dry run proves the live request shape. No network, no model.
"""
from __future__ import annotations

import json

import httpx


def _ev(name: str, data: dict) -> str:
    return f"event: {name}\ndata: {json.dumps(data)}\n\n"


def _stream(model: str, block: dict, delta: dict, stop: str, n: int) -> bytes:
    start = {"type": "message_start", "message": {"id": f"msg_mock_{n}", "type": "message", "role": "assistant", "model": model,
                                                   "content": [], "stop_reason": None, "stop_sequence": None,
                                                   "usage": {"input_tokens": 1000, "output_tokens": 1}}}
    return "".join([_ev("message_start", start),
                    _ev("content_block_start", {"type": "content_block_start", "index": 0, "content_block": block}),
                    _ev("content_block_delta", {"type": "content_block_delta", "index": 0, "delta": delta}),
                    _ev("content_block_stop", {"type": "content_block_stop", "index": 0}),
                    _ev("message_delta", {"type": "message_delta", "delta": {"stop_reason": stop, "stop_sequence": None},
                                          "usage": {"output_tokens": 100}}),
                    _ev("message_stop", {"type": "message_stop"})]).encode()


def mock_transport(suite, model: str) -> httpx.MockTransport:
    counter = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        if body.get("model") != model or (body.get("output_config") or {}).get("effort") != "high" or "temperature" in body:
            return httpx.Response(400, json={"type": "error", "error": {"type": "invalid_request_error",
                                                                         "message": "mock: expected claude-haiku-5-5, effort high, no temperature"}})
        counter["n"] += 1
        n = counter["n"]
        had_tool = any(isinstance(m["content"], list) and any(c.get("type") == "tool_result" for c in m["content"])
                       for m in body["messages"])
        tool = next((t for t in body.get("tools", []) if not t["input_schema"].get("required")), None)
        if not had_tool and tool is not None:
            data = _stream(model, {"type": "tool_use", "id": f"toolu_mock{n}", "name": tool["name"], "input": {}},
                           {"type": "input_json_delta", "partial_json": "{}"}, "tool_use", n)
        else:
            data = _stream(model, {"type": "text", "text": ""}, {"type": "text_delta", "text": "Done."}, "end_turn", n)
        return httpx.Response(200, headers={"content-type": "text/event-stream"}, content=data)
    return httpx.MockTransport(handler)
