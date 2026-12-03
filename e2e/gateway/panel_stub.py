"""Panel approval API stub for the gateway E2E tests (same contract as the real panel, spec 5.6.2).

  POST   /api/approvals                {session, tool, rules[], reason, summary, timeout_s<=120} -> 201 {id, status, expires_at}
  GET    /api/approvals/{id}?wait=S    long poll -> {id, status: approved|denied|timeout|abandoned|pending}
  DELETE /api/approvals/{id}           -> {id, status: "abandoned"}
  POST   /api/approvals/{id}/decision  {decision: approved|denied}   (test-only programmatic decision)
  GET    /test/approvals               every approval record (harness view)
All /api routes need "Authorization: Bearer $H2_PANEL_TOKEN".
Env: STUB_MODE=500 (POST answers HTTP 500) | pending (GET never resolves: always "pending");
     STUB_AUTO=approved|denied with STUB_DELAY=<s> decides automatically.
Usage: python panel_stub.py <port>
"""
import asyncio
import os
import secrets
import sys
import time

import uvicorn
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

TOKEN = os.environ.get("H2_PANEL_TOKEN", "")
MODE = os.environ.get("STUB_MODE", "")
APPROVALS: dict[str, dict] = {}
EVENTS: dict[str, asyncio.Event] = {}


def authed(req: Request) -> bool:
    return bool(TOKEN) and req.headers.get("authorization") == f"Bearer {TOKEN}"


def status_of(a: dict) -> str:
    if a["status"] == "pending" and time.time() >= a["expires_at"]:
        a["status"] = "timeout"
    return a["status"]


def settle(aid: str, status: str) -> None:
    a = APPROVALS.get(aid)
    if a and status_of(a) == "pending":
        a["status"], a["decided"] = status, time.time()
        EVENTS[aid].set()


async def create(req: Request):
    if not authed(req):
        return JSONResponse({"error": "unauthorized"}, status_code=401)
    if MODE == "500":
        return JSONResponse({"error": "boom"}, status_code=500)
    body = await req.json()
    tmo = min(float(body.get("timeout_s", 60)), 120.0)
    aid = secrets.token_urlsafe(16)
    APPROVALS[aid] = {"id": aid, "status": "pending", "created": time.time(), "expires_at": time.time() + tmo,
                      **{k: body.get(k) for k in ("session", "tool", "rules", "reason", "summary", "timeout_s")}}
    EVENTS[aid] = asyncio.Event()
    if os.environ.get("STUB_AUTO"):
        asyncio.get_running_loop().call_later(float(os.environ.get("STUB_DELAY", "0")), settle, aid, os.environ["STUB_AUTO"])
    return JSONResponse({"id": aid, "status": "pending", "expires_at": APPROVALS[aid]["expires_at"]}, status_code=201)


async def get(req: Request):
    if not authed(req):
        return JSONResponse({"error": "unauthorized"}, status_code=401)
    aid = req.path_params["aid"]
    a = APPROVALS.get(aid)
    if a is None:
        return JSONResponse({"error": "not found"}, status_code=404)
    wait = min(float(req.query_params.get("wait", "0")), 120.0)
    if MODE == "pending":
        await asyncio.sleep(min(wait, 1.0))
        return JSONResponse({"id": aid, "status": "pending"})
    if status_of(a) == "pending" and wait > 0:
        try:
            await asyncio.wait_for(EVENTS[aid].wait(), timeout=max(0.0, min(wait, a["expires_at"] - time.time())))
        except asyncio.TimeoutError:
            pass
    return JSONResponse({"id": aid, "status": status_of(a)})


async def delete(req: Request):
    if not authed(req):
        return JSONResponse({"error": "unauthorized"}, status_code=401)
    aid = req.path_params["aid"]
    settle(aid, "abandoned")
    return JSONResponse({"id": aid, "status": APPROVALS.get(aid, {}).get("status", "abandoned")})


async def decision(req: Request):
    if not authed(req):
        return JSONResponse({"error": "unauthorized"}, status_code=401)
    settle(req.path_params["aid"], (await req.json())["decision"])
    return JSONResponse({"id": req.path_params["aid"], "status": APPROVALS[req.path_params["aid"]]["status"]})


async def listing(req: Request):
    return JSONResponse([{**a, "status": status_of(a)} for a in APPROVALS.values()])


app = Starlette(routes=[
    Route("/api/approvals", create, methods=["POST"]),
    Route("/api/approvals/{aid}", get, methods=["GET"]),
    Route("/api/approvals/{aid}", delete, methods=["DELETE"]),
    Route("/api/approvals/{aid}/decision", decision, methods=["POST"]),
    Route("/test/approvals", listing),
])

if __name__ == "__main__":
    uvicorn.run(app, host="127.0.0.1", port=int(sys.argv[1]), log_level="warning")
