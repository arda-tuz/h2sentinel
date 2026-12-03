"""Downstream supervisor (spec 5.2.1): one long-lived task per downstream MCP server.

Connects with mcp.Client(mode=auto|legacy), lists and pin-checks the tools, follows tools/list_changed (listen() on
2026-07-28 downstreams, the message handler on handshake-era ones) and restarts lazily after a crash or timeout, with
exponential backoff. The environment of a downstream is the SDK default set (HOME, LOGNAME, PATH, SHELL, TERM, USER)
plus exactly the variables the config gives (AC-G15). A downstream with a `cell` is started inside srt through
h2sentinel.cell after the cell config sha256 matched the launcher's record (spec 5.3); any mismatch or a missing
record means it is not started (fail closed).
"""
from __future__ import annotations

import sys
import time
from typing import Any, Callable

import anyio
import mcp_types as types
from mcp import Client, StdioServerParameters

from h2sentinel import paths

from .config import Downstream as DownstreamCfg
from .pins import Pins

BACKOFF_MAX_S = 30.0


class DownstreamUnavailable(RuntimeError):
    pass


def cell_params(cell: str, command: list[str], env: dict[str, str]) -> StdioServerParameters:
    """srt-wrapped launch (spec 5.3). The launcher-owned record var/cellcfg/<cell>/srt.json + srt.json.sha256 lives
    outside every cell's writable tree; h2sentinel.cell.srt_command re-checks the sha256 before every (re)start and
    raises on a mismatch, so the downstream is not started (fail closed)."""
    from h2sentinel import cell as cellmod  # owner C; deferred import so the gateway runs without it
    cfg = paths.CELLCFG / cell / "srt.json"
    argv = cellmod.srt_command(cfg, paths.PUBLIC / "mitm-ca-cert.pem", command)
    return StdioServerParameters(command=argv[0], args=argv[1:], env=env)


class Downstream:
    def __init__(self, spec: DownstreamCfg, pins: Pins, log: Callable[..., None], connect_timeout: float,
                 call_timeout: float):
        self.name, self.spec, self.pins, self.log = spec.name, spec, pins, log
        self.connect_timeout, self.call_timeout = connect_timeout, call_timeout
        self.client: Client | None = None
        self.tools: dict[str, tuple[types.Tool, str, str]] = {}   # raw name -> (Tool, pin status, live pin)
        self.ready, self.ok = anyio.Event(), False
        self.dead, self.wanted = anyio.Event(), anyio.Event()
        self.failures, self.next_try = 0, 0.0
        self.protocol: str | None = None

    def params(self) -> StdioServerParameters:
        cmd = list(self.spec.command)
        if cmd[0] == "python":
            cmd[0] = sys.executable
        if self.spec.cell:
            return cell_params(self.spec.cell, cmd, dict(self.spec.env))
        return StdioServerParameters(command=cmd[0], args=cmd[1:], env=dict(self.spec.env))

    def mark_dead(self) -> None:
        if not self.dead.is_set():
            self.dead.set()
            self.ready = anyio.Event()
            self.ok = False

    async def run(self) -> None:
        while True:
            await self.wanted.wait()
            self.wanted = anyio.Event()
            self.dead = anyio.Event()
            started = False
            try:
                async with Client(self.params(), mode=self.spec.mode, message_handler=self._legacy_notice) as c, \
                        anyio.create_task_group() as tg:
                    self.client = c
                    self.protocol = c.protocol_version
                    await self.refresh()
                    self.ok = started = True
                    self.failures = 0
                    self.ready.set()
                    self.log(ev="downstream_up", server=self.name, proto=c.protocol_version, tools=len(self.tools))
                    if c.protocol_version == "2026-07-28":
                        tg.start_soon(self._listen)
                    await self.dead.wait()
                    tg.cancel_scope.cancel()
            except BaseException as e:  # noqa: BLE001 - the supervisor survives everything except cancellation
                if isinstance(e, anyio.get_cancelled_exc_class()):
                    raise
                self.log(ev="downstream_error", server=self.name, err=f"{type(e).__name__}: {e}"[:300])
            finally:
                self.client = None
                if not started:
                    self.failures += 1
                    self.next_try = time.monotonic() + min(BACKOFF_MAX_S, 0.5 * 2 ** (self.failures - 1))
                    self.ok = False
                    self.ready.set()            # release waiters with a failure
                else:
                    self.mark_dead()
                self.log(ev="downstream_down", server=self.name, started=started)

    async def _listen(self) -> None:
        try:
            async with self.client.listen(tools_list_changed=True) as sub:
                async for _ in sub:
                    self.log(ev="list_changed", server=self.name, via="listen")
                    await self.refresh()
        except Exception as e:  # noqa: BLE001 - lost subscription = dead downstream
            code = getattr(e, "code", None)
            if code == types.METHOD_NOT_FOUND:      # server without subscriptions/listen (e.g. the low-level Server):
                # not a failure; definition changes are still caught by verify_on_call / verify_on_list
                self.log(ev="listen_unsupported", server=self.name)
                return
            self.log(ev="listen_end", server=self.name, err=type(e).__name__, code=code)
            self.mark_dead()

    async def _legacy_notice(self, msg: Any) -> None:
        if isinstance(msg, types.ToolListChangedNotification) and self.client and self.protocol != "2026-07-28":
            self.log(ev="list_changed", server=self.name, via="message_handler")
            await self.refresh()

    async def refresh(self) -> None:
        if self.client is None:
            raise DownstreamUnavailable(self.name)
        with anyio.fail_after(self.call_timeout):
            tools = (await self.client.list_tools(cache_mode="bypass")).tools
        new = {}
        for t in tools:
            status, live = self.pins.check(self.name, t)
            new[t.name] = (t, status, live)
            if status == "changed" and self.tools.get(t.name, (None, ""))[1] != "changed":
                self.log(ev="pin_changed", server=self.name, tool=t.name, live=live[:12])
        self.tools = new

    async def ensure_up(self) -> None:
        if self.client is None or self.dead.is_set():
            if self.ready.is_set():
                if time.monotonic() < self.next_try:
                    raise DownstreamUnavailable(f"{self.name} in restart backoff")
                self.ready = anyio.Event()
            self.wanted.set()
        with anyio.fail_after(self.connect_timeout):
            await self.ready.wait()
        if not self.ok:
            raise DownstreamUnavailable(self.name)

    async def call(self, tool: str, args: dict) -> types.CallToolResult:
        await self.ensure_up()
        try:
            with anyio.fail_after(self.call_timeout):
                return await self.client.call_tool(tool, args)
        except BaseException as e:  # noqa: BLE001
            if isinstance(e, anyio.get_cancelled_exc_class()):
                raise
            self.log(ev="downstream_call_error", server=self.name, tool=tool, err=type(e).__name__)
            self.mark_dead()            # a hung / crashed process is replaced on the next call
            raise
