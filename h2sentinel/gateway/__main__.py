"""python -m h2sentinel.gateway --config configs/gateway.yaml [--http] [--ablation]

stdio (default): one process = one agent session; the session id comes from the env variable named by session_id_env
(H2_SESSION_ID); without it the gateway refuses to start. --http: Streamable HTTP on 127.0.0.1 for single-session tests
only (spec 5.2), sessions identified by X-H2-Session tokens from session_tokens; Host and Origin are checked.
stdout is the protocol channel on stdio; logs go to stderr.
"""
from __future__ import annotations

import argparse
import os
import sys

import anyio


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="h2sentinel.gateway")
    p.add_argument("--config", default=None, help="gateway.yaml (default: configs/gateway.yaml under the repo root)")
    p.add_argument("--http", action="store_true", help="Streamable HTTP mode (tests only)")
    p.add_argument("--ablation", action="store_true", help="allow policy: trifecta_only | provenance_only")
    a = p.parse_args(argv)

    from h2sentinel import paths

    from .config import ConfigError, load
    from .server import Gateway, make_server
    try:
        cfg = load(a.config or paths.CONFIGS / "gateway.yaml")
    except (ConfigError, OSError, ValueError) as e:
        print(f"h2sentinel.gateway: bad config: {e}", file=sys.stderr)
        return 2
    if a.http:
        import uvicorn
        from mcp.server.transport_security import TransportSecuritySettings
        host, port = cfg["http"]["bind"], int(cfg["http"]["port"])
        server = make_server(lambda: Gateway(cfg, mode="http", ablation=a.ablation))
        sec = TransportSecuritySettings(enable_dns_rebinding_protection=True,
                                        allowed_hosts=[f"127.0.0.1:{port}", f"localhost:{port}"],
                                        allowed_origins=[f"http://127.0.0.1:{port}", f"http://localhost:{port}"])
        uvicorn.run(server.streamable_http_app(transport_security=sec, host=host), host=host, port=port, log_level="warning")
        return 0
    sid = os.environ.get(cfg["session_id_env"])
    if not sid:
        print(f"h2sentinel.gateway: ${cfg['session_id_env']} is not set; refusing to start", file=sys.stderr)
        return 2
    server = make_server(lambda: Gateway(cfg, mode="stdio", stdio_sid=sid, ablation=a.ablation))

    async def run() -> None:
        from mcp.server.stdio import stdio_server
        async with stdio_server() as (r, w):
            await server.run(r, w, server.create_initialization_options())

    anyio.run(run)
    return 0


if __name__ == "__main__":
    sys.exit(main())
