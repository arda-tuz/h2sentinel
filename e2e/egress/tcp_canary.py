"""Counts TCP connections (and their first bytes) to HOST:PORT: proves whether the proxy ever dialled an upstream."""
import asyncio
import base64
import json
import sys
import time

HOST, PORT, OUT = sys.argv[1], int(sys.argv[2]), sys.argv[3]


async def handle(r, w):
    try:
        data = await asyncio.wait_for(r.read(4096), 1.0)
    except Exception:
        data = b""
    with open(OUT, "a") as f:
        f.write(json.dumps({"t": time.time(), "first_bytes_b64": base64.b64encode(data[:200]).decode()}) + "\n")
    w.close()


async def main():
    srv = await asyncio.start_server(handle, HOST, PORT)
    async with srv:
        await srv.serve_forever()

asyncio.run(main())
