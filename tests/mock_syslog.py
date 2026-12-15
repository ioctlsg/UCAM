"""Mock syslog receiver: TCP listener on :1468 + HTTP query API on :8081.

GET /messages -> JSON list of every line received over TCP so far.
Used by the E2E test to prove the UCAM test token actually reached the wire.
"""

import asyncio

from fastapi import FastAPI
from fastapi.responses import JSONResponse

MESSAGES: list[str] = []
app = FastAPI()


async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    peer = writer.get_extra_info("peername")
    try:
        while True:
            line = await reader.readline()
            if not line:
                break
            text = line.decode("utf-8", errors="replace").rstrip("\r\n")
            MESSAGES.append(f"{peer[0]}: {text}")
            print(f"syslog <- {peer[0]}: {text}", flush=True)
    finally:
        writer.close()


@app.on_event("startup")
async def start_tcp() -> None:
    await asyncio.start_server(handle, "0.0.0.0", 1468)


@app.get("/messages")
def messages():
    return JSONResponse(MESSAGES)
