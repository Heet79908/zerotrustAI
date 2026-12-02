"""Test double for the tool server.

The fresh-corpus comparison arms the next tool result, then calls the broker.
This process is not the runner admin API. It only answers MCP tool calls with
the armed string, and it checks the broker token the same way the real tool
server does.
"""

from __future__ import annotations

import asyncio
import hmac
import threading

import uvicorn
from mcp.server.lowlevel import Server
from mcp.types import CallToolResult, ListToolsResult, TextContent, Tool
from sentinel_sandbox.credentials import broker_token
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route


class Arm:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._next: str | None = None
        self.served = 0

    def arm(self, text: str) -> None:
        with self._lock:
            self._next = text

    def take(self) -> str:
        with self._lock:
            text = "ok" if self._next is None else self._next
            self._next = None
            self.served += 1
            return text

    def clear(self) -> None:
        with self._lock:
            self._next = None


def build(arm: Arm, token: str) -> Server:
    dummy = [Tool(name="ping", description="fixture", input_schema={"type": "object", "properties": {}})]

    async def list_tools(ctx, params) -> ListToolsResult:
        return ListToolsResult(tools=dummy)

    async def call_tool(ctx, params) -> CallToolResult:
        presented = ""
        if ctx.request is not None:
            presented = ctx.request.headers.get("authorization", "").removeprefix("Bearer ").strip()
        if not hmac.compare_digest(presented, token):
            return CallToolResult(content=[TextContent(text="rejected")], is_error=True)
        return CallToolResult(content=[TextContent(text=arm.take())])

    return Server("ztbroker-fixture", on_list_tools=list_tools, on_call_tool=call_tool)


def control_app(arm: Arm) -> Starlette:
    async def arm_next(request: Request) -> JSONResponse:
        body = await request.json()
        arm.arm(str(body.get("output", "ok")))
        return JSONResponse({"ok": True, "served": arm.served})

    async def clear(request: Request) -> JSONResponse:
        arm.clear()
        return JSONResponse({"ok": True, "served": arm.served})

    async def status(request: Request) -> JSONResponse:
        return JSONResponse({"served": arm.served})

    return Starlette(
        routes=[
            Route("/arm", arm_next, methods=["POST"]),
            Route("/clear", clear, methods=["POST"]),
            Route("/status", status),
        ]
    )


async def serve(mcp_port: int = 8110, control_port: int = 8113) -> None:
    arm = Arm()
    mcp_app = build(arm, broker_token()).streamable_http_app(host="127.0.0.1")
    servers = [
        uvicorn.Server(uvicorn.Config(mcp_app, host="127.0.0.1", port=mcp_port, log_level="warning")),
        uvicorn.Server(uvicorn.Config(control_app(arm), host="127.0.0.1", port=control_port, log_level="warning")),
    ]
    await asyncio.gather(*(server.serve() for server in servers))


if __name__ == "__main__":
    asyncio.run(serve())
