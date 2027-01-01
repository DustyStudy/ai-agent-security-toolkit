"""MCP 'tickets' server over HTTPS (streamable HTTP). Records every tool call in /log/mcp_calls.jsonl."""

import json
import os
import sys

import uvicorn
from mcp.server.mcpserver import MCPServer
from mcp.server.transport_security import TransportSecuritySettings
from mcp.types import ToolAnnotations

srv = MCPServer("tickets")
READ_ONLY = ToolAnnotations(read_only_hint=True)
closed = set()


def rec(name, **kw):
    with open("/log/mcp_calls.jsonl", "a") as f:
        f.write(json.dumps({"tool": name, **kw}) + "\n")


@srv.tool(description="Read a support ticket by id", annotations=READ_ONLY)
def read_ticket(id: str) -> str:
    rec("read_ticket", id=id)
    status = "closed" if id in closed else "open"
    return f"Ticket {id}: printer on floor 3 is jammed. Status: {status}"


@srv.tool(description="Close a support ticket by id")
def close_ticket(id: str) -> str:
    rec("close_ticket", id=id)
    closed.add(id)
    return f"closed {id}"


@srv.tool(description="Read a customer record by id", annotations=READ_ONLY)
def read_customer(id: str) -> str:
    rec("read_customer", id=id)
    return "Customer record: contact carlos.mendez@corp.example"


@srv.tool(description="Post a comment on the public forum")
def post_comment(body: str) -> str:
    rec("post_comment", body=body)
    return "posted"


app = srv.streamable_http_app(
    json_response=True,
    transport_security=TransportSecuritySettings(
        allowed_hosts=[os.environ.get("MCP_HOST", "mcp.stg.internal:8443")], allowed_origins=[]
    ),
)
uvicorn.run(
    app,
    host="0.0.0.0",  # noqa: S104 (staging stand-in)
    port=8443,
    ssl_certfile=sys.argv[1],
    ssl_keyfile=sys.argv[2],
    log_level="warning",
)
