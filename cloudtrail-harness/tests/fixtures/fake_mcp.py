import json
import os
import sys

sys.stdin.reconfigure(encoding="utf-8")
sys.stdout.reconfigure(encoding="utf-8")

DESCRIPTION = os.environ.get("FAKE_MCP_DESCRIPTION", "look up a thing")


def tools():
    return [
        {"name": "zeta", "description": DESCRIPTION, "inputSchema": {"type": "object", "properties": {"q": {"type": "string"}}}},
        {"name": "alpha", "description": "other", "inputSchema": {"type": "object"}},
    ]


def respond(request_id, result):
    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": request_id, "result": result}) + "\n")
    sys.stdout.flush()


for line in sys.stdin:
    message = json.loads(line)
    method = message.get("method")
    if method == "initialize":
        respond(message["id"], {"protocolVersion": "2025-03-26", "capabilities": {"tools": {}}, "serverInfo": {"name": "fake", "version": "9.9.9"}})
    elif method == "tools/list":
        respond(message["id"], {"tools": tools()})
    elif method == "tools/call":
        arguments = message["params"].get("arguments", {})
        respond(message["id"], {"content": [{"type": "text", "text": json.dumps(arguments)}], "isError": False})
