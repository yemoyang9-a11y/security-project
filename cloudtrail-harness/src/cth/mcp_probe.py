import json
import os
import queue
import subprocess
import threading
from contextlib import contextmanager

from cth.io import sha256_json

PROTOCOL_VERSION = "2025-03-26"
TIMEOUT_SECONDS = 60


class _Server:
    def __init__(self, process):
        self._process = process
        self._lines = queue.Queue()
        self._next_id = 0
        threading.Thread(target=self._pump, daemon=True).start()

    def _pump(self):
        for line in self._process.stdout:
            self._lines.put(line)
        self._lines.put(None)

    def _send(self, payload):
        self._process.stdin.write((json.dumps(payload, ensure_ascii=False) + "\n").encode("utf-8"))
        self._process.stdin.flush()

    def notify(self, method):
        self._send({"jsonrpc": "2.0", "method": method})

    def request(self, method, params=None):
        self._next_id += 1
        request_id = self._next_id
        self._send({"jsonrpc": "2.0", "id": request_id, "method": method, "params": params or {}})
        while True:
            try:
                line = self._lines.get(timeout=TIMEOUT_SECONDS)
            except queue.Empty:
                raise TimeoutError(method)
            if line is None:
                raise RuntimeError("server closed the connection")
            try:
                message = json.loads(line)
            except json.JSONDecodeError:
                continue
            if message.get("id") == request_id and "method" not in message:
                if "error" in message:
                    raise RuntimeError(message["error"])
                return message["result"]


@contextmanager
def _session(cmd, env):
    process = subprocess.Popen(
        cmd,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        env={**os.environ, **env},
    )
    try:
        server = _Server(process)
        server.request(
            "initialize",
            {"protocolVersion": PROTOCOL_VERSION, "capabilities": {}, "clientInfo": {"name": "cth-probe", "version": "0"}},
        )
        server.notify("notifications/initialized")
        yield server
    finally:
        process.stdin.close()
        process.terminate()
        try:
            process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            process.kill()


def list_tools(cmd: list[str], env: dict[str, str]) -> list[dict]:
    tools = []
    with _session(cmd, env) as server:
        params = {}
        while True:
            result = server.request("tools/list", params)
            tools.extend(result["tools"])
            cursor = result.get("nextCursor")
            if not cursor:
                return tools
            params = {"cursor": cursor}


def call_tool(cmd: list[str], env: dict[str, str], name: str, arguments: dict) -> dict:
    with _session(cmd, env) as server:
        return server.request("tools/call", {"name": name, "arguments": arguments})


def tools_digest(tools: list[dict]) -> str:
    return sha256_json(sorted(tools, key=lambda tool: tool["name"]))
