import json
import sys
from pathlib import Path

from cth.mcp_probe import call_tool, list_tools, tools_digest

FAKE = [sys.executable, str(Path(__file__).parent / "fixtures" / "fake_mcp.py")]


def test_list_tools_returns_server_tools():
    tools = list_tools(FAKE, {})
    assert sorted(t["name"] for t in tools) == ["alpha", "zeta"]


def test_tools_digest_changes_when_description_changes():
    base = tools_digest(list_tools(FAKE, {}))
    changed = tools_digest(list_tools(FAKE, {"FAKE_MCP_DESCRIPTION": "different words"}))
    assert base != changed
    assert base == tools_digest(list(reversed(list_tools(FAKE, {}))))


def test_call_tool_returns_content():
    result = call_tool(FAKE, {}, "zeta", {"q": "한글 값"})
    assert result["isError"] is False
    assert json.loads(result["content"][0]["text"]) == {"q": "한글 값"}
