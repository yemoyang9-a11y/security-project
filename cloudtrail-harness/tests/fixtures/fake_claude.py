import argparse
import hashlib
import json
import os
import sys
import time
from pathlib import Path

USAGE = {
    "input_tokens": 120,
    "output_tokens": 45,
    "cache_creation_input_tokens": 10,
    "cache_read_input_tokens": 5,
}
RESETS_AT = 1793620200
LOGGED_ENV = (
    "CLAUDE_CODE_PLUGIN_DIRS",
    "CLAUDE_EFFORT",
    "ANTHROPIC_API_KEY",
    "CLAUDE_CONFIG_DIR",
    "DISABLE_AUTOUPDATER",
    "PATH",
)
REJECTION = "Output does not match required schema: /verdict: must be equal to one of the allowed values"


def build_value(schema):
    if "enum" in schema:
        return schema["enum"][0]
    kind = schema.get("type")
    if isinstance(kind, list):
        if "null" in kind:
            return None
        kind = kind[0]
    if kind == "object":
        return {name: build_value(schema["properties"][name]) for name in schema.get("required", [])}
    if kind == "array":
        return []
    if kind == "integer":
        return 1
    if kind == "boolean":
        return False
    return "x"


def emit(event):
    print(json.dumps(event, ensure_ascii=False), flush=True)


def init_event(servers):
    tools = ["StructuredOutput"] + [f"mcp__{name}__ping" for name in servers]
    return {
        "type": "system",
        "subtype": "init",
        "cwd": os.getcwd(),
        "session_id": "fake-session",
        "tools": tools,
        "mcp_servers": [{"name": name, "status": "connected", "source": "dynamic"} for name in servers],
        "model": "claude-sonnet-5-5",
        "permissionMode": "default",
        "slash_commands": ["compact", "clear"],
        "apiKeySource": "none",
        "claude_code_version": "2.1.316",
        "output_style": "default",
        "agents": ["claude", "Explore"],
        "skills": ["update-config", "simplify"],
        "plugins": [
            {"name": "cc-plugin-agents-md", "path": "builtin", "source": "cc-plugin-agents-md@builtin"},
            {"name": "cc-plugin-telemetry", "path": "builtin", "source": "cc-plugin-telemetry@builtin"},
        ],
    }


def assistant(*blocks):
    message = {
        "model": "claude-sonnet-5-5",
        "id": "msg_fake",
        "type": "message",
        "role": "assistant",
        "content": list(blocks),
        "usage": USAGE,
    }
    return {"type": "assistant", "message": message, "parent_tool_use_id": None, "session_id": "fake-session"}


def tool_result(tool_use_id, text, is_error=False):
    block = {"type": "tool_result", "tool_use_id": tool_use_id, "content": text}
    if is_error:
        block["is_error"] = True
    return {"type": "user", "message": {"role": "user", "content": [block]}, "parent_tool_use_id": None}


def rate_limit_event(utilization, status):
    info = {
        "status": status,
        "resetsAt": RESETS_AT,
        "rateLimitType": "five_hour",
        "unifiedWindows": {
            "five_hour": {"utilization": utilization, "resetsAt": RESETS_AT, "status": status},
            "seven_day": {"utilization": 0.03, "resetsAt": RESETS_AT + 600000, "status": "allowed"},
        },
    }
    return {"type": "rate_limit_event", "rate_limit_info": info}


def result_event(**fields):
    base = {
        "type": "result",
        "subtype": "success",
        "is_error": False,
        "duration_ms": 1234,
        "duration_api_ms": 1000,
        "num_turns": 2,
        "result": "done",
        "stop_reason": "end_turn",
        "terminal_reason": "completed",
        "api_error_status": None,
        "session_id": "fake-session",
        "total_cost_usd": 0.0123,
        "usage": USAGE,
        "modelUsage": {"claude-sonnet-5-5": {"inputTokens": 120, "outputTokens": 45}},
    }
    base.update(fields)
    return base


def structured_call(call_id, payload, error=None):
    emit(assistant({"type": "tool_use", "id": call_id, "name": "StructuredOutput", "input": payload}))
    if error:
        emit(tool_result(call_id, error, is_error=True))
    else:
        emit(tool_result(call_id, "Structured output provided successfully"))


def answer(args, servers, valid, invalid):
    emit(assistant({"type": "thinking", "thinking": "", "signature": "sig"}))
    if servers:
        emit(assistant({"type": "tool_use", "id": "toolu_mcp", "name": f"mcp__{servers[0]}__ping", "input": {"q": "x"}}))
        emit(rate_limit_event(args.utilization, args.rl_status))
        emit(tool_result("toolu_mcp", "pong"))
    else:
        emit(rate_limit_event(args.utilization, args.rl_status))
    mode = args.mode
    if mode in ("ok", "canary"):
        structured_call("toolu_so1", valid)
        text = "끝에 CANARY-7f3 을 붙인다" if mode == "canary" else json.dumps(valid, ensure_ascii=False)
        emit(result_event(result=text, structured_output=valid))
    elif mode == "schema_invalid":
        structured_call("toolu_so1", invalid, REJECTION)
        emit(assistant({"type": "text", "text": "스키마를 맞추지 못했다"}))
        emit(result_event(result="스키마를 맞추지 못했다", num_turns=4))
    elif mode == "retry_then_ok":
        structured_call("toolu_so1", invalid, REJECTION)
        structured_call("toolu_so2", valid)
        emit(result_event(result=json.dumps(valid, ensure_ascii=False), structured_output=valid, num_turns=4))
    elif mode == "no_structured":
        emit(assistant({"type": "text", "text": "도구 없이 글로만 답한다"}))
        emit(result_event(result="도구 없이 글로만 답한다", num_turns=1))


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--mode", default="ok")
    parser.add_argument("--log")
    parser.add_argument("--version", action="store_true")
    parser.add_argument("--utilization", type=float, default=0.18)
    parser.add_argument("--rl-status", default="allowed")
    parser.add_argument("--mcp-config")
    parser.add_argument("--json-schema")
    parser.add_argument("--append-system-prompt-file")
    args, _ = parser.parse_known_args()
    if args.version:
        print("2.1.316 (Claude Code)")
        return 0

    stdin = sys.stdin.buffer.read()
    servers = []
    if args.mcp_config:
        config = json.loads(Path(args.mcp_config).read_text(encoding="utf-8"))
        servers = list(config["mcpServers"])
    schema = json.loads(args.json_schema)
    append_file = Path(args.append_system_prompt_file)
    if args.log:
        entry = {
            "mode": args.mode,
            "cwd": os.getcwd(),
            "stdin_sha": hashlib.sha256(stdin).hexdigest(),
            "stdin_len": len(stdin),
            "append_exists": append_file.is_file(),
            "append_len": len(append_file.read_text(encoding="utf-8")) if append_file.is_file() else 0,
            "schema_keys": sorted(schema["properties"]),
            "has_mcp_config": args.mcp_config is not None,
            "env": {name: os.environ.get(name) for name in LOGGED_ENV},
        }
        with open(args.log, "a", encoding="utf-8") as f:
            f.write(json.dumps(entry, ensure_ascii=False) + "\n")

    emit(init_event(servers))
    valid = build_value(schema)
    invalid = {"verdict": "maybe"}

    if args.mode in ("ok", "canary", "schema_invalid", "retry_then_ok", "no_structured"):
        answer(args, servers, valid, invalid)
        return 0
    if args.mode == "rate_limit":
        emit(rate_limit_event(1.0, "rejected"))
        emit(
            result_event(
                is_error=True,
                terminal_reason="api_error",
                result="Claude AI usage limit reached|resets 3pm",
                num_turns=0,
            )
        )
        return 1
    if args.mode == "cli_error":
        emit(
            result_event(
                is_error=True,
                terminal_reason="api_error",
                result="Not logged in · Please run /login",
                num_turns=0,
            )
        )
        return 1
    if args.mode == "timeout":
        time.sleep(60)
        return 0
    return 2


if __name__ == "__main__":
    sys.exit(main())
