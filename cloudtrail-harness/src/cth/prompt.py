import hashlib
import importlib
import json
from pathlib import Path

from cth import arms, paths
from cth.io import sha256_file


def render_user_prompt(case: dict) -> str:
    header = (paths.ROOT / "arms" / "common" / "case-header.md").read_text(encoding="utf-8").strip()
    lines = [json.dumps(event, ensure_ascii=False, separators=(",", ":")) for event in case["events"]]
    return "\n".join([header, f"case_id: {case['case_id']}", "", *lines]) + "\n"


def system_append_text(arm: dict) -> str:
    texts = [arms.part_path(key).read_text(encoding="utf-8").strip() for key in arm["system_parts"]]
    return "\n\n".join(texts) + "\n"


def system_append_path(arm: dict) -> Path:
    return paths.ROOT / "arms" / arm["name"] / "system-append.md"


def write_system_append(arm: dict) -> Path:
    path = system_append_path(arm)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(system_append_text(arm), encoding="utf-8", newline="\n")
    return path


def schema_arg(arm: dict) -> str:
    schema = arms.read_json(arms.schema_path(arm))
    return json.dumps(schema, ensure_ascii=False, separators=(",", ":"))


def build_argv(arm: dict, cli: list[str], recipe: dict) -> list[str]:
    argv = [*cli, *recipe["base_flags"]]
    argv += ["--append-system-prompt-file", str(write_system_append(arm))]
    if arm["allowed_tools"]:
        argv += ["--mcp-config", str(arms.mcp_path(arm))]
        argv += ["--allowedTools", ",".join(arm["allowed_tools"])]
    argv += ["--json-schema", schema_arg(arm)]
    return argv


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def tool_definitions(arm: dict) -> list[dict]:
    tools = []
    for server in arms.mcp_server_names(arm):
        data = arms.read_json(paths.ROOT / "arms" / "_tools" / f"{server}.tools.json")
        tools.extend(data["tools"] if isinstance(data, dict) else data)
    return tools


def arm_fingerprint(arm: dict) -> dict:
    has_mcp = bool(arm["allowed_tools"])
    tools_digest = None
    if has_mcp:
        tools_digest = importlib.import_module("cth.mcp_probe").tools_digest(tool_definitions(arm))
    return {
        "system_append": sha256_text(system_append_text(arm)),
        "schema": sha256_text(schema_arg(arm)),
        "rules": sha256_file(arms.part_path("rules")) if "rules" in arm["system_parts"] else None,
        "mcp_config": sha256_file(arms.mcp_path(arm)) if has_mcp else None,
        "tools_digest": tools_digest,
        "cli_version": paths.CLI_VERSION,
        "model": paths.MODEL_ID,
    }
