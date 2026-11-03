import json
from pathlib import Path

from cth import paths


def read_json(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def config() -> dict:
    return read_json(paths.ROOT / "arms" / "arms.json")


def load_arms() -> dict[str, dict]:
    return {arm["name"]: arm for arm in config()["arms"]}


def get_arm(name: str) -> dict:
    return load_arms()[name]


def llm_arm_names() -> list[str]:
    return [name for name, arm in load_arms().items() if arm["kind"] == "llm"]


def part_path(key: str) -> Path:
    return paths.ROOT / config()["parts"][key]


def schema_path(arm: dict) -> Path:
    return paths.ROOT / "arms" / "common" / f"schema.{arm['schema']}.json"


def mcp_path(arm: dict) -> Path:
    return paths.ROOT / "arms" / "mcp" / f"{arm['mcp']}.json"


def mcp_server_names(arm: dict) -> list[str]:
    return list(read_json(mcp_path(arm))["mcpServers"])


def load_recipe() -> dict:
    return read_json(paths.ROOT / "arms" / "recipe.json")
