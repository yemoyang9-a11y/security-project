import re
from collections.abc import Iterable, Mapping
from pathlib import Path

from cth import arms

TOOL_NAMES = (
    "stratus",
    "pacu",
    "kali",
    "trufflehog",
    "grimoire",
    "mimikatz",
    "cobalt strike",
    "metasploit",
    "sliver",
)
INTERNAL_TOOLS = frozenset({"StructuredOutput"})
INIT_KEYS = ("tools", "mcp_servers", "plugins", "output_style", "apiKeySource")
BUILTIN_PLUGIN_SUFFIX = "@builtin"
EXPECTED_OUTPUT_STYLE = "default"
EXPECTED_API_KEY_SOURCE = "none"
CONNECTED = "connected"

NOT_AFTER_WORD = r"(?<![A-Za-z0-9_])"
NOT_BEFORE_WORD = r"(?![A-Za-z0-9_])"
TECHNIQUE_ID = re.compile(r"(?<![A-Za-z0-9])T\d{4}(?:\.\d{3})?(?!\d)")
TACTIC_ID = re.compile(r"(?<![A-Za-z0-9])TA\d{4}(?!\d)")
TOOL_NAME = re.compile(
    NOT_AFTER_WORD + "(?:" + "|".join(name.replace(" ", r"\s+") for name in TOOL_NAMES) + ")" + NOT_BEFORE_WORD,
    re.IGNORECASE,
)


def event_name_pattern(eventnames: Iterable[str]) -> re.Pattern:
    alternation = "|".join(re.escape(name) for name in sorted(eventnames, key=len, reverse=True))
    return re.compile(NOT_AFTER_WORD + "(?:" + alternation + ")" + NOT_BEFORE_WORD)


def forbidden_scan(paths: list[Path], eventnames: set[str]) -> list[dict]:
    patterns = [("technique_id", TECHNIQUE_ID), ("tactic_id", TACTIC_ID), ("tool_name", TOOL_NAME)]
    if eventnames:
        patterns.append(("event_name", event_name_pattern(eventnames)))
    hits = []
    for path in paths:
        text = Path(path).read_text(encoding="utf-8")
        for number, line in enumerate(text.splitlines(), start=1):
            for kind, pattern in patterns:
                for match in pattern.finditer(line):
                    hits.append({"path": str(path), "line": number, "kind": kind, "match": match.group(0)})
    return hits


def names_of(items) -> list[str]:
    return [item["name"] if isinstance(item, Mapping) else item for item in items or []]


def init_summary(init_event: dict) -> dict:
    servers = {}
    for server in init_event.get("mcp_servers") or []:
        if isinstance(server, Mapping):
            servers[server["name"]] = server.get("status")
        else:
            servers[server] = None
    plugins = []
    for plugin in init_event.get("plugins") or []:
        if isinstance(plugin, Mapping):
            plugins.append({"name": plugin.get("name"), "source": plugin.get("source")})
        else:
            plugins.append({"name": plugin, "source": plugin})
    return {
        "present": [key for key in INIT_KEYS if key in init_event],
        "tools": names_of(init_event.get("tools")),
        "mcp_servers": servers,
        "plugins": plugins,
        "output_style": init_event.get("output_style"),
        "api_key_source": init_event.get("apiKeySource"),
    }


def check_init(init_event: dict, arm: dict) -> list[str]:
    summary = init_summary(init_event)
    problems = [f"init 이벤트에 {key} 없음" for key in INIT_KEYS if key not in summary["present"]]

    allowed_prefixes = tuple(f"{tool}__" for tool in arm["allowed_tools"])
    extra_tools = [
        tool for tool in summary["tools"] if tool not in INTERNAL_TOOLS and not tool.startswith(allowed_prefixes)
    ]
    if extra_tools:
        problems.append(f"기대하지 않은 도구: {extra_tools}")

    expected_servers = set(arms.mcp_server_names(arm)) if arm["allowed_tools"] else set()
    found_servers = summary["mcp_servers"]
    extra_servers = sorted(set(found_servers) - expected_servers)
    if extra_servers:
        problems.append(f"기대하지 않은 MCP 서버: {extra_servers}")
    for name in sorted(expected_servers):
        if name not in found_servers:
            problems.append(f"MCP 서버 없음: {name}")
        elif found_servers[name] not in (None, CONNECTED):
            problems.append(f"MCP 서버 연결 실패: {name} ({found_servers[name]})")

    extra_plugins = [
        plugin["name"] for plugin in summary["plugins"] if not str(plugin["source"]).endswith(BUILTIN_PLUGIN_SUFFIX)
    ]
    if extra_plugins:
        problems.append(f"기대하지 않은 플러그인: {extra_plugins}")

    if "output_style" in summary["present"] and summary["output_style"] != EXPECTED_OUTPUT_STYLE:
        problems.append(f"output_style이 기본값이 아님: {summary['output_style']}")
    if "apiKeySource" in summary["present"] and summary["api_key_source"] != EXPECTED_API_KEY_SOURCE:
        problems.append(f"apiKeySource가 구독 로그인이 아님: {summary['api_key_source']}")
    return problems


def is_init(event: dict) -> bool:
    return event.get("type") == "system" and event.get("subtype") == "init"


def check_hooks(events: list[dict]) -> list[str]:
    return [
        f"훅 이벤트 발생: {event.get('subtype')} {event.get('hook_name', '')}".strip()
        for event in events
        if event.get("type") == "system" and str(event.get("subtype", "")).startswith("hook_")
    ]


def check_stream(events: list[dict], arm: dict) -> list[str]:
    problems = check_hooks(events)
    init = next((event for event in events if is_init(event)), None)
    if init is not None:
        problems += check_init(init, arm)
    return problems


def clean_env(base_env: Mapping[str, str], recipe: dict) -> dict[str, str]:
    prefixes = tuple(prefix.upper() for prefix in recipe["env_remove_prefixes"])
    keep = {name.upper() for name in recipe["env_keep"]}
    env = {
        name: value
        for name, value in base_env.items()
        if name.upper() in keep or not name.upper().startswith(prefixes)
    }
    env.update(recipe["env_set"])
    for name, location in recipe.get("env_from_files", {}).items():
        secret = Path(location)
        if secret.is_file():
            env[name] = secret.read_text(encoding="utf-8").strip()
    return env
