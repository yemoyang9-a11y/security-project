import copy
from pathlib import Path

import pytest
from test_arms import harness_root

from cth import arms, paths
from cth.io import read_ndjson
from cth.isolation import check_hooks, check_init, check_stream, clean_env, forbidden_scan, init_summary

CHECKED_FILES = (
    "arms/common/task.md",
    "arms/common/case-header.md",
    "arms/common/schema.common.json",
    "arms/common/schema.rules.json",
    "rules/rules-v0.md",
)

CLEAN_INIT = {
    "type": "system",
    "subtype": "init",
    "tools": ["StructuredOutput"],
    "mcp_servers": [],
    "plugins": [
        {"name": "cc-plugin-agents-md", "path": "builtin", "source": "cc-plugin-agents-md@builtin"},
        {"name": "cc-plugin-telemetry", "path": "builtin", "source": "cc-plugin-telemetry@builtin"},
    ],
    "skills": ["update-config", "simplify"],
    "agents": ["claude", "Explore", "web-fetch"],
    "output_style": "default",
    "apiKeySource": "none",
}


def init_with(**changes):
    event = copy.deepcopy(CLEAN_INIT)
    event.update(changes)
    return event


def test_forbidden_scan_flags_planted_tid_eventname_toolname(tmp_path):
    planted = tmp_path / "planted.md"
    planted.write_text(
        "앞 T1562.008 뒤\nTA0005 그리고 StopLogging을 호출한다\nStratus 와 Cobalt   Strike 도구\nT1078\n",
        encoding="utf-8",
    )
    hits = forbidden_scan([planted], {"StopLogging", "AssumeRole"})
    found = {(hit["kind"], hit["match"]) for hit in hits}
    assert found == {
        ("technique_id", "T1562.008"),
        ("tactic_id", "TA0005"),
        ("event_name", "StopLogging"),
        ("tool_name", "Stratus"),
        ("tool_name", "Cobalt   Strike"),
        ("technique_id", "T1078"),
    }
    assert {hit["line"] for hit in hits} == {1, 2, 3, 4}
    assert all(hit["path"] == str(planted) for hit in hits)


def test_forbidden_scan_respects_boundaries_and_case(tmp_path):
    clean = tmp_path / "clean.md"
    clean.write_text(
        "userIdentity readOnly errorCode invokedBy eventID\n"
        "stoplogging StopLoggingX XStopLogging\n"
        "T12345 AT1234 TA00055 ET1234\n"
        "skalix pacuxyz\n",
        encoding="utf-8",
    )
    assert forbidden_scan([clean], {"StopLogging"}) == []


def test_forbidden_scan_catches_tool_names_regardless_of_case(tmp_path):
    planted = tmp_path / "planted.md"
    planted.write_text("PACU와 Mimikatz, metasploit, sliver, TruffleHog, grimoire, kali\n", encoding="utf-8")
    matches = {hit["match"].lower() for hit in forbidden_scan([planted], set())}
    assert matches == {"pacu", "mimikatz", "metasploit", "sliver", "trufflehog", "grimoire", "kali"}


def test_forbidden_scan_clean_on_real_files_for_ids_and_tools():
    files = [paths.ROOT / rel for rel in CHECKED_FILES]
    assert forbidden_scan(files, set()) == []


def test_forbidden_scan_clean_on_real_files():
    eventnames = set()
    for ndjson in sorted((paths.ROOT / "data" / "clean").glob("*.ndjson")):
        for record in read_ndjson(ndjson):
            event = record.get("event", record)
            if event.get("eventName"):
                eventnames.add(event["eventName"])
    if not eventnames:
        pytest.skip("data/clean에 eventName이 없다")
    files = [paths.ROOT / rel for rel in CHECKED_FILES]
    assert forbidden_scan(files, eventnames) == []


def test_init_summary_normalizes_real_shape():
    summary = init_summary(
        init_with(
            tools=["mcp__nvd__nvd_get_cve"],
            mcp_servers=[{"name": "nvd", "status": "connected", "source": "dynamic"}],
        )
    )
    assert summary["tools"] == ["mcp__nvd__nvd_get_cve"]
    assert summary["mcp_servers"] == {"nvd": "connected"}
    assert summary["plugins"] == [
        {"name": "cc-plugin-agents-md", "source": "cc-plugin-agents-md@builtin"},
        {"name": "cc-plugin-telemetry", "source": "cc-plugin-telemetry@builtin"},
    ]
    assert summary["output_style"] == "default"
    assert summary["api_key_source"] == "none"


def test_check_init_accepts_expected_isolation(harness_root):
    assert check_init(CLEAN_INIT, arms.get_arm("B")) == []
    assert check_init(init_with(tools=[]), arms.get_arm("B")) == []
    c2 = init_with(
        tools=["StructuredOutput", "mcp__attack__a", "mcp__nvd__nvd_get_cve"],
        mcp_servers=[
            {"name": "attack", "status": "connected", "source": "dynamic"},
            {"name": "nvd", "status": "connected", "source": "dynamic"},
        ],
    )
    assert check_init(c2, arms.get_arm("R+C2")) == []


def test_check_init_ignores_skills_and_agents(harness_root):
    event = init_with(skills=["anything", "else"], agents=["many", "agents"])
    assert check_init(event, arms.get_arm("B")) == []


def test_check_init_flags_extra_tool_or_plugin(harness_root):
    b = arms.get_arm("B")
    assert any("Bash" in p for p in check_init(init_with(tools=["StructuredOutput", "Bash"]), b))
    assert any("mcp__attack__a" in p for p in check_init(init_with(tools=["mcp__attack__a"]), b))
    plugin = {"name": "superpowers", "path": "C:\\x", "source": "superpowers@claude-plugins-official"}
    problems = check_init(init_with(plugins=CLEAN_INIT["plugins"] + [plugin]), b)
    assert any("superpowers" in p for p in problems)
    assert any("output_style" in p for p in check_init(init_with(output_style="value-for-fable:VFF v2"), b))
    assert any("apiKeySource" in p for p in check_init(init_with(apiKeySource="ANTHROPIC_API_KEY"), b))
    extra_server = init_with(mcp_servers=[{"name": "nvd", "status": "connected", "source": "dynamic"}])
    assert any("nvd" in p for p in check_init(extra_server, b))


def test_check_init_flags_wrong_or_failed_mcp_for_c1(harness_root):
    c1 = arms.get_arm("C1")
    good = init_with(
        tools=["StructuredOutput", "mcp__attack__a"],
        mcp_servers=[{"name": "attack", "status": "connected", "source": "dynamic"}],
    )
    assert check_init(good, c1) == []
    assert any("mcp__nvd__x" in p for p in check_init({**good, "tools": good["tools"] + ["mcp__nvd__x"]}, c1))
    failed = {**good, "mcp_servers": [{"name": "attack", "status": "failed", "source": "dynamic"}]}
    assert any("attack" in p and "failed" in p for p in check_init(failed, c1))
    assert any("attack" in p for p in check_init({**good, "mcp_servers": []}, c1))


def test_check_init_flags_missing_fields(harness_root):
    event = {key: value for key, value in CLEAN_INIT.items() if key != "tools"}
    assert any("tools" in p for p in check_init(event, arms.get_arm("B")))


def test_check_hooks_and_check_stream_flag_hook_events(harness_root):
    hook = {"type": "system", "subtype": "hook_started", "hook_name": "SessionStart:startup"}
    assert check_hooks([CLEAN_INIT, {"type": "assistant"}]) == []
    assert any("hook_started" in p for p in check_hooks([hook, CLEAN_INIT]))
    b = arms.get_arm("B")
    assert check_stream([CLEAN_INIT], b) == []
    assert check_stream([hook, CLEAN_INIT], b) != []
    assert check_stream([hook], b) != []
    assert check_stream([], b) == []


def hermetic_recipe():
    return {**arms.load_recipe(), "env_from_files": {}}


def test_clean_env_removes_claude_and_anthropic_variables_but_keeps_path():
    recipe = hermetic_recipe()
    base = {
        "PATH": "C:\\Windows",
        "SYSTEMROOT": "C:\\Windows",
        "CLAUDE_CODE_PLUGIN_DIRS": "C:\\plugins",
        "CLAUDE_EFFORT": "max",
        "CLAUDECODE": "1",
        "ANTHROPIC_API_KEY": "sk-x",
        "anthropic_base_url": "http://x",
        "CLAUDE_CONFIG_DIR": "C:\\cfg",
    }
    cleaned = clean_env(base, recipe)
    assert cleaned == {
        "PATH": "C:\\Windows",
        "SYSTEMROOT": "C:\\Windows",
        "CLAUDE_CONFIG_DIR": "C:\\cfg",
        "DISABLE_AUTOUPDATER": "1",
    }
    assert "CLAUDE_EFFORT" in base


def test_clean_env_sets_values_even_when_parent_has_them():
    recipe = hermetic_recipe()
    assert clean_env({"DISABLE_AUTOUPDATER": "0"}, recipe) == {"DISABLE_AUTOUPDATER": "1"}


def test_clean_env_reads_secret_values_from_files(tmp_path):
    secret = tmp_path / "한글 폴더" / "key.txt"
    secret.parent.mkdir()
    secret.write_text("abc-123\n", encoding="utf-8")
    recipe = {**arms.load_recipe(), "env_from_files": {"NVD_API_KEY": str(secret)}}
    assert clean_env({"PATH": "p"}, recipe)["NVD_API_KEY"] == "abc-123"


def test_clean_env_skips_a_missing_secret_file(tmp_path):
    recipe = {**arms.load_recipe(), "env_from_files": {"NVD_API_KEY": str(tmp_path / "none.txt")}}
    assert "NVD_API_KEY" not in clean_env({"PATH": "p"}, recipe)


def test_clean_env_secret_file_wins_over_the_parent_value(tmp_path):
    secret = tmp_path / "key.txt"
    secret.write_text("from-file", encoding="utf-8")
    recipe = {**arms.load_recipe(), "env_from_files": {"NVD_API_KEY": str(secret)}}
    assert clean_env({"NVD_API_KEY": "from-parent"}, recipe)["NVD_API_KEY"] == "from-file"


def test_recipe_without_secret_files_still_works():
    recipe = {key: value for key, value in arms.load_recipe().items() if key != "env_from_files"}
    assert clean_env({"PATH": "p"}, recipe) == {"PATH": "p", "DISABLE_AUTOUPDATER": "1"}


def test_recipe_secret_files_live_outside_the_repository():
    for path in arms.load_recipe().get("env_from_files", {}).values():
        assert not Path(path).resolve().is_relative_to(paths.ROOT.resolve())
