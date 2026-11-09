import inspect
import json
import re
import shutil
import subprocess
import sys
import types

import jsonschema
import pytest

from cth import arms, paths, prompt
from cth.io import sha256_file, sha256_json
from cth.prompt import (
    arm_fingerprint,
    build_argv,
    render_user_prompt,
    system_append_text,
    write_system_append,
)

CASE = {
    "case_id": "case-0123456789",
    "events": [
        {"eventID": "11111111-aaaa", "eventName": "Alpha", "userIdentity": {"type": "IAMUser"}},
        {"eventID": "22222222-bbbb", "eventName": "Beta", "errorCode": "AccessDenied"},
    ],
}
RULE_ARMS = {"R", "R+C1", "R+C2"}
RULE_IDS = [f"R{n:02d}" for n in range(1, 16)]
REFERENCE_SENTINEL = "REFERENCE-SENTINEL-18.1"
LIMIT_COMMAND_LINE = 30000


def tools_digest(tools):
    return sha256_json(sorted(tools, key=lambda tool: tool["name"]))


@pytest.fixture
def harness_root(tmp_path, monkeypatch):
    real = paths.ROOT
    root = tmp_path / "하네스 루트"
    for rel in ("arms/common", "arms/mcp", "rules"):
        shutil.copytree(real / rel, root / rel)
    for rel in ("arms/arms.json", "arms/recipe.json"):
        shutil.copy(real / rel, root / rel)
    (root / "arms" / "S").mkdir()
    (root / "arms" / "S" / "attack-reference-v18.1.md").write_text(REFERENCE_SENTINEL + "\n", encoding="utf-8")
    tools_dir = root / "arms" / "_tools"
    tools_dir.mkdir()
    for server in ("attack", "nvd"):
        definitions = [{"name": f"{server}_tool", "description": "d", "inputSchema": {"type": "object"}}]
        (tools_dir / f"{server}.tools.json").write_text(json.dumps(definitions), encoding="utf-8")
    monkeypatch.setattr(paths, "ROOT", root)
    monkeypatch.setitem(sys.modules, "cth.mcp_probe", types.SimpleNamespace(tools_digest=tools_digest))
    return root


def llm_arms():
    return [arms.get_arm(name) for name in arms.llm_arm_names()]


def test_arms_json_lists_seven_llm_arms_and_two_sigma_arms(harness_root):
    assert arms.llm_arm_names() == ["B", "S", "C1", "C2", "R", "R+C1", "R+C2"]
    sigma = {name: arm for name, arm in arms.load_arms().items() if arm["kind"] == "sigma"}
    assert {name: arm["policy"] for name, arm in sigma.items()} == {"A-all": "all", "A-no-low": "no-low"}


def test_user_prompt_identical_across_arms(harness_root):
    assert list(inspect.signature(render_user_prompt).parameters) == ["case"]
    text = render_user_prompt(CASE)
    assert render_user_prompt(CASE) == text
    lines = text.splitlines()
    assert lines[0] == "다음은 조사 대상 케이스다. 한 줄에 이벤트 하나."
    assert lines[1] == "case_id: case-0123456789"
    assert [json.loads(line) for line in lines[-2:]] == CASE["events"]
    assert all("\n" not in line for line in lines)


def test_rules_text_only_in_rule_arms(harness_root):
    for arm in llm_arms():
        text = system_append_text(arm)
        for rule_id in RULE_IDS:
            assert (f"{rule_id}:" in text) == (arm["name"] in RULE_ARMS), (arm["name"], rule_id)
        assert ("아래 규칙을 지켜 분석하고 보고한다." in text) == (arm["name"] in RULE_ARMS)


def test_reference_only_in_S(harness_root):
    for arm in llm_arms():
        assert (REFERENCE_SENTINEL in system_append_text(arm)) == (arm["name"] == "S")


def test_system_append_starts_with_task_in_every_arm(harness_root):
    task = (harness_root / "arms" / "common" / "task.md").read_text(encoding="utf-8").strip()
    for arm in llm_arms():
        assert system_append_text(arm).startswith(task)


def task_line(harness_root, prefix):
    lines = (harness_root / "arms" / "common" / "task.md").read_text(encoding="utf-8").splitlines()
    return next(line for line in lines if line.strip().startswith(prefix))


def test_task_techniques_line_describes_id_string_list(harness_root):
    line = task_line(harness_root, "- techniques:")
    assert "id 하나" not in line
    assert "스키마" in line


def test_task_verdict_lines_keep_original_wording_after_rejected_trial(harness_root):
    assert task_line(harness_root, "- benign:") == "  - benign: 이 묶음이 정상적인 활동이라고 판단한다."
    assert task_line(harness_root, "- undetermined:") == "  - undetermined: 주어진 이벤트만으로는 어느 쪽인지 판단할 수 없다."


def test_write_system_append_writes_text_under_arm_directory(harness_root):
    arm = arms.get_arm("R+C1")
    path = write_system_append(arm)
    assert path == harness_root / "arms" / "R+C1" / "system-append.md"
    assert path.read_text(encoding="utf-8") == system_append_text(arm)


def test_no_mcp_for_B_S_R(harness_root):
    for name in ("B", "S", "R"):
        arm = arms.get_arm(name)
        assert arms.mcp_server_names(arm) == []
        assert arm["allowed_tools"] == []
    assert arms.mcp_server_names(arms.get_arm("C1")) == ["attack"]
    assert arms.mcp_server_names(arms.get_arm("R+C1")) == ["attack"]
    assert arms.mcp_server_names(arms.get_arm("C2")) == ["attack", "nvd"]
    assert arms.mcp_server_names(arms.get_arm("R+C2")) == ["attack", "nvd"]


def test_argv_has_strict_mcp_tools_off_and_schema(harness_root):
    recipe = arms.load_recipe()
    cli = ["claude"]
    for arm in llm_arms():
        argv = build_argv(arm, cli, recipe)
        assert argv[0] == "claude"
        assert "--strict-mcp-config" in argv
        assert argv[argv.index("--tools") + 1] == ""
        assert json.loads(argv[argv.index("--json-schema") + 1]) == json.loads(
            arms.schema_path(arm).read_text(encoding="utf-8")
        )
        assert "--restricted" in argv
        assert json.loads(argv[argv.index("--settings") + 1]) == {"outputStyle": "default"}
        append_file = argv[argv.index("--append-system-prompt-file") + 1]
        assert open(append_file, encoding="utf-8").read() == system_append_text(arm)
        if arm["allowed_tools"]:
            assert argv[argv.index("--mcp-config") + 1] == str(arms.mcp_path(arm))
            assert argv[argv.index("--allowedTools") + 1].split(",") == arm["allowed_tools"]
        else:
            assert "--mcp-config" not in argv
            assert "--allowedTools" not in argv
        assert CASE["case_id"] not in " ".join(argv)


def test_argv_uses_rules_schema_only_in_rule_arms(harness_root):
    recipe = arms.load_recipe()
    for arm in llm_arms():
        argv = build_argv(arm, ["claude"], recipe)
        properties = json.loads(argv[argv.index("--json-schema") + 1])["properties"]
        assert ("claims" in properties) == (arm["name"] in RULE_ARMS)


def test_recipe_pins_model_and_isolation_flags():
    recipe = arms.load_recipe()
    flags = recipe["base_flags"]
    assert flags[flags.index("--model") + 1] == paths.MODEL_ID
    assert flags[flags.index("--max-turns") + 1] == "20"
    assert flags[flags.index("--effort") + 1] == "medium"
    assert flags[flags.index("--output-format") + 1] == "stream-json"
    assert "--restricted" in flags and "--bare" not in flags and "--safe-mode" not in flags
    assert recipe["provisional"] is False
    assert recipe["env_set"] == {"DISABLE_AUTOUPDATER": "1"}
    assert recipe["env_remove_prefixes"] == ["CLAUDE", "ANTHROPIC_"]
    assert recipe["env_keep"] == ["CLAUDE_CONFIG_DIR"]


def test_argv_within_command_line_limit(monkeypatch):
    monkeypatch.setattr(
        prompt, "write_system_append", lambda arm: paths.ROOT / "arms" / arm["name"] / "system-append.md"
    )
    recipe = arms.load_recipe()
    for name in ("B", "C2", "R", "R+C1", "R+C2"):
        argv = build_argv(arms.get_arm(name), paths.CLI, recipe)
        assert len(subprocess.list2cmdline(argv)) <= LIMIT_COMMAND_LINE, name


def test_fingerprint_fields(harness_root):
    base = arm_fingerprint(arms.get_arm("B"))
    assert set(base) == {"system_append", "schema", "rules", "mcp_config", "tools_digest", "cli_version", "model"}
    assert base["rules"] is None and base["tools_digest"] is None and base["mcp_config"] is None
    assert base["cli_version"] == paths.CLI_VERSION and base["model"] == paths.MODEL_ID
    assert arm_fingerprint(arms.get_arm("C1"))["mcp_config"] == sha256_file(harness_root / "arms" / "mcp" / "c1.json")
    rules = arm_fingerprint(arms.get_arm("R"))
    assert rules["rules"] == sha256_file(harness_root / "rules" / "rules-v0.md")
    assert rules["tools_digest"] is None
    tool_arm = arm_fingerprint(arms.get_arm("C2"))
    expected = tools_digest(
        [
            {"name": "attack_tool", "description": "d", "inputSchema": {"type": "object"}},
            {"name": "nvd_tool", "description": "d", "inputSchema": {"type": "object"}},
        ]
    )
    assert tool_arm["tools_digest"] == expected


def test_fingerprint_changes_when_inputs_change(harness_root):
    before = arm_fingerprint(arms.get_arm("R+C1"))
    (harness_root / "arms" / "common" / "task.md").write_text("다른 과제 문장\n", encoding="utf-8")
    after = arm_fingerprint(arms.get_arm("R+C1"))
    assert after["system_append"] != before["system_append"]
    assert after["schema"] == before["schema"] and after["rules"] == before["rules"]


def test_fingerprint_of_S_fails_when_reference_missing(harness_root):
    (harness_root / "arms" / "S" / "attack-reference-v18.1.md").unlink()
    with pytest.raises(FileNotFoundError):
        arm_fingerprint(arms.get_arm("S"))
    arm_fingerprint(arms.get_arm("B"))


def walk_schema(node, banned):
    found = []
    if isinstance(node, dict):
        for key, value in node.items():
            if key in banned:
                found.append(key)
            if key == "properties":
                for sub in value.values():
                    found += walk_schema(sub, banned)
            else:
                found += walk_schema(value, banned)
    elif isinstance(node, list):
        for item in node:
            found += walk_schema(item, banned)
    return found


def load_schema(name):
    return json.loads((paths.ROOT / "arms" / "common" / f"schema.{name}.json").read_text(encoding="utf-8"))


def object_nodes(node):
    if isinstance(node, dict):
        if node.get("type") == "object":
            yield node
        for key, value in node.items():
            if key == "properties":
                for sub in value.values():
                    yield from object_nodes(sub)
            else:
                yield from object_nodes(value)
    elif isinstance(node, list):
        for item in node:
            yield from object_nodes(item)


@pytest.mark.parametrize("name", ["common", "rules"])
def test_schemas_have_no_examples_or_defaults(name):
    assert walk_schema(load_schema(name), {"examples", "example", "default", "description"}) == []


@pytest.mark.parametrize("name", ["common", "rules"])
def test_schemas_are_valid_draft_2020_12_without_declaring_it(name):
    schema = load_schema(name)
    assert "$schema" not in schema
    jsonschema.Draft202012Validator.check_schema(schema)


@pytest.mark.parametrize("name", ["common", "rules"])
def test_schema_objects_are_closed_and_fully_required(name):
    nodes = list(object_nodes(load_schema(name)))
    assert len(nodes) > 1
    for node in nodes:
        assert node["additionalProperties"] is False
        assert node["required"] == list(node["properties"])


def test_rules_schema_is_common_schema_plus_rule_fields():
    common = load_schema("common")["properties"]
    rules = load_schema("rules")["properties"]
    assert set(common) < set(rules)
    assert set(rules) - set(common) == {
        "claims",
        "hypotheses",
        "unknowns",
        "possible_injection",
        "principal",
        "ip_ua_pairs",
        "call_split",
        "service_events",
        "high_risk_rationale",
        "negative_statements",
        "verdict_basis_claim_ids",
        "technique_basis",
    }
    assert rules["techniques"]["items"] == {"type": "string"}
    basis = rules["technique_basis"]["items"]["properties"]
    assert set(basis) == {"id", "provenance", "claim_ids"}
    assert set(rules["narrative_steps"]["items"]["properties"]) == {"order", "text", "event_ids", "claim_ids"}


COMMON_OUTPUT = {
    "verdict": "undetermined",
    "undetermined_reason": "권한 정책이 케이스에 없다",
    "confidence": "low",
    "techniques": ["X"],
    "evidence_event_ids": ["e1"],
    "narrative_steps": [{"order": 1, "text": "단계", "event_ids": ["e1"]}],
}

RULES_OUTPUT = {
    **COMMON_OUTPUT,
    "verdict": "benign",
    "undetermined_reason": None,
    "techniques": ["X"],
    "technique_basis": [{"id": "X", "provenance": "memory", "claim_ids": ["c1"]}],
    "narrative_steps": [{"order": 1, "text": "단계", "event_ids": ["e1"], "claim_ids": ["c1"]}],
    "claims": [
        {
            "id": "c1",
            "basis": "observed",
            "text": "관찰",
            "fields": [{"event_id": "e1", "path": "p", "value": "v"}],
            "derived_from": [],
        }
    ],
    "hypotheses": [
        {"kind": "malicious", "text": "h", "supporting_event_ids": [], "refuting_event_ids": ["e1"], "refuting_note": None},
        {"kind": "benign", "text": "h", "supporting_event_ids": ["e1"], "refuting_event_ids": [], "refuting_note": "찾았으나 없음"},
    ],
    "unknowns": [{"question": "q", "would_change_verdict": True}],
    "possible_injection": [],
    "principal": {"type": "IAMUser", "arn": None, "credential_type": None, "session_issuer_arn": None},
    "ip_ua_pairs": [{"source_ip": "1.2.3.4", "user_agent": None, "count": 2, "first_seen": "t1", "last_seen": "t2"}],
    "call_split": {"read_only_event_ids": ["e1"], "mutating_event_ids": []},
    "service_events": [{"event_id": "e1", "attributed_to_actor": False, "reason": "r"}],
    "high_risk_rationale": None,
    "negative_statements": [
        {
            "text": "없음",
            "scope": {"event_sources": ["s"], "regions": [], "time_from": "t1", "time_to": "t2"},
        }
    ],
    "verdict_basis_claim_ids": ["c1"],
}


def test_schemas_accept_well_formed_output_and_reject_malformed():
    common = jsonschema.Draft202012Validator(load_schema("common"))
    rules = jsonschema.Draft202012Validator(load_schema("rules"))
    assert common.is_valid(COMMON_OUTPUT)
    assert rules.is_valid(RULES_OUTPUT)
    assert not common.is_valid(RULES_OUTPUT)
    assert not rules.is_valid(COMMON_OUTPUT)
    assert not common.is_valid({**COMMON_OUTPUT, "verdict": "maybe"})
    assert not common.is_valid({**COMMON_OUTPUT, "techniques": [{"id": "X"}]})
    assert not common.is_valid({k: v for k, v in COMMON_OUTPUT.items() if k != "confidence"})
    assert not rules.is_valid({**RULES_OUTPUT, "technique_basis": [{"id": "X", "provenance": "guess", "claim_ids": []}]})
    assert not rules.is_valid({**RULES_OUTPUT, "techniques": [{"id": "X"}]})
    assert not rules.is_valid({k: v for k, v in RULES_OUTPUT.items() if k != "technique_basis"})
    legacy = [{**item, "refuting_ids": item["refuting_event_ids"]} for item in RULES_OUTPUT["hypotheses"]]
    assert not rules.is_valid({**RULES_OUTPUT, "hypotheses": legacy})


def test_rules_file_matches_metaprompt_table():
    source = paths.ROOT.parent / "docs" / "phase1-setup-metaprompt.md"
    if not source.is_file():
        pytest.skip("메타프롬프트 문서가 없다")
    table = {}
    for line in source.read_text(encoding="utf-8").splitlines():
        m = re.match(r"^\| (R\d{2}) \| (.+) \|$", line)
        if m:
            table[m.group(1)] = m.group(2)
    assert list(table) == RULE_IDS
    rules = (paths.ROOT / "rules" / "rules-v0.md").read_text(encoding="utf-8").splitlines()
    written = {m.group(1): m.group(2) for m in (re.match(r"^(R\d{2}): (.+)$", line) for line in rules) if m}
    assert written == table
