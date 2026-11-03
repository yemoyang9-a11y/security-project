import hashlib
import json
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from cth import paths, sigma_arm
from cth.io import read_ndjson, sha256_file
from cth.sigma_arm import parse_rsigma_output, run_sigma, sigma_case_result

FIXTURES = Path(__file__).parent / "fixtures"
SAMPLE = FIXTURES / "rsigma-output-sample.txt"
REAL_ROOT = paths.ROOT
REAL_RSIGMA_READY = (
    paths.RSIGMA.is_file()
    and any((REAL_ROOT / "data" / "raw").glob("sigmahq@*"))
    and (REAL_ROOT / "data" / "clean" / "stratus.ndjson").is_file()
)

FAKE_RSIGMA = """
import json
import sys

argv = sys.argv[1:]
log, mode = argv[0], argv[1]
args = argv[argv.index("engine"):]
rules_dir = args[args.index("-r") + 1]
events_file = args[args.index("-e") + 1].removeprefix("@")
with open(log, "a", encoding="utf-8") as f:
    f.write(json.dumps({"rules_dir": rules_dir, "events_file": events_file, "args": args}) + "\\n")
if mode == "fail":
    print("boom", file=sys.stderr)
    sys.exit(3)
if mode == "garbage":
    print("this is not json")
    sys.exit(0)
RULES = {
    "StopLogging": ("r-stop", "Stop Logging", "medium", ["attack.defense-impairment", "attack.t1685.002"]),
    "ConsoleLogin": ("r-login", "Console Login", "low", ["attack.initial-access", "attack.t1078"]),
}
with open(events_file, encoding="utf-8") as f:
    for line in f:
        event = json.loads(line)
        if event["eventName"] in RULES:
            rule_id, title, level, tags = RULES[event["eventName"]]
            print(json.dumps({"rule_title": title, "rule_id": rule_id, "level": level, "tags": tags,
                              "matched_selections": ["selection"], "matched_fields": [], "event": event}))
print("Processed events", file=sys.stderr)
"""


def rule_match(rule_id="r-1", title="Rule", level="medium", tags=(), event_id="e-1"):
    return {
        "rule_title": title,
        "rule_id": rule_id,
        "level": level,
        "tags": list(tags),
        "matched_selections": ["selection"],
        "matched_fields": [],
        "event": {"eventID": event_id, "eventName": "X"},
    }


def parsed(*matches):
    return parse_rsigma_output("\n".join(json.dumps(m) for m in matches) + "\n")


def sample_matches():
    return parse_rsigma_output(SAMPLE.read_text(encoding="utf-8"))


def make_case(case_id="case-0000000001", names=("ListUsers",), id_prefix=None):
    prefix = id_prefix or case_id
    events = [
        {"eventID": f"{prefix}-{index}", "eventName": name, "eventTime": "2025-09-10T10:00:00Z"}
        for index, name in enumerate(names)
    ]
    return {"case_id": case_id, "events": events}


@pytest.fixture
def env(tmp_path, monkeypatch):
    root = tmp_path / "하네스 루트 공백"
    rules = root / "data" / "raw" / "sigmahq@abc1234" / "rules" / "cloud" / "aws" / "cloudtrail"
    rules.mkdir(parents=True)
    (rules / "a.yml").write_text("title: a\n", encoding="utf-8")
    (rules / "b.yml").write_text("title: b\n", encoding="utf-8")
    (root / "cases" / "dev").mkdir(parents=True)
    tool_dir = tmp_path / "가짜 도구"
    tool_dir.mkdir()
    script = tool_dir / "fake_rsigma.py"
    script.write_text(FAKE_RSIGMA, encoding="utf-8")
    log = tmp_path / "calls.jsonl"
    monkeypatch.setattr(paths, "ROOT", root)

    def command(mode="ok"):
        return [sys.executable, "-I", "-X", "utf8", str(script), str(log), mode]

    def write_case(case, split="dev"):
        path = root / "cases" / split / f"{case['case_id']}.json"
        path.write_text(json.dumps(case, ensure_ascii=False), encoding="utf-8")
        return path

    def calls():
        if not log.exists():
            return []
        return [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]

    def record(arm, case_id, split="dev"):
        path = root / "runs" / split / arm / case_id / "rep1.json"
        return json.loads(path.read_text(encoding="utf-8"))

    return SimpleNamespace(
        root=root, rules=rules, command=command, write_case=write_case, calls=calls, record=record
    )


def test_parse_sample_output():
    matches = sample_matches()
    assert len(matches) == 3
    assert all(
        set(match) == {"event_id", "rule_id", "rule_title", "level", "tags", "technique_ids"} for match in matches
    )
    first, second, third = matches
    assert first["rule_id"] == "905d389b-b853-46d0-9d3d-dea0d3a3cd49"
    assert first["rule_title"] == "AWS STS AssumeRole Misuse"
    assert first["level"] == "low"
    assert first["event_id"] == "450230d4-b39e-4a18-a6a0-d07a6e2105cb"
    assert first["technique_ids"] == ["T1548", "T1550", "T1550.001"]
    assert second["level"] == "high"
    assert second["technique_ids"] == ["T1566", "T1566.002"]
    assert third["event_id"] == "ee73c230-44bc-4492-8542-cfb189eae287"
    assert third["tags"] == ["attack.defense-impairment", "attack.t1685.002"]
    assert third["technique_ids"] == ["T1685.002"]


def test_parse_empty_output_gives_no_matches():
    assert parse_rsigma_output("") == []
    assert parse_rsigma_output("\n\n") == []


def test_parse_rejects_non_json_line():
    with pytest.raises(ValueError):
        parse_rsigma_output("Loaded 58 rules\n")


def test_any_match_makes_case_suspicious():
    result = sigma_case_result(make_case(), sample_matches(), "all")
    assert result["verdict"] == "suspicious"
    assert result["undetermined_reason"] is None
    assert result["confidence"] is None
    assert result["narrative_steps"] == []
    assert result["techniques"] == [
        {"id": "T1548"},
        {"id": "T1550"},
        {"id": "T1550.001"},
        {"id": "T1566"},
        {"id": "T1566.002"},
        {"id": "T1685.002"},
    ]
    assert result["evidence_event_ids"] == sorted(
        [
            "450230d4-b39e-4a18-a6a0-d07a6e2105cb",
            "2a5178c8-b4c7-44ba-b066-1ecc79b7087c",
            "ee73c230-44bc-4492-8542-cfb189eae287",
        ]
    )
    rules = {rule["rule_id"]: rule for rule in result["sigma"]["rules"]}
    assert set(rules) == {match["rule_id"] for match in sample_matches()}
    assert rules["905d389b-b853-46d0-9d3d-dea0d3a3cd49"] == {
        "rule_id": "905d389b-b853-46d0-9d3d-dea0d3a3cd49",
        "rule_title": "AWS STS AssumeRole Misuse",
        "level": "low",
        "event_ids": ["450230d4-b39e-4a18-a6a0-d07a6e2105cb"],
    }


def test_same_rule_matching_many_events_is_one_rule_entry():
    matches = parsed(
        rule_match(rule_id="r-1", tags=["attack.t1078"], event_id="e-2"),
        rule_match(rule_id="r-1", tags=["attack.t1078"], event_id="e-1"),
        rule_match(rule_id="r-1", tags=["attack.t1078"], event_id="e-1"),
    )
    result = sigma_case_result(make_case(), matches, "all")
    assert result["sigma"]["rules"] == [
        {"rule_id": "r-1", "rule_title": "Rule", "level": "medium", "event_ids": ["e-1", "e-2"]}
    ]
    assert result["evidence_event_ids"] == ["e-1", "e-2"]
    assert result["techniques"] == [{"id": "T1078"}]


def test_no_match_is_benign():
    result = sigma_case_result(make_case(), [], "all")
    assert result == {
        "verdict": "benign",
        "undetermined_reason": None,
        "confidence": None,
        "techniques": [],
        "evidence_event_ids": [],
        "narrative_steps": [],
        "sigma": {"rules": []},
    }


def test_v19_tag_normalized_uppercase():
    match = parsed(rule_match(tags=["attack.defense-impairment", "attack.t1685.002", "attack.T1078"]))[0]
    assert match["technique_ids"] == ["T1078", "T1685.002"]
    result = sigma_case_result(make_case(), [match], "all")
    assert result["techniques"] == [{"id": "T1078"}, {"id": "T1685.002"}]


def test_rule_without_attack_tag_gives_no_technique():
    matches = parsed(rule_match(tags=["attack.defense-impairment", "attack.persistence"]), rule_match(tags=[]))
    assert [match["technique_ids"] for match in matches] == [[], []]
    result = sigma_case_result(make_case(), matches, "all")
    assert result["verdict"] == "suspicious"
    assert result["techniques"] == []
    assert len(result["sigma"]["rules"]) == 1


def test_policy_no_low_excludes_low_and_informational():
    matches = parsed(
        rule_match(rule_id="r-low", level="low", tags=["attack.t1001"], event_id="e-1"),
        rule_match(rule_id="r-info", level="informational", tags=["attack.t1002"], event_id="e-2"),
        rule_match(rule_id="r-mid", level="medium", tags=["attack.t1003"], event_id="e-3"),
        rule_match(rule_id="r-high", level="high", tags=["attack.t1004"], event_id="e-4"),
        rule_match(rule_id="r-crit", level="critical", tags=["attack.t1005"], event_id="e-5"),
    )
    everything = sigma_case_result(make_case(), matches, "all")
    assert len(everything["sigma"]["rules"]) == 5
    kept = sigma_case_result(make_case(), matches, "no-low")
    assert [rule["rule_id"] for rule in kept["sigma"]["rules"]] == ["r-crit", "r-high", "r-mid"]
    assert kept["techniques"] == [{"id": "T1003"}, {"id": "T1004"}, {"id": "T1005"}]
    assert kept["evidence_event_ids"] == ["e-3", "e-4", "e-5"]


def test_policy_no_low_with_only_low_matches_is_benign():
    matches = parsed(rule_match(level="low", event_id="e-1"), rule_match(level="informational", event_id="e-2"))
    assert sigma_case_result(make_case(), matches, "no-low")["verdict"] == "benign"
    assert sigma_case_result(make_case(), matches, "all")["verdict"] == "suspicious"


def test_unknown_policy_is_rejected():
    with pytest.raises(KeyError):
        sigma_case_result(make_case(), [], "medium-only")


def test_run_sigma_writes_envelope_and_resumes(env):
    case = make_case(names=("ListUsers", "StopLogging"))
    source = env.write_case(case)

    written = run_sigma("dev", rsigma=env.command())

    assert written == [
        env.root / "runs" / "dev" / "A-all" / case["case_id"] / "rep1.json",
        env.root / "runs" / "dev" / "A-no-low" / case["case_id"] / "rep1.json",
    ]
    assert len(env.calls()) == 1
    rules_hashes = sorted(sha256_file(path) for path in env.rules.iterdir())
    expected_rules = hashlib.sha256("".join(rules_hashes).encode("utf-8")).hexdigest()
    for arm in ("A-all", "A-no-low"):
        record = env.record(arm, case["case_id"])
        assert record["key"] == {"split": "dev", "arm": arm, "case_id": case["case_id"], "rep": 1}
        assert record["status"] == "ok"
        assert record["result_text"] is None
        assert record["tool_calls"] == []
        assert record["output"]["verdict"] == "suspicious"
        assert record["output"]["techniques"] == [{"id": "T1685.002"}]
        assert record["output"]["evidence_event_ids"] == [f"{case['case_id']}-1"]
        assert record["output"]["sigma"]["rules"] == [
            {
                "rule_id": "r-stop",
                "rule_title": "Stop Logging",
                "level": "medium",
                "event_ids": [f"{case['case_id']}-1"],
            }
        ]
        meta = record["meta"]
        assert meta["cli_version"] == "rsigma 0.25.0"
        assert meta["case_sha256"] == sha256_file(source)
        assert meta["fingerprint"]["rules"] == expected_rules
        assert meta["fingerprint"]["cli_version"] == "rsigma 0.25.0"
        assert meta["usage"] == {
            "input_tokens": 0,
            "output_tokens": 0,
            "cache_creation_input_tokens": 0,
            "cache_read_input_tokens": 0,
        }
        assert meta["total_cost_usd"] == 0.0
        assert meta["returncode"] == 0
        assert meta["attempts"] == 1
        assert meta["num_turns"] == 0
        assert isinstance(meta["duration_ms"], int) and meta["duration_ms"] >= 0
        assert meta["started_at"] <= meta["ended_at"]

    again = run_sigma("dev", rsigma=env.command())

    assert again == written
    assert len(env.calls()) == 1


def test_each_case_runs_rsigma_once_and_twin_event_ids_do_not_mix(env):
    attack = make_case("case-000000000a", names=("StopLogging",), id_prefix="shared")
    twin = make_case("case-000000000b", names=("ListUsers",), id_prefix="shared")
    env.write_case(attack)
    env.write_case(twin)

    run_sigma("dev", rsigma=env.command())

    assert len(env.calls()) == 2
    assert env.record("A-all", attack["case_id"])["output"]["verdict"] == "suspicious"
    assert env.record("A-all", twin["case_id"])["output"]["verdict"] == "benign"
    assert env.record("A-no-low", twin["case_id"])["output"]["evidence_event_ids"] == []


def test_arms_differ_only_by_low_level_rules(env):
    case = make_case(names=("ConsoleLogin",))
    env.write_case(case)

    run_sigma("dev", rsigma=env.command())

    assert env.record("A-all", case["case_id"])["output"]["verdict"] == "suspicious"
    assert env.record("A-no-low", case["case_id"])["output"]["verdict"] == "benign"


def test_missing_arm_record_is_filled_without_rewriting_the_other(env):
    case = make_case(names=("StopLogging",))
    env.write_case(case)
    run_sigma("dev", rsigma=env.command())
    before = env.record("A-all", case["case_id"])
    (env.root / "runs" / "dev" / "A-no-low" / case["case_id"] / "rep1.json").unlink()

    run_sigma("dev", rsigma=env.command())

    assert len(env.calls()) == 2
    assert env.record("A-all", case["case_id"]) == before
    assert env.record("A-no-low", case["case_id"])["status"] == "ok"


def test_runs_in_korean_space_path(env):
    case = make_case(names=("StopLogging",))
    env.write_case(case)

    run_sigma("dev", rsigma=env.command())

    (call,) = env.calls()
    assert "하네스 루트 공백" in call["rules_dir"]
    assert call["rules_dir"] == str(env.rules)
    assert call["args"][:2] == ["engine", "eval"]
    assert call["args"][call["args"].index("-e") + 1].startswith("@")
    assert "--include-event" in call["args"]
    assert call["args"][call["args"].index("--output-format") + 1] == "ndjson"
    assert env.record("A-all", case["case_id"])["status"] == "ok"
    assert not Path(call["events_file"]).exists()


def test_cli_error_on_nonzero_exit(env):
    case = make_case(names=("StopLogging",))
    env.write_case(case)

    run_sigma("dev", rsigma=env.command("fail"))

    for arm in ("A-all", "A-no-low"):
        record = env.record(arm, case["case_id"])
        assert record["status"] == "cli_error"
        assert record["output"] is None
        assert record["meta"]["returncode"] == 3
        assert "boom" in record["result_text"]

    run_sigma("dev", rsigma=env.command("ok"))

    assert env.record("A-all", case["case_id"])["status"] == "ok"


def test_cli_error_on_unparseable_stdout(env):
    case = make_case(names=("StopLogging",))
    env.write_case(case)

    run_sigma("dev", rsigma=env.command("garbage"))

    record = env.record("A-all", case["case_id"])
    assert record["status"] == "cli_error"
    assert record["output"] is None
    assert record["meta"]["returncode"] == 0


def test_main_runs_dev_split_and_reports_failures(env, capsys):
    env.write_case(make_case(names=("StopLogging",)))

    assert sigma_arm.main(["--split", "dev"], rsigma=env.command()) == 0
    assert "2" in capsys.readouterr().out
    assert sigma_arm.main(["--split", "dev"], rsigma=env.command("fail")) == 0

    (env.root / "runs" / "dev" / "A-all" / "case-0000000001" / "rep1.json").unlink()
    assert sigma_arm.main(["--split", "dev"], rsigma=env.command("fail")) == 1


def test_test_split_refused_without_approval(env):
    (env.root / "cases" / "test").mkdir()
    env.write_case(make_case(names=("StopLogging",)), split="test")

    with pytest.raises(SystemExit) as refused:
        sigma_arm.main(["--split", "test"], rsigma=env.command())

    assert refused.value.code == 2
    assert env.calls() == []
    assert not (env.root / "runs" / "test").exists()


def test_test_split_refused_when_freeze_digest_mismatch(env):
    (env.root / "cases" / "test").mkdir()
    env.write_case(make_case(names=("StopLogging",)), split="test")
    (env.root / "freeze").mkdir()
    (env.root / "freeze" / "digest.txt").write_text("digest-new\n", encoding="utf-8")
    (env.root / "approvals").mkdir()
    (env.root / "approvals" / "test-run.json").write_text(json.dumps({"freeze_digest": "digest-old"}), encoding="utf-8")

    with pytest.raises(SystemExit) as refused:
        run_sigma("test", rsigma=env.command())

    assert refused.value.code == 2
    assert env.calls() == []


def test_test_split_runs_when_approval_matches_freeze_digest(env):
    (env.root / "cases" / "test").mkdir()
    case = make_case(names=("StopLogging",))
    env.write_case(case, split="test")
    (env.root / "freeze").mkdir()
    (env.root / "freeze" / "digest.txt").write_text("digest-1\n", encoding="utf-8")
    (env.root / "approvals").mkdir()
    (env.root / "approvals" / "test-run.json").write_text(json.dumps({"freeze_digest": "digest-1"}), encoding="utf-8")

    assert sigma_arm.main(["--split", "test"], rsigma=env.command()) == 0

    assert env.record("A-all", case["case_id"], split="test")["status"] == "ok"


@pytest.mark.skipif(not REAL_RSIGMA_READY, reason="실제 rsigma 또는 Sigma 규칙 또는 Stratus 로그가 없다")
def test_real_rsigma_flags_cloudtrail_stop_logging():
    event = next(
        row["event"]
        for row in read_ndjson(REAL_ROOT / "data" / "clean" / "stratus.ndjson")
        if row["unit"] == "aws.defense-evasion.cloudtrail-stop" and row["event"]["eventName"] == "StopLogging"
    )
    case = {"case_id": "case-0000000099", "events": [event]}

    evaluation = sigma_arm.evaluate(case, [str(paths.RSIGMA)], sigma_arm.rules_directory())

    assert evaluation["returncode"] == 0
    result = sigma_case_result(case, evaluation["matches"], "all")
    assert result["verdict"] == "suspicious"
    assert {"id": "T1685.002"} in result["techniques"]
    assert event["eventID"] in result["evidence_event_ids"]
