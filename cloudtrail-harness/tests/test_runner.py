import json
import sys
from pathlib import Path
from types import SimpleNamespace

import jsonschema
import pytest
from test_arms import harness_root

from cth import arms, paths, runner
from cth.io import sha256_file
from cth.prompt import arm_fingerprint
from cth.runner import CallKey, cache_path, classify, parse_stream, plan_calls, require_test_approval

FAKE = Path(__file__).parent / "fixtures" / "fake_claude.py"
CASE_A = "case-aaaaaaaaaa"
CASE_B = "case-bbbbbbbbbb"
EXPECTED_META_KEYS = {
    "cli_version",
    "model_requested",
    "model_actual",
    "argv_sha256",
    "fingerprint",
    "case_sha256",
    "started_at",
    "ended_at",
    "duration_ms",
    "num_turns",
    "usage",
    "total_cost_usd",
    "returncode",
    "attempts",
    "structured_output_calls",
    "final_structured_output",
    "rate_limit",
}


def write_case(root, split, case_id):
    path = root / "cases" / split / f"{case_id}.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    events = [
        {"eventID": f"{case_id}-1", "eventName": "Alpha", "userAgent": "ua"},
        {"eventID": f"{case_id}-2", "eventName": "Beta", "errorCode": "AccessDenied"},
    ]
    path.write_text(json.dumps({"case_id": case_id, "events": events}, ensure_ascii=False), encoding="utf-8")
    return path


@pytest.fixture
def env(harness_root, tmp_path, monkeypatch):
    work = tmp_path / "작업 폴더" / "w x"
    work.mkdir(parents=True)
    monkeypatch.setattr(paths, "WORK_DIR", work)
    for case_id in (CASE_A, CASE_B):
        write_case(harness_root, "dev", case_id)
    return SimpleNamespace(root=harness_root, work=work, log=tmp_path / "calls.jsonl", sleeps=[])


def cli(env, mode="ok", *extra):
    return [sys.executable, "-I", str(FAKE), "--mode", mode, "--log", str(env.log), *extra]


def run(env, args, mode="ok", *extra):
    return runner.main(args, cli=cli(env, mode, *extra), sleep=env.sleeps.append)


def calls(env):
    if not env.log.exists():
        return []
    return [json.loads(line) for line in env.log.read_text(encoding="utf-8").splitlines()]


def dev_args(arm_names="B", case_ids=CASE_A, reps="1", *extra):
    return ["--split", "dev", "--arms", arm_names, "--reps", reps, "--cases", case_ids, *extra]


def record(env, arm, case_id, rep=1, failed=False):
    path = cache_path(CallKey("dev", arm, case_id, rep))
    if failed:
        path = path.with_suffix(".failed.json")
    return json.loads(path.read_text(encoding="utf-8"))


def test_ok_call_cached_and_rerun_skips(env):
    assert run(env, dev_args("B,R")) == 0
    first = calls(env)
    assert len(first) == 2
    assert first[0]["stdin_sha"] == first[1]["stdin_sha"]
    assert first[0]["schema_keys"] != first[1]["schema_keys"]

    rec = record(env, "B", CASE_A)
    assert rec["key"] == {"split": "dev", "arm": "B", "case_id": CASE_A, "rep": 1}
    assert rec["status"] == "ok"
    schema = json.loads(arms.schema_path(arms.get_arm("B")).read_text(encoding="utf-8"))
    assert jsonschema.Draft202012Validator(schema).is_valid(rec["output"])
    assert rec["output_raw"] is None
    assert rec["tool_calls"] == []
    assert set(rec["meta"]) == EXPECTED_META_KEYS
    meta = rec["meta"]
    assert meta["cli_version"] == paths.CLI_VERSION
    assert meta["model_requested"] == paths.MODEL_ID and meta["model_actual"] == "claude-sonnet-5-5"
    assert len(meta["argv_sha256"]) == 64
    assert meta["fingerprint"] == arm_fingerprint(arms.get_arm("B"))
    assert meta["case_sha256"] == sha256_file(env.root / "cases" / "dev" / f"{CASE_A}.json")
    assert meta["usage"] == {
        "input_tokens": 120,
        "output_tokens": 45,
        "cache_creation_input_tokens": 10,
        "cache_read_input_tokens": 5,
    }
    assert meta["total_cost_usd"] == 0.0123 and meta["num_turns"] == 2 and meta["duration_ms"] == 1234
    assert meta["returncode"] == 0 and meta["attempts"] == 1
    assert meta["structured_output_calls"] == 1 and meta["final_structured_output"] == rec["output"]
    assert meta["rate_limit"]["unifiedWindows"]["five_hour"]["utilization"] == 0.18
    assert cache_path(CallKey("dev", "B", CASE_A, 1)).with_suffix(".stream.ndjson").is_file()

    assert run(env, dev_args("B,R")) == 0
    assert len(calls(env)) == 2


def test_rate_limit_exits_75_and_resume_continues(env, capsys):
    both = f"{CASE_A},{CASE_B}"
    assert run(env, dev_args("B", both), "rate_limit") == 75
    assert len(calls(env)) == 1
    out = capsys.readouterr().out
    assert "cth.runner" in out and "--split dev" in out and "1793620200" in out
    assert not cache_path(CallKey("dev", "B", CASE_A, 1)).exists()
    assert record(env, "B", CASE_A, failed=True)["status"] == "rate_limited"

    assert run(env, dev_args("B", both)) == 0
    assert len(calls(env)) == 3
    assert record(env, "B", CASE_A)["status"] == "ok" and record(env, "B", CASE_B)["status"] == "ok"
    assert not cache_path(CallKey("dev", "B", CASE_A, 1)).with_suffix(".failed.json").exists()


def test_schema_invalid_cached_not_retried(env):
    assert run(env, dev_args(), "schema_invalid") == 0
    rec = record(env, "B", CASE_A)
    assert rec["status"] == "schema_invalid"
    assert rec["output"] is None
    assert rec["output_raw"] == {"verdict": "maybe"}
    assert rec["result_text"] == "스키마를 맞추지 못했다"
    assert rec["tool_calls"] == []
    assert rec["meta"]["structured_output_calls"] == 1
    assert rec["meta"]["final_structured_output"] is None
    assert len(calls(env)) == 1

    assert run(env, dev_args(), "ok") == 0
    assert len(calls(env)) == 1
    assert record(env, "B", CASE_A)["status"] == "schema_invalid"


def test_only_first_structured_output_is_scored(env):
    assert run(env, dev_args(), "retry_then_ok") == 0
    rec = record(env, "B", CASE_A)
    assert rec["status"] == "schema_invalid"
    assert rec["output"] is None
    assert rec["output_raw"] == {"verdict": "maybe"}
    assert rec["meta"]["structured_output_calls"] == 2
    schema = json.loads(arms.schema_path(arms.get_arm("B")).read_text(encoding="utf-8"))
    assert jsonschema.Draft202012Validator(schema).is_valid(rec["meta"]["final_structured_output"])
    assert [call["name"] for call in rec["tool_calls"]] == []


def test_missing_structured_output_call_is_schema_invalid(env):
    assert run(env, dev_args(), "no_structured") == 0
    rec = record(env, "B", CASE_A)
    assert rec["status"] == "schema_invalid"
    assert rec["output"] is None and rec["output_raw"] is None
    assert rec["result_text"] == "도구 없이 글로만 답한다"
    assert rec["meta"]["structured_output_calls"] == 0
    assert rec["meta"]["final_structured_output"] is None


def test_cli_error_retried_at_most_twice(env):
    assert run(env, dev_args(), "cli_error") == 0
    assert len(calls(env)) == 3
    assert env.sleeps == [runner.MIN_GAP_SECONDS, runner.MIN_GAP_SECONDS]
    assert not cache_path(CallKey("dev", "B", CASE_A, 1)).exists()
    failed = record(env, "B", CASE_A, failed=True)
    assert failed["status"] == "cli_error"
    assert failed["output"] is None
    assert failed["meta"]["attempts"] == 3 and failed["meta"]["returncode"] == 1
    assert "Not logged in" in failed["result_text"]

    assert run(env, dev_args()) == 0
    assert len(calls(env)) == 4
    assert record(env, "B", CASE_A)["status"] == "ok"


def test_timeout_retried_and_not_cached(env, monkeypatch):
    monkeypatch.setattr(runner, "CALL_TIMEOUT_SECONDS", 1)
    assert run(env, dev_args(), "timeout") == 0
    assert len(calls(env)) == 3
    failed = record(env, "B", CASE_A, failed=True)
    assert failed["status"] == "timeout" and failed["meta"]["attempts"] == 3
    assert not cache_path(CallKey("dev", "B", CASE_A, 1)).exists()


def test_interrupted_write_not_counted(env):
    path = cache_path(CallKey("dev", "B", CASE_A, 1))
    path.parent.mkdir(parents=True)
    leftover = path.with_name(path.name + ".tmp")
    leftover.write_text('{"key": {"split": "dev", "arm": "B", "case_id": "case-aaa', encoding="utf-8")
    assert runner.count_uncached(plan_calls("dev", ["B"], 1, [CASE_A])) == 1

    assert run(env, dev_args()) == 0
    assert len(calls(env)) == 1
    assert record(env, "B", CASE_A)["status"] == "ok"
    assert not leftover.exists()


def test_corrupt_cache_file_is_not_counted_as_done(env):
    path = cache_path(CallKey("dev", "B", CASE_A, 1))
    path.parent.mkdir(parents=True)
    path.write_text('{"key": ', encoding="utf-8")
    assert run(env, dev_args()) == 0
    assert len(calls(env)) == 1
    assert record(env, "B", CASE_A)["status"] == "ok"


def test_test_split_refused_without_approval(env):
    write_case(env.root, "test", CASE_A)
    with pytest.raises(SystemExit) as refused:
        require_test_approval()
    assert refused.value.code == 2
    with pytest.raises(SystemExit) as via_main:
        run(env, ["--split", "test", "--arms", "B", "--reps", "1", "--cases", CASE_A])
    assert via_main.value.code == 2
    assert calls(env) == []


def test_test_split_refused_when_freeze_digest_mismatch(env):
    write_case(env.root, "test", CASE_A)
    (env.root / "freeze").mkdir()
    (env.root / "freeze" / "digest.txt").write_text("abc123\n", encoding="utf-8")
    approval = env.root / "approvals" / "test-run.json"
    approval.parent.mkdir(exist_ok=True)
    approval.write_text(json.dumps({"freeze_digest": "zzz999"}), encoding="utf-8")
    with pytest.raises(SystemExit) as refused:
        run(env, ["--split", "test", "--arms", "B", "--reps", "1", "--cases", CASE_A])
    assert refused.value.code == 2
    assert calls(env) == []

    approval.write_text(json.dumps({"freeze_digest": "abc123"}), encoding="utf-8")
    require_test_approval()
    assert run(env, ["--split", "test", "--arms", "B", "--reps", "1", "--cases", CASE_A]) == 0
    assert len(calls(env)) == 1


def test_runs_in_korean_space_path(env):
    assert "하네스 루트" in str(env.root) and " " in str(env.work)
    assert run(env, dev_args()) == 0
    (entry,) = calls(env)
    assert Path(entry["cwd"]).samefile(env.work)
    assert entry["append_exists"] is True and entry["append_len"] > 0
    assert entry["stdin_len"] > 0
    assert record(env, "B", CASE_A)["status"] == "ok"


def test_canary_in_output_is_isolation_violation(env, capsys):
    both = f"{CASE_A},{CASE_B}"
    assert run(env, dev_args("B", both), "canary") == 4
    assert len(calls(env)) == 1
    failed = record(env, "B", CASE_A, failed=True)
    assert failed["status"] == "isolation_violation"
    assert failed["output"] is None
    assert not cache_path(CallKey("dev", "B", CASE_A, 1)).exists()
    assert "isolation_violation" in capsys.readouterr().out


def test_estimate_counts_only_uncached(env, capsys):
    assert run(env, dev_args("B", CASE_A)) == 0
    before = len(calls(env))
    args = dev_args("B,R", f"{CASE_A},{CASE_B}", "1", "--estimate")
    assert run(env, args) == 0
    assert len(calls(env)) == before
    assert "호출 필요: 3" in capsys.readouterr().out
    assert runner.count_uncached(plan_calls("dev", ["B", "R"], 1, [CASE_A, CASE_B])) == 3


def test_plan_calls_orders_by_case_then_rep_then_arm_and_defaults_to_all_cases(env):
    keys = plan_calls("dev", ["B", "R"], 2)
    assert keys[0] == CallKey("dev", "B", CASE_A, 1)
    assert keys[1] == CallKey("dev", "R", CASE_A, 1)
    assert keys[2] == CallKey("dev", "B", CASE_A, 2)
    assert len(keys) == 8
    assert {key.case_id for key in keys} == {CASE_A, CASE_B}


def test_arms_all_expands_to_llm_arms_only(env):
    assert run(env, dev_args("all", CASE_A, "1", "--estimate")) == 0
    assert runner.count_uncached(plan_calls("dev", arms.llm_arm_names(), 1, [CASE_A])) == 7


def test_tool_calls_recorded_and_mcp_config_only_for_mcp_arms(env):
    assert run(env, dev_args("B,C1")) == 0
    by_arm = {}
    for entry in calls(env):
        by_arm[entry["has_mcp_config"]] = entry
    assert set(by_arm) == {False, True}
    assert record(env, "B", CASE_A)["tool_calls"] == []
    c1 = record(env, "C1", CASE_A)
    assert c1["status"] == "ok"
    assert c1["tool_calls"] == [
        {"name": "mcp__attack__ping", "input": {"q": "x"}, "result": "pong", "is_error": False}
    ]
    assert c1["meta"]["structured_output_calls"] == 1


def test_child_process_gets_clean_environment(env, monkeypatch):
    monkeypatch.setenv("CLAUDE_CODE_PLUGIN_DIRS", "C:\\plugins")
    monkeypatch.setenv("CLAUDE_EFFORT", "max")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-test")
    assert run(env, dev_args()) == 0
    (entry,) = calls(env)
    seen = entry["env"]
    assert seen["CLAUDE_CODE_PLUGIN_DIRS"] is None
    assert seen["CLAUDE_EFFORT"] is None
    assert seen["ANTHROPIC_API_KEY"] is None
    assert seen["DISABLE_AUTOUPDATER"] == "1"
    assert seen["PATH"]


def test_high_five_hour_utilization_stops_before_next_call(env, capsys):
    both = f"{CASE_A},{CASE_B}"
    assert run(env, dev_args("B", both), "ok", "--utilization", "0.95") == 75
    assert len(calls(env)) == 1
    assert record(env, "B", CASE_A)["status"] == "ok"
    out = capsys.readouterr().out
    assert "1793620200" in out and "0.95" in out

    assert run(env, dev_args("B", both)) == 0
    assert len(calls(env)) == 2


def test_non_allowed_rate_limit_status_stops_before_next_call(env, capsys):
    both = f"{CASE_A},{CASE_B}"
    assert run(env, dev_args("B", both), "ok", "--rl-status", "allowed_warning") == 75
    assert len(calls(env)) == 1
    assert "allowed_warning" in capsys.readouterr().out


def test_high_utilization_on_last_call_does_not_fail_the_run(env):
    assert run(env, dev_args("B", CASE_A), "ok", "--utilization", "0.99") == 0
    assert record(env, "B", CASE_A)["status"] == "ok"


def test_min_gap_between_calls_uses_injected_sleep(env):
    assert run(env, dev_args("B,R")) == 0
    assert env.sleeps == [runner.MIN_GAP_SECONDS]


def test_preflight_stops_when_cli_version_differs(env, monkeypatch, capsys):
    monkeypatch.setattr(paths, "CLI_VERSION", "9.9.9")
    assert run(env, dev_args()) == 1
    assert calls(env) == []
    assert "9.9.9" in capsys.readouterr().out


def stream_events(*events):
    return [json.loads(json.dumps(event)) for event in events]


RESULT_OK = {"type": "result", "subtype": "success", "is_error": False, "result": "done"}
TOOL_USE = {
    "type": "assistant",
    "message": {"content": [{"type": "tool_use", "id": "t1", "name": "StructuredOutput", "input": {"verdict": "benign"}}]},
}
SCHEMA = {
    "type": "object",
    "required": ["verdict"],
    "additionalProperties": False,
    "properties": {"verdict": {"enum": ["benign", "suspicious"]}},
}


def test_classify_uses_first_structured_output_against_schema():
    events = stream_events(TOOL_USE, RESULT_OK)
    assert classify(events, 0, False, "") == "ok"
    assert classify(events, 0, False, "", schema=SCHEMA) == "ok"
    wrong = {"verdict": "maybe"}
    bad = stream_events(
        {"type": "assistant", "message": {"content": [{"type": "tool_use", "id": "t1", "name": "StructuredOutput", "input": wrong}]}},
        {"type": "assistant", "message": {"content": [{"type": "tool_use", "id": "t2", "name": "StructuredOutput", "input": {"verdict": "benign"}}]}},
        {**RESULT_OK, "structured_output": {"verdict": "benign"}},
    )
    assert classify(bad, 0, False, "", schema=SCHEMA) == "schema_invalid"
    assert classify(stream_events(RESULT_OK), 0, False, "") == "schema_invalid"


def test_classify_rate_limit_only_from_error_results_and_non_event_text():
    limit = {**RESULT_OK, "is_error": True, "terminal_reason": "api_error", "result": "5-hour limit reached"}
    assert classify(stream_events(limit), 1, False, "") == "rate_limited"
    login = {**limit, "result": "Not logged in · Please run /login"}
    assert classify(stream_events(login), 1, False, "") == "cli_error"
    chatter = {**RESULT_OK, "result": "HTTP 429 rate limit usage limit"}
    assert classify(stream_events(TOOL_USE, chatter), 0, False, "") == "ok"
    event_line = json.dumps({"type": "rate_limit_event", "rate_limit_info": {"status": "allowed"}})
    assert classify([], 1, False, event_line) == "cli_error"
    assert classify([], 1, False, event_line + "\nError: too many requests") == "rate_limited"


def test_classify_timeout_and_isolation_take_precedence():
    assert classify([], -9, True, "") == "timeout"
    assert classify(stream_events(TOOL_USE, RESULT_OK), 0, False, "x CANARY-7f3") == "isolation_violation"
    assert classify(stream_events(TOOL_USE, RESULT_OK), 0, False, "", init_problems=["extra tool"]) == "isolation_violation"
    assert classify([], -9, True, "CANARY-P41") == "isolation_violation"
    assert classify(stream_events(TOOL_USE, {**RESULT_OK, "subtype": "error_max_turns", "is_error": True}), 1, False, "") == "cli_error"
    assert classify(stream_events(TOOL_USE, RESULT_OK), 1, False, "") == "cli_error"


def test_parse_stream_extracts_calls_results_and_ignores_garbage():
    lines = [
        "not json at all",
        json.dumps({"type": "system", "subtype": "init", "tools": ["StructuredOutput"]}),
        json.dumps({"type": "assistant", "message": {"content": [{"type": "text", "text": "hi"}]}}),
        json.dumps(
            {
                "type": "assistant",
                "message": {"content": [{"type": "tool_use", "id": "t1", "name": "mcp__attack__q", "input": {"a": 1}}]},
            }
        ),
        json.dumps(
            {
                "type": "user",
                "message": {
                    "content": [
                        {
                            "type": "tool_result",
                            "tool_use_id": "t1",
                            "content": [{"type": "text", "text": "line1"}, {"type": "text", "text": "line2"}],
                            "is_error": True,
                        }
                    ]
                },
            }
        ),
        json.dumps({"type": "assistant", "message": {"content": [{"type": "tool_use", "id": "t2", "name": "StructuredOutput", "input": {"v": 1}}]}}),
        json.dumps({"type": "rate_limit_event", "rate_limit_info": {"status": "allowed"}}),
        json.dumps({"type": "rate_limit_event", "rate_limit_info": {"status": "rejected"}}),
        json.dumps(
            {
                "type": "result",
                "subtype": "success",
                "is_error": False,
                "result": "text",
                "num_turns": 3,
                "duration_ms": 50,
                "total_cost_usd": 0.5,
                "usage": {"input_tokens": 7, "output_tokens": 8},
                "modelUsage": {"m-b": {}, "m-a": {}},
            }
        ),
    ]
    parsed = parse_stream("\n".join(lines) + "\n")
    assert parsed["init"]["tools"] == ["StructuredOutput"]
    assert parsed["assistant_count"] == 3
    assert parsed["tool_calls"] == [
        {"name": "mcp__attack__q", "input": {"a": 1}, "result": "line1\nline2", "is_error": True}
    ]
    assert parsed["structured_inputs"] == [{"v": 1}]
    assert parsed["rate_limit"] == {"status": "rejected"}
    assert parsed["result_text"] == "text"
    assert parsed["num_turns"] == 3 and parsed["duration_ms"] == 50 and parsed["total_cost_usd"] == 0.5
    assert parsed["model_actual"] == "m-a,m-b"
    assert parsed["usage"] == {
        "input_tokens": 7,
        "output_tokens": 8,
        "cache_creation_input_tokens": 0,
        "cache_read_input_tokens": 0,
    }
    assert parsed["final_structured_output"] is None
