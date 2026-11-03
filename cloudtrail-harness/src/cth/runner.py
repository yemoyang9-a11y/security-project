import argparse
import json
import os
import re
import subprocess
import sys
import time
from datetime import datetime, timezone
from typing import NamedTuple

import jsonschema

from cth import paths
from cth.arms import get_arm, llm_arm_names, load_recipe, read_json, schema_path
from cth.io import sha256_file, sha256_json, write_json_atomic
from cth.isolation import INTERNAL_TOOLS, check_stream, clean_env
from cth.prompt import arm_fingerprint, build_argv, render_user_prompt

CALL_TIMEOUT_SECONDS = 600
MIN_GAP_SECONDS = 2
MAX_RETRIES = 2
FIVE_HOUR_STOP_UTILIZATION = 0.90
EXIT_APPROVAL_REFUSED = 2
EXIT_ISOLATION_VIOLATION = 4
EXIT_LIMIT = 75
DONE_STATUSES = ("ok", "schema_invalid")
RETRYABLE_STATUSES = ("cli_error", "timeout")
RATE_LIMIT = re.compile(r"(?i)rate.?limit|usage limit|limit reached|too many requests|\b429\b|hit your (?:\w+ )*limit")
CANARY = "CANARY-"
USAGE_KEYS = ("input_tokens", "output_tokens", "cache_creation_input_tokens", "cache_read_input_tokens")
STDERR_TAIL_CHARS = 2000


class CallKey(NamedTuple):
    split: str
    arm: str
    case_id: str
    rep: int


def case_path(split: str, case_id: str):
    return paths.ROOT / "cases" / split / f"{case_id}.json"


def cache_path(key: CallKey):
    return paths.ROOT / "runs" / key.split / key.arm / key.case_id / f"rep{key.rep}.json"


def stream_path(key: CallKey):
    return cache_path(key).with_suffix(".stream.ndjson")


def failed_path(key: CallKey):
    return cache_path(key).with_suffix(".failed.json")


def is_done(key: CallKey) -> bool:
    path = cache_path(key)
    if not path.is_file():
        return False
    try:
        status = json.loads(path.read_text(encoding="utf-8")).get("status")
    except json.JSONDecodeError:
        return False
    return status in DONE_STATUSES


def count_uncached(keys: list[CallKey]) -> int:
    return sum(1 for key in keys if not is_done(key))


def plan_calls(split: str, arms: list[str], reps: int, case_ids: list[str] | None = None) -> list[CallKey]:
    if case_ids is None:
        case_ids = sorted(path.stem for path in (paths.ROOT / "cases" / split).glob("case-*.json"))
    return [CallKey(split, arm, case_id, rep) for case_id in case_ids for rep in range(1, reps + 1) for arm in arms]


def content_blocks(event: dict) -> list[dict]:
    content = (event.get("message") or {}).get("content")
    return [block for block in content if isinstance(block, dict)] if isinstance(content, list) else []


def tool_result_text(content) -> str:
    if isinstance(content, str):
        return content
    parts = []
    for block in content or []:
        if isinstance(block, dict) and block.get("type") == "text":
            parts.append(block.get("text", ""))
        else:
            parts.append(json.dumps(block, ensure_ascii=False))
    return "\n".join(parts)


def structured_inputs(events: list[dict]) -> list:
    return [
        block.get("input")
        for event in events
        if event.get("type") == "assistant"
        for block in content_blocks(event)
        if block.get("type") == "tool_use" and block.get("name") in INTERNAL_TOOLS
    ]


def parse_stream(text: str) -> dict:
    events = []
    for line in text.splitlines():
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(event, dict):
            events.append(event)

    init = next((e for e in events if e.get("type") == "system" and e.get("subtype") == "init"), None)
    result = next((e for e in reversed(events) if e.get("type") == "result"), None)
    rate_limits = [e.get("rate_limit_info") for e in events if e.get("type") == "rate_limit_event"]

    pending = {}
    tool_calls = []
    assistant_count = 0
    for event in events:
        if event.get("type") == "assistant":
            assistant_count += 1
            for block in content_blocks(event):
                if block.get("type") == "tool_use" and block.get("name") not in INTERNAL_TOOLS:
                    call = {"name": block.get("name"), "input": block.get("input", {}), "result": None, "is_error": False}
                    pending[block.get("id")] = call
                    tool_calls.append(call)
        elif event.get("type") == "user":
            for block in content_blocks(event):
                call = pending.get(block.get("tool_use_id")) if block.get("type") == "tool_result" else None
                if call is not None:
                    call["result"] = tool_result_text(block.get("content"))
                    call["is_error"] = bool(block.get("is_error"))

    result = result or {}
    models = sorted(result.get("modelUsage") or {})
    return {
        "events": events,
        "init": init,
        "has_result": bool(result),
        "assistant_count": assistant_count,
        "tool_calls": tool_calls,
        "structured_inputs": structured_inputs(events),
        "rate_limit": rate_limits[-1] if rate_limits else None,
        "result_text": result.get("result"),
        "final_structured_output": result.get("structured_output"),
        "num_turns": result.get("num_turns") or 0,
        "duration_ms": result.get("duration_ms"),
        "total_cost_usd": result.get("total_cost_usd") or 0.0,
        "usage": {key: int((result.get("usage") or {}).get(key) or 0) for key in USAGE_KEYS},
        "model_actual": ",".join(models) or (init or {}).get("model") or "",
    }


def non_event_text(raw_text: str) -> str:
    kept = []
    for line in raw_text.splitlines():
        try:
            parsed = json.loads(line)
        except json.JSONDecodeError:
            kept.append(line)
            continue
        if not isinstance(parsed, dict):
            kept.append(line)
    return "\n".join(kept)


def classify(
    events: list[dict],
    returncode: int,
    timed_out: bool,
    raw_text: str,
    init_problems=(),
    schema: dict | None = None,
) -> str:
    if CANARY in raw_text or init_problems:
        return "isolation_violation"
    if timed_out:
        return "timeout"
    result = next((e for e in reversed(events) if e.get("type") == "result"), None)
    if result is None:
        return "rate_limited" if RATE_LIMIT.search(non_event_text(raw_text)) else "cli_error"
    if result.get("is_error"):
        return "rate_limited" if RATE_LIMIT.search(str(result.get("result") or "")) else "cli_error"
    if returncode != 0:
        return "cli_error"
    inputs = structured_inputs(events)
    if not inputs:
        return "schema_invalid"
    if schema is not None and not jsonschema.Draft202012Validator(schema).is_valid(inputs[0]):
        return "schema_invalid"
    return "ok"


def kill_tree(process: subprocess.Popen) -> None:
    if sys.platform == "win32":
        subprocess.run(["taskkill", "/F", "/T", "/PID", str(process.pid)], capture_output=True)
    else:
        process.kill()


def spawn(argv: list[str], prompt: str, env: dict) -> tuple[int, str, str, bool]:
    process = subprocess.Popen(
        argv,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        cwd=paths.WORK_DIR,
        env=env,
    )
    timed_out = False
    try:
        out, err = process.communicate(prompt.encode("utf-8"), timeout=CALL_TIMEOUT_SECONDS)
    except subprocess.TimeoutExpired:
        kill_tree(process)
        out, err = process.communicate()
        timed_out = True
    return process.returncode, out.decode("utf-8", errors="replace"), err.decode("utf-8", errors="replace"), timed_out


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def call_once(key: CallKey, cli: list[str], *, sleep=time.sleep) -> dict:
    arm = get_arm(key.arm)
    source = case_path(key.split, key.case_id)
    prompt = render_user_prompt(read_json(source))
    recipe = load_recipe()
    argv = build_argv(arm, cli, recipe)
    env = clean_env(os.environ, recipe)
    fingerprint = arm_fingerprint(arm)
    schema = read_json(schema_path(arm))

    attempts = 0
    while True:
        attempts += 1
        started = now_iso()
        began = time.monotonic()
        returncode, stdout, stderr, timed_out = spawn(argv, prompt, env)
        wall_ms = int((time.monotonic() - began) * 1000)
        ended = now_iso()
        parsed = parse_stream(stdout)
        status = classify(
            parsed["events"],
            returncode,
            timed_out,
            stdout + "\n" + stderr,
            check_stream(parsed["events"], arm),
            schema,
        )
        if status in RETRYABLE_STATUSES and parsed["assistant_count"] == 0 and attempts <= MAX_RETRIES:
            sleep(MIN_GAP_SECONDS)
            continue
        break

    first_input = parsed["structured_inputs"][0] if parsed["structured_inputs"] else None
    init = parsed["init"] or {}
    result_text = parsed["result_text"]
    if not parsed["has_result"]:
        result_text = stderr.strip()[-STDERR_TAIL_CHARS:] or None
    duration_ms = parsed["duration_ms"] if parsed["duration_ms"] is not None else wall_ms
    record = {
        "key": key._asdict(),
        "status": status,
        "output": first_input if status == "ok" else None,
        "output_raw": first_input if status == "schema_invalid" else None,
        "result_text": result_text,
        "tool_calls": parsed["tool_calls"],
        "meta": {
            "cli_version": init.get("claude_code_version") or paths.CLI_VERSION,
            "model_requested": paths.MODEL_ID,
            "model_actual": parsed["model_actual"],
            "argv_sha256": sha256_json(argv),
            "fingerprint": fingerprint,
            "case_sha256": sha256_file(source),
            "started_at": started,
            "ended_at": ended,
            "duration_ms": duration_ms,
            "num_turns": parsed["num_turns"],
            "usage": parsed["usage"],
            "total_cost_usd": parsed["total_cost_usd"],
            "returncode": returncode,
            "attempts": attempts,
            "structured_output_calls": len(parsed["structured_inputs"]),
            "final_structured_output": parsed["final_structured_output"],
            "rate_limit": parsed["rate_limit"],
        },
    }

    stream = stream_path(key)
    stream.parent.mkdir(parents=True, exist_ok=True)
    stream.write_text(stdout, encoding="utf-8", newline="\n")
    if status in DONE_STATUSES:
        write_json_atomic(cache_path(key), record)
        failed_path(key).unlink(missing_ok=True)
    else:
        write_json_atomic(failed_path(key), record)
    return record


def require_test_approval() -> None:
    approval = paths.ROOT / "approvals" / "test-run.json"
    digest_file = paths.ROOT / "freeze" / "digest.txt"
    if not approval.is_file() or not digest_file.is_file():
        print("채점용 실행 승인 파일이나 freeze/digest.txt가 없다. approvals/README.md를 본다.", file=sys.stderr)
        raise SystemExit(EXIT_APPROVAL_REFUSED)
    approved = json.loads(approval.read_text(encoding="utf-8")).get("freeze_digest")
    current = digest_file.read_text(encoding="utf-8").strip()
    if approved != current:
        print("승인 파일의 freeze_digest가 현재 freeze/digest.txt와 다르다.", file=sys.stderr)
        raise SystemExit(EXIT_APPROVAL_REFUSED)


def preflight(arm_names: list[str], cli: list[str]) -> list[str]:
    completed = subprocess.run(
        [*cli, "--version"],
        capture_output=True,
        cwd=paths.WORK_DIR,
        env=clean_env(os.environ, load_recipe()),
        timeout=60,
    )
    version_text = completed.stdout.decode("utf-8", errors="replace").strip()
    problems = []
    if paths.CLI_VERSION not in version_text:
        problems.append(f"CLI 버전 불일치: 기대 {paths.CLI_VERSION}, 실제 {version_text!r}")
    for name in arm_names:
        arm_fingerprint(get_arm(name))
    return problems


def limit_reason(info: dict | None) -> str | None:
    if not info:
        return None
    five_hour = (info.get("unifiedWindows") or {}).get("five_hour") or {}
    utilization = five_hour.get("utilization")
    if info.get("status") != "allowed":
        return f"한도 상태 {info.get('status')}"
    if utilization is not None and utilization >= FIVE_HOUR_STOP_UTILIZATION:
        return f"5시간 한도 사용률 {utilization}"
    return None


def report_limit_stop(reason: str, info: dict | None, raw_args: list[str]) -> None:
    print(f"구독 한도 때문에 멈춘다: {reason}")
    if info:
        five_hour = (info.get("unifiedWindows") or {}).get("five_hour") or {}
        resets_at = five_hour.get("resetsAt") or info.get("resetsAt")
        if resets_at:
            moment = datetime.fromtimestamp(resets_at, tz=timezone.utc).isoformat(timespec="minutes")
            print(f"한도 초기화 시각 resetsAt={resets_at} ({moment})")
    print(f"초기화 뒤 같은 명령으로 이어 실행한다: {sys.executable} -I -X utf8 -m cth.runner {' '.join(raw_args)}")


def main(argv: list[str] | None = None, *, cli: list[str] | None = None, sleep=time.sleep) -> int:
    raw_args = list(sys.argv[1:] if argv is None else argv)
    parser = argparse.ArgumentParser(prog="cth.runner")
    parser.add_argument("--split", required=True, choices=("dev", "test"))
    parser.add_argument("--arms", default="all")
    parser.add_argument("--reps", type=int, default=3)
    parser.add_argument("--cases")
    parser.add_argument("--estimate", action="store_true")
    args = parser.parse_args(raw_args)

    arm_names = llm_arm_names() if args.arms == "all" else args.arms.split(",")
    for name in arm_names:
        if name not in llm_arm_names():
            parser.error(f"LLM 실험군이 아니다: {name}")
    keys = plan_calls(args.split, arm_names, args.reps, args.cases.split(",") if args.cases else None)
    todo = [key for key in keys if not is_done(key)]
    if args.estimate:
        print(f"호출 필요: {len(todo)} / 계획: {len(keys)}")
        return 0

    if args.split == "test":
        require_test_approval()
    cli = cli or paths.CLI
    problems = preflight(arm_names, cli)
    if problems:
        print("\n".join(problems))
        return 1

    for index, key in enumerate(todo):
        if index:
            sleep(MIN_GAP_SECONDS)
        record = call_once(key, cli, sleep=sleep)
        status = record["status"]
        print(f"[{index + 1}/{len(todo)}] {key.arm} {key.case_id} rep{key.rep}: {status}", flush=True)
        info = record["meta"]["rate_limit"]
        if status == "isolation_violation":
            print(f"격리 위반 isolation_violation: {failed_path(key)}를 확인한다.")
            return EXIT_ISOLATION_VIOLATION
        if status == "rate_limited":
            report_limit_stop("호출이 한도에 걸렸다(rate_limited)", info, raw_args)
            return EXIT_LIMIT
        reason = limit_reason(info)
        if reason and index + 1 < len(todo):
            report_limit_stop(reason, info, raw_args)
            return EXIT_LIMIT
    return 0


if __name__ == "__main__":
    sys.exit(main())
