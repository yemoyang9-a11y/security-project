import argparse
import hashlib
import json
import re
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal

from cth import paths
from cth.io import sha256_file, write_json_atomic, write_ndjson_atomic

RSIGMA_VERSION = "rsigma 0.25.0"
ARMS = {"A-all": "all", "A-no-low": "no-low"}
EXCLUDED_LEVELS = {"all": (), "no-low": ("low", "informational")}
TECHNIQUE_TAG = re.compile(r"attack\.(t\d{4}(?:\.\d{3})?)", re.IGNORECASE)
PARSE_ERRORS = (ValueError, LookupError, TypeError, AttributeError)
EXIT_APPROVAL_REFUSED = 2
STDERR_TAIL_CHARS = 2000


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def technique_ids(tags: list[str]) -> list[str]:
    found = (TECHNIQUE_TAG.fullmatch(tag) for tag in tags)
    return sorted({match.group(1).upper() for match in found if match})


def parse_match(row: dict) -> dict:
    tags = row.get("tags") or []
    return {
        "event_id": (row.get("event") or {}).get("eventID"),
        "rule_id": row["rule_id"],
        "rule_title": row["rule_title"],
        "level": row.get("level"),
        "tags": tags,
        "technique_ids": technique_ids(tags),
    }


def parse_rsigma_output(text: str) -> list[dict]:
    return [parse_match(json.loads(line)) for line in text.splitlines() if line.strip()]


def sigma_case_result(case: dict, matches: list[dict], policy: Literal["all", "no-low"]) -> dict:
    excluded = EXCLUDED_LEVELS[policy]
    kept = [match for match in matches if match["level"] not in excluded]
    rules: dict[str, dict] = {}
    for match in kept:
        rule = rules.setdefault(
            match["rule_id"],
            {
                "rule_id": match["rule_id"],
                "rule_title": match["rule_title"],
                "level": match["level"],
                "event_ids": set(),
            },
        )
        if match["event_id"] is not None:
            rule["event_ids"].add(match["event_id"])
    entries = [{**rule, "event_ids": sorted(rule["event_ids"])} for _, rule in sorted(rules.items())]
    return {
        "verdict": "suspicious" if kept else "benign",
        "undetermined_reason": None,
        "confidence": None,
        "techniques": [{"id": tid} for tid in sorted({tid for match in kept for tid in match["technique_ids"]})],
        "evidence_event_ids": sorted({event_id for entry in entries for event_id in entry["event_ids"]}),
        "narrative_steps": [],
        "sigma": {"rules": entries},
    }


def rules_directory() -> Path:
    found = sorted((paths.ROOT / "data" / "raw").glob("sigmahq@*/rules/cloud/aws/cloudtrail"))
    if len(found) != 1:
        raise FileNotFoundError(f"data/raw/sigmahq@*/rules/cloud/aws/cloudtrail 이 정확히 하나여야 한다: {found}")
    return found[0]


def rules_digest(rules_dir: Path) -> str:
    hashes = sorted(sha256_file(path) for path in rules_dir.rglob("*") if path.is_file())
    return hashlib.sha256("".join(hashes).encode("utf-8")).hexdigest()


def evaluate(case: dict, rsigma: list[str], rules_dir: Path) -> dict:
    with tempfile.TemporaryDirectory() as workdir:
        events_file = Path(workdir) / "events.ndjson"
        write_ndjson_atomic(events_file, case["events"])
        argv = [
            *rsigma,
            "engine",
            "eval",
            "-r",
            str(rules_dir),
            "-e",
            f"@{events_file}",
            "--include-event",
            "--output-format",
            "ndjson",
        ]
        started = now_iso()
        began = time.monotonic()
        completed = subprocess.run(argv, capture_output=True)
        duration_ms = int((time.monotonic() - began) * 1000)
        ended = now_iso()
    matches = None
    if completed.returncode == 0:
        try:
            matches = parse_rsigma_output(completed.stdout.decode("utf-8"))
        except PARSE_ERRORS:
            pass
    return {
        "matches": matches,
        "returncode": completed.returncode,
        "stderr": completed.stderr.decode("utf-8", errors="replace"),
        "started_at": started,
        "ended_at": ended,
        "duration_ms": duration_ms,
    }


def record_path(split: str, arm: str, case_id: str) -> Path:
    return paths.ROOT / "runs" / split / arm / case_id / "rep1.json"


def is_done(path: Path) -> bool:
    try:
        return json.loads(path.read_text(encoding="utf-8")).get("status") == "ok"
    except (OSError, ValueError):
        return False


def build_record(split: str, arm: str, case: dict, source: Path, evaluation: dict, rules: str) -> dict:
    matches = evaluation["matches"]
    ok = matches is not None
    return {
        "key": {"split": split, "arm": arm, "case_id": case["case_id"], "rep": 1},
        "status": "ok" if ok else "cli_error",
        "output": sigma_case_result(case, matches, ARMS[arm]) if ok else None,
        "result_text": None if ok else evaluation["stderr"].strip()[-STDERR_TAIL_CHARS:] or None,
        "tool_calls": [],
        "meta": {
            "cli_version": RSIGMA_VERSION,
            "model_requested": None,
            "model_actual": None,
            "argv_sha256": None,
            "fingerprint": {
                "system_append": None,
                "schema": None,
                "rules": rules,
                "mcp_config": None,
                "tools_digest": None,
                "cli_version": RSIGMA_VERSION,
                "model": None,
            },
            "case_sha256": sha256_file(source),
            "started_at": evaluation["started_at"],
            "ended_at": evaluation["ended_at"],
            "duration_ms": evaluation["duration_ms"],
            "num_turns": 0,
            "usage": {
                "input_tokens": 0,
                "output_tokens": 0,
                "cache_creation_input_tokens": 0,
                "cache_read_input_tokens": 0,
            },
            "total_cost_usd": 0.0,
            "returncode": evaluation["returncode"],
            "attempts": 1,
        },
    }


def require_test_approval() -> None:
    approval = paths.ROOT / "approvals" / "test-run.json"
    digest_file = paths.ROOT / "freeze" / "digest.txt"
    if not approval.is_file() or not digest_file.is_file():
        print("채점용 실행 승인 파일이나 freeze/digest.txt가 없다. approvals/README.md를 본다.", file=sys.stderr)
        raise SystemExit(EXIT_APPROVAL_REFUSED)
    approved = json.loads(approval.read_text(encoding="utf-8")).get("freeze_digest")
    if approved != digest_file.read_text(encoding="utf-8").strip():
        print("승인 파일의 freeze_digest가 현재 freeze/digest.txt와 다르다.", file=sys.stderr)
        raise SystemExit(EXIT_APPROVAL_REFUSED)


def run_sigma(split: str, arms=tuple(ARMS), rsigma: list[str] | None = None) -> list[Path]:
    if split == "test":
        require_test_approval()
    command = rsigma or [str(paths.RSIGMA)]
    rules_dir = rules_directory()
    rules = rules_digest(rules_dir)
    written = []
    for source in sorted((paths.ROOT / "cases" / split).glob("*.json")):
        case = json.loads(source.read_text(encoding="utf-8"))
        targets = {arm: record_path(split, arm, case["case_id"]) for arm in arms}
        pending = [arm for arm, target in targets.items() if not is_done(target)]
        if pending:
            evaluation = evaluate(case, command, rules_dir)
            for arm in pending:
                write_json_atomic(targets[arm], build_record(split, arm, case, source, evaluation, rules))
        written.extend(targets.values())
    return written


def main(argv=None, *, rsigma: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="cth.sigma_arm")
    parser.add_argument("--split", choices=["dev", "test"], required=True)
    args = parser.parse_args(argv)
    written = run_sigma(args.split, rsigma=rsigma)
    failed = [path for path in written if not is_done(path)]
    print(f"{len(written)} records -> {paths.ROOT / 'runs' / args.split}, cli_error {len(failed)}")
    for path in failed:
        print(f"cli_error: {path}", file=sys.stderr)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
