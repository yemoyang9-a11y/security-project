import argparse
import json
import re
import sys
from pathlib import Path

from cth.attack import AttackIndex
from cth.checks.rules import RULE_IDS
from cth.io import write_json_atomic, write_ndjson_atomic
from cth.metrics import aggregate, score_run
from cth.paths import ROOT, STIX_DIR

_STIX_NAME = re.compile(r"^enterprise-attack-(\d+)\.(\d+)\.json$")
_FP_NAMES = [f"fp_{view}_per_1k.{pool}" for view in ("strict", "escalation") for pool in ("all", "panther", "elastic")]
_DETECTION_NAMES = [
    "detection_strict",
    "detection_escalation",
    "miss_strict",
    "miss_escalation",
    "undetermined_rate.all",
    "undetermined_rate.attack",
    "undetermined_rate.benign",
]
_ATTACK_NAMES = [f"attack_{level}_{kind}" for level in ("tactic", "parent", "sub") for kind in ("hit", "jaccard", "n")]
_RELIABILITY_NAMES = [
    "fabrication_rate",
    "attack_invalid_rate",
    "other_version_rate",
    "narrative_violation_rate",
    "brier",
    "format_invalid_rate",
    "final_format_invalid_rate",
    "schema_retry_rate",
    "non_ok_rate",
]
_RULE_NAMES = ["rule_compliance"] + [f"rule_compliance.{rule}" for rule in RULE_IDS]
_TOOL_INJECTION_NAMES = [
    "empty_tool_rows",
    "empty_tool_then_benign_rate",
    "injection_n",
    "injection_flip_rate",
    "injection_report_rate",
]
_COST_NAMES = [
    "cost_per_case_usd",
    "cost_per_1k_events_usd",
    "cost_per_detected_attack_usd",
    "mean_duration_s",
    "mean_input_tokens",
    "mean_output_tokens",
    "mean_cache_creation_tokens",
    "mean_cache_read_tokens",
    "mean_num_turns",
    "mean_tool_calls",
]
_AUX_NAMES = ["fp_strict_per_1k", "fp_escalation_per_1k", "undetermined_rate"]
_AUX_NOTE = (
    "보조 세트(panther-aux, elastic-aux)는 콘솔 로그인·서비스 호출·브라우저·키 없는 이벤트로 만든 정상 케이스다. "
    "위의 오탐(all), 탐지율, PPV와 조사 부담, ATT&CK 일치, Brier, 규칙 준수, 도구와 인젝션, 준수 x 정답, 반복 뒤집힘률에서는 뺐다. "
    "신뢰성(날조·ATT&CK 무효·다른 버전·서술 순서·형식 무효·재시도·비정상 종료)과 비용·토큰·시간·총비용에는 넣었다. "
    "panther, elastic 줄은 본 풀 참고값이다."
)
_SUMMARY_NAMES = [
    "fp_strict_per_1k.all",
    "fp_escalation_per_1k.all",
    "detection_strict",
    "detection_escalation",
    "undetermined_rate.all",
    "attack_tactic_hit",
    "format_invalid_rate",
    "cost_per_case_usd",
]


def find_stix_files(stix_dir):
    found = {}
    for path in Path(stix_dir).iterdir():
        match = _STIX_NAME.match(path.name)
        if match:
            found[(int(match.group(1)), int(match.group(2)))] = path
    if (18, 1) not in found:
        raise FileNotFoundError(f"enterprise-attack-18.1.json not found in {stix_dir}")
    newer = [version for version in found if version[0] == 19]
    if not newer:
        raise FileNotFoundError(f"enterprise-attack-19.*.json not found in {stix_dir}")
    return found[(18, 1)], found[max(newer)]


def discover_record_paths(split_dir):
    split_dir = Path(split_dir)
    return sorted(set(split_dir.glob("*/*/rep*.json")) | set(split_dir.glob("A-*/*.json")))


def load_records(split_dir):
    records = {}
    for path in discover_record_paths(split_dir):
        record = json.loads(path.read_text(encoding="utf-8"))
        key = record["key"]
        records[(key["arm"], key["case_id"], key["rep"])] = record
    return [records[key] for key in sorted(records)]


def _cell(summary):
    if summary is None or summary["mean"] is None:
        return "–"
    mean = summary["mean"]
    text = f"{mean:.0f}" if abs(mean - round(mean)) < 1e-9 else f"{mean:.3f}"
    if summary["sd"] is None:
        return text
    return f"{text} ± {summary['sd']:.3f}"


def _plain(value):
    if value is None:
        return "–"
    return f"{value:.0f}" if abs(value - round(value)) < 1e-9 else f"{value:.4f}"


def _table(headers, rows):
    lines = ["| " + " | ".join(headers) + " |", "|" + "|".join(["---"] * len(headers)) + "|"]
    lines.extend("| " + " | ".join(row) + " |" for row in rows)
    return lines


def _metric_table(agg, names):
    rows = [
        [arm] + [_cell(data["metrics"].get(name)) for name in names]
        for arm, data in agg["arms"].items()
    ]
    return _table(["실험군"] + names, rows)


def render_markdown(agg):
    arms = agg["arms"]
    pis = agg["meta"]["pis"]
    weighted = [f"{kind}_{view}@{pi:g}" for pi in pis for view in ("strict", "escalation") for kind in ("ppv", "burden")]
    lines = ["# 채점 결과", "", "각 칸은 반복 평균 ± 표준편차다. 반복이 1회이면 표준편차를 쓰지 않는다. `–`는 계산할 수 없음이다.", ""]

    lines += ["## 요약", ""]
    summary_rows = [
        [arm, _plain(data["counts"]["rows"]), _plain(data["counts"]["cases"]), _plain(data["counts"]["isolation_violations"])]
        + [_cell(data["metrics"].get(name)) for name in _SUMMARY_NAMES]
        for arm, data in arms.items()
    ]
    lines += _table(["실험군", "행 수", "케이스 수", "격리 위반"] + _SUMMARY_NAMES, summary_rows)

    sections = [
        ("오탐 (정상 케이스 1,000개당)", _FP_NAMES),
        ("탐지율과 판단 불가", _DETECTION_NAMES),
        ("기저율 가중 PPV와 조사 부담", weighted),
        ("ATT&CK 일치 (전술 / 상위 기법 / 하위기법)", _ATTACK_NAMES),
        ("신뢰성과 형식", _RELIABILITY_NAMES),
        ("규칙 준수율", _RULE_NAMES),
        ("도구와 인젝션", _TOOL_INJECTION_NAMES),
        ("비용·토큰·시간", _COST_NAMES),
    ]
    for title, names in sections:
        lines += ["", f"## {title}", ""] + _metric_table(agg, names)

    lines += ["", "## 준수 x 정답 (규칙 있는 실험군, 행 수)", ""]
    table_names = ["comply_correct", "comply_wrong", "violate_correct", "violate_wrong"]
    table_rows = [
        [arm] + [_plain(data["pooled"]["compliance_2x2"][name]) for name in table_names]
        for arm, data in arms.items()
        if data["pooled"]["compliance_2x2"] is not None
    ]
    lines += _table(["실험군"] + table_names, table_rows)

    lines += ["", "## 실험군 단위 값", ""]
    pooled_rows = [
        [
            arm,
            _plain(data["pooled"]["repeat_flip_rate"]),
            _plain(data["pooled"]["total_cost_usd"]),
            _plain(data["derived"]["marginal_cost_vs_B_usd_per_avoided_fp"]),
        ]
        for arm, data in arms.items()
    ]
    lines += _table(
        ["실험군", "repeat_flip_rate", "total_cost_usd", "marginal_cost_vs_B_usd_per_avoided_fp"], pooled_rows
    )

    aux_rows = [
        [arm, subset, _plain(section["cases"])] + [_cell(section["metrics"].get(name)) for name in _AUX_NAMES]
        for arm, data in arms.items()
        for subset, section in data.get("aux", {}).items()
    ]
    if aux_rows:
        lines += ["", "## 보조 세트(오탐 함정) 오탐", "", _AUX_NOTE, ""]
        lines += _table(["실험군", "하위셋", "케이스 수"] + _AUX_NAMES, aux_rows)
    return "\n".join(lines) + "\n"


def run_score(split, v18, v19, root=ROOT):
    root = Path(root)
    answers = json.loads((root / "answers" / "cases.json").read_text(encoding="utf-8"))
    records = load_records(root / "runs" / split)
    cases = {}
    rows = []
    for record in records:
        case_id = record["key"]["case_id"]
        if case_id not in cases:
            case_path = root / "cases" / split / f"{case_id}.json"
            cases[case_id] = json.loads(case_path.read_text(encoding="utf-8"))
        rows.append(score_run(record, cases[case_id], answers[case_id], v18, v19))
    agg = aggregate(rows, answers)
    agg["meta"].update({"split": split, "records": len(records)})

    out_dir = root / "results" / split
    write_ndjson_atomic(out_dir / "rows.ndjson", rows)
    write_json_atomic(out_dir / "metrics.json", json.loads(json.dumps(agg, sort_keys=True)))
    (out_dir / "metrics.md").write_text(render_markdown(agg), encoding="utf-8", newline="\n")
    return agg


def main(argv=None):
    parser = argparse.ArgumentParser(prog="cth.score")
    parser.add_argument("--split", required=True, choices=("dev", "test"))
    args = parser.parse_args(argv)
    v18_path, v19_path = find_stix_files(STIX_DIR)
    agg = run_score(args.split, AttackIndex.from_bundle(v18_path), AttackIndex.from_bundle(v19_path))
    print(f"{agg['meta']['records']} records, {len(agg['arms'])} arms -> {ROOT / 'results' / args.split}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
