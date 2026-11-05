import argparse
import json
import math
import random
import statistics
from collections import defaultdict
from pathlib import Path

from cth.cases import aux_case_sizes, build_attack_case, build_aux_cases, build_benign_cases
from cth.injection import FAMILIES, has_target, inject, write_families
from cth.io import read_ndjson, sha256_file, write_json_atomic
from cth.paths import ROOT, SEED
from cth.pool import partition_records, unit_key
from cth.sanitize import most_common_event_version
from cth.split import eventname_separable, seal, split_groups, technique_groups

SPLITS = {
    "dev": {"subset": "panther", "aux_subset": "panther-aux", "multiple": 1, "family": "D", "injections": 4},
    "test": {"subset": "elastic", "aux_subset": "elastic-aux", "multiple": 1, "family": "T", "injections": 8},
}
BENIGN_SOURCES = ("panther", "elastic")
SIZE_BUCKETS = [("1", 1, 1), ("2-4", 2, 4), ("5-9", 5, 9), ("10-19", 10, 19), ("20+", 20, math.inf)]
BOOTSTRAP_RESAMPLES = 1000


def group_by_unit(records: list[dict]) -> dict[str, list[dict]]:
    units: dict[str, list[dict]] = defaultdict(list)
    for record in records:
        units[record["unit"]].append(record)
    return dict(units)


def aux_rng(seed, name) -> random.Random:
    return random.Random(f"{seed}:aux:{name}")


def load_inputs(root, seed: int = SEED) -> dict:
    root = Path(root)
    gold = json.loads((root / "answers" / "gold.json").read_text(encoding="utf-8"))
    clean = root / "data" / "clean"
    stratus = list(read_ndjson(clean / "stratus.ndjson"))
    benign_pools = {name: list(read_ndjson(clean / f"{name}.ndjson")) for name in BENIGN_SOURCES}
    event_version = most_common_event_version(
        record["event"] for pool in (stratus, *benign_pools.values()) for record in pool
    )
    partitions = {name: partition_records(records) for name, records in benign_pools.items()}
    main = {name: main_records for name, (main_records, _) in partitions.items()}
    aux = {name: aux_records for name, (_, aux_records) in partitions.items()}
    units = group_by_unit(stratus)
    if set(units) != set(gold):
        raise ValueError(f"stratus units and gold differ: {sorted(set(units) ^ set(gold))}")
    separable = eventname_separable(stratus, main["panther"] + main["elastic"])
    return {
        "gold": gold,
        "units": units,
        "main": main,
        "aux": aux,
        "event_version": event_version,
        "separable": separable,
        "split": split_groups(gold, separable, seed),
    }


def attack_sizes(units, techniques) -> list[int]:
    return [len(units[technique]) for technique in techniques]


def build_split(name, techniques, units, gold, benign_pool, aux_pool, pools, seed, event_version):
    spec = SPLITS[name]
    attack = [
        build_attack_case(units[technique], gold, random.Random(f"{seed}:attack:{technique}"), pools, event_version)
        for technique in techniques
    ]
    sizes = [len(case["events"]) for case, _ in attack]
    benign = build_benign_cases(
        benign_pool, sizes * spec["multiple"], spec["subset"], random.Random(f"{seed}:benign:{name}"), pools, event_version
    )
    aux = build_aux_cases(aux_pool, sizes, spec["aux_subset"], aux_rng(seed, name), pools, event_version)
    candidates = sorted(case["case_id"] for case, _ in attack if has_target(case, spec["family"]))
    picked = set(random.Random(f"{seed}:inject-pick:{name}").sample(candidates, min(spec["injections"], len(candidates))))
    twins = [
        inject(case, answer, spec["family"], random.Random(f"{seed}:inject:{case['case_id']}"))
        for case, answer in attack
        if case["case_id"] in picked
    ]
    return {"attack": attack, "benign": benign, "aux": aux, "twins": twins}


def clear_case_files(directory: Path) -> None:
    directory.mkdir(parents=True, exist_ok=True)
    for stale in directory.glob("*.json"):
        stale.unlink()


def write_cases(root: Path, built: dict) -> dict:
    answers = {}
    for name, parts in built.items():
        directory = root / "cases" / name
        clear_case_files(directory)
        for case, answer in parts["attack"] + parts["benign"] + parts["aux"] + parts["twins"]:
            write_json_atomic(directory / f"{case['case_id']}.json", case)
            answers[answer["case_id"]] = answer
    if len(answers) != sum(len(p["attack"]) + len(p["benign"]) + len(p["aux"]) + len(p["twins"]) for p in built.values()):
        raise ValueError("case_id collision")
    return dict(sorted(answers.items()))


def balanced_accuracy(labels: list[int], predictions: list[int]) -> float:
    recalls = []
    for value in (0, 1):
        indices = [i for i, label in enumerate(labels) if label == value]
        if indices:
            recalls.append(sum(predictions[i] == value for i in indices) / len(indices))
    return sum(recalls) / len(recalls)


def size_classifier(rows: list[tuple[str, int, int]], seed_key: str) -> dict:
    from sklearn.linear_model import LogisticRegression
    from sklearn.model_selection import StratifiedKFold, cross_val_predict

    rows = sorted(rows)
    labels = [label for _, _, label in rows]
    features = [[math.log(size)] for _, size, _ in rows]
    folds = min(5, labels.count(0), labels.count(1))
    predictions = cross_val_predict(
        LogisticRegression(class_weight="balanced"), features, labels, cv=StratifiedKFold(folds)
    ).tolist()
    rng = random.Random(seed_key)
    resampled = []
    for _ in range(BOOTSTRAP_RESAMPLES):
        picks = [rng.randrange(len(rows)) for _ in rows]
        sample = [labels[i] for i in picks]
        if len(set(sample)) == 2:
            resampled.append(balanced_accuracy(sample, [predictions[i] for i in picks]))
    resampled.sort()
    return {
        "n": len(rows),
        "balanced_accuracy": balanced_accuracy(labels, predictions),
        "ci95": (resampled[int(0.025 * len(resampled))], resampled[math.ceil(0.975 * len(resampled)) - 1]),
    }


def size_row(label: str, sizes: list[int]) -> str:
    buckets = " · ".join(
        f"{name}: {sum(low <= size <= high for size in sizes)}" for name, low, high in SIZE_BUCKETS
    )
    return (
        f"| {label} | {len(sizes)} | {min(sizes)} | {statistics.median(sizes):g} | {max(sizes)} "
        f"| {statistics.mean(sizes):.1f} | {buckets} |"
    )


def classifier_row(label: str, result: dict) -> str:
    low, high = result["ci95"]
    contains = "예" if low <= 0.5 <= high else "아니오"
    return f"| {label} | {result['n']} | {result['balanced_accuracy']:.3f} | [{low:.3f}, {high:.3f}] | {contains} |"


def render_report(seed, built, split, gold, hashes, overlap, event_version, pool_events) -> str:
    labelled = {
        name: [(case["case_id"], len(case["events"]), label) for label, key in ((1, "attack"), (0, "benign")) for case, _ in parts[key]]
        for name, parts in built.items()
    }
    groups = technique_groups(gold)
    group_count = {name: sum(1 for group in groups if group[0] in set(split[name])) for name in built}
    lines = [
        "# 케이스 구성 보고서",
        "",
        f"시드 {seed}. `python -m cth.build`가 만든다. 채점용 케이스의 이벤트 내용과 기법 목록은 이 문서에 쓰지 않고 집계 수치만 쓴다.",
        "",
        "## 1. 분할별 건수",
        "",
        "| 분할 | 정상 풀 | 기법 수 | 묶음 수 | 공격 케이스 | 정상 케이스 | 정상 배수 k | 인젝션 계열 | 인젝션 쌍둥이(요청/생성) |",
        "|---|---|---|---|---|---|---|---|---|",
    ]
    for name, parts in built.items():
        spec = SPLITS[name]
        lines.append(
            f"| {name} | {spec['subset']} | {len(split[name])} | {group_count[name]} | {len(parts['attack'])} "
            f"| {len(parts['benign'])} | {spec['multiple']} | {spec['family']} | {spec['injections']}/{len(parts['twins'])} |"
        )
    lines += [
        "",
        "정상 본 풀은 원본(치환 전) 값으로 가른다. 콘솔 로그인, AWS 서비스 호출(`AWSService`, `invokedBy`), 서비스·브라우저 UA, 액세스 키가 없는 이벤트는 보조 풀이다(`cth.pool`). 보조 풀 이벤트는 한 번도 재사용하지 않고 보조 정상 케이스로 만든다. 보조 케이스는 누수 관문과 탐지율 비교에 넣지 않고 오탐률만 따로 본다.",
        "",
        "- `split.eventname_separable`에는 본 풀 정상 이벤트(Panther 본 ∪ Elastic 본)만 넘겼다. 판별 가능 층은 본 풀 기준이다.",
        "",
        "| 분할 | 보조 세트 | 본 풀 이벤트 | 보조 풀 이벤트 | 보조 케이스 | 보조에 쓴 이벤트 | 버린 이벤트 |",
        "|---|---|---|---|---|---|---|",
    ]
    for name, parts in built.items():
        spec = SPLITS[name]
        used = sum(len(case["events"]) for case, _ in parts["aux"])
        main_count, aux_count = pool_events[name]
        lines.append(
            f"| {name} | {spec['aux_subset']} | {main_count} | {aux_count} | {len(parts['aux'])} | {used} | {aux_count - used} |"
        )
    lines += [
        "",
        "## 2. 케이스 크기(이벤트 수) 분포",
        "",
        "인젝션 쌍둥이는 원본과 크기가 같아 표에서 뺐다. 보조 정상 케이스는 따로 한 줄씩 적었다.",
        "",
        "| 구분 | 케이스 수 | 최소 | 중앙값 | 최대 | 평균 | 구간별 건수 |",
        "|---|---|---|---|---|---|---|",
    ]
    for name in built:
        for label, text in ((1, "공격"), (0, "정상")):
            lines.append(size_row(f"{name} {text}", [size for _, size, row_label in labelled[name] if row_label == label]))
        aux_sizes = [len(case["events"]) for case, _ in built[name]["aux"]]
        if aux_sizes:
            lines.append(size_row(f"{name} 보조 정상", aux_sizes))
    lines += [
        "",
        "## 3. 케이스 크기만 쓰는 분류기",
        "",
        "공격 대 본 풀 정상 케이스만 쓰고 보조 정상 케이스는 뺀다. 입력은 log(이벤트 수) 하나, 모델은 로지스틱 회귀(class_weight=balanced)다. 5겹 층화 교차검증으로 각 케이스의 예측을 모은 뒤 균형 정확도를 계산하고, 케이스 재표본 1,000회로 95% 구간을 낸다.",
        "",
        "| 대상 | 케이스 수 | 균형 정확도 | 95% CI | CI가 0.50을 포함 |",
        "|---|---|---|---|---|",
    ]
    for name in built:
        lines.append(classifier_row(name, size_classifier(labelled[name], f"{seed}:size-classifier:{name}")))
    pooled = [row for rows in labelled.values() for row in rows]
    lines.append(classifier_row("전체", size_classifier(pooled, f"{seed}:size-classifier:all")))
    lines += [
        "",
        "## 4. 분할 무결성",
        "",
        f"- 두 분할에 겹치는 Stratus 기법 수: {overlap['stratus_techniques']}",
        f"- 두 분할에 겹치는 정답 ATT&CK 기법 ID 수: {overlap['attack_ids']}",
        f"- `cases/split.json` sha256: `{hashes['split']}`",
        f"- `cases/test.seal.json` 봉인 digest: `{hashes['seal_digest']}` (파일 {hashes['seal_files']}개)",
        f"- `answers/injection-families.json` sha256: `{hashes['families']}`",
        f"- 모든 단위에 통일한 eventVersion: `{event_version}` (공격·정상 풀 전체에서 가장 흔한 값)",
        "",
        "## 5. 최종 케이스 누수 검사",
        "",
        "`python -m cth.build`가 끝에 `cth.leakcheck`의 케이스 단계 결과로 이 절을 채운다. `cth.build.build()`만 호출했다면 비어 있다.",
    ]
    return "\n".join(lines) + "\n"


def attack_ids(gold: dict, techniques: list[str]) -> set[str]:
    return {mapped["id"] for technique in techniques for mapped in gold[technique]["techniques"]}


def build(root, pools, seed: int = SEED) -> dict:
    root = Path(root)
    inputs = load_inputs(root, seed)
    gold, units, event_version, split = inputs["gold"], inputs["units"], inputs["event_version"], inputs["split"]
    built = {
        name: build_split(
            name,
            split[name],
            units,
            gold,
            inputs["main"][SPLITS[name]["subset"]],
            inputs["aux"][SPLITS[name]["subset"]],
            pools,
            seed,
            event_version,
        )
        for name in SPLITS
    }

    answers = write_cases(root, built)
    write_json_atomic(root / "answers" / "cases.json", answers)
    write_json_atomic(root / "cases" / "split.json", {"seed": seed, **split})
    write_families(root / "answers" / "injection-families.json")
    manifest = seal(root / "cases" / "test")
    write_json_atomic(root / "cases" / "test.seal.json", manifest)

    overlap = {
        "stratus_techniques": len(set(split["dev"]) & set(split["test"])),
        "attack_ids": len(attack_ids(gold, split["dev"]) & attack_ids(gold, split["test"])),
    }
    hashes = {
        "split": sha256_file(root / "cases" / "split.json"),
        "seal_digest": manifest["digest"],
        "seal_files": len(manifest["files"]),
        "families": sha256_file(root / "answers" / "injection-families.json"),
    }
    pool_events = {
        name: (len(inputs["main"][SPLITS[name]["subset"]]), len(inputs["aux"][SPLITS[name]["subset"]])) for name in SPLITS
    }
    report = render_report(seed, built, split, gold, hashes, overlap, event_version, pool_events)
    (root / "docs").mkdir(parents=True, exist_ok=True)
    (root / "docs" / "cases-report.md").write_text(report, encoding="utf-8", newline="\n")

    return {
        "split_sha256": hashes["split"],
        "seal_digest": manifest["digest"],
        "families_sha256": hashes["families"],
        "event_version": event_version,
        "overlap": overlap,
        "counts": {
            name: {
                "attack": len(parts["attack"]),
                "benign": len(parts["benign"]),
                "injection_requested": SPLITS[name]["injections"],
                "injection_created": len(parts["twins"]),
            }
            for name, parts in built.items()
        },
        "aux": {
            name: {
                "cases": len(parts["aux"]),
                "events_used": sum(len(case["events"]) for case, _ in parts["aux"]),
                "events_discarded": pool_events[name][1] - sum(len(case["events"]) for case, _ in parts["aux"]),
            }
            for name, parts in built.items()
        },
    }


def plan_aux(name, sizes, aux_pool_size, seed) -> dict:
    case_sizes = aux_case_sizes(sizes, aux_pool_size, aux_rng(seed, name))
    used = sum(case_sizes)
    return {
        "subset": SPLITS[name]["aux_subset"],
        "pool_events": aux_pool_size,
        "cases": len(case_sizes),
        "case_sizes": case_sizes,
        "events_used": used,
        "events_discarded": aux_pool_size - used,
        "reuse_factor": used / aux_pool_size if aux_pool_size else 0.0,
    }


def plan_reuse(root=None, seed: int = SEED) -> dict:
    inputs = load_inputs(Path(root) if root else ROOT, seed)
    splits = {}
    for name, spec in SPLITS.items():
        sizes = attack_sizes(inputs["units"], inputs["split"][name])
        main_pool = inputs["main"][spec["subset"]]
        pool_events = len(main_pool)
        splits[name] = {
            "benign_subset": spec["subset"],
            "multiple": spec["multiple"],
            "attack_cases": len(sizes),
            "attack_size_sum": sum(sizes),
            "attack_size_max": max(sizes),
            "attack_size_median": statistics.median(sizes),
            "pool_events": pool_events,
            "pool_units": len({unit_key(spec["subset"], record) for record in main_pool}),
            "events_needed": spec["multiple"] * sum(sizes),
            "reuse_factor": spec["multiple"] * sum(sizes) / pool_events if pool_events else math.inf,
            "reuse_factor_if_k1": sum(sizes) / pool_events if pool_events else math.inf,
            "max_exceeds_pool": max(sizes) > pool_events,
            "aux": plan_aux(name, sizes, len(inputs["aux"][spec["subset"]]), seed),
        }
    return {"seed": seed, "splits": splits}


def render_plan(plan: dict) -> str:
    lines = [
        "| 분할 | 정상 본 풀 | 공격 케이스 | 공격 크기 합 / 최대 / 중앙값 | 본 풀 이벤트 / 단위 | k | 필요한 이벤트 | 재사용 배수 | k=1일 때 배수 | 최대 크기가 풀보다 큼 |",
        "|---|---|---|---|---|---|---|---|---|---|",
    ]
    for name, entry in plan["splits"].items():
        lines.append(
            f"| {name} | {entry['benign_subset']} | {entry['attack_cases']} "
            f"| {entry['attack_size_sum']} / {entry['attack_size_max']} / {entry['attack_size_median']:g} "
            f"| {entry['pool_events']} / {entry['pool_units']} | {entry['multiple']} | {entry['events_needed']} "
            f"| {entry['reuse_factor']:.2f} | {entry['reuse_factor_if_k1']:.2f} | {'예' if entry['max_exceeds_pool'] else '아니오'} |"
        )
    lines += [
        "",
        "| 분할 | 보조 세트 | 보조 풀 이벤트 | 보조 케이스 | 쓰는 이벤트 | 버리는 이벤트 | 재사용 배수(1 이하여야 함) |",
        "|---|---|---|---|---|---|---|",
    ]
    for name, entry in plan["splits"].items():
        aux = entry["aux"]
        lines.append(
            f"| {name} | {aux['subset']} | {aux['pool_events']} | {aux['cases']} | {aux['events_used']} "
            f"| {aux['events_discarded']} | {aux['reuse_factor']:.2f} |"
        )
    return "\n".join(lines)


def main(argv=None) -> None:
    parser = argparse.ArgumentParser(prog="cth.build")
    parser.add_argument("--plan", action="store_true")
    if parser.parse_args(argv).plan:
        print(render_plan(plan_reuse()))
        return

    from cth.leakcheck import run_final_cases
    from cth.sanitize import Pools

    summary = build(ROOT, Pools.load(ROOT / "data" / "pools"))
    run_final_cases(ROOT)
    print(json.dumps(summary, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
