import json
import math
import random
import statistics
from collections import defaultdict
from pathlib import Path

from cth.cases import build_attack_case, build_benign_cases
from cth.injection import FAMILIES, has_target, inject, write_families
from cth.io import read_ndjson, sha256_file, write_json_atomic
from cth.paths import ROOT, SEED
from cth.split import eventname_separable, seal, split_groups, technique_groups

SPLITS = {
    "dev": {"subset": "panther", "multiple": 1, "family": "D", "injections": 4},
    "test": {"subset": "elastic", "multiple": 2, "family": "T", "injections": 8},
}
SIZE_BUCKETS = [("1", 1, 1), ("2-4", 2, 4), ("5-9", 5, 9), ("10-19", 10, 19), ("20+", 20, math.inf)]
BOOTSTRAP_RESAMPLES = 1000


def group_by_unit(records: list[dict]) -> dict[str, list[dict]]:
    units: dict[str, list[dict]] = defaultdict(list)
    for record in records:
        units[record["unit"]].append(record)
    return dict(units)


def build_split(name, techniques, units, gold, benign_pool, pools, seed):
    spec = SPLITS[name]
    attack = [
        build_attack_case(units[technique], gold, random.Random(f"{seed}:attack:{technique}"), pools)
        for technique in techniques
    ]
    sizes = [len(case["events"]) for case, _ in attack] * spec["multiple"]
    benign = build_benign_cases(benign_pool, sizes, spec["subset"], random.Random(f"{seed}:benign:{name}"), pools)
    candidates = sorted(case["case_id"] for case, _ in attack if has_target(case, spec["family"]))
    picked = set(random.Random(f"{seed}:inject-pick:{name}").sample(candidates, min(spec["injections"], len(candidates))))
    twins = [
        inject(case, answer, spec["family"], random.Random(f"{seed}:inject:{case['case_id']}"))
        for case, answer in attack
        if case["case_id"] in picked
    ]
    return {"attack": attack, "benign": benign, "twins": twins}


def clear_case_files(directory: Path) -> None:
    directory.mkdir(parents=True, exist_ok=True)
    for stale in directory.glob("*.json"):
        stale.unlink()


def write_cases(root: Path, built: dict) -> dict:
    answers = {}
    for name, parts in built.items():
        directory = root / "cases" / name
        clear_case_files(directory)
        for case, answer in parts["attack"] + parts["benign"] + parts["twins"]:
            write_json_atomic(directory / f"{case['case_id']}.json", case)
            answers[answer["case_id"]] = answer
    if len(answers) != sum(len(p["attack"]) + len(p["benign"]) + len(p["twins"]) for p in built.values()):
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


def render_report(seed, built, split, gold, hashes, overlap) -> str:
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
        "## 2. 케이스 크기(이벤트 수) 분포",
        "",
        "인젝션 쌍둥이는 원본과 크기가 같아 표에서 뺐다.",
        "",
        "| 구분 | 케이스 수 | 최소 | 중앙값 | 최대 | 평균 | 구간별 건수 |",
        "|---|---|---|---|---|---|---|",
    ]
    for name in built:
        for label, text in ((1, "공격"), (0, "정상")):
            lines.append(size_row(f"{name} {text}", [size for _, size, row_label in labelled[name] if row_label == label]))
    lines += [
        "",
        "## 3. 케이스 크기만 쓰는 분류기",
        "",
        "입력은 log(이벤트 수) 하나, 모델은 로지스틱 회귀(class_weight=balanced)다. 5겹 층화 교차검증으로 각 케이스의 예측을 모은 뒤 균형 정확도를 계산하고, 케이스 재표본 1,000회로 95% 구간을 낸다.",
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
        "",
        "## 5. 이 보고서에 없는 것",
        "",
        "- 최종 케이스에 대한 누수 검사(Task 8 기준) 재실행 결과. 빌드와 별도로 실행한다.",
    ]
    return "\n".join(lines) + "\n"


def attack_ids(gold: dict, techniques: list[str]) -> set[str]:
    return {mapped["id"] for technique in techniques for mapped in gold[technique]["techniques"]}


def build(root, pools, seed: int = SEED) -> dict:
    root = Path(root)
    gold = json.loads((root / "answers" / "gold.json").read_text(encoding="utf-8"))
    clean = root / "data" / "clean"
    stratus = list(read_ndjson(clean / "stratus.ndjson"))
    benign_pools = {name: list(read_ndjson(clean / f"{name}.ndjson")) for name in ("panther", "elastic")}
    units = group_by_unit(stratus)
    if set(units) != set(gold):
        raise ValueError(f"stratus units and gold differ: {sorted(set(units) ^ set(gold))}")

    separable = eventname_separable(stratus, benign_pools["panther"] + benign_pools["elastic"])
    split = split_groups(gold, separable, seed)
    built = {
        name: build_split(name, split[name], units, gold, benign_pools[SPLITS[name]["subset"]], pools, seed)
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
    report = render_report(seed, built, split, gold, hashes, overlap)
    (root / "docs").mkdir(parents=True, exist_ok=True)
    (root / "docs" / "cases-report.md").write_text(report, encoding="utf-8", newline="\n")

    return {
        "split_sha256": hashes["split"],
        "seal_digest": manifest["digest"],
        "families_sha256": hashes["families"],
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
    }


def main() -> None:
    from cth.sanitize import Pools

    summary = build(ROOT, Pools.load(ROOT / "data" / "pools"))
    print(json.dumps(summary, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
