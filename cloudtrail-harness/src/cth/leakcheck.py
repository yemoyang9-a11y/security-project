import argparse
import json
import random
import re
from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime, timezone
from ipaddress import ip_address
from pathlib import Path

import numpy as np
from sklearn.feature_extraction import DictVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import balanced_accuracy_score
from sklearn.model_selection import GroupKFold

from cth.io import read_ndjson
from cth.paths import ROOT, SEED
from cth.sanitize import Pools, most_common_event_version, sanitize_unit

FOLDS = 5
BOOTSTRAPS = 1000
TOP_FEATURES = 20
CHANCE_CEILING = 0.55
POSITIVE_CONTROL_FLOOR = 0.90
EXCLUDED_KEYS = frozenset({"eventTime"})
SEMANTIC_GROUPS = frozenset({"rp_key", "res_tok", "arn_prefix"})
ABLATION_ROWS = 6
ENVELOPE_FIELDS = (
    "eventID", "requestID", "eventVersion", "eventType", "eventCategory", "managementEvent", "recipientAccountId", "readOnly",
    "requestParameters", "responseElements", "awsRegion", "sourceIPAddress", "userAgent",
)
NOTES_HEADING = "## 규칙 추가 기록"
SOURCES = ("stratus", "panther", "elastic")
REGION_SHAPE = re.compile(r"^[a-z]{2,}(-[a-z]+)+-\d+[a-z]?$")
STANDARD_REGION = re.compile(r"^[a-z]{2}(-gov|-iso[a-z]?)?-[a-z]+-\d$")
UUID_SHAPE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
ARN_PREFIX = re.compile(r"arn:(aws[a-z\-]*):([a-z0-9\-]+):([a-z0-9\-]*):([A-Za-z0-9\-*]*):")
UNIQUE_ID_SHAPE = re.compile(r"^A[A-Z]{3}[A-Z0-9]{17}$")
ACCESS_KEY_SHAPE = re.compile(r"^(AKIA|ASIA)[A-Z0-9]{16}$")
DOCUMENTATION_PREFIXES = ("192.0.2.", "198.51.100.", "203.0.113.")
NAME_SOURCE_FIELDS = ("requestParameters", "responseElements", "additionalEventData", "resources")
KIND_FIELDS = ("userIdentity", "requestParameters", "responseElements", "additionalEventData", "resources")


def account_shape(value) -> str:
    if not isinstance(value, str) or not value:
        return "absent"
    if not value.isdigit():
        return "nondigit"
    if len(value) != 12:
        return f"len{len(value)}"
    if len(set(value)) <= 2:
        return "repeat"
    if value in "01234567890123456789" or value in "98765432109876543210":
        return "sequence"
    return "random"


def id_shape(value) -> str:
    if not isinstance(value, str) or not value:
        return "absent"
    return "uuid" if UUID_SHAPE.match(value) else "other"


def ip_kind(value) -> str:
    if not isinstance(value, str) or not value:
        return "absent"
    if value.lower() == "aws internal" or value.endswith(".amazonaws.com"):
        return "service"
    try:
        address = ip_address(value)
    except ValueError:
        return "other"
    if address.version == 6:
        return "ipv6_doc" if value.startswith("2001:db8:") else "ipv6"
    if value.startswith(DOCUMENTATION_PREFIXES):
        return "ipv4_doc"
    return "ipv4_private" if address.is_private else "ipv4_public"


def value_kind(event: dict, field: str) -> str:
    if field not in event:
        return "absent"
    value = event[field]
    if value is None:
        return "null"
    if isinstance(value, dict):
        return "dict" if value else "empty_dict"
    if isinstance(value, list):
        return "list" if value else "empty_list"
    return "scalar"


def user_agent_kind(agent) -> str:
    if not isinstance(agent, str):
        return "absent"
    stripped = agent.strip("[]")
    if stripped == "":
        return "empty"
    if stripped.lower() == "aws internal" or stripped.endswith(".amazonaws.com"):
        return "service"
    if "Mozilla/" in stripped:
        return "browser"
    if stripped.startswith("aws-cli/2."):
        return "cli2"
    if stripped.startswith("aws-cli/1."):
        return "cli1"
    if stripped.startswith("Boto3/"):
        return "boto3"
    return "other"


def leaf_strings(node) -> list[str]:
    if isinstance(node, str):
        return [node]
    if isinstance(node, list):
        return [text for item in node for text in leaf_strings(item)]
    if isinstance(node, dict):
        return [text for item in node.values() for text in leaf_strings(item)]
    return []


def resource_name_tokens(event: dict) -> set[str]:
    tokens = set()
    for field in NAME_SOURCE_FIELDS:
        for text in leaf_strings(event.get(field)):
            name = re.split(r"[/:]", text)[-1] if text.startswith("arn:") else text
            if not name or len(name) > 64 or " " in name:
                continue
            for token in re.split(r"[-_]", name.lower()):
                if 2 <= len(token) <= 20 and not token.isdigit():
                    tokens.add(token)
    return tokens


def identity_shapes(identity) -> dict[str, str]:
    if not isinstance(identity, dict):
        return {"pid_shape": "absent", "akid_shape": "absent", "ui_account_shape": "absent"}
    principal = identity.get("principalId")
    key = identity.get("accessKeyId")
    head = principal.split(":", 1)[0] if isinstance(principal, str) else None
    return {
        "pid_shape": "absent" if not head else ("unique" if UNIQUE_ID_SHAPE.match(head) else "other"),
        "akid_shape": "absent" if not isinstance(key, str) or not key else (key[:4] if ACCESS_KEY_SHAPE.match(key) else "other"),
        "ui_account_shape": account_shape(identity.get("accountId")),
    }


def artifact_features(event: dict) -> dict[str, str]:
    keys = [key for key in event if key not in EXCLUDED_KEYS]
    features = {
        "eventVersion": str(event.get("eventVersion")),
        "top_keyset": "|".join(sorted(keys)),
        "top_key_order": "|".join(keys),
        "event_type": str(event.get("eventType")),
        "ip_kind": ip_kind(event.get("sourceIPAddress")),
        "ua_kind": user_agent_kind(event.get("userAgent")),
        "event_id_shape": id_shape(event.get("eventID")),
        "request_id_shape": id_shape(event.get("requestID")),
        "recipient_account_shape": account_shape(event.get("recipientAccountId")),
    }
    region = event.get("awsRegion")
    features["region"] = str(region)
    features["region_shape"] = "absent" if not isinstance(region, str) else ("standard" if STANDARD_REGION.match(region) else "odd")
    for key in keys:
        features[f"has:{key}"] = "1"
    for field in KIND_FIELDS:
        features[f"kind:{field}"] = value_kind(event, field)
    features.update(identity_shapes(event.get("userIdentity")))
    identity = event.get("userIdentity")
    account = identity.get("accountId") if isinstance(identity, dict) else None
    recipient = event.get("recipientAccountId")
    features["account_relation"] = "missing" if not account or not recipient else ("same" if account == recipient else "different")
    agent = event.get("userAgent")
    if isinstance(agent, str):
        for token in agent.strip("[]").replace(",", " ").split():
            features[f"ua_token:{token}"] = "1"
            features[f"ua_family:{re.split(r'[/#]', token, maxsplit=1)[0]}"] = "1"
    parameters = event.get("requestParameters")
    if isinstance(parameters, dict):
        for name in parameters:
            features[f"rp_key:{name}"] = "1"
    for token in resource_name_tokens(event):
        features[f"res_tok:{token}"] = "1"
    texts = leaf_strings(event)
    for text in texts:
        for match in ARN_PREFIX.finditer(text):
            partition, service, region_slot, account_slot = match.groups()
            shape = f"{partition}:{service}:{'R' if region_slot else '-'}:{'A' if account_slot else '-'}"
            features[f"arn_prefix:{shape}"] = "1"
    features["has_EXAMPLE"] = "1" if any("EXAMPLE" in text for text in texts) else "0"
    return features


def out_of_fold_predictions(features: list[dict], labels: np.ndarray, groups: np.ndarray, seed: int) -> np.ndarray:
    predicted = np.empty(len(labels), dtype=object)
    splitter = GroupKFold(n_splits=FOLDS, shuffle=True, random_state=seed)
    for train, test in splitter.split(features, labels, groups):
        vectorizer = DictVectorizer()
        model = LogisticRegression(max_iter=1000, class_weight="balanced")
        model.fit(vectorizer.fit_transform([features[i] for i in train]), labels[train])
        predicted[test] = model.predict(vectorizer.transform([features[i] for i in test]))
    return predicted


def bootstrap_interval(labels: np.ndarray, predicted: np.ndarray, groups: np.ndarray, seed: int) -> tuple[float, float]:
    classes = sorted(set(labels))
    unique_groups, group_index = np.unique(groups, return_inverse=True)
    correct = np.zeros((len(classes), len(unique_groups)))
    total = np.zeros((len(classes), len(unique_groups)))
    for position, name in enumerate(classes):
        member = labels == name
        np.add.at(total[position], group_index[member], 1)
        np.add.at(correct[position], group_index[member], (predicted[member] == name).astype(float))
    draws = np.random.default_rng(seed).integers(0, len(unique_groups), size=(BOOTSTRAPS, len(unique_groups)))
    class_totals = np.stack([total[position][draws].sum(axis=1) for position in range(len(classes))])
    class_correct = np.stack([correct[position][draws].sum(axis=1) for position in range(len(classes))])
    usable = (class_totals > 0).all(axis=0)
    scores = (class_correct[:, usable] / class_totals[:, usable]).mean(axis=0)
    low, high = np.percentile(scores, [2.5, 97.5])
    return float(low), float(high)


def classify_sources(rows: list[tuple[dict, str, str]], seed: int) -> dict:
    features = [row[0] for row in rows]
    labels = np.array([row[1] for row in rows], dtype=object)
    groups = np.array([row[2] for row in rows], dtype=object)
    if len(set(labels)) != 2:
        raise ValueError("classify_sources needs exactly two labels")
    predicted = out_of_fold_predictions(features, labels, groups, seed)
    vectorizer = DictVectorizer()
    model = LogisticRegression(max_iter=1000, class_weight="balanced")
    model.fit(vectorizer.fit_transform(features), labels)
    names = vectorizer.get_feature_names_out()
    order = np.argsort(-np.abs(model.coef_[0]))[:TOP_FEATURES]
    return {
        "balanced_accuracy": float(balanced_accuracy_score(labels, predicted)),
        "ci95": bootstrap_interval(labels, predicted, groups, seed),
        "n_groups": int(len(set(groups))),
        "top_features": [(str(names[i]), round(float(model.coef_[0][i]), 4)) for i in order],
    }


def grep_leaks(texts: Iterable[str], fake_regions: set[str]) -> dict:
    stratus = 0
    fake = 0
    for text in texts:
        if "stratus" in text.lower():
            stratus += 1
        if any(region in text for region in fake_regions):
            fake += 1
    return {"stratus": stratus, "fake_regions": fake}


@dataclass
class Unit:
    source: str
    key: str
    label: str
    events: list[dict]


def load_records(clean_dir) -> dict[str, list[dict]]:
    return {path.stem: list(read_ndjson(path)) for path in sorted(Path(clean_dir).glob("*.ndjson"))}


def build_units(records_by_source: dict[str, list[dict]]) -> list[Unit]:
    units = []
    for source in SOURCES:
        grouped: dict[str, list[dict]] = defaultdict(list)
        for record in records_by_source.get(source, []):
            key = record["uid"] if source == "panther" else record["unit"]
            grouped[key].append(record["event"])
        label = "attack" if source == "stratus" else "benign"
        units.extend(Unit(source, key, label, events) for key, events in grouped.items())
    return units


def sanitize_units(units: list[Unit], pools: Pools, event_version: str) -> list[Unit]:
    cleaned = []
    for unit in units:
        rng = random.Random(f"{SEED}:sanitize:{unit.source}:{unit.key}")
        events, _ = sanitize_unit(unit.events, rng, pools, event_version=event_version)
        cleaned.append(Unit(unit.source, unit.key, unit.label, events))
    return cleaned


def feature_rows(units: list[Unit]) -> list[tuple[dict, str, str, str]]:
    return [
        (artifact_features(event), unit.label, f"{unit.source}:{unit.key}", unit.source)
        for unit in units
        for event in unit.events
    ]


def feature_group(name: str) -> str:
    return name.split(":", 1)[0]


def subset_rows(rows, sources: set[str], keep=None) -> list[tuple[dict, str, str]]:
    return [
        ({k: v for k, v in f.items() if keep is None or keep(feature_group(k))}, label, group)
        for f, label, group, source in rows
        if source in sources
    ]


def classify_subset(rows, sources: set[str], keep=None) -> dict | None:
    chosen = subset_rows(rows, sources, keep)
    if not any(f for f, _, _ in chosen):
        return None
    return classify_sources(chosen, SEED)


def single_group_accuracy(rows, sources: set[str]) -> list[tuple[str, float]]:
    scores = []
    for group in sorted({feature_group(k) for f, *_ in rows for k in f}):
        chosen = subset_rows(rows, sources, lambda name, group=group: name == group)
        if not any(f for f, _, _ in chosen):
            continue
        labels = np.array([c[1] for c in chosen], dtype=object)
        units = np.array([c[2] for c in chosen], dtype=object)
        predicted = out_of_fold_predictions([c[0] for c in chosen], labels, units, SEED)
        scores.append((group, float(balanced_accuracy_score(labels, predicted))))
    return sorted(scores, key=lambda pair: -pair[1])[:ABLATION_ROWS]


def string_checks(units: list[Unit], real_regions: set[str], fake_regions: set[str]) -> dict:
    texts = [json.dumps(event, ensure_ascii=False) for unit in units for event in unit.events]
    counts = grep_leaks(texts, fake_regions)
    counts["unknown_awsRegion"] = sum(
        1 for unit in units for event in unit.events if isinstance(event.get("awsRegion"), str) and event["awsRegion"] not in real_regions
    )
    return counts


def missing_envelope_counts(records_by_source: dict[str, list[dict]]) -> dict[str, dict[str, int]]:
    table = {}
    for source in SOURCES:
        events = [record["event"] for record in records_by_source.get(source, []) if "eventName" in record["event"]]
        table[source] = {"events": len(events), **{field: sum(1 for e in events if field not in e) for field in ENVELOPE_FIELDS}}
    return table


def run_checks(records_by_source: dict[str, list[dict]], pools: Pools) -> dict:
    version = most_common_event_version(event["event"] for records in records_by_source.values() for event in records)
    before = build_units(records_by_source)
    after = sanitize_units(before, pools, version)
    real_regions = set(pools.regions)
    fake_regions = {
        event["awsRegion"]
        for unit in before
        for event in unit.events
        if isinstance(event.get("awsRegion"), str) and event["awsRegion"] not in real_regions and REGION_SHAPE.match(event["awsRegion"])
    }
    rows = {"before": feature_rows(before), "after": feature_rows(after)}
    subsets = {
        "stratus vs panther+elastic": {"stratus", "panther", "elastic"},
        "stratus vs panther": {"stratus", "panther"},
        "stratus vs elastic": {"stratus", "elastic"},
    }
    classifiers = {name: {stage: classify_subset(rows[stage], sources) for stage in rows} for name, sources in subsets.items()}
    artifact_only = {
        name: {stage: classify_subset(rows[stage], sources, lambda group: group not in SEMANTIC_GROUPS) for stage in rows}
        for name, sources in subsets.items()
    }
    ablation = {name: single_group_accuracy(rows["after"], sources) for name, sources in subsets.items()}
    diagnostic = {stage: classify_subset(rows[stage], {"stratus", "panther", "elastic"}, lambda group: group == "res_tok") for stage in rows}
    return {
        "event_version": version,
        "units": {source: sum(1 for u in before if u.source == source) for source in SOURCES},
        "events": {source: sum(len(u.events) for u in before if u.source == source) for source in SOURCES},
        "fake_regions": sorted(fake_regions),
        "strings": {"before": string_checks(before, real_regions, fake_regions), "after": string_checks(after, real_regions, fake_regions)},
        "classifiers": classifiers,
        "artifact_only": artifact_only,
        "ablation": ablation,
        "diagnostic": diagnostic,
        "missing_envelope": missing_envelope_counts(records_by_source),
    }


def at_chance(result: dict) -> bool:
    return result["balanced_accuracy"] <= CHANCE_CEILING and result["ci95"][0] <= 0.5 <= result["ci95"][1]


def verdict(result: dict) -> dict[str, bool]:
    after_strings = result["strings"]["after"]
    checks = {
        "stratus_search_zero": after_strings["stratus"] == 0,
        "fake_region_zero": after_strings["fake_regions"] == 0 and after_strings["unknown_awsRegion"] == 0,
        "before_accuracy_high": result["classifiers"]["stratus vs panther+elastic"]["before"]["balanced_accuracy"] >= POSITIVE_CONTROL_FLOOR,
    }
    for name, stages in result["classifiers"].items():
        checks[f"after_at_chance[{name}]"] = at_chance(stages["after"])
    return checks


def interval_text(result: dict | None) -> str:
    if result is None:
        return "-"
    low, high = result["ci95"]
    return f"{result['balanced_accuracy']:.3f} [{low:.3f}, {high:.3f}]"


def features_text(result: dict | None, limit: int) -> str:
    if result is None:
        return "-"
    return ", ".join(f"`{name}` ({coef:+.2f})" for name, coef in result["top_features"][:limit])


def carried_notes(path: Path) -> str:
    if path.exists():
        text = path.read_text(encoding="utf-8")
        position = text.find(NOTES_HEADING)
        if position >= 0:
            return text[position:]
    return f"{NOTES_HEADING}\n\n(없음)\n"


def render_report(result: dict, notes: str) -> str:
    checks = verdict(result)
    strings = result["strings"]
    lines = [
        "# 누수 검사 결과 (단위 수준)",
        "",
        f"- 실행: `python -m cth.leakcheck --stage units` ({datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')})",
        f"- 단위: Stratus {result['units']['stratus']}개(기법 단위, 공격), Panther {result['units']['panther']}개(이벤트 하나씩, 정상), Elastic {result['units']['elastic']}개(파일 단위, 정상). 이벤트는 각각 {result['events']['stratus']}, {result['events']['panther']}, {result['events']['elastic']}건.",
        f"- 통일한 eventVersion: `{result['event_version']}` (입력 전체에서 가장 흔한 값)",
        "- 분류기 특징에서 eventTime의 형식·값·존재 여부를 뺐다. 케이스를 만들 때 eventTime이 전부 새 시각으로 덮어쓰이므로, 출처별 시각 서식 차이는 가짜 단서가 되기 때문이다.",
        "- 분류기: 특징 dict를 DictVectorizer로 벡터화한 로지스틱 회귀(class_weight=balanced), 단위 묶음 5겹 교차검증(GroupKFold, 셔플), 균형 정확도. 구간은 단위 재표본 1,000회 부트스트랩의 95% 구간이다. 계수의 양수는 알파벳순 두 번째 라벨(`benign`) 쪽이다.",
        "",
        "## 문자열 검사",
        "",
        "| 항목 | 치환 전 | 치환 후 |",
        "|---|---|---|",
        f"| \"stratus\"(대소문자 무관)가 든 이벤트 수 | {strings['before']['stratus']} | {strings['after']['stratus']} |",
        f"| 가짜 리전 문자열({len(result['fake_regions'])}종)이 든 이벤트 수 | {strings['before']['fake_regions']} | {strings['after']['fake_regions']} |",
        f"| `awsRegion`이 regions.json에 없는 이벤트 수 | {strings['before']['unknown_awsRegion']} | {strings['after']['unknown_awsRegion']} |",
        "",
        "## 출처 분류기 (균형 정확도 [95% 구간])",
        "",
        "| 비교 | 치환 전 | 치환 후 | 단위 수 |",
        "|---|---|---|---|",
    ]
    for name, stages in result["classifiers"].items():
        lines.append(f"| {name} | {interval_text(stages['before'])} | {interval_text(stages['after'])} | {stages['after']['n_groups']} |")
    main = result["classifiers"]["stratus vs panther+elastic"]
    lines += [
        "",
        "판정은 세 행 모두를 본다. 개발용 케이스의 정상은 Panther에서, 채점용 케이스의 정상은 Elastic에서 나오므로 전체 행 하나만 통과해서는 부족하다.",
        "",
        "## 의미 특징을 뺀 분류기 (참고, 관문 아님)",
        "",
        "`rp_key`(requestParameters 키), `res_tok`(리소스 이름 토큰), `arn_prefix`(ARN 접두 형태)는 데이터를 만든 방식이 아니라 무엇을 호출했는지를 담는다. 이 셋을 빼고 다시 돌린 값이다.",
        "",
        "| 비교 | 치환 전 | 치환 후 |",
        "|---|---|---|",
    ]
    for name, stages in result["artifact_only"].items():
        lines.append(f"| {name} | {interval_text(stages['before'])} | {interval_text(stages['after'])} |")
    lines += ["", "## 특징군 하나만 쓴 분류기 (치환 후 균형 정확도, 상위)", "", "| 비교 | 특징군별 |", "|---|---|"]
    for name, scores in result["ablation"].items():
        lines.append(f"| {name} | " + ", ".join(f"`{group}` {score:.3f}" for group, score in scores) + " |")
    lines += [
        "",
        "## 상위 특징 (계수 절댓값 상위, 전체 비교)",
        "",
        f"- 치환 전: {features_text(main['before'], 10)}",
        f"- 치환 후: {features_text(main['after'], TOP_FEATURES)}",
        "",
        "## 진단: 리소스 이름 토큰만 쓴 분류기 (관문 아님)",
        "",
        f"- 치환 전: {interval_text(result['diagnostic']['before'])}",
        f"- 치환 후: {interval_text(result['diagnostic']['after'])}",
        f"- 치환 후 상위 토큰: {features_text(result['diagnostic']['after'], 10)}",
        "",
        "## 판정",
        "",
        "| 기준 | 결과 |",
        "|---|---|",
    ]
    fixed_labels = {
        "stratus_search_zero": '"stratus" 검색 0건',
        "fake_region_zero": "가짜 리전 0건",
        "before_accuracy_high": f"치환 전 균형 정확도 {POSITIVE_CONTROL_FLOOR} 이상(양성 대조, 전체 비교)",
    }
    for key, passed in checks.items():
        label = fixed_labels.get(key) or f"치환 후 균형 정확도 {CHANCE_CEILING} 이하이고 95% 구간이 0.50 포함: {key[key.index('[') + 1:-1]}"
        lines.append(f"| {label} | {'통과' if passed else '실패'} |")
    lines += [
        "",
        "## 한계: 규칙으로 채운 봉투 필드 (원본에 없던 건수)",
        "",
        "| 출처 | 이벤트 | " + " | ".join(ENVELOPE_FIELDS) + " |",
        "|---|---|" + "---|" * len(ENVELOPE_FIELDS),
    ]
    for source, counts in result["missing_envelope"].items():
        lines.append(f"| {source} | {counts['events']} | " + " | ".join(str(counts[field]) for field in ENVELOPE_FIELDS) + " |")
    lines += ["", notes.rstrip("\n"), ""]
    return "\n".join(lines)


def run_units(clean_dir=None, pools_dir=None, report_path=None) -> dict:
    clean_dir = Path(clean_dir) if clean_dir else ROOT / "data" / "clean"
    pools_dir = Path(pools_dir) if pools_dir else ROOT / "data" / "pools"
    report_path = Path(report_path) if report_path else ROOT / "docs" / "leak-check.md"
    result = run_checks(load_records(clean_dir), Pools.load(pools_dir))
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(render_report(result, carried_notes(report_path)), encoding="utf-8", newline="\n")
    return result


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="cth.leakcheck")
    parser.add_argument("--stage", required=True, choices=["units"])
    parser.parse_args(argv)
    result = run_units()
    checks = verdict(result)
    for name, passed in checks.items():
        print(f"{name}: {'pass' if passed else 'FAIL'}")
    return 0 if all(checks.values()) else 1


if __name__ == "__main__":
    raise SystemExit(main())
