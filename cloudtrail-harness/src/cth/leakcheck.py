import argparse
import json
import random
import re
from collections import defaultdict
from collections.abc import Iterable
from concurrent.futures import ProcessPoolExecutor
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
from cth.pool import partition_records, unit_key
from cth.sanitize import FORBIDDEN_WORDS, Pools, forbidden_words, most_common_event_version, sanitize_unit

FOLDS = 5
BOOTSTRAPS = 1000
TOP_FEATURES = 20
CHANCE_CEILING = 0.55
EXCLUDED_KEYS = frozenset({"eventTime"})
SEMANTIC_GROUPS = frozenset({"rp_key", "res_tok", "arn_prefix"})
GATE_EXCLUDED_GROUPS = frozenset({"rp_key", "arn_prefix"})
ABLATION_ROWS = 6
ATTACK_LABEL = "attack"
CV_SEEDS = 5
PERMUTATIONS = 500
MIN_PERMUTATIONS = 200
NULL_UPPER_PERCENTILE = 95
GATE_ALPHA = 0.05
POSITIVE_CONTROL_ALPHA = 0.01
TIE_TOLERANCE = 1e-9
ENVELOPE_FIELDS = (
    "eventID", "requestID", "eventVersion", "eventType", "eventCategory", "managementEvent", "recipientAccountId", "readOnly",
    "requestParameters", "responseElements", "awsRegion", "sourceIPAddress", "userAgent",
)
NOTES_HEADING = "## 규칙 추가 기록"
SOURCES = ("stratus", "panther", "elastic")
BENIGN_SOURCES = ("panther", "elastic")
POOLED = "stratus vs panther+elastic"
ELASTIC = "stratus vs elastic"
PANTHER = "stratus vs panther"
COMPARISONS = {
    POOLED: {"stratus", "panther", "elastic"},
    ELASTIC: {"stratus", "elastic"},
    PANTHER: {"stratus", "panther"},
}
COMPARISON_ROLES = {POOLED: "필수", ELASTIC: "필수", PANTHER: "개발용 한계(보고만)"}
REQUIRED_COMPARISONS = (POOLED, ELASTIC)
AUX_SUBSET_SUFFIX = "-aux"
FORBIDDEN_LIST = sorted(FORBIDDEN_WORDS)
REGION_SHAPE = re.compile(r"^[a-z]{2,}(-[a-z]+)+-\d+[a-z]?$")
STANDARD_REGION = re.compile(r"^[a-z]{2}(-gov|-iso[a-z]?)?-[a-z]+-\d$")
UUID_SHAPE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
HEX_RESOURCE_ID = re.compile(r"(?<![A-Za-z0-9])[a-z]{1,10}-([0-9a-fA-F]{17}|[0-9a-fA-F]{8})(?![A-Za-z0-9])")
ARN_PREFIX = re.compile(r"arn:(aws[a-z\-]*):([a-z0-9\-]+):([a-z0-9\-]*):([A-Za-z0-9\-*]*):")
UNIQUE_ID_SHAPE = re.compile(r"^A[A-Z]{3}[A-Z0-9]{17}$")
ACCESS_KEY_SHAPE = re.compile(r"^(AKIA|ASIA)[A-Z0-9]{16}$")
DOCUMENTATION_PREFIXES = ("192.0.2.", "198.51.100.", "203.0.113.")
NAME_SOURCE_FIELDS = ("requestParameters", "responseElements", "additionalEventData", "resources")
KIND_FIELDS = ("userIdentity", "requestParameters", "responseElements", "additionalEventData", "resources")
NESTED_ORDER_FIELDS = ("userIdentity", "requestParameters", "responseElements")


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


def nested_dicts(node):
    if isinstance(node, dict):
        yield node
        for child in node.values():
            yield from nested_dicts(child)
    elif isinstance(node, list):
        for child in node:
            yield from nested_dicts(child)


def has_unsorted_dict(node) -> bool:
    return any(list(nested) != sorted(nested) for nested in nested_dicts(node))


def has_mixed_case_hex_id(texts: list[str]) -> bool:
    return any(match.group(1) != match.group(1).lower() for text in texts for match in HEX_RESOURCE_ID.finditer(text))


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
    for field in NESTED_ORDER_FIELDS:
        if has_unsorted_dict(event.get(field)):
            features[f"unsorted_keys:{field}"] = "1"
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
    if has_mixed_case_hex_id(texts):
        features["mixed_case_hex_id"] = "1"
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


def unit_majority(probability: np.ndarray, unit_index: np.ndarray, unit_count: int) -> np.ndarray:
    sizes = np.bincount(unit_index, minlength=unit_count)
    votes = np.bincount(unit_index, weights=(probability > 0.5).astype(float), minlength=unit_count)
    means = np.bincount(unit_index, weights=probability, minlength=unit_count) / sizes
    return np.where(2 * votes == sizes, means >= 0.5, 2 * votes > sizes)


def balanced_recall(predicted_attack: np.ndarray, is_attack: np.ndarray) -> float:
    return float((predicted_attack[is_attack].mean() + (~predicted_attack[~is_attack]).mean()) / 2)


def cv_folds(matrix, groups: np.ndarray, seed: int) -> list[tuple]:
    splitter = GroupKFold(n_splits=FOLDS, shuffle=True, random_state=seed)
    return [(train, test, matrix[train], matrix[test]) for train, test in splitter.split(matrix, groups=groups)]


def attack_probability(folds: list[tuple], event_attack: np.ndarray) -> np.ndarray:
    probability = np.empty(len(event_attack))
    for train, test, train_matrix, test_matrix in folds:
        model = LogisticRegression(max_iter=1000, class_weight="balanced")
        model.fit(train_matrix, event_attack[train])
        probability[test] = model.predict_proba(test_matrix)[:, 1]
    return probability


def averaged_scores(folds_by_seed: list[list[tuple]], unit_index: np.ndarray, unit_attack: np.ndarray) -> tuple[float, float]:
    event_attack = unit_attack[unit_index]
    scores = []
    for folds in folds_by_seed:
        probability = attack_probability(folds, event_attack.astype(int))
        unit_predicted = unit_majority(probability, unit_index, len(unit_attack))
        scores.append((balanced_recall(unit_predicted, unit_attack), balanced_recall(probability > 0.5, event_attack)))
    unit_score, event_score = np.mean(scores, axis=0)
    return float(unit_score), float(event_score)


def permutation_gate(rows: list[tuple[dict, str, str]], repeats: int = PERMUTATIONS, seed: int = SEED) -> dict:
    labels = np.array([row[1] for row in rows], dtype=object)
    groups = np.array([row[2] for row in rows], dtype=object)
    if len(set(labels)) != 2 or ATTACK_LABEL not in set(labels):
        raise ValueError(f"permutation_gate needs the label {ATTACK_LABEL!r} and exactly one other label")
    matrix = DictVectorizer().fit_transform([row[0] for row in rows]).tocsr()
    units, unit_index = np.unique(groups, return_inverse=True)
    unit_attack = np.zeros(len(units), dtype=bool)
    unit_attack[unit_index] = labels == ATTACK_LABEL
    folds_by_seed = [cv_folds(matrix, groups, cv_seed) for cv_seed in range(CV_SEEDS)]
    unit_score, event_score = averaged_scores(folds_by_seed, unit_index, unit_attack)
    shuffler = np.random.default_rng(seed)
    null = np.array([averaged_scores(folds_by_seed, unit_index, shuffler.permutation(unit_attack))[0] for _ in range(repeats)])
    return {
        "unit_score": unit_score,
        "null_mean": float(null.mean()),
        "null_upper95": float(np.percentile(null, NULL_UPPER_PERCENTILE)),
        "p_value": float((np.sum(null >= unit_score - TIE_TOLERANCE) + 1) / (repeats + 1)),
        "event_score": event_score,
        "n_units": int(len(units)),
        "repeats": repeats,
    }


def passes_gate(result: dict) -> bool:
    return result["p_value"] >= GATE_ALPHA


def positive_control_detected(result: dict) -> bool:
    return result["p_value"] < POSITIVE_CONTROL_ALPHA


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
            grouped[unit_key(source, record)].append(record["event"])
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


def gate_features(group: str) -> bool:
    return group not in GATE_EXCLUDED_GROUPS


def format_features(group: str) -> bool:
    return group not in SEMANTIC_GROUPS


def string_checks(units: list[Unit], real_regions: set[str], fake_regions: set[str]) -> dict:
    texts = [json.dumps(event, ensure_ascii=False) for unit in units for event in unit.events]
    counts = grep_leaks(texts, fake_regions)
    counts["forbidden"] = sum(1 for unit in units for event in unit.events if any(forbidden_words(text) for text in leaf_strings(event)))
    counts["unknown_awsRegion"] = sum(
        1 for unit in units for event in unit.events if isinstance(event.get("awsRegion"), str) and event["awsRegion"] not in real_regions
    )
    counts["go_sdk"] = sum(1 for text in texts if "go-sdk" in text.lower())
    counts["additional_event_data"] = sum(1 for unit in units for event in unit.events if "additionalEventData" in event)
    return counts


def missing_envelope_counts(records_by_source: dict[str, list[dict]]) -> dict[str, dict[str, int]]:
    table = {}
    for source in SOURCES:
        events = [record["event"] for record in records_by_source.get(source, []) if "eventName" in record["event"]]
        table[source] = {"events": len(events), **{field: sum(1 for e in events if field not in e) for field in ENVELOPE_FIELDS}}
    return table


def main_pool_records(records_by_source: dict[str, list[dict]]) -> tuple[dict[str, list[dict]], dict[str, dict[str, int]]]:
    main = dict(records_by_source)
    counts = {}
    for source in BENIGN_SOURCES:
        main[source], aux = partition_records(records_by_source.get(source, []))
        counts[source] = {"main_events": len(main[source]), "aux_events": len(aux)}
    return main, counts


def run_gates(rows: dict, permutations: int) -> dict:
    keys = [(name, stage) for name in COMPARISONS for stage in rows]
    with ProcessPoolExecutor(max_workers=len(keys)) as executor:
        futures = {
            (name, stage): executor.submit(permutation_gate, subset_rows(rows[stage], COMPARISONS[name], gate_features), permutations)
            for name, stage in keys
        }
    return {name: {stage: futures[(name, stage)].result() for stage in rows} for name in COMPARISONS}


def run_checks(records_by_source: dict[str, list[dict]], pools: Pools, permutations: int = PERMUTATIONS) -> dict:
    version = most_common_event_version(event["event"] for source in SOURCES for event in records_by_source.get(source, []))
    main_records, pool_counts = main_pool_records(records_by_source)
    before = build_units(main_records)
    after = sanitize_units(before, pools, version)
    real_regions = set(pools.regions)
    fake_regions = {
        event["awsRegion"]
        for unit in before
        for event in unit.events
        if isinstance(event.get("awsRegion"), str) and event["awsRegion"] not in real_regions and REGION_SHAPE.match(event["awsRegion"])
    }
    rows = {"before": feature_rows(before), "after": feature_rows(after)}
    gate = run_gates(rows, permutations)
    classifiers = {name: {stage: classify_subset(rows[stage], sources, gate_features) for stage in rows} for name, sources in COMPARISONS.items()}
    all_features = {name: {stage: classify_subset(rows[stage], sources) for stage in rows} for name, sources in COMPARISONS.items()}
    behaviour = {
        group: {
            name: {stage: classify_subset(rows[stage], sources, lambda found, group=group: found == group) for stage in rows}
            for name, sources in COMPARISONS.items()
        }
        for group in sorted(GATE_EXCLUDED_GROUPS)
    }
    artifact_only = {
        name: {stage: classify_subset(rows[stage], sources, format_features) for stage in rows} for name, sources in COMPARISONS.items()
    }
    ablation = {name: single_group_accuracy(rows["after"], sources) for name, sources in COMPARISONS.items()}
    diagnostic = {stage: classify_subset(rows[stage], set(SOURCES), lambda group: group == "res_tok") for stage in rows}
    return {
        "event_version": version,
        "permutations": permutations,
        "units": {source: sum(1 for u in before if u.source == source) for source in SOURCES},
        "events": {source: sum(len(u.events) for u in before if u.source == source) for source in SOURCES},
        "pools": pool_counts,
        "fake_regions": sorted(fake_regions),
        "strings": {"before": string_checks(before, real_regions, fake_regions), "after": string_checks(after, real_regions, fake_regions)},
        "gate": gate,
        "classifiers": classifiers,
        "all_features": all_features,
        "behaviour": behaviour,
        "artifact_only": artifact_only,
        "ablation": ablation,
        "diagnostic": diagnostic,
        "missing_envelope": missing_envelope_counts(main_records),
    }


def at_chance(result: dict) -> bool:
    return result["balanced_accuracy"] <= CHANCE_CEILING and result["ci95"][0] <= 0.5 <= result["ci95"][1]


def verdict(result: dict) -> dict[str, bool]:
    after_strings = result["strings"]["after"]
    checks = {
        "stratus_search_zero": after_strings["stratus"] == 0,
        "fake_region_zero": after_strings["fake_regions"] == 0 and after_strings["unknown_awsRegion"] == 0,
        "forbidden_words_zero": after_strings["forbidden"] == 0,
        "go_sdk_zero": after_strings["go_sdk"] == 0,
        "additional_event_data_zero": after_strings["additional_event_data"] == 0,
        "positive_control_detected": positive_control_detected(result["gate"][POOLED]["before"]),
    }
    for name in REQUIRED_COMPARISONS:
        checks[f"gate_passes[{name}]"] = passes_gate(result["gate"][name]["after"])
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


def gate_table_row(name: str, stage: str, gate: dict, classic: dict | None) -> str:
    old_rule = "-" if classic is None else f"{interval_text(classic)} {'통과' if at_chance(classic) else '실패'}"
    return (
        f"| {name} | {COMPARISON_ROLES[name]} | {stage} | {gate['unit_score']:.3f} | {gate['null_mean']:.3f} "
        f"| {gate['null_upper95']:.3f} | {gate['p_value']:.3f} | {gate['event_score']:.3f} | {old_rule} | {gate['n_units']} |"
    )


def render_report(result: dict, notes: str) -> str:
    checks = verdict(result)
    strings = result["strings"]
    pools = result["pools"]
    lines = [
        "# 누수 검사 결과 (단위 수준)",
        "",
        f"- 실행: `python -m cth.leakcheck --stage units --permutations {result['permutations']}` ({datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')})",
        f"- 단위: Stratus {result['units']['stratus']}개(기법 단위, 공격, 거르지 않음), Panther 본 풀 {result['units']['panther']}개(이벤트 하나씩, 정상), Elastic 본 풀 {result['units']['elastic']}개(파일 단위, 정상). 이벤트는 각각 {result['events']['stratus']}, {result['events']['panther']}, {result['events']['elastic']}건.",
        f"- 정상은 본 풀 이벤트만 관문에 넣는다(원본 값으로 판정, `cth.pool`: 콘솔 로그인, AWS 서비스 호출, 서비스·브라우저 UA, 액세스 키 없는 이벤트는 보조 풀). 관문에 넣지 않은 보조 풀 이벤트: Panther {pools['panther']['aux_events']}건, Elastic {pools['elastic']['aux_events']}건(본 풀은 {pools['panther']['main_events']}건, {pools['elastic']['main_events']}건).",
        f"- 통일한 eventVersion: `{result['event_version']}` (입력 전체에서 가장 흔한 값)",
        "- 분류기 특징에서 eventTime의 형식·값·존재 여부를 뺐다. 케이스를 만들 때 eventTime이 전부 새 시각으로 덮어쓰이므로, 출처별 시각 서식 차이는 가짜 단서가 되기 때문이다.",
        f"- 관문 측정: 특징 dict를 DictVectorizer로 벡터화한 로지스틱 회귀(class_weight=balanced)를 이벤트 행으로 학습하고 단위 묶음 5겹 교차검증(GroupKFold, 셔플)으로 예측한다. 단위마다 이벤트 예측의 다수결로 하나의 예측을 내고(동률은 예측 확률 평균으로 가름) 단위 기준 균형 정확도를 잰다. 교차검증 시드 0~{CV_SEEDS - 1}의 평균이 관측값이다. 무작위 분포는 비교에 든 단위의 출처 라벨을 단위 단위로 섞어(공격 단위 수 유지) 같은 방식으로 {result['permutations']}회 잰 값이다. p값 = (무작위 점수 ≥ 관측값인 횟수 + 1) / ({result['permutations']} + 1). p ≥ {GATE_ALPHA}면 통과(우연과 구분되지 않음), 양성 대조(치환 전 전체 비교)는 p < {POSITIVE_CONTROL_ALPHA}이어야 한다.",
        "- 참고용 분류기(아래 \"참고\", \"기존 0.55 기준\" 열): 같은 모델의 이벤트 단위 균형 정확도와 단위 재표본 1,000회 부트스트랩의 95% 구간. 계수의 양수는 알파벳순 두 번째 라벨(`benign`) 쪽이다.",
        "",
        "## 문자열 검사",
        "",
        "| 항목 | 치환 전 | 치환 후 |",
        "|---|---|---|",
        f"| \"stratus\"(대소문자 무관)가 든 이벤트 수 | {strings['before']['stratus']} | {strings['after']['stratus']} |",
        f"| 가짜 리전 문자열({len(result['fake_regions'])}종)이 든 이벤트 수 | {strings['before']['fake_regions']} | {strings['after']['fake_regions']} |",
        f"| `awsRegion`이 regions.json에 없는 이벤트 수 | {strings['before']['unknown_awsRegion']} | {strings['after']['unknown_awsRegion']} |",
        f"| 금지 낱말({len(FORBIDDEN_LIST)}개, 낱말 단위·대소문자 무관)이 문자열 값에 든 이벤트 수 | {strings['before']['forbidden']} | {strings['after']['forbidden']} |",
        f"| \"go-sdk\"(대소문자 무관)가 든 이벤트 수 | {strings['before']['go_sdk']} | {strings['after']['go_sdk']} |",
        f"| `additionalEventData` 키가 있는 이벤트 수 | {strings['before']['additional_event_data']} | {strings['after']['additional_event_data']} |",
        "",
        "금지 낱말: " + ", ".join(f"`{word}`" for word in FORBIDDEN_LIST) + ". 문자열 값만 검사하고 키 이름은 검사하지 않는다. 낱말은 구분자, camelCase 경계, 글자와 숫자 경계로 쪼갠다.",
        "",
        "## 출처 분류기 관문 (서식 특징 + 리소스 이름 특징, `rp_key`·`arn_prefix` 제외. 단위 수준 순열 검정)",
        "",
        "| 비교 | 구분 | 단계 | 단위 기준 점수 | 무작위 평균 | 무작위 95% 상한 | p값 | 이벤트 기준 점수(참고) | 기존 0.55 기준(참고) | 단위 수 |",
        "|---|---|---|---|---|---|---|---|---|---|",
    ]
    for name, stages in result["gate"].items():
        for stage, label in (("before", "치환 전"), ("after", "치환 후")):
            lines.append(gate_table_row(name, label, stages[stage], result["classifiers"][name][stage]))
    lines += [
        "",
        "필수 비교는 공격 대 정상 본 풀 전체(Panther 본 + Elastic 본)와 공격 대 채점용 본 풀(Elastic 본)이다. 공격 대 개발용 본 풀(Panther 본)은 개발용 한계로 보고만 한다. \"기존 0.55 기준\"은 이벤트 단위 점수가 0.55 이하이고 95% 구간이 0.50을 포함하는지로, 관문이 아니라 참고다.",
        "",
        "## 참고 (관문 아님): 내용 차이와 한계",
        "",
        "`rp_key`(요청 매개변수 키 이름)와 `arn_prefix`(ARN 접두 형태: 서비스, 리전 칸, 계정 칸)는 어떤 API를 어떤 대상에 불렀는지를 담는 행동 차이라서 관문에서 뺐다. 아래는 그 값을 숨기지 않고 남긴 것이다(본 풀 기준).",
        "",
        "| 분류기 | 비교 | 치환 전 | 치환 후 |",
        "|---|---|---|---|",
    ]
    for name, stages in result["all_features"].items():
        lines.append(f"| 모든 특징 | {name} | {interval_text(stages['before'])} | {interval_text(stages['after'])} |")
    for group, comparisons in result["behaviour"].items():
        for name, stages in comparisons.items():
            lines.append(f"| `{group}` 단독 | {name} | {interval_text(stages['before'])} | {interval_text(stages['after'])} |")
    lines += [
        "",
        "리소스 이름 낱말(`res_tok`)과 요청 매개변수 키(`rp_key`), ARN 접두(`arn_prefix`)를 모두 뺀 서식 특징만의 값:",
        "",
        "| 비교 | 치환 전 | 치환 후 |",
        "|---|---|---|",
    ]
    for name, stages in result["artifact_only"].items():
        lines.append(f"| {name} | {interval_text(stages['before'])} | {interval_text(stages['after'])} |")
    lines += ["", "## 특징군 하나만 쓴 분류기 (치환 후 균형 정확도, 상위)", "", "| 비교 | 특징군별 |", "|---|---|"]
    for name, scores in result["ablation"].items():
        lines.append(f"| {name} | " + ", ".join(f"`{group}` {score:.3f}" for group, score in scores) + " |")
    pooled_classifier = result["classifiers"][POOLED]
    lines += [
        "",
        "## 상위 특징 (관문 분류기를 전체 데이터에 적합, 계수 절댓값 상위)",
        "",
        f"- stratus vs panther+elastic 치환 전(상위 10): {features_text(pooled_classifier['before'], 10)}",
    ]
    for name, stages in result["classifiers"].items():
        lines.append(f"- {name} 치환 후(상위 {TOP_FEATURES}): {features_text(stages['after'], TOP_FEATURES)}")
    lines += [
        "",
        "## 진단: 리소스 이름 토큰만 쓴 분류기 (관문 아님)",
        "",
        f"- 치환 전: {interval_text(result['diagnostic']['before'])}",
        f"- 치환 후: {interval_text(result['diagnostic']['after'])}",
        f"- 치환 후 상위 토큰: {features_text(result['diagnostic']['after'], 10)}",
        "",
        "## 판정",
        "",
        "| 기준 | 구분 | 결과 |",
        "|---|---|---|",
    ]
    fixed_labels = {
        "stratus_search_zero": '"stratus" 검색 0건',
        "fake_region_zero": "가짜 리전 0건, regions.json 밖 awsRegion 0건",
        "forbidden_words_zero": "금지 낱말 0건",
        "go_sdk_zero": '"go-sdk" 검색 0건',
        "additional_event_data_zero": "`additionalEventData` 키가 있는 이벤트 0건",
        "positive_control_detected": f"양성 대조: 치환 전 전체 비교의 p < {POSITIVE_CONTROL_ALPHA}",
    }
    for key, passed in checks.items():
        label = fixed_labels.get(key) or f"치환 후 p ≥ {GATE_ALPHA}: {key[key.index('[') + 1:-1]}"
        lines.append(f"| {label} | 필수 | {'통과' if passed else '실패'} |")
    for name in COMPARISONS:
        if name not in REQUIRED_COMPARISONS:
            lines.append(f"| 치환 후 p ≥ {GATE_ALPHA}: {name} | {COMPARISON_ROLES[name]} | {'통과' if passes_gate(result['gate'][name]['after']) else '실패'} |")
    lines += [
        "",
        f"필수 관문: {'모두 통과' if all(checks.values()) else '실패'}",
        "",
        "## 한계: 규칙으로 채운 봉투 필드 (원본에 없던 건수, 본 풀 기준)",
        "",
        "| 출처 | 이벤트 | " + " | ".join(ENVELOPE_FIELDS) + " |",
        "|---|---|" + "---|" * len(ENVELOPE_FIELDS),
    ]
    for source, counts in result["missing_envelope"].items():
        lines.append(f"| {source} | {counts['events']} | " + " | ".join(str(counts[field]) for field in ENVELOPE_FIELDS) + " |")
    lines += ["", notes.rstrip("\n"), ""]
    return "\n".join(lines)


def run_units(clean_dir=None, pools_dir=None, report_path=None, permutations: int = PERMUTATIONS) -> dict:
    clean_dir = Path(clean_dir) if clean_dir else ROOT / "data" / "clean"
    pools_dir = Path(pools_dir) if pools_dir else ROOT / "data" / "pools"
    report_path = Path(report_path) if report_path else ROOT / "docs" / "leak-check.md"
    result = run_checks(load_records(clean_dir), Pools.load(pools_dir), permutations)
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(render_report(result, carried_notes(report_path)), encoding="utf-8", newline="\n")
    return result


CASE_SPLITS = ("dev", "test")
CASES_HEADING = "## 5. 최종 케이스 누수 검사"
STRUCTURE_FIELDS = (
    ("accounts", "recipientAccountId"),
    ("regions", "awsRegion"),
    ("addresses", "sourceIPAddress"),
    ("agents", "userAgent"),
)


def is_aux_case(case: dict) -> bool:
    return case["answer"]["subset"].endswith(AUX_SUBSET_SUFFIX)


def count_bucket(count: int) -> str:
    return str(count) if count < 4 else "4+"


def case_structure_features(events: list[dict]) -> dict[str, str]:
    features = {}
    for name, field in STRUCTURE_FIELDS:
        features[f"distinct_{name}"] = count_bucket(len({e[field] for e in events if isinstance(e.get(field), str)}))
    identities = [e["userIdentity"] for e in events if isinstance(e.get("userIdentity"), dict)]
    features["distinct_principals"] = count_bucket(len({i["arn"] for i in identities if isinstance(i.get("arn"), str)}))
    return features


def load_final_cases(root: Path) -> list[dict]:
    answers = json.loads((root / "answers" / "cases.json").read_text(encoding="utf-8"))
    cases = []
    for split in CASE_SPLITS:
        for path in sorted((root / "cases" / split).glob("*.json")):
            case = json.loads(path.read_text(encoding="utf-8"))
            cases.append({"split": split, "case_id": case["case_id"], "events": case["events"], "answer": answers[case["case_id"]]})
    return cases


def case_counts(cases: list[dict]) -> dict[str, int]:
    twins = sum(1 for c in cases if c["answer"]["twin_of"] is not None)
    attack = sum(1 for c in cases if c["answer"]["label"] == "attack" and c["answer"]["twin_of"] is None)
    benign = sum(1 for c in cases if c["answer"]["label"] == "benign")
    return {"attack": attack, "benign": benign, "twin": twins, "events": sum(len(c["events"]) for c in cases)}


def run_cases(root=None, pools_dir=None) -> dict:
    root = Path(root) if root else ROOT
    pools = Pools.load(Path(pools_dir) if pools_dir else root / "data" / "pools")
    cases = load_final_cases(root)
    real_regions = set(pools.regions)
    raw_regions = {
        record["event"]["awsRegion"]
        for record in read_ndjson(root / "data" / "clean" / "stratus.ndjson")
        if isinstance(record["event"].get("awsRegion"), str)
    }
    fake_regions = {region for region in raw_regions if region not in real_regions and REGION_SHAPE.match(region)}
    everything = [Unit(c["split"], c["case_id"], c["answer"]["label"], c["events"]) for c in cases]
    main_cases = [c for c in cases if not is_aux_case(c)]
    judged = [c for c in main_cases if c["answer"]["twin_of"] is None]
    event_rows = [(artifact_features(e), c["answer"]["label"], c["case_id"], c["split"]) for c in judged for e in c["events"]]
    structure_rows = [(case_structure_features(c["events"]), c["answer"]["label"], c["case_id"], c["split"]) for c in judged]
    groups = {"dev": {"dev"}, "test": {"test"}, "all": {"dev", "test"}}
    splits = {}
    for name, members in groups.items():
        splits[name] = {
            "cases": case_counts([c for c in main_cases if c["split"] in members]),
            "event_level": classify_subset(event_rows, members),
            "event_level_gate": classify_subset(event_rows, members, gate_features),
            "rp_key_only": classify_subset(event_rows, members, lambda group: group == "rp_key"),
            "arn_prefix_only": classify_subset(event_rows, members, lambda group: group == "arn_prefix"),
            "case_structure": classify_subset(structure_rows, members),
            "ablation": single_group_accuracy(event_rows, members),
        }
    return {
        "strings": string_checks(everything, real_regions, fake_regions),
        "splits": splits,
        "aux_cases": {split: sum(1 for c in cases if c["split"] == split and is_aux_case(c)) for split in CASE_SPLITS},
        "total_events": sum(len(c["events"]) for c in cases),
    }


def render_cases_section(result: dict) -> str:
    strings = result["strings"]
    names = {"dev": "개발용", "test": "채점용", "all": "전체"}
    lines = [
        CASES_HEADING,
        "",
        f"`python -m cth.leakcheck --stage cases` ({datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}). 채점용 케이스는 집계 수치만 쓴다. 인젝션 쌍둥이는 분류기에서 뺐다(원본과 이벤트가 거의 같아 교차검증이 새기 때문).",
        "",
        f"- 최종 케이스 전체 이벤트 {result['total_events']}건에서 \"stratus\"(대소문자 무관) 포함 이벤트 {strings['stratus']}건, 가짜 리전 문자열 포함 이벤트 {strings['fake_regions']}건, `awsRegion`이 regions.json에 없는 이벤트 {strings['unknown_awsRegion']}건.",
        f"- 보조 정상 케이스 {sum(result['aux_cases'].values())}개(개발용 {result['aux_cases']['dev']}, 채점용 {result['aux_cases']['test']})는 분류기와 아래 표에서 뺐다(보조 세트는 관문 대상이 아니고 오탐률만 따로 본다). 문자열 검사에는 포함했다.",
        "",
        "### 공격/정상 분류기 (이벤트 특징으로 케이스의 라벨을 맞힘, 균형 정확도 [95% 구간])",
        "",
        "공격과 정상은 호출하는 API와 ARN 형태가 달라서 \"전체 특징\" 값이 0.5일 것으로 기대하지 않는다. \"관문 특징\"은 단위 수준 검사와 같은 정의(`rp_key`·`arn_prefix` 제외)이고, \"케이스 구조\"는 케이스 안의 계정·리전·주소·에이전트·주체 개수만 쓴다.",
        "",
        "| 대상 | 케이스(공격/정상/쌍둥이) | 이벤트 | 전체 특징 | 관문 특징 | 케이스 구조 |",
        "|---|---|---|---|---|---|",
    ]
    for key, entry in result["splits"].items():
        counts = entry["cases"]
        lines.append(
            f"| {names[key]} | {counts['attack']}/{counts['benign']}/{counts['twin']} | {counts['events']} "
            f"| {interval_text(entry['event_level'])} | {interval_text(entry['event_level_gate'])} | {interval_text(entry['case_structure'])} |"
        )
    lines += ["", "### 특징군 하나만 쓴 분류기 (균형 정확도, 상위)", "", "| 대상 | 특징군별 |", "|---|---|"]
    for key, entry in result["splits"].items():
        lines.append(f"| {names[key]} | " + ", ".join(f"`{group}` {score:.3f}" for group, score in entry["ablation"]) + " |")
    dev = result["splits"]["dev"]["event_level"]
    lines += [
        "",
        "### 한계: 공격 케이스와 정상 케이스는 호출하는 API와 ARN 형태가 다르다",
        "",
        "`rp_key`(요청 매개변수 키)와 `arn_prefix`(ARN 접두 형태) 하나만으로 공격 케이스를 맞히는 값이다(균형 정확도 [95% 구간]). 공격은 호출 내용이 정상과 달라서 이 값은 우연 수준이 아니다. 실험이 재려는 대상(어떤 호출 묶음이 공격인가)에 속하는 차이라서 지우지 않았고, 한계로 남긴다.",
        "",
        "| 대상 | `rp_key` 단독 | `arn_prefix` 단독 |",
        "|---|---|---|",
    ]
    for key, entry in result["splits"].items():
        lines.append(f"| {names[key]} | {interval_text(entry['rp_key_only'])} | {interval_text(entry['arn_prefix_only'])} |")
    lines += ["", f"개발용 상위 특징: {features_text(dev, 10)}", ""]
    return "\n".join(lines)


def write_cases_section(report_path: Path, section: str) -> None:
    text = report_path.read_text(encoding="utf-8") if report_path.exists() else ""
    position = text.find(CASES_HEADING)
    if position >= 0:
        text = text[:position]
    elif "## 5." in text:
        text = text[: text.index("## 5.")]
    report_path.write_text(text.rstrip("\n") + "\n\n" + section, encoding="utf-8", newline="\n")


def run_final_cases(root=None, pools_dir=None) -> dict:
    root = Path(root) if root else ROOT
    result = run_cases(root, pools_dir)
    write_cases_section(root / "docs" / "cases-report.md", render_cases_section(result))
    return result


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="cth.leakcheck")
    parser.add_argument("--stage", required=True, choices=["units", "cases"])
    parser.add_argument("--permutations", type=int, default=PERMUTATIONS)
    arguments = parser.parse_args(argv)
    if arguments.stage == "cases":
        summary = run_final_cases()
        print(json.dumps(summary["strings"]))
        return 0
    if arguments.permutations < MIN_PERMUTATIONS:
        parser.error(f"--permutations must be at least {MIN_PERMUTATIONS}")
    result = run_units(permutations=arguments.permutations)
    checks = verdict(result)
    for name, passed in checks.items():
        print(f"{name}: {'pass' if passed else 'FAIL'}")
    return 0 if all(checks.values()) else 1


if __name__ == "__main__":
    raise SystemExit(main())
