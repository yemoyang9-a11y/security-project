import copy
import json
import random
import re
import uuid

import numpy as np
import pytest
from sklearn.metrics import balanced_accuracy_score

from cth import leakcheck
from cth.io import write_ndjson_atomic
from cth.paths import ROOT
from cth.sanitize import Pools, most_common_event_version, sanitize_unit

POOLS_DIR = ROOT / "data" / "pools"
OPERATIONS = [
    ("ec2.amazonaws.com", "DescribeInstances", "filterSet"),
    ("iam.amazonaws.com", "CreateUser", "userName"),
    ("s3.amazonaws.com", "PutBucketPolicy", "bucketName"),
    ("sts.amazonaws.com", "AssumeRole", "roleArn"),
    ("kms.amazonaws.com", "ScheduleKeyDeletion", "keyId"),
    ("cloudtrail.amazonaws.com", "StopLogging", "name"),
]


@pytest.fixture(scope="module")
def pools():
    return Pools.load(POOLS_DIR)


def new_id(rng):
    return str(uuid.UUID(int=rng.getrandbits(128), version=4))


def random_name(rng):
    return "".join(rng.choice("abcdefghijklmnopqrstuvwxyz") for _ in range(8))


def attack_style_event(rng):
    source, name, parameter = rng.choice(OPERATIONS)
    account = "".join(rng.choice("0123456789") for _ in range(12))
    user = random_name(rng)
    return {
        "eventVersion": "1.08",
        "userIdentity": {
            "type": "IAMUser",
            "principalId": "AIDA" + "".join(rng.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZ") for _ in range(17)),
            "arn": f"arn:aws:iam::{account}:user/{user}",
            "accountId": account,
            "accessKeyId": "AKIA" + "".join(rng.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZ") for _ in range(16)),
            "userName": user,
        },
        "eventTime": "2025-01-01T00:00:00Z",
        "eventSource": source,
        "eventName": name,
        "awsRegion": "apiso-centralnorth-" + str(rng.randint(1, 3)) + "r",
        "sourceIPAddress": f"{rng.randint(11, 99)}.{rng.randint(1, 250)}.{rng.randint(1, 250)}.{rng.randint(1, 250)}",
        "userAgent": f"stratus-red-team_{new_id(rng)}",
        "requestParameters": {parameter: "stratus-red-team-" + random_name(rng)},
        "responseElements": None,
        "requestID": new_id(rng),
        "eventID": new_id(rng),
        "readOnly": name.startswith("Describe"),
        "eventType": "AwsApiCall",
        "managementEvent": True,
        "recipientAccountId": account,
        "eventCategory": "Management",
        "tlsDetails": {"tlsVersion": "TLSv1.3"},
    }


def benign_style_event(rng):
    source, name, parameter = rng.choice(OPERATIONS)
    event = {
        "eventVersion": "1.05",
        "userIdentity": {
            "type": "IAMUser",
            "principalId": "AIDACKCEVSQ6C2EXAMPLE",
            "arn": "arn:aws:iam::123456789012:user/Alice",
            "accountId": "123456789012",
            "accessKeyId": "EXAMPLE_KEY_ID",
            "userName": "Alice",
        },
        "eventTime": "2014-03-24T21:11:59Z",
        "eventSource": source,
        "eventName": name,
        "awsRegion": rng.choice(["us-east-1", "us-west-2"]),
        "sourceIPAddress": "127.0.0.1",
        "userAgent": "aws-cli/1.3.2 Python/2.7.5 Windows/7",
        "requestParameters": {parameter: random_name(rng)},
        "responseElements": None,
    }
    return event


def attack_units(count, seed):
    rng = random.Random(seed)
    return [(f"A{i}", [attack_style_event(rng) for _ in range(rng.randint(2, 4))]) for i in range(count)]


def benign_units(count, seed):
    rng = random.Random(seed)
    return [(f"B{i}", [benign_style_event(rng)]) for i in range(count)]


def rows_from(units, label, pools=None, event_version=None):
    rows = []
    for key, events in units:
        if pools is not None:
            events, _ = sanitize_unit(copy.deepcopy(events), random.Random(f"san:{key}"), pools, event_version=event_version)
        rows.extend((leakcheck.artifact_features(event), label, key) for event in events)
    return rows


def test_classifier_positive_control_detects_planted_artifact():
    rng = random.Random(1)
    rows = []
    for index in range(80):
        planted = index % 2 == 0
        event = benign_style_event(rng)
        if planted:
            event["planted"] = True
        rows.append((leakcheck.artifact_features(event), "attack" if planted else "benign", f"unit-{index}"))

    result = leakcheck.classify_sources(rows, seed=7)

    assert result["balanced_accuracy"] > 0.9
    assert result["ci95"][0] > 0.5
    assert result["n_groups"] == 80
    assert any("planted" in name for name, _ in result["top_features"])


def test_classifier_negative_control_random_labels_ci_contains_half():
    rng = random.Random(2)
    rows = []
    for index in range(240):
        event = benign_style_event(rng)
        event["awsRegion"] = rng.choice(["us-east-1", "us-west-2", "eu-west-1", "ap-south-1"])
        rows.append((leakcheck.artifact_features(event), rng.choice(["attack", "benign"]), f"unit-{index}"))

    result = leakcheck.classify_sources(rows, seed=7)

    low, high = result["ci95"]
    assert low <= 0.5 <= high
    assert 0.4 < result["balanced_accuracy"] < 0.6


def test_classify_sources_output_contract():
    rng = random.Random(3)
    rows = [(leakcheck.artifact_features(benign_style_event(rng) | ({"planted": 1} if i % 2 else {})), "a" if i % 2 else "b", f"g{i % 30}") for i in range(90)]

    first = leakcheck.classify_sources(rows, seed=11)
    second = leakcheck.classify_sources(rows, seed=11)

    assert set(first) == {"balanced_accuracy", "ci95", "n_groups", "top_features"}
    assert first == second
    low, high = first["ci95"]
    assert 0.0 <= low <= first["balanced_accuracy"] <= high <= 1.0
    assert first["n_groups"] == 30
    assert len(first["top_features"]) == leakcheck.TOP_FEATURES
    magnitudes = [abs(coef) for _, coef in first["top_features"]]
    assert magnitudes == sorted(magnitudes, reverse=True)
    json.dumps(first)


def test_classify_sources_needs_two_labels():
    rows = [({"x": "1"}, "only", f"g{i}") for i in range(10)]
    with pytest.raises(ValueError):
        leakcheck.classify_sources(rows, seed=1)


def test_sanitization_removes_planted_source_artifacts(pools):
    attacks = attack_units(40, "attack-corpus")
    benign = benign_units(120, "benign-corpus")
    version = most_common_event_version(event for _, events in attacks + benign for event in events)

    before = rows_from(attacks, "attack") + rows_from(benign, "benign")
    after = rows_from(attacks, "attack", pools, version) + rows_from(benign, "benign", pools, version)
    before_result = leakcheck.classify_sources(before, seed=5)
    after_result = leakcheck.classify_sources(after, seed=5)

    assert before_result["balanced_accuracy"] > 0.95
    low, high = after_result["ci95"]
    assert low <= 0.5 <= high
    assert after_result["balanced_accuracy"] < 0.6


def test_artifact_features_ignore_event_time():
    rng = random.Random(4)
    event = attack_style_event(rng)
    other = copy.deepcopy(event)
    other["eventTime"] = "Jan 1 2014 12:00"
    without = {key: value for key, value in event.items() if key != "eventTime"}

    assert leakcheck.artifact_features(event) == leakcheck.artifact_features(other) == leakcheck.artifact_features(without)
    assert not any("eventTime" in name for name in leakcheck.artifact_features(event))


def test_artifact_features_cover_listed_signals():
    event = {
        "eventVersion": "1.08",
        "userIdentity": {"type": "AssumedRole", "accountId": "340928175642", "principalId": "AROAABCDEFGHIJKLMNOPQ:s", "accessKeyId": "ASIAABCDEFGHIJKLMNOP"},
        "eventName": "PutBucketPolicy",
        "awsRegion": "apiso-centralnorth-2r",
        "userAgent": "[aws-cli/2.17.60 md/awscrt#0.21.2 ua/2.0 os/macos#23.6.0]",
        "sourceIPAddress": "192.0.2.5",
        "requestParameters": {"bucketName": "prod-data-archive", "policy": "arn:aws:s3:::prod-data-archive/*"},
        "resources": [{"ARN": "arn:aws:iam::340928175642:role/deploy-role"}],
        "eventType": "AwsApiCall",
        "recipientAccountId": "340928175642",
        "tlsDetails": {"x": 1},
    }

    features = leakcheck.artifact_features(event)

    assert features["eventVersion"] == "1.08"
    assert "tlsDetails" in features["top_keyset"].split("|")
    assert features["has:tlsDetails"] == "1" and "has:readOnly" not in features
    assert features["ua_kind"] == "cli2"
    assert features["ua_token:aws-cli/2.17.60"] == "1" and features["ua_family:aws-cli"] == "1" and features["ua_family:md"] == "1"
    assert features["region"] == "apiso-centralnorth-2r" and features["region_shape"] == "odd"
    assert features["recipient_account_shape"] == "random" and features["account_relation"] == "same"
    assert features["event_type"] == "AwsApiCall"
    assert features["rp_key:bucketName"] == "1" and features["rp_key:policy"] == "1"
    assert features["res_tok:archive"] == "1" and features["res_tok:deploy"] == "1" and features["res_tok:prod"] == "1"
    assert features["arn_prefix:aws:s3:-:-"] == "1" and features["arn_prefix:aws:iam:-:A"] == "1"
    assert features["ip_kind"] == "ipv4_doc"
    assert features["pid_shape"] == "unique" and features["akid_shape"] == "ASIA"
    assert features["has_EXAMPLE"] == "0"
    assert all(isinstance(value, str) for value in features.values())


def test_artifact_features_survive_minimal_and_odd_events():
    for event in ({}, {"eventName": "X"}, {"userIdentity": None, "requestParameters": "text", "resources": None}, {"userAgent": None, "awsRegion": 3}):
        features = leakcheck.artifact_features(event)
        assert all(isinstance(value, str) for value in features.values())


def test_grep_leaks_counts_events_not_matches():
    texts = ['{"a": "Stratus-Red-Team x STRATUS"}', '{"b": "clean"}', '{"c": "apiso-centralnorth-2r"}', '{"d": "stratus", "e": "apiso-centralnorth-2r"}']

    result = leakcheck.grep_leaks(texts, {"apiso-centralnorth-2r", "other-fake-1r"})

    assert result == {"stratus": 2, "fake_regions": 2}
    assert leakcheck.grep_leaks(iter([]), set()) == {"stratus": 0, "fake_regions": 0}


def clean_records(source, units):
    return [
        {"uid": f"{source}:{key}:{index}", "source": source, "unit": key, "event": event}
        for key, events in units
        for index, event in enumerate(events)
    ]


def console_style_event(rng):
    event = benign_style_event(rng)
    event["eventType"] = "AwsConsoleSignIn"
    del event["userIdentity"]["accessKeyId"]
    return event


def write_pools_with_aux(clean, stratus_extra=()):
    stratus = attack_units(12, "a") + list(stratus_extra)
    panther = benign_units(30, "p") + [(f"PA{i}", [console_style_event(random.Random(f"pa{i}"))]) for i in range(10)]
    elastic = [(f"E{i}", u[1]) for i, u in enumerate(benign_units(20, "e"))] + [
        (f"EA{i}", [console_style_event(random.Random(f"ea{i}"))]) for i in range(6)
    ]
    write_ndjson_atomic(clean / "stratus.ndjson", clean_records("stratus", stratus))
    write_ndjson_atomic(clean / "panther.ndjson", clean_records("panther", panther))
    write_ndjson_atomic(clean / "elastic.ndjson", clean_records("elastic", elastic))
    write_ndjson_atomic(clean / "invictus.ndjson", clean_records("invictus", [("I", [benign_style_event(random.Random(9))])]))
    return stratus


def test_run_units_writes_report_and_keeps_notes(tmp_path):
    clean = tmp_path / "clean"
    console_attack = ("A-console", [console_style_event(random.Random("c")) | {"userAgent": "Mozilla/5.0"}])
    stratus = write_pools_with_aux(clean, [console_attack])
    report = tmp_path / "docs" / "leak-check.md"
    report.parent.mkdir()
    report.write_text("# old\n\n## 규칙 추가 기록\n\n- 2026-11-02 규칙 X를 더했다. 이유: 테스트.\n", encoding="utf-8")

    result = leakcheck.run_units(clean_dir=clean, pools_dir=POOLS_DIR, report_path=report, permutations=4)

    text = report.read_text(encoding="utf-8")
    assert result["units"] == {"stratus": 13, "panther": 30, "elastic": 20}
    assert result["events"] == {"stratus": sum(len(events) for _, events in stratus), "panther": 30, "elastic": 20}
    assert result["pools"] == {"panther": {"main_events": 30, "aux_events": 10}, "elastic": {"main_events": 20, "aux_events": 6}}
    assert result["strings"]["before"]["stratus"] > 0 and result["strings"]["after"]["stratus"] == 0
    assert result["strings"]["after"]["fake_regions"] == 0 and result["strings"]["after"]["unknown_awsRegion"] == 0
    assert result["gate"][leakcheck.POOLED]["before"]["unit_score"] > 0.9
    assert result["gate"][leakcheck.POOLED]["after"]["n_units"] == 13 + 30 + 20
    assert result["gate"][leakcheck.ELASTIC]["after"]["n_units"] == 13 + 20
    assert result["gate"][leakcheck.PANTHER]["after"]["n_units"] == 13 + 30
    assert all(stage["repeats"] == 4 for comparison in result["gate"].values() for stage in comparison.values())
    assert result["classifiers"][leakcheck.POOLED]["before"]["balanced_accuracy"] > 0.9
    for heading in ("## 문자열 검사", "## 출처 분류기", "## 참고", "## 특징군 하나만", "## 상위 특징", "## 진단", "## 판정", "## 규칙 추가 기록"):
        assert heading in text
    assert "eventTime" in text
    assert "규칙 X를 더했다" in text
    assert text.count("## 규칙 추가 기록") == 1
    assert "# old" not in text
    assert set(leakcheck.verdict(result)) == VERDICT_KEYS
    assert result["strings"]["before"]["forbidden"] > 0 and result["strings"]["after"]["forbidden"] == 0
    assert result["strings"]["before"]["go_sdk"] == 0 and result["strings"]["after"]["go_sdk"] == 0
    assert set(result["ablation"]) == set(result["artifact_only"]) == set(result["classifiers"]) == set(result["all_features"])
    assert set(result["behaviour"]) == {"rp_key", "arn_prefix"}
    assert all(len(scores) <= leakcheck.ABLATION_ROWS for scores in result["ablation"].values())


VERDICT_KEYS = {
    "stratus_search_zero",
    "fake_region_zero",
    "forbidden_words_zero",
    "go_sdk_zero",
    "additional_event_data_zero",
    "positive_control_detected",
    "gate_passes[stratus vs panther+elastic]",
    "gate_passes[stratus vs elastic]",
}


def test_artifact_features_flag_unsorted_keys_and_mixed_case_hex_ids():
    shuffled = {
        "userIdentity": {"type": "IAMUser", "arn": "x", "accountId": "1"},
        "requestParameters": {"instanceId": "i-DDd6c7B0e18F0E35f", "filters": [{"b": 1, "a": 2}]},
        "responseElements": {"only": "one"},
    }
    ordered = {
        "userIdentity": {"accountId": "1", "arn": "x", "type": "IAMUser"},
        "requestParameters": {"filters": [{"a": 2, "b": 1}], "instanceId": "i-ddd6c7b0e18f0e35f"},
        "responseElements": {"only": "one"},
    }

    flagged = leakcheck.artifact_features(shuffled)
    clean = leakcheck.artifact_features(ordered)

    assert flagged["unsorted_keys:userIdentity"] == flagged["unsorted_keys:requestParameters"] == "1"
    assert "unsorted_keys:responseElements" not in flagged
    assert flagged["mixed_case_hex_id"] == "1"
    assert not any(name.startswith("unsorted_keys") or name == "mixed_case_hex_id" for name in clean)
    assert not any(name.startswith("unsorted_keys") or name == "mixed_case_hex_id" for name in leakcheck.artifact_features({}))


def test_event_version_comes_from_the_three_pools_only(tmp_path):
    clean = tmp_path / "clean"
    attacks = attack_units(6, "a")
    benign = benign_units(10, "p")
    flooded = [("I", [dict(benign_style_event(random.Random(i)), eventVersion="1.09") for i in range(200)])]
    write_ndjson_atomic(clean / "stratus.ndjson", clean_records("stratus", attacks))
    write_ndjson_atomic(clean / "panther.ndjson", clean_records("panther", benign))
    write_ndjson_atomic(clean / "elastic.ndjson", clean_records("elastic", [(f"E{i}", u[1]) for i, u in enumerate(benign_units(8, "e"))]))
    write_ndjson_atomic(clean / "invictus.ndjson", clean_records("invictus", flooded))

    result = leakcheck.run_units(clean_dir=clean, pools_dir=POOLS_DIR, report_path=tmp_path / "leak.md", permutations=3)

    assert result["event_version"] == "1.05"


def write_case_inputs(root, aux=False):
    rng = random.Random("case-inputs")
    gold = {}
    stratus = []
    for i in range(24):
        technique = f"aws.tactic{i % 4}.technique{i:02d}"
        gold[technique] = {
            "tactics": [f"TA000{i % 4}"],
            "techniques": [{"id": f"T{1000 + i // 2}", "level": "parent"}],
            "technique_level": "parent",
            "evidence": "",
        }
        stratus += clean_records("stratus", [(technique, [attack_style_event(rng) for _ in range(3 + i % 4)])])
    panther = clean_records("panther", [(f"P{i}", [benign_style_event(rng)]) for i in range(60)])
    elastic = clean_records("elastic", [(f"E{i}", [benign_style_event(rng)]) for i in range(200)])
    if aux:
        panther += clean_records("panther", [(f"PA{i}", [console_style_event(rng)]) for i in range(30)])
        elastic += clean_records("elastic", [(f"EA{i}", [console_style_event(rng)]) for i in range(20)])
    for source, records in (("stratus", stratus), ("panther", panther), ("elastic", elastic)):
        write_ndjson_atomic(root / "data" / "clean" / f"{source}.ndjson", records)
    (root / "answers").mkdir(parents=True, exist_ok=True)
    (root / "answers" / "gold.json").write_text(json.dumps(gold), encoding="utf-8")


def test_run_cases_reports_aggregates_for_final_cases(tmp_path, pools):
    from cth import build

    root = tmp_path / "루트 폴더"
    write_case_inputs(root)
    build.build(root, pools)
    split_file = json.loads((root / "cases" / "split.json").read_text(encoding="utf-8"))
    test_ids = [path.stem for path in (root / "cases" / "test").glob("*.json")]

    result = leakcheck.run_final_cases(root, POOLS_DIR)
    leakcheck.run_final_cases(root, POOLS_DIR)

    report = (root / "docs" / "cases-report.md").read_text(encoding="utf-8")
    assert result["strings"]["stratus"] == 0 and result["strings"]["fake_regions"] == 0 and result["strings"]["unknown_awsRegion"] == 0
    assert set(result["splits"]) == {"dev", "test", "all"}
    for name in ("dev", "test", "all"):
        entry = result["splits"][name]
        assert set(entry) >= {"cases", "event_level", "event_level_gate", "rp_key_only", "arn_prefix_only", "case_structure", "ablation"}
        assert 0.0 <= entry["event_level"]["balanced_accuracy"] <= 1.0
        assert entry["cases"]["attack"] > 0 and entry["cases"]["benign"] > 0
    assert result["splits"]["test"]["cases"]["twin"] == 8
    assert report.count("## 5. 최종 케이스 누수 검사") == 1
    assert "공격/정상 분류기" in report
    assert "한계: 공격 케이스와 정상 케이스는 호출하는 API와 ARN 형태가 다르다" in report
    assert "`rp_key` 단독" in report and "`arn_prefix` 단독" in report
    assert not any(case_id in report for case_id in test_ids)
    assert not any(technique in report for technique in split_file["test"])
    assert "res_tok:" not in report.split("## 5. 최종 케이스 누수 검사")[1].split("개발용 상위 특징")[0]


def test_case_structure_features_count_distinct_values():
    events = [
        {"recipientAccountId": "1", "awsRegion": "a", "sourceIPAddress": "x", "userAgent": "u", "userIdentity": {"arn": "p"}},
        {"recipientAccountId": "2", "awsRegion": "a", "sourceIPAddress": "y", "userAgent": "u", "userIdentity": {"arn": "q"}},
        {"recipientAccountId": "3", "awsRegion": "a", "sourceIPAddress": "z", "userAgent": "u"},
    ]

    features = leakcheck.case_structure_features(events)

    assert features == {
        "distinct_accounts": "3",
        "distinct_regions": "1",
        "distinct_addresses": "3",
        "distinct_agents": "1",
        "distinct_principals": "2",
    }
    assert leakcheck.case_structure_features([{}] * 6)["distinct_accounts"] == "0"
    assert leakcheck.case_structure_features([{"awsRegion": str(i)} for i in range(9)])["distinct_regions"] == "4+"


def test_forbidden_words_are_counted_in_values_not_keys():
    unit = leakcheck.Unit(
        "panther",
        "p",
        "benign",
        [
            {"requestParameters": {"testKey": "fine", "bucketName": "my-TestBucket"}},
            {"requestParameters": {"testKey": "fine"}, "description": "a Demo"},
            {"requestParameters": {"note": "nothing here"}},
        ],
    )

    counts = leakcheck.string_checks([unit], {"us-east-1"}, set())

    assert counts["forbidden"] == 2


def test_gate_features_leave_out_behaviour_groups_only():
    assert leakcheck.GATE_EXCLUDED_GROUPS == {"rp_key", "arn_prefix"}
    assert not leakcheck.gate_features("rp_key") and not leakcheck.gate_features("arn_prefix")
    assert all(leakcheck.gate_features(group) for group in ("res_tok", "ua_kind", "akid_shape", "region_shape", "unsorted_keys"))


def imbalanced_unit_rows(seed, informative):
    rng = random.Random(seed)
    rows = []
    for index in range(10):
        features = {"region": rng.choice("abcdefgh"), "ua_token:t": rng.choice("xyzw")}
        if informative:
            features["marker"] = "1"
        rows.extend((dict(features), "attack", f"attack:{index}") for _ in range(rng.randint(5, 12)))
    for index in range(50):
        features = {"region": rng.choice("abcdefgh"), "ua_token:t": rng.choice("xyzw")}
        rows.append((features, "benign", f"benign:{index}"))
    return rows


def test_permutation_gate_passes_when_features_carry_no_source_information():
    rows = imbalanced_unit_rows(seed=3, informative=False)

    result = leakcheck.permutation_gate(rows, repeats=20, seed=1)

    assert result["p_value"] >= leakcheck.GATE_ALPHA
    assert leakcheck.passes_gate(result)
    assert not leakcheck.positive_control_detected(result)
    assert result["null_mean"] == pytest.approx(0.5, abs=0.1)


def test_permutation_gate_fails_when_a_feature_separates_the_sources():
    rows = imbalanced_unit_rows(seed=3, informative=True)

    result = leakcheck.permutation_gate(rows, repeats=20, seed=1)

    assert result["unit_score"] > 0.95
    assert result["event_score"] > 0.95
    assert result["p_value"] == pytest.approx(1 / 21)
    assert not leakcheck.passes_gate(result)
    assert result["unit_score"] > result["null_upper95"] >= result["null_mean"]


def test_permutation_gate_output_contract_and_reproducibility():
    rows = imbalanced_unit_rows(seed=4, informative=False)

    first = leakcheck.permutation_gate(rows, repeats=6, seed=9)
    second = leakcheck.permutation_gate(rows, repeats=6, seed=9)

    assert first == second
    assert set(first) == {"unit_score", "null_mean", "null_upper95", "p_value", "event_score", "n_units", "repeats"}
    assert first["n_units"] == 60 and first["repeats"] == 6
    assert 1 / 7 <= first["p_value"] <= 1.0
    assert all(0.0 <= first[name] <= 1.0 for name in ("unit_score", "null_mean", "null_upper95", "event_score"))
    json.dumps(first)


def test_permutation_gate_needs_attack_and_one_other_label():
    with pytest.raises(ValueError):
        leakcheck.permutation_gate([({"x": "1"}, "benign", f"g{i}") for i in range(10)], repeats=5, seed=1)
    with pytest.raises(ValueError):
        leakcheck.permutation_gate([({"x": "1"}, "a" if i % 2 else "b", f"g{i}") for i in range(10)], repeats=5, seed=1)


def test_permutation_gate_event_score_matches_the_per_fold_classifier():
    rng = random.Random(8)
    rows = [
        (leakcheck.artifact_features(benign_style_event(rng) | ({"planted": 1} if i % 3 == 0 else {})), "attack" if i % 3 == 0 else "benign", f"u{i}")
        for i in range(60)
    ]
    labels = np.array([row[1] for row in rows], dtype=object)
    groups = np.array([row[2] for row in rows], dtype=object)
    expected = np.mean(
        [
            balanced_accuracy_score(labels, leakcheck.out_of_fold_predictions([row[0] for row in rows], labels, groups, seed))
            for seed in range(leakcheck.CV_SEEDS)
        ]
    )

    result = leakcheck.permutation_gate(rows, repeats=3, seed=1)

    assert result["event_score"] == pytest.approx(expected)
    assert result["unit_score"] == pytest.approx(expected)


def test_unit_majority_breaks_ties_by_mean_probability():
    probability = np.array([0.9, 0.2, 0.8, 0.1, 0.6, 0.7, 0.1, 0.3, 0.7])
    unit_index = np.array([0, 0, 1, 1, 2, 2, 2, 3, 4])

    predicted = leakcheck.unit_majority(probability, unit_index, 5)

    assert predicted.tolist() == [True, False, True, False, True]


def test_unit_majority_uses_vote_count_before_mean():
    probability = np.array([0.51, 0.51, 0.02])

    assert leakcheck.unit_majority(probability, np.array([0, 0, 0]), 1).tolist() == [True]
    assert leakcheck.unit_majority(1 - probability, np.array([0, 0, 0]), 1).tolist() == [False]


def test_gate_rules_use_alpha_and_positive_control_thresholds():
    assert leakcheck.GATE_ALPHA == 0.05 and leakcheck.POSITIVE_CONTROL_ALPHA == 0.01
    assert leakcheck.passes_gate({"p_value": 0.05})
    assert not leakcheck.passes_gate({"p_value": 0.049})
    assert leakcheck.positive_control_detected({"p_value": 0.0099})
    assert not leakcheck.positive_control_detected({"p_value": 0.01})


def gate_result(p_value):
    return {"unit_score": 0.6, "null_mean": 0.5, "null_upper95": 0.6, "p_value": p_value, "event_score": 0.6, "n_units": 10, "repeats": 500}


def passing_result():
    clean = {"stratus": 0, "fake_regions": 0, "unknown_awsRegion": 0, "forbidden": 0, "go_sdk": 0, "additional_event_data": 0}
    return {
        "strings": {"before": {key: 5 for key in clean}, "after": dict(clean)},
        "gate": {
            leakcheck.POOLED: {"before": gate_result(0.002), "after": gate_result(0.30)},
            leakcheck.ELASTIC: {"before": gate_result(0.002), "after": gate_result(0.05)},
            leakcheck.PANTHER: {"before": gate_result(0.002), "after": gate_result(0.01)},
        },
    }


def test_verdict_requires_the_pooled_and_elastic_comparisons_but_only_reports_panther():
    assert set(leakcheck.verdict(passing_result())) == VERDICT_KEYS
    assert all(leakcheck.verdict(passing_result()).values())
    assert leakcheck.REQUIRED_COMPARISONS == (leakcheck.POOLED, leakcheck.ELASTIC)
    assert leakcheck.COMPARISON_ROLES[leakcheck.PANTHER] == "개발용 한계(보고만)"
    assert leakcheck.COMPARISON_ROLES[leakcheck.POOLED] == leakcheck.COMPARISON_ROLES[leakcheck.ELASTIC] == "필수"

    pooled_fails = passing_result()
    pooled_fails["gate"][leakcheck.POOLED]["after"] = gate_result(0.049)
    assert leakcheck.verdict(pooled_fails)[f"gate_passes[{leakcheck.POOLED}]"] is False
    elastic_fails = passing_result()
    elastic_fails["gate"][leakcheck.ELASTIC]["after"] = gate_result(0.02)
    assert leakcheck.verdict(elastic_fails)[f"gate_passes[{leakcheck.ELASTIC}]"] is False


def test_verdict_flags_each_string_check_and_a_missed_positive_control():
    for key, failing in (
        ("stratus", "stratus_search_zero"),
        ("forbidden", "forbidden_words_zero"),
        ("go_sdk", "go_sdk_zero"),
        ("additional_event_data", "additional_event_data_zero"),
        ("fake_regions", "fake_region_zero"),
        ("unknown_awsRegion", "fake_region_zero"),
    ):
        result = passing_result()
        result["strings"]["after"][key] = 1
        verdict = leakcheck.verdict(result)
        assert verdict[failing] is False
        assert sum(1 for passed in verdict.values() if not passed) == 1
    weak_control = passing_result()
    weak_control["gate"][leakcheck.POOLED]["before"] = gate_result(0.01)
    assert leakcheck.verdict(weak_control)["positive_control_detected"] is False


def test_string_checks_count_go_sdk_names_and_additional_event_data():
    unit = leakcheck.Unit(
        "stratus",
        "s",
        "attack",
        [
            {"requestParameters": {"roleSessionName": "aws-go-sdk-1699999999"}},
            {"userIdentity": {"arn": "arn:aws:sts::1:assumed-role/r/AWS-GO-SDK-17"}},
            {"additionalEventData": {"SignatureVersion": "SigV4"}, "userAgent": "aws-cli/2"},
            {"requestParameters": {"roleSessionName": "AWS-RunShellScript"}},
        ],
    )

    counts = leakcheck.string_checks([unit], {"us-east-1"}, set())

    assert counts["go_sdk"] == 2
    assert counts["additional_event_data"] == 1


def test_report_separates_required_comparisons_from_the_panther_limit(tmp_path):
    clean = tmp_path / "clean"
    write_pools_with_aux(clean)
    report = tmp_path / "leak-check.md"

    leakcheck.run_units(clean_dir=clean, pools_dir=POOLS_DIR, report_path=report, permutations=3)

    text = report.read_text(encoding="utf-8")
    gate_section = text.split("## 출처 분류기")[1].split("## 참고")[0]
    for column in ("단위 기준 점수", "무작위 평균", "무작위 95% 상한", "p값", "이벤트 기준 점수", "기존 0.55 기준"):
        assert column in gate_section
    rows = [line for line in gate_section.splitlines() if line.startswith("| stratus vs")]
    assert len(rows) == 6
    required = [line for line in rows if "| 필수 |" in line]
    limits = [line for line in rows if "| 개발용 한계(보고만) |" in line]
    assert len(required) == 4 and len(limits) == 2
    assert all(line.startswith("| stratus vs panther | ") for line in limits)
    judgement = text.split("## 판정")[1].split("## 한계")[0]
    assert "go-sdk" in judgement and "additionalEventData" in judgement
    assert "p < 0.01" in judgement and "p ≥ 0.05" in judgement
    assert "필수 관문" in judgement
    strings_section = text.split("## 문자열 검사")[1].split("금지 낱말:")[0]
    assert "go-sdk" in strings_section and "additionalEventData" in strings_section
    assert "보조" in text.split("## 문자열 검사")[0]
    top = text.split("## 상위 특징")[1].split("## 진단")[0]
    assert top.count("stratus vs") >= 3


def test_main_returns_one_when_a_required_gate_fails(monkeypatch, capsys):
    failing = passing_result()
    failing["gate"][leakcheck.ELASTIC]["after"] = gate_result(0.04)
    monkeypatch.setattr(leakcheck, "run_units", lambda permutations: failing)

    assert leakcheck.main(["--stage", "units", "--permutations", "300"]) == 1
    assert "gate_passes[stratus vs elastic]: FAIL" in capsys.readouterr().out

    monkeypatch.setattr(leakcheck, "run_units", lambda permutations: passing_result())
    assert leakcheck.main(["--stage", "units", "--permutations", "300"]) == 0


def test_main_default_permutations_is_500_and_fewer_than_200_is_refused(monkeypatch):
    seen = []
    monkeypatch.setattr(leakcheck, "run_units", lambda permutations: seen.append(permutations) or passing_result())

    leakcheck.main(["--stage", "units"])
    leakcheck.main(["--stage", "units", "--permutations", "200"])
    with pytest.raises(SystemExit):
        leakcheck.main(["--stage", "units", "--permutations", "199"])

    assert seen == [500, 200]


def test_run_cases_leaves_aux_cases_out_of_the_classifiers(tmp_path, pools, monkeypatch):
    from cth import build

    root = tmp_path / "루트 폴더"
    write_case_inputs(root, aux=True)
    summary = build.build(root, pools)
    answers = json.loads((root / "answers" / "cases.json").read_text(encoding="utf-8"))
    aux_ids = {case_id for case_id, answer in answers.items() if answer["subset"].endswith("-aux")}
    seen = set()
    original = leakcheck.classify_subset

    def recording(rows, sources, keep=None):
        seen.update(row[2] for row in rows)
        return original(rows, sources, keep)

    monkeypatch.setattr(leakcheck, "classify_subset", recording)

    result = leakcheck.run_final_cases(root, POOLS_DIR)

    report = (root / "docs" / "cases-report.md").read_text(encoding="utf-8")
    assert summary["aux"]["dev"]["cases"] > 0 and summary["aux"]["test"]["cases"] > 0
    assert aux_ids and seen and not (seen & aux_ids)
    assert result["aux_cases"] == {"dev": summary["aux"]["dev"]["cases"], "test": summary["aux"]["test"]["cases"]}
    for name in ("dev", "test"):
        counts = result["splits"][name]["cases"]
        assert counts["benign"] == build.SPLITS[name]["multiple"] * counts["attack"]
    section = report.split("## 5. 최종 케이스 누수 검사")[1]
    assert f"보조 정상 케이스 {sum(result['aux_cases'].values())}개(개발용 {result['aux_cases']['dev']}, 채점용 {result['aux_cases']['test']})" in section
    assert result["strings"]["stratus"] == 0 and result["strings"]["go_sdk"] == 0


def mixed_origin_records():
    records = []
    agents = ["aws-cli/1.3.2 Python/2.7.5 Windows/7", "Boto3/1.28.0 Python/3.11.4 Linux/6.1 Botocore/1.31.0", "aws-sdk-go/1.44.0 (go1.20; linux; amd64)"]
    regions = ["us-east-1", "eu-west-1", "ap-south-1", "us-west-2"]
    for index in range(8):
        region = regions[index % len(regions)]
        account = f"{index + 1}{index + 2}{index + 3}{index + 4}{index + 5}{index + 6}{index + 7}{index + 8}{index + 1}{index + 2}{index + 3}{index + 4}"[:12]
        user = f"worker{index}"
        records.append(
            {
                "uid": f"panther:{index}",
                "source": "panther",
                "unit": "mixed.json",
                "event": {
                    "eventVersion": "1.08",
                    "eventTime": "2020-01-01T00:00:00Z",
                    "eventSource": "ec2.amazonaws.com",
                    "eventName": "DescribeInstances",
                    "eventType": "AwsApiCall",
                    "awsRegion": region,
                    "recipientAccountId": account,
                    "sourceIPAddress": f"198.18.{index}.{index + 10}",
                    "userAgent": agents[index % len(agents)],
                    "userIdentity": {
                        "type": "IAMUser",
                        "userName": user,
                        "accountId": account,
                        "accessKeyId": f"AKIAIOSFODNN7ABCD{index:03d}",
                        "arn": f"arn:aws:iam::{account}:user/{user}",
                    },
                    "requestParameters": {
                        "instanceArn": f"arn:aws:ec2:{region}:{account}:instance/i-0123456789abcdef0",
                        "endpoint": f"vpce.ec2.{region}.amazonaws.com",
                        "zone": f"{region}a",
                    },
                    "responseElements": None,
                    "requestID": f"00000000-0000-4000-8000-00000000000{index}",
                    "eventID": f"11111111-1111-4111-8111-11111111111{index}",
                },
            }
        )
    console = json.loads(json.dumps(records[0]["event"]))
    console.update(
        {
            "eventSource": "signin.amazonaws.com",
            "eventName": "ConsoleLogin",
            "eventType": "AwsConsoleSignIn",
            "userAgent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/100.0",
            "awsRegion": "eu-central-1",
            "recipientAccountId": "999999999999",
            "sourceIPAddress": "198.18.99.99",
            "requestParameters": None,
        }
    )
    service = json.loads(json.dumps(records[1]["event"]))
    service.update(
        {
            "userIdentity": {"type": "AWSService", "invokedBy": "cloudtrail.amazonaws.com"},
            "userAgent": "cloudtrail.amazonaws.com",
            "sourceIPAddress": "cloudtrail.amazonaws.com",
            "awsRegion": "sa-east-1",
            "recipientAccountId": "888888888888",
            "requestParameters": {
                "instanceArn": "arn:aws:ec2:sa-east-1:888888888888:instance/i-0123456789abcdef0",
                "endpoint": "vpce.ec2.sa-east-1.amazonaws.com",
                "zone": "sa-east-1a",
            },
        }
    )
    records.append({"uid": "panther:console", "source": "panther", "unit": "mixed.json", "event": console})
    records.append({"uid": "panther:service", "source": "panther", "unit": "mixed.json", "event": service})
    return records


def test_benign_cases_built_with_the_real_sanitizer_have_one_origin(pools):
    from cth import cases

    built = cases.build_aux_cases(mixed_origin_records(), [10, 4], "panther-aux", random.Random("origin"), pools, "1.08")

    assert len(built) == 1
    events = built[0][0]["events"]
    assert len(events) == 10
    assert len({e["awsRegion"] for e in events}) == len({e["recipientAccountId"] for e in events}) == 1
    region = events[0]["awsRegion"]
    serviced = [e for e in events if e["userIdentity"].get("type") == "AWSService"]
    people = [e for e in events if e["userIdentity"].get("type") != "AWSService"]
    assert len(serviced) == 1 and len(people) == 9
    assert len({e["sourceIPAddress"] for e in people}) == 1
    assert serviced[0]["userAgent"] == serviced[0]["sourceIPAddress"] == "cloudtrail.amazonaws.com"
    assert serviced[0]["userIdentity"] == {"type": "AWSService", "invokedBy": "cloudtrail.amazonaws.com"}
    browsers = {e["userAgent"] for e in people if "Mozilla/" in e["userAgent"]}
    api_agents = {e["userAgent"] for e in people if "Mozilla/" not in e["userAgent"]}
    assert len(browsers) == 1 and len(api_agents) == 1
    named = set()
    for event in events:
        for text in leakcheck.leaf_strings({k: v for k, v in event.items() if k not in ("userIdentity", "userAgent", "sourceIPAddress")}):
            named |= {name for name in pools.regions if re.search(rf"(?<![A-Za-z0-9]){re.escape(name)}[a-z]?(?![A-Za-z0-9])", text)}
    assert named == {region}
