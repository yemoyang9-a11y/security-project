import copy
import json
import random
import uuid

import pytest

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


def test_run_units_writes_report_and_keeps_notes(tmp_path):
    clean = tmp_path / "clean"
    write_ndjson_atomic(clean / "stratus.ndjson", clean_records("stratus", attack_units(12, "a")))
    write_ndjson_atomic(clean / "panther.ndjson", clean_records("panther", benign_units(30, "p")))
    write_ndjson_atomic(clean / "elastic.ndjson", clean_records("elastic", [(f"E{i}", u[1]) for i, u in enumerate(benign_units(20, "e"))]))
    write_ndjson_atomic(clean / "invictus.ndjson", clean_records("invictus", [("I", [benign_style_event(random.Random(9))])]))
    report = tmp_path / "docs" / "leak-check.md"
    report.parent.mkdir()
    report.write_text("# old\n\n## 규칙 추가 기록\n\n- 2026-11-02 규칙 X를 더했다. 이유: 테스트.\n", encoding="utf-8")

    result = leakcheck.run_units(clean_dir=clean, pools_dir=POOLS_DIR, report_path=report)

    text = report.read_text(encoding="utf-8")
    assert result["units"] == {"stratus": 12, "panther": 30, "elastic": 20}
    assert result["strings"]["before"]["stratus"] > 0 and result["strings"]["after"]["stratus"] == 0
    assert result["strings"]["after"]["fake_regions"] == 0 and result["strings"]["after"]["unknown_awsRegion"] == 0
    assert result["classifiers"]["stratus vs panther+elastic"]["before"]["balanced_accuracy"] > 0.9
    for heading in ("## 문자열 검사", "## 출처 분류기", "## 의미 특징을 뺀", "## 특징군 하나만", "## 상위 특징", "## 진단", "## 판정", "## 규칙 추가 기록"):
        assert heading in text
    assert "eventTime" in text
    assert "규칙 X를 더했다" in text
    assert text.count("## 규칙 추가 기록") == 1
    assert "# old" not in text
    assert set(leakcheck.verdict(result)) == {
        "stratus_search_zero",
        "fake_region_zero",
        "before_accuracy_high",
        "after_at_chance[stratus vs panther+elastic]",
        "after_at_chance[stratus vs panther]",
        "after_at_chance[stratus vs elastic]",
    }
    assert set(result["ablation"]) == set(result["artifact_only"]) == set(result["classifiers"])
    assert all(len(scores) <= leakcheck.ABLATION_ROWS for scores in result["ablation"].values())
