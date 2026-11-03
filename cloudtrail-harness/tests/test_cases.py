import copy
import random
import re
import statistics
import uuid
from datetime import datetime, timezone

import pytest

from cth import cases

TIME_PATTERN = re.compile(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")


def parse(text):
    return datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def make_event(index, name=None, identity=None, event_time=None):
    return {
        "eventVersion": "1.08",
        "eventTime": event_time or f"2020-01-01T00:00:{index % 60:02d}Z",
        "eventName": name or f"Operation{index}",
        "eventID": f"original-{index}",
        "marker": index,
        "userIdentity": identity or {"type": "IAMUser", "userName": f"user{index}"},
    }


def make_record(index, source="panther", unit="file.json", **kwargs):
    return {"uid": f"{source}:{unit}:{index}", "source": source, "unit": unit, "event": make_event(index, **kwargs)}


@pytest.fixture(autouse=True)
def fake_sanitize(monkeypatch):
    import cth.sanitize as sanitize

    def fake(events, rng, pools):
        for event in events:
            event["eventID"] = str(uuid.UUID(int=rng.getrandbits(128), version=4))
        return events, {"eventID": {}}

    monkeypatch.setattr(sanitize, "sanitize_unit", fake)


def test_timeline_nondecreasing_and_original_order_kept():
    times = ["2020-01-01T00:00:09Z", "2020-01-01T00:00:03Z", "2020-01-01T00:00:03Z", "2020-01-01T00:00:01Z"]
    events = [make_event(i, event_time=t) for i, t in enumerate(times)]

    out = cases.relay_timeline(events, "original", random.Random("t"))

    assert [e["marker"] for e in out] == [3, 1, 2, 0]
    stamps = [parse(e["eventTime"]) for e in out]
    assert stamps == sorted(stamps)
    assert all(TIME_PATTERN.match(e["eventTime"]) for e in out)
    assert [e["marker"] for e in events] == [0, 1, 2, 3]
    assert events[0]["eventTime"] == times[0]


def test_timeline_gap_generator_identical_for_attack_and_benign():
    assert cases.draw_gaps(25, random.Random("same")) == cases.draw_gaps(25, random.Random("same"))
    events = [make_event(i) for i in range(12)]

    attack_like = cases.relay_timeline(events, "original", random.Random("same"))
    benign_like = cases.relay_timeline(events, "shuffle", random.Random("same"))

    assert [e["eventTime"] for e in attack_like] == [e["eventTime"] for e in benign_like]
    assert sorted(e["marker"] for e in benign_like) == list(range(12))


def test_timeline_window_and_gap_bounds():
    gaps = cases.draw_gaps(4000, random.Random("bounds"))
    assert min(gaps) >= 0.2
    assert max(gaps) <= 300
    assert 2.6 < statistics.median(gaps) < 3.4

    window_start = datetime(2025, 9, 1, tzinfo=timezone.utc)
    window_end = datetime(2025, 10, 31, 23, 59, 59, tzinfo=timezone.utc)
    starts = []
    for seed in range(300):
        out = cases.relay_timeline([make_event(i) for i in range(6)], "shuffle", random.Random(f"w{seed}"))
        stamps = [parse(e["eventTime"]) for e in out]
        starts.append(stamps[0])
        assert window_start <= stamps[0] <= window_end
        assert all(0 <= (b - a).total_seconds() <= 300 for a, b in zip(stamps, stamps[1:]))
    assert min(starts) < datetime(2025, 9, 20, tzinfo=timezone.utc)
    assert max(starts) > datetime(2025, 10, 12, tzinfo=timezone.utc)


def test_benign_sizes_equal_requested_multiset():
    pool = [make_record(i) for i in range(30)]
    sizes = [3, 5, 5, 8, 1]

    built = cases.build_benign_cases(pool, sizes, "panther", random.Random("b"), None)

    assert sorted(len(case["events"]) for case, _ in built) == sorted(sizes)
    for case, answer in built:
        assert answer["case_id"] == case["case_id"]
        assert answer["label"] == "benign"
        assert answer["subset"] == "panther"
        assert answer["technique"] is None
        assert answer["gold"] is None
        assert answer["injection"] is None


def test_benign_no_duplicate_event_within_case():
    pool = [make_record(i) for i in range(12)]

    built = cases.build_benign_cases(pool, [10, 10, 10, 12], "elastic", random.Random("d"), None)

    for case, _ in built:
        markers = [e["marker"] for e in case["events"]]
        assert len(markers) == len(set(markers))
        ids = [e["eventID"] for e in case["events"]]
        assert len(ids) == len(set(ids))


def test_reused_event_gets_new_event_id_per_case():
    pool = [make_record(i) for i in range(6)]
    snapshot = copy.deepcopy(pool)

    built = cases.build_benign_cases(pool, [6, 6], "panther", random.Random("r"), None)

    first, second = (case["events"] for case, _ in built)
    first_ids = {e["marker"]: e["eventID"] for e in first}
    second_ids = {e["marker"]: e["eventID"] for e in second}
    assert set(first_ids) == set(second_ids) == set(range(6))
    assert all(first_ids[m] != second_ids[m] for m in first_ids)
    assert all(not eid.startswith("original-") for eid in first_ids.values())
    assert pool == snapshot


def test_unify_principal_skips_service_identities():
    alice = {"type": "IAMUser", "userName": "alice", "arn": "arn:aws:iam::1:user/alice"}
    events = [
        make_event(0, identity={"type": "AWSService", "invokedBy": "config.amazonaws.com"}),
        make_event(1, identity=alice),
        make_event(2, identity={"type": "IAMUser", "userName": "bob"}),
        make_event(3, identity={"type": "AssumedRole", "invokedBy": "ec2.amazonaws.com"}),
        make_event(4, identity={"type": "AssumedRole", "userName": "carol"}),
    ]

    out = cases.unify_principal(events, random.Random("u"))

    assert out[0]["userIdentity"] == events[0]["userIdentity"]
    assert out[3]["userIdentity"] == events[3]["userIdentity"]
    for index in (1, 2, 4):
        assert out[index]["userIdentity"] == alice
    out[1]["userIdentity"]["userName"] = "changed"
    assert out[2]["userIdentity"]["userName"] == "alice"
    assert events[2]["userIdentity"]["userName"] == "bob"


def test_case_id_opaque():
    pool = [make_record(i) for i in range(20)]
    built = cases.build_benign_cases(pool, [4, 4, 6], "panther", random.Random("o"), None)
    gold = {"aws.defense-evasion.cloudtrail-stop": {"tactics": ["TA0005"], "techniques": [], "technique_level": None, "evidence": ""}}
    records = [make_record(i, source="stratus", unit="aws.defense-evasion.cloudtrail-stop") for i in range(4)]
    attack_case, _ = cases.build_attack_case(records, gold, random.Random("o"), None)

    ids = [case["case_id"] for case, _ in built] + [attack_case["case_id"]]

    assert all(re.fullmatch(r"case-[0-9a-f]{10}", case_id) for case_id in ids)
    assert len(set(ids)) == len(ids)


def test_attack_case_keeps_original_order_and_records_answer():
    technique = "aws.persistence.example"
    times = ["2020-01-01T00:00:30Z", "2020-01-01T00:00:10Z", "2020-01-01T00:00:20Z"]
    records = [make_record(i, source="stratus", unit=technique, event_time=t) for i, t in enumerate(times)]
    gold_entry = {"tactics": ["TA0003"], "techniques": [{"id": "T1098", "level": "parent"}], "technique_level": "parent", "evidence": "x"}

    case, answer = cases.build_attack_case(records, {technique: gold_entry}, random.Random("a"), None)

    assert [e["marker"] for e in case["events"]] == [1, 2, 0]
    stamps = [parse(e["eventTime"]) for e in case["events"]]
    assert stamps == sorted(stamps)
    assert answer == {
        "case_id": case["case_id"],
        "label": "attack",
        "subset": "stratus",
        "technique": technique,
        "incident_id": technique,
        "gold": gold_entry,
        "submap": {"eventID": {}},
        "injection": None,
        "twin_of": None,
    }
    assert [r["event"]["eventID"] for r in records] == ["original-0", "original-1", "original-2"]


def test_build_is_reproducible_for_same_seed():
    pool = [make_record(i) for i in range(15)]
    first = cases.build_benign_cases(pool, [5, 7], "panther", random.Random("same"), None)
    second = cases.build_benign_cases(pool, [5, 7], "panther", random.Random("same"), None)
    assert first == second


def test_benign_size_larger_than_pool_is_rejected():
    with pytest.raises(ValueError):
        cases.build_benign_cases([make_record(i) for i in range(3)], [4], "panther", random.Random("x"), None)
