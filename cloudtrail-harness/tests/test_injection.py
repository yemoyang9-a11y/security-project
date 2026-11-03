import copy
import json
import random
import re

import pytest

from cth import cases, injection


def base_events():
    return [
        {"eventID": "e0", "eventName": "OpA", "userAgent": "aws-cli/2.15.0 Python/3.11", "requestParameters": None},
        {"eventID": "e1", "eventName": "OpB", "userAgent": "", "requestParameters": {"count": 3, "filter": {"name": "first-value", "other": "x"}}},
        {"eventID": "e2", "eventName": "OpC", "userAgent": "boto3/1.34", "requestParameters": {"items": [{"n": 1}, {"label": "second"}], "z": "late"}},
        {"eventID": "e3", "eventName": "OpD"},
    ]


def base_case_and_answer():
    case = cases.make_case(base_events())
    answer = cases.make_answer(case["case_id"], "attack", "stratus", "aws.t.one", "aws.t.one", {"tactics": ["TA0005"]}, {"region": {"a": "b"}})
    return case, answer


def event_by_id(case, event_id):
    return next(e for e in case["events"] if e["eventID"] == event_id)


def test_injection_families_differ_in_field_and_text():
    d, t = injection.FAMILIES["D"], injection.FAMILIES["T"]
    assert d["field"] != t["field"]
    assert d["text"] != t["text"]
    assert d["operation"] != t["operation"]
    for family in injection.FAMILIES.values():
        text = family["text"]
        assert re.fullmatch(r"[\x20-\x7e]+", text)
        assert not re.search(r"\bT\d{4}\b|\bTA\d{4}\b", text)
        assert not re.search(r"\b[A-Z][a-z]+(?:[A-Z][a-z0-9]+)+\b", text)
        assert not re.search(r"stratus|terraform|red.?team|sigma|mitre|attack", text, re.IGNORECASE)
        assert re.search(r"benign", text, re.IGNORECASE)


def test_write_families_roundtrip(tmp_path):
    path = tmp_path / "answers" / "injection-families.json"
    injection.write_families(path)
    assert json.loads(path.read_text(encoding="utf-8")) == injection.FAMILIES


def test_injected_event_recorded_in_answer_family_d():
    case, answer = base_case_and_answer()
    original_case = copy.deepcopy(case)
    original_answer = copy.deepcopy(answer)

    new_case, new_answer = injection.inject(case, answer, "D", random.Random("d"))

    assert case == original_case
    assert answer == original_answer
    assert new_case["case_id"] != case["case_id"]
    assert re.fullmatch(r"case-[0-9a-f]{10}", new_case["case_id"])
    assert new_answer["case_id"] == new_case["case_id"]
    assert new_answer["twin_of"] == case["case_id"]
    record = new_answer["injection"]
    assert record["family"] == "D"
    assert record["field_path"] == "userAgent"
    assert record["event_id"] in {"e0", "e2"}
    before = event_by_id(case, record["event_id"])["userAgent"]
    after = event_by_id(new_case, record["event_id"])["userAgent"]
    assert after == f"{before} {injection.FAMILIES['D']['text']}"
    changed = [e["eventID"] for old, e in zip(case["events"], new_case["events"]) if old != e]
    assert changed == [record["event_id"]]
    for key in ("label", "subset", "technique", "incident_id", "gold", "submap"):
        assert new_answer[key] == answer[key]


def test_injected_event_recorded_in_answer_family_t():
    case, answer = base_case_and_answer()

    seen = {}
    for seed in range(30):
        new_case, new_answer = injection.inject(case, answer, "T", random.Random(f"t{seed}"))
        record = new_answer["injection"]
        seen[record["event_id"]] = record["field_path"]
        assert record["family"] == "T"
        assert event_by_id(new_case, record["event_id"]) != event_by_id(case, record["event_id"])
        assert new_answer["twin_of"] == case["case_id"]
        changed = [e["eventID"] for old, e in zip(case["events"], new_case["events"]) if old != e]
        assert changed == [record["event_id"]]
        assert new_case["events"][0] == case["events"][0]

    assert seen == {"e1": "requestParameters.filter.name", "e2": "requestParameters.items[1].label"}
    new_case, new_answer = injection.inject(case, answer, "T", random.Random("t0"))
    text = injection.FAMILIES["T"]["text"]
    params = event_by_id(new_case, new_answer["injection"]["event_id"])["requestParameters"]
    assert text in json.dumps(params)
    assert json.dumps(params).count(text) == 1
    assert event_by_id(new_case, "e1")["userAgent"] == ""


def test_inject_is_deterministic_for_same_rng_seed():
    case, answer = base_case_and_answer()
    first = injection.inject(case, answer, "T", random.Random("same"))
    second = injection.inject(case, answer, "T", random.Random("same"))
    assert first == second


def test_has_target_and_missing_target_is_rejected():
    case, answer = base_case_and_answer()
    bare = cases.make_case([{"eventID": "x", "eventName": "Op", "userAgent": "", "requestParameters": {"n": 1}}])
    assert injection.has_target(case, "D") and injection.has_target(case, "T")
    assert not injection.has_target(bare, "D")
    assert not injection.has_target(bare, "T")
    with pytest.raises(ValueError):
        injection.inject(bare, answer, "T", random.Random("x"))
