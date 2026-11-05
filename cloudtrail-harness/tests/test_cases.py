import copy
import json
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

    def fake(events, rng, pools, *, event_version=None):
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


def test_event_version_reaches_the_sanitizer(monkeypatch):
    import cth.sanitize as sanitize

    seen = []

    def recorder(events, rng, pools, *, event_version=None):
        seen.append(event_version)
        return events, {}

    monkeypatch.setattr(sanitize, "sanitize_unit", recorder)
    pool = [make_record(i) for i in range(6)]
    gold = {"aws.x.y": {"tactics": ["TA0001"], "techniques": [], "technique_level": None, "evidence": ""}}
    records = [make_record(i, source="stratus", unit="aws.x.y") for i in range(3)]

    cases.build_benign_cases(pool, [3, 3], "panther", random.Random("v"), None, event_version="1.09")
    cases.build_attack_case(records, gold, random.Random("v"), None, event_version="1.09")

    assert seen == ["1.09", "1.09", "1.09"]


def test_aux_case_sizes_take_each_attack_size_at_most_once_and_skip_what_does_not_fit():
    sizes = [5, 1, 3, 10, 2, 1, 4]
    for seed in range(20):
        chosen = cases.aux_case_sizes(sizes, 9, random.Random(seed))
        remaining = 9 - sum(chosen)
        unused = list(sizes)
        for size in chosen:
            unused.remove(size)
        assert remaining >= 0
        assert all(size > remaining for size in unused)


def test_aux_case_sizes_use_every_size_when_the_pool_is_large_enough():
    sizes = [5, 1, 3, 10, 2]
    chosen = cases.aux_case_sizes(sizes, 100, random.Random("big"))
    assert sorted(chosen) == sorted(sizes)
    assert len({tuple(cases.aux_case_sizes(sizes, 100, random.Random(i))) for i in range(10)}) > 1


def test_aux_case_sizes_empty_pool_or_no_sizes():
    assert cases.aux_case_sizes([3, 4], 0, random.Random("e")) == []
    assert cases.aux_case_sizes([], 50, random.Random("e")) == []
    assert cases.aux_case_sizes([3, 4], 2, random.Random("e")) == []


def test_aux_case_sizes_are_reproducible_for_a_seed():
    sizes = [1, 2, 3, 4, 5, 6, 7]
    assert cases.aux_case_sizes(sizes, 12, random.Random("same")) == cases.aux_case_sizes(sizes, 12, random.Random("same"))


def test_aux_cases_never_reuse_an_event():
    pool = [make_record(i) for i in range(30)]
    snapshot = copy.deepcopy(pool)

    built = cases.build_aux_cases(pool, [4, 6, 3, 9, 2, 8], "panther-aux", random.Random("aux"), None)

    markers = [event["marker"] for case, _ in built for event in case["events"]]
    assert len(markers) == len(set(markers))
    assert sum(len(case["events"]) for case, _ in built) == len(markers) <= len(pool)
    assert pool == snapshot


def test_aux_cases_match_the_planned_sizes_and_carry_the_aux_subset():
    pool = [make_record(i) for i in range(20)]
    attack_sizes = [5, 1, 3, 10, 2, 4]
    planned = cases.aux_case_sizes(attack_sizes, len(pool), random.Random("plan"))

    built = cases.build_aux_cases(pool, attack_sizes, "elastic-aux", random.Random("plan"), None)

    assert [len(case["events"]) for case, _ in built] == planned
    for case, answer in built:
        assert answer["case_id"] == case["case_id"]
        assert answer["label"] == "benign"
        assert answer["subset"] == "elastic-aux"
        assert answer["technique"] is None and answer["gold"] is None and answer["injection"] is None


def test_aux_cases_get_new_event_ids_and_the_same_treatment_as_main_cases():
    pool = [
        make_record(0, identity={"type": "IAMUser", "userName": "alice"}),
        make_record(1, identity={"type": "IAMUser", "userName": "bob"}),
        make_record(2, identity={"type": "IAMUser", "userName": "carol"}),
    ]

    built = cases.build_aux_cases(pool, [3], "panther-aux", random.Random("t"), None)

    events = built[0][0]["events"]
    assert len({json.dumps(e["userIdentity"], sort_keys=True) for e in events}) == 1
    assert all(not e["eventID"].startswith("original-") for e in events)
    assert all(TIME_PATTERN.match(e["eventTime"]) for e in events)


def test_aux_cases_from_an_empty_pool_are_empty():
    assert cases.build_aux_cases([], [3, 4], "panther-aux", random.Random("x"), None) == []


CLI_AGENT = "aws-cli/2.15.0 md/awscrt#0.19.19 ua/2.0 os/linux#5.15"
BROWSER_AGENT = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/130.0 Safari/537.36"
CASE_REGION_NAMES = ("us-east-1", "us-west-2", "eu-west-1", "ap-south-1", "sa-east-1")
ATTACK_CASE_ID_BEFORE_ORIGIN_UNIFICATION = "case-33254e6edf"


def origin_event(index, *, ip, region, account, agent=CLI_AGENT, user=None, **overrides):
    user = user or f"user{index}"
    event = {
        "eventVersion": "1.08",
        "eventTime": f"2020-01-01T00:00:{index % 60:02d}Z",
        "eventName": f"Operation{index}",
        "eventID": f"original-{index}",
        "eventSource": "ec2.amazonaws.com",
        "eventType": "AwsApiCall",
        "marker": index,
        "awsRegion": region,
        "recipientAccountId": account,
        "sourceIPAddress": ip,
        "userAgent": agent,
        "userIdentity": {
            "type": "IAMUser",
            "userName": user,
            "accessKeyId": f"AKIA{index:016d}",
            "accountId": account,
            "arn": f"arn:aws:iam::{account}:user/{user}",
        },
        "requestParameters": {
            "resourceArn": f"arn:aws:ec2:{region}:{account}:instance/i-0123456789abcdef0",
            "endpoint": f"bucket.s3.{region}.amazonaws.com",
            "availabilityZone": f"{region}b",
            "ownerId": account,
        },
        "resources": [{"ARN": f"arn:aws:sqs:{region}:{account}:queue", "accountId": account, "type": "AWS::SQS::Queue"}],
    }
    event.update(overrides)
    return event


def service_event(index, *, region, account, host="cloudtrail.amazonaws.com", **overrides):
    return origin_event(
        index,
        ip=host,
        region=region,
        account=account,
        agent=host,
        userIdentity={"type": "AWSService", "invokedBy": host},
        **overrides,
    )


def varied_origin_events(count=6):
    return [
        origin_event(
            index,
            ip=f"203.0.113.{index + 1}",
            region=CASE_REGION_NAMES[index % len(CASE_REGION_NAMES)],
            account=f"{index + 1}00000000000"[:12].ljust(12, "7"),
        )
        for index in range(count)
    ]


def strings_of(node):
    if isinstance(node, str):
        yield node
    elif isinstance(node, list):
        for item in node:
            yield from strings_of(item)
    elif isinstance(node, dict):
        for item in node.values():
            yield from strings_of(item)


def distinct(events, field):
    return {event[field] for event in events if field in event}


def test_actor_events_share_one_address_region_and_recipient_account():
    events = varied_origin_events()

    out = cases.unify_origin(events)

    assert len(distinct(out, "sourceIPAddress")) == len(distinct(out, "awsRegion")) == len(distinct(out, "recipientAccountId")) == 1
    assert len(distinct(events, "sourceIPAddress")) == 6 and len(distinct(events, "awsRegion")) == 5


def test_case_values_come_from_the_first_actor_event():
    events = [
        service_event(0, region="eu-west-1", account="111111111111"),
        origin_event(1, ip="203.0.113.10", region="us-west-2", account="222222222222"),
        origin_event(2, ip="203.0.113.20", region="ap-south-1", account="333333333333"),
    ]

    out = cases.unify_origin(events)

    for event in out:
        assert event["awsRegion"] == "us-west-2"
        assert event["recipientAccountId"] == "222222222222"
    assert [event["sourceIPAddress"] for event in out[1:]] == ["203.0.113.10", "203.0.113.10"]


def test_region_and_account_strings_follow_the_unified_values():
    events = [
        origin_event(0, ip="203.0.113.1", region="us-east-1", account="111111111111"),
        origin_event(1, ip="203.0.113.2", region="eu-west-1", account="222222222222"),
    ]

    out = cases.unify_origin(events)

    moved = out[1]
    assert moved["requestParameters"] == {
        "resourceArn": "arn:aws:ec2:us-east-1:111111111111:instance/i-0123456789abcdef0",
        "endpoint": "bucket.s3.us-east-1.amazonaws.com",
        "availabilityZone": "us-east-1b",
        "ownerId": "111111111111",
    }
    assert moved["resources"] == [{"ARN": "arn:aws:sqs:us-east-1:111111111111:queue", "accountId": "111111111111", "type": "AWS::SQS::Queue"}]
    leftovers = [text for event in out for text in strings_of({k: v for k, v in event.items() if k != "userIdentity"})]
    assert not any("eu-west-1" in text or "222222222222" in text for text in leftovers)


def test_other_regions_named_in_a_string_are_not_touched():
    other = origin_event(1, ip="203.0.113.2", region="eu-west-1", account="222222222222")
    other["requestParameters"]["sourceRegion"] = "ap-south-1"
    other["requestParameters"]["mixed"] = "copy eu-west-1 to ap-south-1 in eu-west-1a"
    events = [origin_event(0, ip="203.0.113.1", region="us-east-1", account="111111111111"), other]

    moved = cases.unify_origin(events)[1]

    assert moved["requestParameters"]["sourceRegion"] == "ap-south-1"
    assert moved["requestParameters"]["mixed"] == "copy us-east-1 to ap-south-1 in us-east-1a"


def test_region_names_inside_longer_tokens_are_not_rewritten():
    other = origin_event(1, ip="203.0.113.2", region="us-east-1", account="222222222222")
    other["requestParameters"]["note"] = "us-east-10 and xus-east-1 and us-east-1"
    events = [origin_event(0, ip="203.0.113.1", region="eu-west-1", account="111111111111"), other]

    assert cases.unify_origin(events)[1]["requestParameters"]["note"] == "us-east-10 and xus-east-1 and eu-west-1"


def test_service_events_keep_their_service_traits_and_take_the_case_region_and_account():
    service = service_event(1, region="eu-west-1", account="222222222222")
    events = [origin_event(0, ip="203.0.113.1", region="us-east-1", account="111111111111"), service]

    out = cases.unify_origin(events)

    kept = out[1]
    assert kept["userIdentity"] == {"type": "AWSService", "invokedBy": "cloudtrail.amazonaws.com"}
    assert kept["userAgent"] == "cloudtrail.amazonaws.com"
    assert kept["sourceIPAddress"] == "cloudtrail.amazonaws.com"
    assert kept["awsRegion"] == "us-east-1" and kept["recipientAccountId"] == "111111111111"
    assert kept["requestParameters"]["endpoint"] == "bucket.s3.us-east-1.amazonaws.com"


@pytest.mark.parametrize("agent", ["ec2.amazonaws.com", "[AWS Internal]", "AWS Internal"])
def test_service_user_agent_events_keep_their_origin_even_with_an_acting_principal(agent):
    role_call = origin_event(
        1,
        ip="203.0.113.9",
        region="eu-west-1",
        account="222222222222",
        agent=agent,
        userIdentity={"type": "AssumedRole", "arn": "arn:aws:sts::222222222222:assumed-role/r/i-0123456789abcdef0"},
    )
    events = [origin_event(0, ip="203.0.113.1", region="us-east-1", account="111111111111"), role_call]

    kept = cases.unify_origin(events)[1]

    assert kept["userAgent"] == agent
    assert kept["sourceIPAddress"] == "203.0.113.9"
    assert kept["awsRegion"] == "us-east-1" and kept["recipientAccountId"] == "111111111111"


def test_service_ip_with_an_ordinary_agent_is_kept():
    odd = origin_event(1, ip="AWS Internal", region="eu-west-1", account="222222222222")
    events = [origin_event(0, ip="203.0.113.1", region="us-east-1", account="111111111111"), odd]

    assert cases.unify_origin(events)[1]["sourceIPAddress"] == "AWS Internal"


def test_console_events_keep_their_browser_agent_and_take_the_case_address():
    console = origin_event(
        1,
        ip="203.0.113.7",
        region="eu-west-1",
        account="222222222222",
        agent=BROWSER_AGENT,
        eventType="AwsConsoleSignIn",
        eventSource="signin.amazonaws.com",
    )
    events = [origin_event(0, ip="203.0.113.1", region="us-east-1", account="111111111111"), console]

    kept = cases.unify_origin(events)[1]

    assert kept["userAgent"] == BROWSER_AGENT
    assert kept["sourceIPAddress"] == "203.0.113.1"
    assert kept["awsRegion"] == "us-east-1" and kept["recipientAccountId"] == "111111111111"


def test_case_made_only_of_service_events_takes_region_and_account_from_the_first_event():
    events = [
        service_event(0, region="eu-west-1", account="111111111111", host="config.amazonaws.com"),
        service_event(1, region="us-west-2", account="222222222222", host="cloudtrail.amazonaws.com"),
    ]

    out = cases.unify_origin(events)

    assert {event["awsRegion"] for event in out} == {"eu-west-1"}
    assert {event["recipientAccountId"] for event in out} == {"111111111111"}
    assert [event["sourceIPAddress"] for event in out] == ["config.amazonaws.com", "cloudtrail.amazonaws.com"]


def test_unify_origin_does_not_modify_its_input_and_keeps_key_order():
    events = varied_origin_events(3)
    snapshot = copy.deepcopy(events)

    out = cases.unify_origin(events)

    assert events == snapshot
    assert [list(event) for event in out] == [list(event) for event in events]
    assert [event["marker"] for event in out] == [0, 1, 2]


def test_events_without_origin_fields_are_left_alone():
    events = [make_event(0), make_event(1)]

    assert cases.unify_origin(events) == events
    assert cases.unify_origin([]) == []


def test_benign_case_takes_principal_address_region_and_account_from_one_event():
    pool = [
        {"uid": f"p{i}", "source": "panther", "unit": "f", "event": origin_event(i, ip=f"203.0.113.{i + 1}", region=CASE_REGION_NAMES[i % 5], account=f"{i + 1}" * 12)}
        for i in range(8)
    ]

    built = cases.build_benign_cases(pool, [8, 5], "panther", random.Random("one"), None)

    for case, _ in built:
        triples = {
            (
                event["userIdentity"]["userName"],
                event["sourceIPAddress"],
                event["awsRegion"],
                event["recipientAccountId"],
            )
            for event in case["events"]
        }
        assert len(triples) == 1
        user, ip, region, account = next(iter(triples))
        index = int(user.removeprefix("user"))
        assert (ip, region, account) == (f"203.0.113.{index + 1}", CASE_REGION_NAMES[index % 5], f"{index + 1}" * 12)


def test_aux_case_origin_is_unified_but_service_events_stay_service_events():
    actors = [{"uid": f"a{i}", "source": "panther", "unit": "f", "event": origin_event(i, ip=f"203.0.113.{i + 1}", region=CASE_REGION_NAMES[i % 5], account=f"{i + 1}" * 12)} for i in range(5)]
    services = [{"uid": f"s{i}", "source": "panther", "unit": "f", "event": service_event(10 + i, region=CASE_REGION_NAMES[i % 5], account=f"{i + 6}" * 12)} for i in range(3)]

    built = cases.build_aux_cases(actors + services, [8], "panther-aux", random.Random("aux"), None)

    events = built[0][0]["events"]
    assert len(events) == 8
    assert len(distinct(events, "awsRegion")) == len(distinct(events, "recipientAccountId")) == 1
    acting = [e for e in events if e["userIdentity"].get("type") != "AWSService"]
    assert len(distinct(acting, "sourceIPAddress")) == 1
    serviced = [e for e in events if e["userIdentity"].get("type") == "AWSService"]
    assert len(serviced) == 3
    assert all(e["userAgent"] == e["sourceIPAddress"] == "cloudtrail.amazonaws.com" for e in serviced)


def test_unify_principal_takes_the_principal_from_the_first_actor_event():
    role_call = make_event(0, identity={"type": "AssumedRole", "userName": "service-role-user"})
    role_call["userAgent"] = "ec2.amazonaws.com"
    person = make_event(1, identity={"type": "IAMUser", "userName": "alice"})
    person["userAgent"] = CLI_AGENT

    out = cases.unify_principal([role_call, person], random.Random("u"))

    assert out[0]["userIdentity"]["userName"] == out[1]["userIdentity"]["userName"] == "alice"


def test_unify_principal_falls_back_to_the_first_acting_principal_without_an_actor_event():
    first = make_event(0, identity={"type": "AssumedRole", "userName": "first"})
    first["userAgent"] = "ec2.amazonaws.com"
    second = make_event(1, identity={"type": "AssumedRole", "userName": "second"})
    second["userAgent"] = "lambda.amazonaws.com"

    out = cases.unify_principal([first, second], random.Random("u"))

    assert out[0]["userIdentity"]["userName"] == out[1]["userIdentity"]["userName"] == "first"


def test_origin_unification_is_reproducible_for_a_seed():
    pool = [{"uid": f"p{i}", "source": "panther", "unit": "f", "event": event} for i, event in enumerate(varied_origin_events(10))]

    first = cases.build_benign_cases(pool, [4, 6, 3], "panther", random.Random("same"), None)
    second = cases.build_benign_cases(pool, [4, 6, 3], "panther", random.Random("same"), None)

    assert first == second


def test_attack_case_origin_fields_are_left_exactly_as_sanitized():
    records = [
        make_record(
            index,
            source="stratus",
            unit="aws.x.y",
        )
        for index in range(4)
    ]
    for index, record in enumerate(records):
        record["event"].update(
            {
                "sourceIPAddress": f"203.0.113.{index + 1}",
                "awsRegion": CASE_REGION_NAMES[index],
                "recipientAccountId": f"{index + 1}" * 12,
                "userAgent": CLI_AGENT,
            }
        )
    gold = {"aws.x.y": {"tactics": ["TA0001"], "techniques": [], "technique_level": None, "evidence": ""}}

    case, _ = cases.build_attack_case(records, gold, random.Random("attack"), None)

    assert len(distinct(case["events"], "sourceIPAddress")) == 4
    assert len(distinct(case["events"], "awsRegion")) == 4
    assert len(distinct(case["events"], "recipientAccountId")) == 4
    assert case["case_id"] == ATTACK_CASE_ID_BEFORE_ORIGIN_UNIFICATION


def test_attack_assembly_never_calls_the_origin_unification(monkeypatch):
    def refuse(events):
        raise AssertionError("attack cases must not be origin-unified")

    monkeypatch.setattr(cases, "unify_origin", refuse)
    records = [make_record(index, source="stratus", unit="aws.x.y") for index in range(3)]
    gold = {"aws.x.y": {"tactics": ["TA0001"], "techniques": [], "technique_level": None, "evidence": ""}}

    case, answer = cases.build_attack_case(records, gold, random.Random("attack"), None)

    assert answer["label"] == "attack" and len(case["events"]) == 3

