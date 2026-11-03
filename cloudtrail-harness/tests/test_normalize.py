import json

import yaml

from cth import normalize


def write_json(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value), encoding="utf-8")


def write_rule(path, tests):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(yaml.safe_dump({"RuleID": path.stem, "Tests": tests}), encoding="utf-8")


def event(name, **extra):
    return {"eventVersion": "1.08", "eventName": name, "eventSource": "iam.amazonaws.com", **extra}


def test_stratus_json_array_file_becomes_one_record_per_event(tmp_path):
    write_json(
        tmp_path / "aws.defense-evasion.cloudtrail-stop.json",
        [event("StopLogging", eventID="a"), event("DeleteTrail", eventID="b")],
    )
    records = normalize.load_stratus(tmp_path)
    assert [r["event"]["eventName"] for r in records] == ["StopLogging", "DeleteTrail"]
    assert {r["unit"] for r in records} == {"aws.defense-evasion.cloudtrail-stop"}
    assert {r["source"] for r in records} == {"stratus"}
    assert len({r["uid"] for r in records}) == 2


def test_records_wrapper_is_unwrapped(tmp_path):
    write_json(tmp_path / "log1.json", {"Records": [event("A"), event("B"), event("C")]})
    records = normalize.load_invictus(tmp_path)
    assert [r["event"]["eventName"] for r in records] == ["A", "B", "C"]
    assert {r["unit"] for r in records} == {"log1.json"}
    assert {r["source"] for r in records} == {"invictus"}


def test_panther_keeps_only_expected_false_and_strips_p_fields(tmp_path):
    write_rule(
        tmp_path / "aws_rule.yml",
        [
            {"Name": "attack", "ExpectedResult": True, "Log": event("Attack")},
            {
                "Name": "normal",
                "ExpectedResult": False,
                "Log": event("Normal", p_log_type="AWS.CloudTrail", nested={"p_inner": 1, "keep": 2}),
            },
            {"Name": "text log", "ExpectedResult": False, "Log": "not a dict"},
        ],
    )
    records, counts = normalize.load_panther(tmp_path)
    assert len(records) == 1
    assert records[0]["event"] == event("Normal", nested={"keep": 2})
    assert records[0]["unit"] == "aws_rule.yml"
    assert records[0]["source"] == "panther"
    assert counts["excluded"]["expected_not_false"] == 1
    assert counts["excluded"]["log_not_dict"] == 1


def test_panther_drops_event_also_expected_true_elsewhere(tmp_path):
    shared = event("Shared", requestParameters={"x": 1})
    write_rule(tmp_path / "rule_a.yml", [{"Name": "pos", "ExpectedResult": True, "Log": shared}])
    write_rule(
        tmp_path / "rule_b.yml",
        [
            {"Name": "neg", "ExpectedResult": False, "Log": {**shared, "p_event_time": "t"}},
            {"Name": "other", "ExpectedResult": False, "Log": event("Other")},
        ],
    )
    records, counts = normalize.load_panther(tmp_path)
    assert [r["event"]["eventName"] for r in records] == ["Other"]
    assert counts["excluded"]["same_as_expected_true_event"] == 1


def test_panther_dedupes_identical_logs(tmp_path):
    same = event("Same")
    write_rule(tmp_path / "rule_a.yml", [{"Name": "n1", "ExpectedResult": False, "Log": same}])
    write_rule(
        tmp_path / "rule_b.yml",
        [
            {"Name": "n2", "ExpectedResult": False, "Log": {**same, "p_row_id": "zzz"}},
            {"Name": "n3", "ExpectedResult": False, "Log": event("Different")},
        ],
    )
    records, counts = normalize.load_panther(tmp_path)
    assert [(r["unit"], r["event"]["eventName"]) for r in records] == [
        ("rule_a.yml", "Same"),
        ("rule_b.yml", "Different"),
    ]
    assert counts["excluded"]["duplicate"] == 1
    assert counts["events"] == 2
    assert counts["units"] == 2


def test_panther_timestamps_stay_strings(tmp_path):
    (tmp_path / "rule.yml").write_text(
        "RuleID: r\nTests:\n  - Name: n\n    ExpectedResult: false\n    Log:\n"
        "      eventName: Normal\n      eventTime: 2019-01-01T00:00:00Z\n",
        encoding="utf-8",
    )
    records, _ = normalize.load_panther(tmp_path)
    assert records[0]["event"]["eventTime"] == "2019-01-01T00:00:00Z"


def test_elastic_log_lines_each_become_record(tmp_path):
    one_per_line = tmp_path / "test-lines.log"
    one_per_line.write_text(
        "\n".join(json.dumps(event(name)) for name in ("A", "B")) + "\n", encoding="utf-8"
    )
    write_json(tmp_path / "test-wrapped.log", {"Records": [event("C"), event("D"), event("E")]})
    (tmp_path / "test-wrapped-lines.log").write_text(
        json.dumps({"Records": [event("F"), event("G")]}) + "\n" + json.dumps({"Records": [event("H")]}) + "\n",
        encoding="utf-8",
    )
    (tmp_path / "test-lines.log-expected.json").write_text("{}", encoding="utf-8")
    records = normalize.load_elastic(tmp_path)
    by_unit = {}
    for r in records:
        by_unit.setdefault(r["unit"], []).append(r["event"]["eventName"])
    assert by_unit == {
        "test-lines.log": ["A", "B"],
        "test-wrapped.log": ["C", "D", "E"],
        "test-wrapped-lines.log": ["F", "G", "H"],
    }
    assert {r["source"] for r in records} == {"elastic"}


def test_event_without_eventid_is_kept(tmp_path):
    write_json(tmp_path / "aws.x.json", [{"eventName": "StopLogging"}, {"eventName": "DeleteTrail", "eventID": "e1"}])
    records = normalize.load_stratus(tmp_path)
    assert len(records) == 2
    assert "eventID" not in records[0]["event"]
    assert len({r["uid"] for r in records}) == 2


def test_uids_are_stable_across_runs(tmp_path):
    write_json(tmp_path / "aws.x.json", [event("A"), event("B")])
    first = [r["uid"] for r in normalize.load_stratus(tmp_path)]
    second = [r["uid"] for r in normalize.load_stratus(tmp_path)]
    assert first == second
    assert first[0].startswith("stratus:aws.x:")


def test_count_differences_reports_only_out_of_range_values():
    counts = {
        "stratus": {"units": 36, "events": 311},
        "invictus": {"units": 55, "events": 2900},
        "elastic": {"units": 126, "events": 500},
        "panther": {"units": 40, "events": 300},
    }
    assert normalize.count_differences(counts) == {
        "elastic.units": {"expected": "121", "actual": 126},
        "panther.events": {"expected": "227..278", "actual": 300},
    }


def test_panther_excludes_logs_that_are_not_cloudtrail_shaped(tmp_path):
    write_rule(
        tmp_path / "rule.yml",
        [
            {"Name": "lowercase", "ExpectedResult": False, "Log": {"eventname": "GetRecords", "awsregion": "x"}},
            {"Name": "normal", "ExpectedResult": False, "Log": event("Normal")},
        ],
    )
    records, counts = normalize.load_panther(tmp_path)
    assert [r["event"]["eventName"] for r in records] == ["Normal"]
    assert counts["excluded"]["no_eventname_key"] == 1
