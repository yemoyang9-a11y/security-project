import pytest

from cth import pool
from cth.io import read_ndjson
from cth.paths import ROOT


def event(**overrides):
    base = {
        "eventSource": "ec2.amazonaws.com",
        "eventName": "DescribeInstances",
        "userAgent": "aws-cli/2.15.0 md/awscrt#0.19.19 ua/2.0 os/linux#5.15",
        "userIdentity": {"type": "IAMUser", "accessKeyId": "AKIAIOSFODNN7EXAMPLE", "userName": "alice"},
    }
    base.update(overrides)
    return base


def test_cli_sdk_event_with_access_key_is_main():
    assert pool.is_main_pool_event(event()) is True


def test_console_sign_in_by_event_type_is_excluded():
    assert pool.is_main_pool_event(event(eventType="AwsConsoleSignIn")) is False


def test_console_sign_in_by_event_source_is_excluded():
    assert pool.is_main_pool_event(event(eventSource="signin.amazonaws.com")) is False


def test_aws_service_identity_is_excluded():
    identity = {"type": "AWSService", "invokedBy": "cloudtrail.amazonaws.com", "accessKeyId": "AKIAIOSFODNN7EXAMPLE"}
    assert pool.is_main_pool_event(event(userIdentity=identity)) is False


@pytest.mark.parametrize("where", ["identity", "event"])
def test_invoked_by_is_excluded(where):
    identity = {"type": "IAMUser", "accessKeyId": "AKIAIOSFODNN7EXAMPLE"}
    if where == "identity":
        identity["invokedBy"] = "lambda.amazonaws.com"
        assert pool.is_main_pool_event(event(userIdentity=identity)) is False
    else:
        assert pool.is_main_pool_event(event(userIdentity=identity, invokedBy="lambda.amazonaws.com")) is False


@pytest.mark.parametrize("agent", ["ec2.amazonaws.com", "AWS Internal", "aws internal", "[ec2.amazonaws.com]", "lambda.amazonaws.com"])
def test_service_user_agent_is_excluded(agent):
    assert pool.is_main_pool_event(event(userAgent=agent)) is False


@pytest.mark.parametrize("agent", ["Mozilla/5.0 (Windows NT 10.0; Win64; x64)", "[Mozilla/5.0 (X11; Linux x86_64)]"])
def test_browser_user_agent_is_excluded(agent):
    assert pool.is_main_pool_event(event(userAgent=agent)) is False


@pytest.mark.parametrize("identity", [
    {"type": "IAMUser"},
    {"type": "IAMUser", "accessKeyId": ""},
    {"type": "IAMUser", "accessKeyId": None},
    {"type": "IAMUser", "accessKeyId": "   "},
])
def test_missing_access_key_is_excluded(identity):
    assert pool.is_main_pool_event(event(userIdentity=identity)) is False


def test_missing_user_identity_is_excluded():
    assert pool.is_main_pool_event({"eventName": "X", "eventSource": "s3.amazonaws.com"}) is False
    assert pool.is_main_pool_event(event(userIdentity="not a dict")) is False


def test_absent_user_agent_alone_does_not_exclude():
    without_agent = event()
    del without_agent["userAgent"]
    assert pool.is_main_pool_event(without_agent) is True


def test_assumed_role_with_temporary_key_is_main():
    identity = {"type": "AssumedRole", "accessKeyId": "ASIAIOSFODNN7EXAMPLE"}
    assert pool.is_main_pool_event(event(userIdentity=identity)) is True


def test_partition_keeps_every_record_exactly_once_and_in_order():
    records = [
        {"uid": "a", "event": event()},
        {"uid": "b", "event": event(eventType="AwsConsoleSignIn")},
        {"uid": "c", "event": event()},
        {"uid": "d", "event": event(userAgent="ec2.amazonaws.com")},
    ]
    main, aux = pool.partition_records(records)
    assert [r["uid"] for r in main] == ["a", "c"]
    assert [r["uid"] for r in aux] == ["b", "d"]


@pytest.mark.skipif(not (ROOT / "data" / "clean" / "panther.ndjson").is_file(), reason="clean data not built")
def test_real_clean_data_main_pool_counts():
    counts = {}
    for source in ("stratus", "panther", "elastic"):
        main, aux = pool.partition_records(list(read_ndjson(ROOT / "data" / "clean" / f"{source}.ndjson")))
        counts[source] = (len(main), len(aux))
    assert counts["panther"] == (84, 143)
    assert counts["elastic"] == (94, 42)


def test_gate_unit_key_is_uid_for_panther_and_unit_for_the_rest():
    record = {"uid": "panther:f.json:3", "source": "panther", "unit": "f.json", "event": {}}
    assert pool.unit_key("panther", record) == "panther:f.json:3"
    assert pool.unit_key("elastic", {**record, "source": "elastic"}) == "f.json"
    assert pool.unit_key("stratus", {**record, "source": "stratus", "unit": "aws.x.y"}) == "aws.x.y"


@pytest.mark.parametrize("value", ["ec2.amazonaws.com", "[ec2.amazonaws.com]", "AWS Internal", "[AWS Internal]", "aws internal"])
def test_service_names_are_recognised(value):
    assert pool.is_service_name(value) is True


@pytest.mark.parametrize("value", ["203.0.113.5", "aws-cli/2.15.0", "Mozilla/5.0 (X11)", "", None, 7])
def test_ordinary_values_are_not_service_names(value):
    assert pool.is_service_name(value) is False
