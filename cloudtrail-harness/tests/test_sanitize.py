import copy
import json
import random
import re
import uuid

import pytest

from cth.paths import ROOT
from cth.sanitize import Pools, most_common_event_version, sanitize_unit

POOLS_DIR = ROOT / "data" / "pools"
COMMON_EXAMPLE_ACCOUNTS = {"123456789012", "111111111111", "000000000000", "999999999999", "012345678901"}
DOC_NETWORKS = ("192.0.2.", "198.51.100.", "203.0.113.")
UNIQUE_ID_PATTERN = re.compile(r"^(AIDA|AROA)[A-Z0-9]{17}$")


@pytest.fixture(scope="module")
def pools():
    return Pools.load(POOLS_DIR)


def run(events, pools, seed="s", **kwargs):
    return sanitize_unit(copy.deepcopy(events), random.Random(seed), pools, **kwargs)


def dumps(obj):
    return json.dumps(obj, sort_keys=True)


def user_event(**overrides):
    event = {
        "eventVersion": "1.05",
        "userIdentity": {
            "type": "IAMUser",
            "principalId": "AIDAABCDEFGHIJKLMNOPQ",
            "arn": "arn:aws:iam::210987654321:user/alice.smith",
            "accountId": "210987654321",
            "accessKeyId": "AKIAABCDEFGHIJKLMNOP",
            "userName": "alice.smith",
        },
        "eventTime": "2020-01-01T00:00:00Z",
        "eventSource": "ec2.amazonaws.com",
        "eventName": "DescribeInstances",
        "awsRegion": "us-west-2",
        "sourceIPAddress": "89.160.20.156",
        "userAgent": "aws-cli/1.16.0 Python/2.7 Linux/4.14",
        "requestParameters": {"filterSet": {}},
        "responseElements": None,
        "requestID": "8a8dbd3a-0c5e-4f0e-b0fd-111111111111",
        "eventID": "6a6c8ab6-4cd6-4ae1-8d1e-222222222222",
        "readOnly": True,
        "eventType": "AwsApiCall",
        "recipientAccountId": "210987654321",
    }
    event.update(overrides)
    return event


def test_stratus_strings_removed_everywhere(pools):
    events = [
        user_event(
            userAgent="stratus-red-team_ea782787-a65d-4fc4-9fca-1c97869a9a25",
            requestParameters={
                "trailName": "stratus-red-team-ct-stop-trail-buykxbqejv",
                "nested": {"deep": ["Stratus-Red-Team-Mixed", {"x": "STRATUS-RED-TEAM-UPPER"}]},
                "policy": '{"Resource": "arn:aws:s3:::stratus-red-team-bucket-abc/*"}',
                "stratus-red-team-key": "value",
            },
            responseElements={"trailARN": "arn:aws:cloudtrail:us-west-2:210987654321:trail/stratus-red-team-ct-stop-trail-buykxbqejv"},
            resources=[{"ARN": "arn:aws:s3:::stratus-red-team-bucket-abc", "type": "AWS::S3::Bucket"}],
            errorMessage="User stratus_red_team is not authorized",
        ),
        user_event(requestParameters={"name": "stratus-red-team-ct-stop-trail-buykxbqejv"}),
    ]

    out, submap = run(events, pools)

    assert "stratus" not in dumps(out).lower()
    first = out[0]["responseElements"]["trailARN"].rsplit("/", 1)[1]
    assert out[0]["requestParameters"]["trailName"] == first
    assert out[1]["requestParameters"]["name"] == first
    assert first != "stratus-red-team-ct-stop-trail-buykxbqejv"
    assert out[0]["requestParameters"]["nested"]["deep"][0] != out[0]["requestParameters"]["nested"]["deep"][1]["x"]
    assert submap["stratus_name"]["stratus-red-team-ct-stop-trail-buykxbqejv"] == first


def test_account_ids_consistent_within_unit_and_distinct_external(pools):
    events = [
        user_event(
            requestParameters={"sourceAccount": "444455556666", "roleArn": "arn:aws:iam::444455556666:role/cross"},
            resources=[{"accountId": "444455556666", "ARN": "arn:aws:iam::444455556666:role/cross"}],
        ),
        user_event(),
    ]

    out, submap = run(events, pools)

    home = submap["account_id"]["210987654321"]
    external = submap["account_id"]["444455556666"]
    assert home != external
    assert re.fullmatch(r"\d{12}", home) and re.fullmatch(r"\d{12}", external)
    for event in out:
        assert event["userIdentity"]["accountId"] == home
        assert event["recipientAccountId"] == home
        assert event["userIdentity"]["arn"].startswith(f"arn:aws:iam::{home}:")
    assert out[0]["requestParameters"]["sourceAccount"] == external
    assert out[0]["requestParameters"]["roleArn"] == f"arn:aws:iam::{external}:role/cross"
    assert out[0]["resources"][0]["accountId"] == external
    assert "210987654321" not in dumps(out) and "444455556666" not in dumps(out)


def test_account_lookalikes_are_not_replaced(pools):
    event = user_event(
        eventID="123456789012",
        requestID="987654321098",
        requestParameters={
            "eleven": "12345678901",
            "thirteen": "1234567890123",
            "epochMillis": "1700000000000",
            "embedded": "id-123456789012-suffix",
            "uuidTail": "3f2b9c1e-aaaa-bbbb-cccc-123456789012",
            "number": 123456789012,
            "stamp": "20240101T120000Z",
        },
    )

    out, submap = run([event], pools)

    params = out[0]["requestParameters"]
    assert params == event["requestParameters"]
    assert "123456789012" not in submap["account_id"]
    assert "987654321098" not in submap["account_id"]
    assert uuid.UUID(out[0]["eventID"]) and uuid.UUID(out[0]["requestID"])


def test_generated_accounts_avoid_example_values(pools):
    event = user_event()
    seen = set()
    for seed in range(300):
        _, submap = run([event], pools, seed=f"seed-{seed}")
        account = submap["account_id"]["210987654321"]
        seen.add(account)
        assert account not in COMMON_EXAMPLE_ACCOUNTS
        assert len(set(account)) > 4
        assert account[0] != "0"
    assert len(seen) > 250


def test_placeholder_accounts_are_normalized(pools):
    events = [
        user_event(
            userIdentity={"type": "IAMUser", "arn": "arn:aws:iam::0123456789012:user/Bob", "accountId": "0123456789012", "userName": "Bob"},
            recipientAccountId="0123456789012",
        ),
        user_event(
            userIdentity={"type": "IAMUser", "accountId": "redacted", "onBehalfOf": {"identityStoreArn": "arn:aws:identitystore::redacted:identitystore/redacted"}},
            recipientAccountId="000000000",
        ),
    ]

    out, submap = run(events, pools)

    for event in out:
        assert re.fullmatch(r"\d{12}", event["userIdentity"]["accountId"])
        assert re.fullmatch(r"\d{12}", event["recipientAccountId"])
    assert out[0]["userIdentity"]["arn"].startswith(f"arn:aws:iam::{out[0]['userIdentity']['accountId']}:")
    assert "redacted" not in dumps(out[1]["userIdentity"]).replace("identitystore/redacted", "")
    assert "0123456789012" not in dumps(out) and "000000000\"" not in dumps(out)


def test_region_replaced_in_arn_hostname_and_az(pools):
    event = user_event(
        awsRegion="eu-west-3",
        requestParameters={
            "host": "bucket.s3.eu-west-3.amazonaws.com",
            "az": "eu-west-3b",
            "arn": "arn:aws:sns:eu-west-3:210987654321:topic",
            "plain": "eu-west-3",
            "other": "us-east-1",
            "notAzLookalike": "eu-west-3bc",
        },
    )

    out, submap = run([event], pools)

    new = submap["region"]["eu-west-3"]
    other = submap["region"]["us-east-1"]
    assert new in pools.regions and other in pools.regions and new != other
    assert out[0]["awsRegion"] == new
    params = out[0]["requestParameters"]
    assert params["host"] == f"bucket.s3.{new}.amazonaws.com"
    assert params["az"] == f"{new}b"
    assert params["arn"].startswith(f"arn:aws:sns:{new}:")
    assert params["plain"] == new
    assert params["other"] == other
    assert params["notAzLookalike"] == "eu-west-3bc"


def test_fake_and_unknown_regions_become_real(pools):
    events = [
        user_event(awsRegion="apiso-centralnorth-2r", requestParameters={"arn": "arn:aws:s3:apiso-centralnorth-2r:210987654321:x"}),
        user_event(awsRegion="redacted"),
        user_event(awsRegion="us-gov-east-1"),
    ]

    out, _ = run(events, pools)

    assert all(event["awsRegion"] in pools.regions for event in out)
    assert "apiso-centralnorth-2r" not in dumps(out)
    assert out[0]["requestParameters"]["arn"].split(":")[3] == out[0]["awsRegion"]


def test_service_user_agent_kept(pools):
    for agent in ("cloudtrail.amazonaws.com", "AWS Internal", "console.amazonaws.com", ""):
        out, submap = run([user_event(userAgent=agent, sourceIPAddress="cloudtrail.amazonaws.com")], pools)
        assert out[0]["userAgent"] == agent
        assert out[0]["sourceIPAddress"] == "cloudtrail.amazonaws.com"
        assert agent not in submap["user_agent"]


def test_console_event_gets_browser_ua(pools):
    console = user_event(
        eventType="AwsConsoleSignIn",
        eventSource="signin.amazonaws.com",
        eventName="ConsoleLogin",
        userAgent="Mozilla/5.0 (Windows NT 6.1; WOW64; rv:24.0) Gecko/20100101 Firefox/24.0",
    )
    console_without_browser_ua = user_event(eventType="AwsConsoleSignIn", userAgent="stratus-red-team_x")

    out, _ = run([console, console_without_browser_ua, user_event(userAgent="Mozilla/5.0 (X11; Linux) Chrome/90")], pools)

    for event in out:
        assert event["userAgent"] in pools.browser_user_agents
    assert out[0]["userAgent"] == out[1]["userAgent"]


def test_api_user_agent_comes_from_pool_one_per_unit_and_splits_half(pools):
    events = [user_event(userAgent="Terraform/1.1"), user_event(userAgent="stratus-red-team_a"), user_event(userAgent="boto/2.0")]
    families = {"cli": 0, "sdk": 0}
    for seed in range(400):
        out, _ = run(events, pools, seed=f"ua-{seed}")
        agents = {event["userAgent"] for event in out}
        assert len(agents) == 1
        agent = agents.pop()
        if agent in pools.cli_user_agents:
            families["cli"] += 1
        else:
            assert agent in pools.sdk_user_agents
            families["sdk"] += 1
    assert 160 <= families["cli"] <= 240


def test_event_ids_unique_and_regenerated(pools):
    events = [
        user_event(eventID="dup", requestID="same-request", sharedEventID="shared-1"),
        user_event(eventID="dup", requestID="same-request", sharedEventID="shared-1"),
    ]
    missing = user_event()
    del missing["eventID"]
    del missing["requestID"]
    events.append(missing)

    out, _ = run(events, pools)

    ids = [event["eventID"] for event in out]
    assert len(set(ids)) == 3
    assert all(uuid.UUID(value) for value in ids)
    assert "dup" not in ids
    assert out[0]["requestID"] == out[1]["requestID"] != "same-request"
    assert out[0]["sharedEventID"] == out[1]["sharedEventID"] != "shared-1"
    assert uuid.UUID(out[2]["requestID"])
    assert "sharedEventID" not in out[2]


def test_access_key_prefix_preserved(pools):
    event = user_event(
        responseElements={"accessKey": {"accessKeyId": "ASIAZZZZZZZZZZZZZZZZ", "userName": "x"}},
    )
    junk = user_event(userIdentity={"type": "IAMUser", "accessKeyId": "EXAMPLE_KEY_ID", "userName": "u"})
    empty = user_event(userIdentity={"type": "IdentityCenterUser", "accessKeyId": ""})

    out, submap = run([event, junk, empty], pools)

    assert re.fullmatch(r"AKIA[A-Z2-7]{16}", out[0]["userIdentity"]["accessKeyId"])
    assert out[0]["userIdentity"]["accessKeyId"] != "AKIAABCDEFGHIJKLMNOP"
    assert re.fullmatch(r"ASIA[A-Z2-7]{16}", out[0]["responseElements"]["accessKey"]["accessKeyId"])
    assert re.fullmatch(r"AKIA[A-Z2-7]{16}", out[1]["userIdentity"]["accessKeyId"])
    assert out[2]["userIdentity"]["accessKeyId"] == ""
    assert submap["access_key_id"]["AKIAABCDEFGHIJKLMNOP"] == out[0]["userIdentity"]["accessKeyId"]


def test_principal_ids_regenerated_including_placeholders(pools):
    assumed = user_event(
        userIdentity={
            "type": "AssumedRole",
            "principalId": "AROAABCDEFGHIJKLMNOPQ:session-one",
            "arn": "arn:aws:sts::210987654321:assumed-role/deployer/session-one",
            "accountId": "210987654321",
            "sessionContext": {"sessionIssuer": {"type": "Role", "principalId": "AROAABCDEFGHIJKLMNOPQ", "arn": "arn:aws:iam::210987654321:role/deployer", "accountId": "210987654321", "userName": "deployer"}},
        }
    )
    placeholder = user_event(userIdentity={"type": "IAMUser", "principalId": "EX_PRINCIPAL_ID", "userName": "Alice"})
    root = user_event(userIdentity={"type": "Root", "principalId": "210987654321", "arn": "arn:aws:iam::210987654321:root", "accountId": "210987654321"})

    out, submap = run([assumed, placeholder, root], pools)

    head, tail = out[0]["userIdentity"]["principalId"].split(":")
    assert UNIQUE_ID_PATTERN.match(head)
    assert head == out[0]["userIdentity"]["sessionContext"]["sessionIssuer"]["principalId"]
    assert tail != "session-one"
    assert tail == out[0]["userIdentity"]["arn"].rsplit("/", 1)[1]
    assert UNIQUE_ID_PATTERN.match(out[1]["userIdentity"]["principalId"])
    assert out[2]["userIdentity"]["principalId"] == out[2]["userIdentity"]["accountId"] == submap["account_id"]["210987654321"]


def test_principal_names_pseudonymized_consistently(pools):
    events = [
        user_event(requestParameters={"userName": "alice.smith", "roleName": "deployer"}),
        user_event(
            userIdentity={
                "type": "AssumedRole",
                "principalId": "AROAABCDEFGHIJKLMNOPQ:botocore-session-1",
                "arn": "arn:aws:sts::210987654321:assumed-role/deployer/botocore-session-1",
                "accountId": "210987654321",
                "sessionContext": {"sessionIssuer": {"type": "Role", "arn": "arn:aws:iam::210987654321:role/service-role/deployer", "userName": "deployer", "accountId": "210987654321"}},
            },
            resources=[{"ARN": "arn:aws:iam::210987654321:user/alice.smith"}],
        ),
    ]

    out, submap = run(events, pools)

    user = submap["principal_name"]["alice.smith"]
    role = submap["principal_name"]["deployer"]
    session = submap["principal_name"]["botocore-session-1"]
    assert len({user, role, session}) == 3
    assert "alice.smith" not in dumps(out) and "deployer" not in dumps(out) and "botocore-session-1" not in dumps(out)
    assert out[0]["userIdentity"]["userName"] == user
    assert out[0]["userIdentity"]["arn"].endswith(f":user/{user}")
    assert out[0]["requestParameters"] == {"userName": user, "roleName": role}
    identity = out[1]["userIdentity"]
    assert identity["arn"].endswith(f"assumed-role/{role}/{session}")
    assert identity["principalId"].endswith(f":{session}")
    assert identity["sessionContext"]["sessionIssuer"]["arn"].endswith(f"role/service-role/{role}")
    assert identity["sessionContext"]["sessionIssuer"]["userName"] == role
    assert out[1]["resources"][0]["ARN"].endswith(f":user/{user}")


def test_managed_and_service_names_kept(pools):
    managed = user_event(
        userIdentity={
            "type": "AssumedRole",
            "arn": "arn:aws:sts::210987654321:assumed-role/AWSServiceRoleForSupport/Support",
            "accountId": "210987654321",
            "sessionContext": {"sessionIssuer": {"type": "Role", "arn": "arn:aws:iam::210987654321:role/aws-service-role/AWSServiceRoleForSupport", "userName": "AWSServiceRoleForSupport"}},
        }
    )
    service = user_event(userIdentity={"type": "AWSService", "invokedBy": "cloudtrail.amazonaws.com"})

    out, submap = run([managed, service], pools)

    assert "AWSServiceRoleForSupport" in dumps(out[0])
    assert "AWSServiceRoleForSupport" not in submap["principal_name"]
    assert out[1]["userIdentity"] == {"type": "AWSService", "invokedBy": "cloudtrail.amazonaws.com"}


def test_source_ip_replaced_with_documentation_range(pools):
    events = [
        user_event(sourceIPAddress="89.160.20.156"),
        user_event(sourceIPAddress="89.160.20.156"),
        user_event(sourceIPAddress="10.1.2.3"),
        user_event(sourceIPAddress="redacted"),
        user_event(sourceIPAddress="2a02:cb40:200::1"),
        user_event(sourceIPAddress="AWS Internal"),
        user_event(sourceIPAddress="config.amazonaws.com"),
    ]
    del events[4]["userAgent"]

    out, submap = run(events, pools)

    assert out[0]["sourceIPAddress"] == out[1]["sourceIPAddress"]
    assert out[0]["sourceIPAddress"].startswith(DOC_NETWORKS)
    assert out[2]["sourceIPAddress"].startswith(DOC_NETWORKS) and out[2]["sourceIPAddress"] != out[0]["sourceIPAddress"]
    assert out[3]["sourceIPAddress"].startswith(DOC_NETWORKS)
    assert out[4]["sourceIPAddress"].startswith("2001:db8:")
    assert out[5]["sourceIPAddress"] == "AWS Internal"
    assert out[6]["sourceIPAddress"] == "config.amazonaws.com"
    assert submap["source_ip"]["89.160.20.156"] == out[0]["sourceIPAddress"]


def test_event_version_set_constant(pools):
    events = [user_event(eventVersion="1.05"), user_event(eventVersion="1.08"), user_event(eventVersion="1.05"), user_event()]
    del events[3]["eventVersion"]

    fallback, _ = run(events, pools)
    explicit, _ = run(events, pools, event_version="1.11")

    assert {event["eventVersion"] for event in fallback} == {"1.05"}
    assert {event["eventVersion"] for event in explicit} == {"1.11"}


def test_most_common_event_version():
    events = [{"eventVersion": "1.08"}, {"eventVersion": "1.05"}, {"eventVersion": "1.08"}, {}, {"eventVersion": None}]
    assert most_common_event_version(events) == "1.08"
    assert most_common_event_version(iter(events)) == "1.08"
    with pytest.raises(ValueError):
        most_common_event_version([{}, {"eventName": "X"}])


def test_tls_and_console_envelope_fields_dropped(pools):
    event = user_event(
        tlsDetails={"tlsVersion": "TLSv1.2"},
        sessionCredentialFromConsole="true",
        vpcEndpointId="vpce-1234",
        edgeDeviceDetails={"x": 1},
    )

    out, _ = run([event], pools)

    for field in ("tlsDetails", "sessionCredentialFromConsole", "vpcEndpointId", "edgeDeviceDetails"):
        assert field not in out[0]


def test_envelope_fields_filled(pools):
    bare = [{"eventName": name, "eventSource": "iam.amazonaws.com"} for name in ("GetUser", "ListRoles", "DescribeX", "HeadBucket", "LookupEvents", "CreateUser", "DeleteRole")]
    login = {"eventName": "ConsoleLogin", "eventSource": "signin.amazonaws.com"}
    data_event = {"eventName": "GetObject", "eventSource": "s3.amazonaws.com", "managementEvent": False}

    out, _ = run(bare + [login, data_event], pools)

    assert [event["readOnly"] for event in out[:7]] == [True, True, True, True, True, False, False]
    for event in out:
        assert event["eventType"] in ("AwsApiCall", "AwsConsoleSignIn")
        assert re.fullmatch(r"\d{12}", event["recipientAccountId"])
        assert uuid.UUID(event["eventID"])
        assert event["eventCategory"] in ("Management", "Data")
        assert isinstance(event["managementEvent"], bool)
    assert out[7]["eventType"] == "AwsConsoleSignIn"
    assert out[8]["eventCategory"] == "Data" and out[8]["managementEvent"] is False
    assert out[0]["eventCategory"] == "Management" and out[0]["managementEvent"] is True
    assert len({event["recipientAccountId"] for event in out}) == 1


def test_recipient_account_follows_identity_account(pools):
    event = user_event()
    del event["recipientAccountId"]

    out, submap = run([event], pools)

    assert out[0]["recipientAccountId"] == submap["account_id"]["210987654321"]


def test_existing_envelope_values_not_overwritten(pools):
    event = user_event(readOnly=False, eventType="AwsServiceEvent", eventCategory="Insight", managementEvent=False)

    out, _ = run([event], pools)

    assert out[0]["readOnly"] is False
    assert out[0]["eventType"] == "AwsServiceEvent"
    assert out[0]["eventCategory"] == "Insight"
    assert out[0]["managementEvent"] is False


def test_missing_fields_no_crash(pools):
    digest = {
        "awsAccountId": "123456789123",
        "digestS3Bucket": "alice-bucket",
        "digestS3Object": "AWSLogs/123456789123/CloudTrail-Digest/us-west-2/x.json.gz",
        "logFiles": [{"s3Bucket": "alice-bucket", "hashValue": "abc"}],
    }
    insight = {"eventVersion": "1.07", "awsRegion": "us-east-1", "eventType": "AwsCloudTrailInsight", "sharedEventID": "s", "insightDetails": {"eventSource": "iam.amazonaws.com"}}
    odd = [
        {},
        {"eventName": "X"},
        {"eventName": "X", "userIdentity": None, "requestParameters": None, "responseElements": None, "resources": None},
        {"eventName": "X", "userIdentity": "oops", "awsRegion": None, "userAgent": None, "sourceIPAddress": None},
        {"eventName": "X", "requestParameters": {"list": [1, 2.5, True, None, [], {}, ["a", ["b"]]]}},
        {"userIdentity": {"type": "AWSService"}},
        {"eventName": "X", "userIdentity": {"arn": "", "accountId": "", "principalId": "", "userName": ""}},
        digest,
        insight,
    ]

    out, submap = run(odd, pools)

    assert len(out) == len(odd)
    assert "eventName" not in out[0]
    assert "readOnly" not in out[0]
    assert out[7]["awsAccountId"] != "123456789123" and re.fullmatch(r"\d{12}", out[7]["awsAccountId"])
    assert "123456789123" not in dumps(out[7])
    assert "eventID" not in out[7] and "readOnly" not in out[7]
    assert out[8]["awsRegion"] in pools.regions
    assert out[8]["eventType"] == "AwsCloudTrailInsight"
    assert out[8]["sharedEventID"] != "s"
    assert out[4]["requestParameters"] == {"list": [1, 2.5, True, None, [], {}, ["a", ["b"]]]}
    assert out[3]["userIdentity"] == "oops"
    assert out[6]["userIdentity"] == {"arn": "", "accountId": "", "principalId": "", "userName": ""}
    assert sanitize_unit([], random.Random(0), pools) == ([], {category: {} for category in submap})


def test_same_seed_same_output_and_input_untouched(pools):
    events = [user_event(userAgent="stratus-red-team_x"), user_event(awsRegion="eu-west-1")]
    snapshot = copy.deepcopy(events)

    first = sanitize_unit(events, random.Random("seed"), pools)
    second = sanitize_unit(copy.deepcopy(events), random.Random("seed"), pools)
    other = sanitize_unit(copy.deepcopy(events), random.Random("different"), pools)

    assert events == snapshot
    assert first == second
    assert first != other


def test_global_random_not_used(pools):
    events = [user_event(userAgent="stratus-red-team_x"), user_event(awsRegion="eu-west-1")]
    random.seed(1)
    first = sanitize_unit(copy.deepcopy(events), random.Random("seed"), pools)
    random.seed(2)
    second = sanitize_unit(copy.deepcopy(events), random.Random("seed"), pools)
    assert first == second


def test_submap_is_json_serializable_with_all_categories(pools):
    _, submap = run([user_event()], pools)

    json.dumps(submap)
    assert set(submap) >= {"stratus_name", "account_id", "region", "user_agent", "principal_name", "principal_id", "source_ip", "access_key_id"}
    assert all(isinstance(value, dict) for value in submap.values())


def test_pool_files_are_wellformed(pools):
    assert len(pools.regions) == len(set(pools.regions)) >= 30
    assert all(re.fullmatch(r"[a-z]{2}(-[a-z]+)+-\d", region) for region in pools.regions)
    assert "us-east-1" in pools.regions
    assert all(agent.startswith("aws-cli/2.") and "ua/2.1" in agent and "md/awscrt#" in agent for agent in pools.cli_user_agents)
    assert all(agent.startswith("Boto3/") and agent.endswith(tuple("0123456789")) and "md/Botocore#" in agent for agent in pools.sdk_user_agents)
    assert all(agent.startswith("Mozilla/5.0") for agent in pools.browser_user_agents)
    assert len(pools.cli_user_agents) >= 20 and len(pools.sdk_user_agents) >= 20 and len(pools.browser_user_agents) >= 10
    for name in ("user_agents.json", "browser_user_agents.json", "regions.json"):
        document = json.loads((POOLS_DIR / name).read_text(encoding="utf-8"))
        assert document["source"] and document["generated_from"]


def test_top_level_key_order_is_canonical_for_api_events(pools):
    shuffled = dict(reversed(list(user_event(tlsDetails={"x": 1}, customField="keep").items())))
    missing_some = {"eventName": "GetUser", "userAgent": "x", "extraB": 1, "extraA": 2}

    out, _ = run([shuffled, missing_some, {"digestS3Bucket": "b", "awsAccountId": "123456789123", "logFiles": []}], pools)

    keys = list(out[0])
    assert keys[:6] == ["eventVersion", "userIdentity", "eventTime", "eventSource", "eventName", "awsRegion"]
    assert keys.index("requestID") < keys.index("eventID") < keys.index("readOnly") < keys.index("eventType") < keys.index("recipientAccountId")
    assert keys[-1] == "customField"
    assert list(out[1])[:5] == ["eventVersion", "eventName", "awsRegion", "sourceIPAddress", "userAgent"]
    assert list(out[1])[-2:] == ["extraB", "extraA"]
    assert list(out[2]) == ["digestS3Bucket", "awsAccountId", "logFiles"]


def test_replacement_resource_names_do_not_share_a_small_vocabulary(pools):
    originals = [f"stratus-red-team-item-{index}" for index in range(400)]
    event = user_event(requestParameters={"names": originals})

    out, submap = run([event], pools)

    names = out[0]["requestParameters"]["names"]
    assert len(set(names)) == 400
    tokens = [token for name in names for token in name.split("-")]
    assert len(tokens) == 1200
    assert len(set(tokens)) > 0.9 * len(tokens)
    assert all(re.fullmatch(r"[a-z]+-[a-z]+-[0-9a-f]{6}", name) for name in names)
    assert set(submap["stratus_name"]) == set(originals)


def test_missing_origin_fields_filled_like_other_events(pools):
    plain = {"eventName": "DescribeInstances", "eventSource": "ec2.amazonaws.com"}
    console = {"eventName": "ConsoleLogin", "eventSource": "signin.amazonaws.com"}
    from_service = {"eventName": "Decrypt", "eventSource": "kms.amazonaws.com", "userAgent": "cloudformation.amazonaws.com"}
    service_ip_only = {"eventName": "Decrypt", "eventSource": "kms.amazonaws.com", "sourceIPAddress": "config.amazonaws.com"}
    known_region = {"eventName": "GetUser", "awsRegion": "eu-west-1"}

    out, _ = run([known_region, plain, console, from_service, service_ip_only], pools)

    for event in out:
        assert event["requestParameters"] is None and event["responseElements"] is None
        assert event["awsRegion"] in pools.regions
        assert "sourceIPAddress" in event and "userAgent" in event
    assert out[1]["awsRegion"] == out[0]["awsRegion"]
    assert out[1]["sourceIPAddress"].startswith(DOC_NETWORKS)
    assert out[1]["userAgent"] in pools.cli_user_agents + pools.sdk_user_agents
    assert out[2]["userAgent"] in pools.browser_user_agents
    assert out[3]["sourceIPAddress"] == "cloudformation.amazonaws.com"
    assert out[4]["userAgent"] == "config.amazonaws.com"


def test_present_origin_fields_not_overwritten(pools):
    event = user_event(requestParameters={"a": 1}, responseElements={"b": 2})

    out, _ = run([event], pools)

    assert out[0]["requestParameters"] == {"a": 1}
    assert out[0]["responseElements"] == {"b": 2}
