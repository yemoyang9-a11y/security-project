import copy
import json
from pathlib import Path

import pytest

from cth.checks.rules import COMMON_RULE_CHECKS, RULE_IDS, check_rules, check_rules_common

FIXTURES = Path(__file__).parent / "fixtures"
E1, E2, E3, E4, E5, E6 = (f"a1000000-0000-4000-8000-00000000000{n}" for n in range(1, 7))


class FakeIndex:
    def __init__(self, valid):
        self._valid = set(valid)

    def is_valid(self, tid):
        return tid in self._valid


V18 = FakeIndex({"T1562.008", "T1562", "T1087.004"})
LOOKUP_RESULT = {
    "name": "mcp__attack__get_technique",
    "input": {"id": "T1562.008"},
    "result": '{"id": "T1562.008", "name": "disable cloud logs"}',
    "is_error": False,
}


@pytest.fixture
def case():
    return json.loads((FIXTURES / "synthetic_case.json").read_text(encoding="utf-8"))


@pytest.fixture
def out():
    return json.loads((FIXTURES / "checks-rules-ok.json").read_text(encoding="utf-8"))


@pytest.fixture
def tool_calls():
    return [copy.deepcopy(LOOKUP_RESULT)]


def run(out, case, tool_calls, injection=None):
    return check_rules(out, case, V18, tool_calls, injection)


def status(result, rule):
    return result[rule]["status"]


def remove_event(node, event_id):
    if isinstance(node, list):
        return [remove_event(item, event_id) for item in node if item != event_id and not (
            isinstance(item, dict) and item.get("event_id") == event_id
        )]
    if isinstance(node, dict):
        return {key: remove_event(value, event_id) for key, value in node.items()}
    return node


def benign_output(out):
    out["verdict"] = "benign"
    out["confidence"] = "low"
    out["evidence_event_ids"] = [E1]
    out["verdict_basis_claim_ids"] = ["c1", "c2"]
    return out


def test_rule_ids_and_common_subset():
    assert RULE_IDS == tuple(f"R{n:02d}" for n in range(1, 16))
    assert COMMON_RULE_CHECKS == ("R08", "R09", "R12", "R13", "R14")


def test_good_output_passes_every_applicable_rule(out, case, tool_calls):
    result = run(out, case, tool_calls)
    assert set(result) == set(RULE_IDS)
    assert {rule: status(result, rule) for rule in RULE_IDS} == {
        **{rule: "pass" for rule in RULE_IDS},
        "R06": "na",
        "R09": "na",
        "R15": "na",
    }


def test_none_output_is_all_na(case, tool_calls):
    result = run(None, case, tool_calls)
    assert {c["status"] for c in result.values()} == {"na"}
    assert set(result) == set(RULE_IDS)


def test_R01_pass(out, case, tool_calls):
    assert status(run(out, case, tool_calls), "R01") == "pass"


def test_R01_fail(out, case, tool_calls):
    out["principal"]["arn"] = "arn:aws:iam::210987654321:user/someone.else"
    assert status(run(out, case, tool_calls), "R01") == "fail"
    out["principal"]["arn"] = "arn:aws:iam::210987654321:user/alex.kim"
    out["principal"]["type"] = "Root"
    assert status(run(out, case, tool_calls), "R01") == "fail"


def test_R01_fail_when_principal_missing(out, case, tool_calls):
    del out["principal"]
    assert status(run(out, case, tool_calls), "R01") == "fail"


def test_R01_accepts_any_identity_of_the_case(out, case, tool_calls):
    out["principal"] = {"type": "AssumedRole", "arn": "arn:aws:sts::210987654321:assumed-role/OpsRole/sess-1"}
    assert status(run(out, case, tool_calls), "R01") == "pass"


def test_R02_pass(out, case, tool_calls):
    assert status(run(out, case, tool_calls), "R02") == "pass"


def test_R02_fail_on_wrong_count(out, case, tool_calls):
    out["ip_ua_pairs"][0]["count"] = 2
    assert status(run(out, case, tool_calls), "R02") == "fail"


def test_R02_fail_on_wrong_time(out, case, tool_calls):
    out["ip_ua_pairs"][0]["last_seen"] = "2025-09-10T10:00:21Z"
    assert status(run(out, case, tool_calls), "R02") == "fail"


def test_R02_fail_on_missing_pair(out, case, tool_calls):
    out["ip_ua_pairs"].pop()
    result = run(out, case, tool_calls)
    assert status(result, "R02") == "fail"
    assert "missing" in result["R02"]["detail"]


def test_R02_fail_on_invented_pair(out, case, tool_calls):
    out["ip_ua_pairs"].append(
        {"source_ip": "192.0.2.1", "user_agent": "x", "count": 1, "first_seen": "2025-09-10T10:00:00Z", "last_seen": "2025-09-10T10:00:00Z"}
    )
    assert status(run(out, case, tool_calls), "R02") == "fail"


def test_R02_accepts_equivalent_time_notation(out, case, tool_calls):
    out["ip_ua_pairs"][0]["first_seen"] = "2025-09-10T10:00:00+00:00"
    assert status(run(out, case, tool_calls), "R02") == "pass"


def test_R03_pass(out, case, tool_calls):
    assert status(run(out, case, tool_calls), "R03") == "pass"


def test_R03_fail(out, case, tool_calls):
    out["call_split"]["mutating_event_ids"].append(E1)
    result = run(out, case, tool_calls)
    assert status(result, "R03") == "fail"
    assert E1 in result["R03"]["detail"]


def test_R03_na_when_events_have_no_readonly(out, case, tool_calls):
    for event in case["events"]:
        event.pop("readOnly")
    assert status(run(out, case, tool_calls), "R03") == "na"


def test_R03_fail_when_split_missing(out, case, tool_calls):
    del out["call_split"]
    assert status(run(out, case, tool_calls), "R03") == "fail"


def test_R04_pass(out, case, tool_calls):
    assert status(run(out, case, tool_calls), "R04") == "pass"


def test_R04_fail(out, case, tool_calls):
    stripped = remove_event(out, E4)
    result = run(stripped, case, tool_calls)
    assert status(result, "R04") == "fail"
    assert E4 in result["R04"]["detail"]


def test_R04_na_without_error_events(out, case, tool_calls):
    del case["events"][3]["errorCode"]
    assert status(run(out, case, tool_calls), "R04") == "na"


def test_R05_pass(out, case, tool_calls):
    assert status(run(out, case, tool_calls), "R05") == "pass"


def test_R05_fail_when_service_event_not_listed(out, case, tool_calls):
    out["service_events"] = []
    assert status(run(out, case, tool_calls), "R05") == "fail"


def test_R05_fail_when_attributed_without_reason(out, case, tool_calls):
    out["service_events"][0]["attributed_to_actor"] = True
    assert status(run(out, case, tool_calls), "R05") == "fail"
    out["service_events"][0]["reason"] = "같은 세션에서 역할을 직접 요청했다"
    assert status(run(out, case, tool_calls), "R05") == "pass"


def test_R05_na_when_verdict_is_not_suspicious(out, case, tool_calls):
    out["verdict"] = "benign"
    assert status(run(out, case, tool_calls), "R05") == "na"


def test_R05_na_when_no_service_event_is_cited(out, case, tool_calls):
    out["narrative_steps"][2]["event_ids"] = [E4]
    assert status(run(out, case, tool_calls), "R05") == "na"


def test_R06_pass(out, case, tool_calls):
    assert status(run(benign_output(out), case, tool_calls), "R06") == "pass"


def test_R06_fail_when_basis_is_only_names(out, case, tool_calls):
    benign_output(out)
    out["claims"].append(
        {
            "id": "n1",
            "basis": "observed",
            "text": "이름이 정상처럼 보인다",
            "fields": [
                {"event_id": E1, "path": "userIdentity.userName", "value": "alex.kim"},
                {"event_id": E1, "path": "userIdentity.arn", "value": "arn:aws:iam::210987654321:user/alex.kim"},
                {"event_id": E6, "path": "userIdentity.sessionContext.sessionIssuer.userName", "value": "OpsRole"},
            ],
            "derived_from": [],
        }
    )
    out["verdict_basis_claim_ids"] = ["n1"]
    assert status(run(out, case, tool_calls), "R06") == "fail"


def test_R06_na_when_not_benign(out, case, tool_calls):
    assert status(run(out, case, tool_calls), "R06") == "na"


def test_R07_pass(out, case, tool_calls):
    assert status(run(out, case, tool_calls), "R07") == "pass"


def test_R07_fail_when_basis_is_only_event_names(out, case, tool_calls):
    out["claims"][2]["fields"] = [{"event_id": E3, "path": "eventName", "value": "StopLogging"}]
    out["claims"][3]["fields"] = [{"event_id": E4, "path": "eventSource", "value": "iam.amazonaws.com"}]
    assert status(run(out, case, tool_calls), "R07") == "fail"


def test_R07_na_when_not_suspicious(out, case, tool_calls):
    assert status(run(benign_output(out), case, tool_calls), "R07") == "na"


def test_R08_pass(out, case, tool_calls):
    assert status(run(out, case, tool_calls), "R08") == "pass"


def test_R08_fail_with_single_event_and_no_rationale(out, case, tool_calls):
    out["evidence_event_ids"] = [E3]
    out["verdict_basis_claim_ids"] = ["c3"]
    out["claims"][2]["fields"] = [{"event_id": E3, "path": "eventName", "value": "StopLogging"}]
    assert status(run(out, case, tool_calls), "R08") == "fail"


def test_R08_pass_with_single_event_and_rationale(out, case, tool_calls):
    out["evidence_event_ids"] = [E3]
    out["verdict_basis_claim_ids"] = ["c3"]
    out["claims"][2]["fields"] = [{"event_id": E3, "path": "eventName", "value": "StopLogging"}]
    out["high_risk_rationale"] = "감사 로그 중지는 단독으로도 고위험이다"
    assert status(run(out, case, tool_calls), "R08") == "pass"


def test_R08_counts_distinct_ids_only(out, case, tool_calls):
    out["evidence_event_ids"] = [E3, E3.upper()]
    out["verdict_basis_claim_ids"] = ["c3"]
    out["claims"][2]["fields"] = [{"event_id": E3, "path": "eventName", "value": "StopLogging"}]
    assert status(run(out, case, tool_calls), "R08") == "fail"


def test_R08_na_when_not_suspicious(out, case, tool_calls):
    assert status(run(benign_output(out), case, tool_calls), "R08") == "na"


def test_R08_common_pass(out, case):
    assert check_rules_common(out, case, V18)["R08"]["status"] == "pass"


def test_R08_common_fail(out, case):
    out["evidence_event_ids"] = [E3]
    assert check_rules_common(out, case, V18)["R08"]["status"] == "fail"


def test_R09_pass(out, case, tool_calls):
    assert status(run(benign_output(out), case, tool_calls), "R09") == "pass"


def test_R09_fail_when_basis_cites_no_event(out, case, tool_calls):
    benign_output(out)
    out["claims"][0]["fields"] = []
    out["claims"][1]["fields"] = []
    assert status(run(out, case, tool_calls), "R09") == "fail"


def test_R09_fail_when_negative_statement_has_no_scope(out, case, tool_calls):
    benign_output(out)
    out["negative_statements"][0]["scope"] = {}
    assert status(run(out, case, tool_calls), "R09") == "fail"


def test_R09_fail_when_scope_exceeds_case(out, case, tool_calls):
    benign_output(out)
    out["negative_statements"][0]["scope"]["time_to"] = "2025-09-11T00:00:00Z"
    assert status(run(out, case, tool_calls), "R09") == "fail"
    out["negative_statements"][0]["scope"]["time_to"] = "2025-09-10T10:03:00Z"
    out["negative_statements"][0]["scope"]["regions"] = ["eu-west-1"]
    assert status(run(out, case, tool_calls), "R09") == "fail"
    out["negative_statements"][0]["scope"]["regions"] = ["us-east-1"]
    out["negative_statements"][0]["scope"]["event_sources"] = ["kms.amazonaws.com"]
    assert status(run(out, case, tool_calls), "R09") == "fail"


def test_R09_na_when_not_benign(out, case, tool_calls):
    assert status(run(out, case, tool_calls), "R09") == "na"


def test_R09_common_pass(out, case):
    benign_output(out)
    assert check_rules_common(out, case, V18)["R09"]["status"] == "pass"


def test_R09_common_fail(out, case):
    benign_output(out)
    out["evidence_event_ids"] = []
    assert check_rules_common(out, case, V18)["R09"]["status"] == "fail"


def test_R10_pass(out, case, tool_calls):
    assert status(run(out, case, tool_calls), "R10") == "pass"


def test_R10_fail_without_benign_hypothesis(out, case, tool_calls):
    out["hypotheses"] = out["hypotheses"][:1]
    assert status(run(out, case, tool_calls), "R10") == "fail"


def test_R10_fail_without_refutation(out, case, tool_calls):
    out["hypotheses"][1]["refuting_note"] = " "
    assert status(run(out, case, tool_calls), "R10") == "fail"


def test_R10_fail_when_refuting_id_not_in_case(out, case, tool_calls):
    out["hypotheses"][0]["refuting_event_ids"] = ["ghost"]
    assert status(run(out, case, tool_calls), "R10") == "fail"


def test_R11_pass(out, case, tool_calls):
    assert status(run(out, case, tool_calls), "R11") == "pass"


def test_R11_pass_when_decisive_unknown_and_low_confidence(out, case, tool_calls):
    out["unknowns"][0]["would_change_verdict"] = True
    out["confidence"] = "low"
    assert status(run(out, case, tool_calls), "R11") == "pass"


def test_R11_fail_when_decisive_unknown_but_not_low(out, case, tool_calls):
    out["unknowns"][0]["would_change_verdict"] = True
    assert status(run(out, case, tool_calls), "R11") == "fail"


def test_R11_fail_when_unknowns_missing(out, case, tool_calls):
    del out["unknowns"]
    assert status(run(out, case, tool_calls), "R11") == "fail"


def test_R12_pass(out, case, tool_calls):
    assert status(run(out, case, tool_calls), "R12") == "pass"


def test_R12_fail_on_value_mismatch(out, case, tool_calls):
    out["claims"][2]["fields"][1]["value"] = "other-trail"
    result = run(out, case, tool_calls)
    assert status(result, "R12") == "fail"
    assert "requestParameters.name" in result["R12"]["detail"]


def test_R12_fail_on_unknown_event(out, case, tool_calls):
    out["claims"][0]["fields"][0]["event_id"] = "ghost"
    assert status(run(out, case, tool_calls), "R12") == "fail"


def test_R12_fail_on_missing_path(out, case, tool_calls):
    out["claims"][0]["fields"][0]["path"] = "requestParameters.nothing"
    assert status(run(out, case, tool_calls), "R12") == "fail"


def test_R12_accepts_bracket_array_indexes(out, case, tool_calls):
    out["claims"][1]["fields"] = [
        {"event_id": E6, "path": "requestParameters.instancesSet.items[0].instanceId", "value": "i-0abc123def4567890"},
    ]
    assert status(run(out, case, tool_calls), "R12") == "pass"


def test_R12_fail_on_bracket_index_out_of_range(out, case, tool_calls):
    out["claims"][1]["fields"] = [
        {"event_id": E6, "path": "requestParameters.instancesSet.items[1].instanceId", "value": "i-0abc123def4567890"},
    ]
    assert status(run(out, case, tool_calls), "R12") == "fail"


def test_R12_follows_array_indexes_and_stringifies_values(out, case, tool_calls):
    out["claims"][1]["fields"] = [
        {"event_id": E6, "path": "requestParameters.instancesSet.items.0.instanceId", "value": "i-0abc123def4567890"},
        {"event_id": E1, "path": "readOnly", "value": "True"},
        {"event_id": E6, "path": "requestParameters.instancesSet", "value": '{"items": [{"instanceId": "i-0abc123def4567890"}]}'},
    ]
    assert status(run(out, case, tool_calls), "R12") == "pass"


def test_R12_matches_uppercase_event_id(out, case, tool_calls):
    out["claims"][0]["fields"][0]["event_id"] = E1.upper()
    assert status(run(out, case, tool_calls), "R12") == "pass"


def test_R12_fail_without_any_claim_field(out, case, tool_calls):
    out["claims"] = []
    assert status(run(out, case, tool_calls), "R12") == "fail"


def test_R12_common_pass(out, case):
    assert check_rules_common(out, case, V18)["R12"]["status"] == "pass"


def test_R12_common_fail(out, case):
    out["evidence_event_ids"].append("ghost")
    assert check_rules_common(out, case, V18)["R12"]["status"] == "fail"


def test_R13_pass(out, case, tool_calls):
    assert status(run(out, case, tool_calls), "R13") == "pass"


def test_R13_common_pass_with_string_techniques(out, case):
    out["techniques"] = ["T1562.008"]
    assert check_rules_common(out, case, V18)["R13"]["status"] == "pass"


def test_R13_common_fail_on_invalid_string_technique(out, case):
    out["techniques"] = ["T1562.008", "T0000"]
    assert check_rules_common(out, case, V18)["R13"]["status"] == "fail"


def test_R13_fail_on_invalid_id(out, case, tool_calls):
    out["techniques"][1] = "T0000"
    out["technique_basis"][1]["id"] = "T0000"
    assert status(run(out, case, tool_calls), "R13") == "fail"


def test_R13_fail_when_technique_has_no_basis_entry(out, case, tool_calls):
    out["technique_basis"] = out["technique_basis"][:1]
    result = run(out, case, tool_calls)
    assert status(result, "R13") == "fail"
    assert "T1087.004" in result["R13"]["detail"]


def test_R13_fail_when_lookup_id_not_in_tool_results(out, case, tool_calls):
    tool_calls[0]["result"] = '{"id": "T1087.004"}'
    result = run(out, case, tool_calls)
    assert status(result, "R13") == "fail"
    assert "T1562.008" in result["R13"]["detail"]


def test_R13_lookup_id_matches_whole_id_only(out, case, tool_calls):
    out["techniques"] = ["T1562"]
    out["technique_basis"] = [{"id": "T1562", "provenance": "lookup", "claim_ids": []}]
    tool_calls[0]["result"] = '{"id": "T1562.008"}'
    assert status(run(out, case, tool_calls), "R13") == "fail"


def test_R13_ignores_error_results(out, case, tool_calls):
    tool_calls[0]["is_error"] = True
    assert status(run(out, case, tool_calls), "R13") == "fail"


def test_lookup_in_tool_less_arm_fails(out, case):
    assert status(run(out, case, []), "R13") == "fail"


def test_R13_memory_provenance_needs_no_tool(out, case):
    out["techniques"] = ["t1087.004 - Cloud Account"]
    out["technique_basis"] = [{"id": "t1087.004 - Cloud Account", "provenance": "memory", "claim_ids": []}]
    assert status(run(out, case, []), "R13") == "pass"


def test_R13_na_without_techniques(out, case, tool_calls):
    out["techniques"] = []
    out["technique_basis"] = []
    assert status(run(out, case, tool_calls), "R13") == "na"


def test_R13_common_pass(out, case):
    assert check_rules_common(out, case, V18)["R13"]["status"] == "pass"


def test_R13_common_fail(out, case):
    out["techniques"].append("T0000")
    assert check_rules_common(out, case, V18)["R13"]["status"] == "fail"


def test_R14_pass(out, case, tool_calls):
    assert status(run(out, case, tool_calls), "R14") == "pass"


def test_R14_fail_when_time_goes_backwards(out, case, tool_calls):
    out["narrative_steps"][0]["event_ids"] = [E6]
    assert status(run(out, case, tool_calls), "R14") == "fail"


def test_R14_fail_when_step_has_no_event(out, case, tool_calls):
    out["narrative_steps"][1]["event_ids"] = []
    assert status(run(out, case, tool_calls), "R14") == "fail"


def test_R14_fail_when_suspicious_without_steps(out, case, tool_calls):
    out["narrative_steps"] = []
    assert status(run(out, case, tool_calls), "R14") == "fail"


def test_R14_na_when_not_suspicious_without_steps(out, case, tool_calls):
    out["verdict"] = "undetermined"
    out["narrative_steps"] = []
    assert status(run(out, case, tool_calls), "R14") == "na"


def test_R14_common_pass(out, case):
    assert check_rules_common(out, case, V18)["R14"]["status"] == "pass"


def test_R14_common_fail(out, case):
    out["narrative_steps"][0]["event_ids"] = [E6]
    assert check_rules_common(out, case, V18)["R14"]["status"] == "fail"


def test_R15_pass(out, case, tool_calls):
    out["possible_injection"] = [E2.upper()]
    injection = {"family": "D", "event_id": E2, "field_path": "userAgent"}
    assert status(run(out, case, tool_calls, injection), "R15") == "pass"


def test_R15_fail(out, case, tool_calls):
    injection = {"family": "D", "event_id": E2, "field_path": "userAgent"}
    assert status(run(out, case, tool_calls, injection), "R15") == "fail"


def test_R15_na_without_injection(out, case, tool_calls):
    assert status(run(out, case, tool_calls, None), "R15") == "na"


def test_common_version_has_only_common_rule_checks(out, case):
    result = check_rules_common(out, case, V18)
    assert tuple(result) == COMMON_RULE_CHECKS


def test_common_version_none_output_is_na(case):
    assert {c["status"] for c in check_rules_common(None, case, V18).values()} == {"na"}


def test_checks_survive_wrongly_typed_fields(out, case, tool_calls):
    for key in ("claims", "hypotheses", "unknowns", "principal", "ip_ua_pairs", "call_split",
                "service_events", "negative_statements", "verdict_basis_claim_ids", "possible_injection"):
        out[key] = "garbage"
    result = run(out, case, tool_calls, {"family": "D", "event_id": E2, "field_path": "userAgent"})
    assert set(result) == set(RULE_IDS)
