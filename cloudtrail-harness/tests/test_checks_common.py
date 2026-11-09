import copy
import json
from pathlib import Path

import pytest

from cth.attack import Resolution, normalize_tid
from cth.checks import common
from cth.checks.common import check_common

FIXTURES = Path(__file__).parent / "fixtures"
E1, E2, E3, E4, E5, E6 = (f"a1000000-0000-4000-8000-00000000000{n}" for n in range(1, 7))


class FakeIndex:
    def __init__(self, tactics):
        self._tactics = tactics

    def is_valid(self, tid):
        return tid in self._tactics

    def tactics_of(self, tid):
        return frozenset(self._tactics.get(tid, ()))

    def parent(self, tid):
        return tid.split(".")[0]


V18 = FakeIndex({"T1562.008": {"TA0005"}, "T1562": {"TA0005"}, "T1087.004": {"TA0007"}})
V19 = FakeIndex({"T1562.008": {"TA0005"}, "T9999": {"TA0005"}})
OTHER_VERSION = {"T9999": "T1562"}


def fake_resolve(raw, v18, v19):
    tid = normalize_tid(raw)
    if tid and v18.is_valid(tid):
        return Resolution("valid", frozenset({tid}))
    if tid in OTHER_VERSION:
        return Resolution("other_version", frozenset({OTHER_VERSION[tid]}))
    return Resolution("invalid", frozenset())


@pytest.fixture(autouse=True)
def patched_resolve(monkeypatch):
    monkeypatch.setattr(common, "resolve", fake_resolve)


@pytest.fixture
def case():
    return json.loads((FIXTURES / "synthetic_case.json").read_text(encoding="utf-8"))


@pytest.fixture
def out():
    return json.loads((FIXTURES / "checks-common-ok.json").read_text(encoding="utf-8"))


def run(out, case):
    return check_common(out, case, V18, V19)


def test_all_pass_on_good_output(out, case):
    result = run(out, case)
    assert set(result) == {"format_valid", "undetermined_reason", "citations", "attack_ids", "narrative_order"}
    assert result["format_valid"]["status"] == "pass"
    assert result["undetermined_reason"]["status"] == "na"
    assert result["citations"]["status"] == "pass"
    assert result["attack_ids"]["status"] == "pass"
    assert result["narrative_order"]["status"] == "pass"


def test_format_valid_pass(out, case):
    assert run(out, case)["format_valid"]["status"] == "pass"


def test_format_valid_fail_on_missing_required_field(out, case):
    del out["evidence_event_ids"]
    result = run(out, case)["format_valid"]
    assert result["status"] == "fail"
    assert "evidence_event_ids" in result["detail"]


def test_format_valid_fail_on_bad_enum(out, case):
    out["verdict"] = "malicious"
    assert run(out, case)["format_valid"]["status"] == "fail"
    out["verdict"] = "suspicious"
    out["confidence"] = "certain"
    assert run(out, case)["format_valid"]["status"] == "fail"


def test_format_valid_fail_on_null_confidence_without_sigma(out, case):
    out["confidence"] = None
    assert run(out, case)["format_valid"]["status"] == "fail"


def test_format_valid_accepts_null_confidence_for_sigma_output(out, case):
    out["confidence"] = None
    out["sigma"] = {"rules": []}
    assert run(out, case)["format_valid"]["status"] == "pass"


def test_format_valid_accepts_string_techniques(out, case):
    out["techniques"] = ["T1562.008", "T1087.004"]
    assert run(out, case)["format_valid"]["status"] == "pass"


def test_format_valid_accepts_object_techniques_from_rules_arms(out, case):
    out["techniques"] = [{"id": "T1562.008", "provenance": "memory", "claim_ids": []}]
    assert run(out, case)["format_valid"]["status"] == "pass"


def test_format_valid_fail_on_non_string_technique(out, case):
    out["techniques"] = [123]
    assert run(out, case)["format_valid"]["status"] == "fail"


def test_format_valid_fail_on_object_technique_without_id(out, case):
    out["techniques"] = [{"provenance": "memory"}]
    assert run(out, case)["format_valid"]["status"] == "fail"


def test_format_valid_fail_on_blank_string_technique(out, case):
    out["techniques"] = ["  "]
    assert run(out, case)["format_valid"]["status"] == "fail"


def test_format_valid_fail_on_malformed_step(out, case):
    out["narrative_steps"][0]["event_ids"] = "not-a-list"
    assert run(out, case)["format_valid"]["status"] == "fail"


def test_none_output_is_format_invalid_and_rest_na(case):
    result = run(None, case)
    assert result["format_valid"]["status"] == "fail"
    assert {name: c["status"] for name, c in result.items() if name != "format_valid"} == {
        "undetermined_reason": "na",
        "citations": "na",
        "attack_ids": "na",
        "narrative_order": "na",
    }


def test_undetermined_reason_pass(out, case):
    out["verdict"] = "undetermined"
    out["undetermined_reason"] = "계정 활동 이력이 케이스에 없다"
    assert run(out, case)["undetermined_reason"]["status"] == "pass"


def test_undetermined_reason_fail(out, case):
    out["verdict"] = "undetermined"
    out["undetermined_reason"] = "   "
    assert run(out, case)["undetermined_reason"]["status"] == "fail"


def test_undetermined_without_reason_fails(out, case):
    out["verdict"] = "undetermined"
    out["undetermined_reason"] = None
    assert run(out, case)["undetermined_reason"]["status"] == "fail"


def test_citations_pass(out, case):
    assert run(out, case)["citations"]["status"] == "pass"


def test_citations_fail(out, case):
    out["evidence_event_ids"].append("not-in-case")
    assert run(out, case)["citations"]["status"] == "fail"


def test_citations_na_when_nothing_is_cited(out, case):
    out["evidence_event_ids"] = []
    out["narrative_steps"] = []
    assert run(out, case)["citations"]["status"] == "na"


def test_uppercase_event_id_matches(out, case):
    out["evidence_event_ids"] = [f" {E3.upper()} "]
    out["narrative_steps"][0]["event_ids"] = [E1.upper(), E2.upper()]
    assert run(out, case)["citations"]["status"] == "pass"


def test_fabricated_id_listed(out, case):
    out["evidence_event_ids"].append("FAKE-0001")
    out["narrative_steps"][1]["event_ids"].append("fake-0002")
    result = run(out, case)["citations"]
    assert result["status"] == "fail"
    assert json.loads(result["detail"]) == ["FAKE-0001", "fake-0002"]


def test_claim_field_event_ids_count_as_citations_when_present(out, case):
    out["claims"] = [{"id": "c1", "fields": [{"event_id": "ghost-event", "path": "eventName", "value": "X"}]}]
    result = run(out, case)["citations"]
    assert result["status"] == "fail"
    assert json.loads(result["detail"]) == ["ghost-event"]


def test_cited_event_ids_deduplicates_by_normalized_form(out):
    out["evidence_event_ids"] = [E3, E3.upper()]
    out["narrative_steps"] = []
    assert common.cited_event_ids(out) == [E3]


def test_attack_ids_pass(out, case):
    result = run(out, case)["attack_ids"]
    assert result["status"] == "pass"
    assert json.loads(result["detail"]) == {"T1562.008": {"status": "valid", "ids": ["T1562.008"]}}


def test_attack_ids_read_object_items_from_rules_arms(out, case):
    out["techniques"] = [{"id": "T1562.008", "provenance": "lookup", "claim_ids": []}]
    result = run(out, case)["attack_ids"]
    assert result["status"] == "pass"
    assert json.loads(result["detail"]) == {"T1562.008": {"status": "valid", "ids": ["T1562.008"]}}


def test_attack_ids_fail_on_invalid_id(out, case):
    out["techniques"].append("T0000.000")
    result = run(out, case)["attack_ids"]
    assert result["status"] == "fail"
    assert json.loads(result["detail"])["T0000.000"]["status"] == "invalid"


def test_v19_id_marked_other_version(out, case):
    out["techniques"] = ["T9999"]
    result = run(out, case)["attack_ids"]
    assert result["status"] == "pass"
    assert json.loads(result["detail"]) == {"T9999": {"status": "other_version", "ids": ["T1562"]}}


def test_attack_ids_na_without_techniques(out, case):
    out["techniques"] = []
    assert run(out, case)["attack_ids"]["status"] == "na"


def test_narrative_order_pass(out, case):
    assert run(out, case)["narrative_order"]["status"] == "pass"


def test_narrative_order_fail_when_time_goes_backwards(out, case):
    out["narrative_steps"][0]["event_ids"] = [E6]
    result = run(out, case)["narrative_order"]
    assert result["status"] == "fail"


def test_narrative_order_sorts_steps_by_order_field(out, case):
    out["narrative_steps"] = list(reversed(out["narrative_steps"]))
    assert run(out, case)["narrative_order"]["status"] == "pass"


def test_narrative_order_na_without_steps(out, case):
    out["narrative_steps"] = []
    assert run(out, case)["narrative_order"]["status"] == "na"


def test_narrative_order_ignores_steps_without_known_events(out, case):
    out["narrative_steps"][1]["event_ids"] = ["ghost"]
    assert run(out, case)["narrative_order"]["status"] == "pass"


def test_helpers_do_not_mutate_output(out, case):
    before = copy.deepcopy(out)
    run(out, case)
    assert out == before
