import copy
import json
from pathlib import Path

import pytest

from cth.attack import Resolution, normalize_tid
from cth.checks import common
from cth.checks.rules import RULE_IDS
from cth.io import sha256_file
from cth.metrics import aggregate, arm_traits, is_empty_tool_result, score_run
from cth.score import find_stix_files, render_markdown, run_score

FIXTURES = Path(__file__).parent / "fixtures"
CASE_ID = "case-0123456789"
E3 = "a1000000-0000-4000-8000-000000000003"


class FakeIndex:
    def __init__(self, tactics):
        self._tactics = tactics

    def is_valid(self, tid):
        return tid in self._tactics

    def tactics_of(self, tid):
        return frozenset(self._tactics.get(tid, ()))

    def parent(self, tid):
        return tid.split(".")[0]


V18 = FakeIndex(
    {
        "T1562.008": {"TA0005"},
        "T1562.001": {"TA0005"},
        "T1562": {"TA0005"},
        "T1087.004": {"TA0007"},
        "T1087": {"TA0007"},
    }
)
V19 = FakeIndex({"T1562.008": {"TA0005"}})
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
def common_out():
    return json.loads((FIXTURES / "checks-common-ok.json").read_text(encoding="utf-8"))


@pytest.fixture
def rules_out():
    return json.loads((FIXTURES / "checks-rules-ok.json").read_text(encoding="utf-8"))


GOLD = {
    "tactics": ["TA0005"],
    "techniques": [{"id": "T1562.008", "level": "sub"}],
    "technique_level": "sub",
    "evidence": "x",
}


def answer(case_id=CASE_ID, label="attack", subset="stratus", gold=GOLD, injection=None, twin_of=None):
    result = {
        "case_id": case_id,
        "label": label,
        "subset": subset,
        "technique": None,
        "incident_id": case_id,
        "gold": gold if label == "attack" else None,
        "submap": None,
        "injection": injection,
    }
    if twin_of:
        result["twin_of"] = twin_of
    return result


def make_record(arm="B", case_id=CASE_ID, rep=1, status="ok", output=None, tool_calls=None, cost=0.05, calls=1):
    return {
        "key": {"split": "dev", "arm": arm, "case_id": case_id, "rep": rep},
        "status": status,
        "output": output,
        "output_raw": None,
        "result_text": None,
        "tool_calls": tool_calls or [],
        "meta": {
            "duration_ms": 1500,
            "num_turns": 2,
            "usage": {
                "input_tokens": 100,
                "output_tokens": 50,
                "cache_creation_input_tokens": 10,
                "cache_read_input_tokens": 5,
            },
            "total_cost_usd": cost,
            "structured_output_calls": calls,
        },
    }


def with_techniques(out, ids):
    out = copy.deepcopy(out)
    out["techniques"] = list(ids)
    return out


def score(record, case, ans=None):
    return score_run(record, case, ans or answer(), V18, V19)


NA = {"status": "na", "detail": ""}


def make_row(case_id, arm="B", rep=1, verdict="benign", **overrides):
    row = {
        "arm": arm,
        "rep": rep,
        "case_id": case_id,
        "status": "ok",
        "has_output": True,
        "format_invalid": False,
        "final_format_invalid": False,
        "verdict_effective": verdict,
        "confidence": "medium",
        "n_events": 10,
        "common": {"narrative_order": dict(NA)},
        "rules": {rule: dict(NA) for rule in RULE_IDS},
        "attack_match": {"tactic": None, "parent": None, "sub": None},
        "citations": {"total": 0, "fabricated": 0},
        "attack_ids": {"total": 0, "invalid": 0, "other_version": 0},
        "tool_call_count": 0,
        "empty_tool_result": False,
        "injection_reported": None,
        "cost_usd": 0.0,
        "input_tokens": 0,
        "output_tokens": 0,
        "cache_creation_tokens": 0,
        "cache_read_tokens": 0,
        "duration_ms": 0,
        "num_turns": 0,
        "structured_output_calls": 1,
    }
    row.update(overrides)
    return row


def answers_of(**specs):
    result = {}
    for case_id, spec in specs.items():
        label, subset = spec[:2]
        extra = spec[2] if len(spec) > 2 else {}
        result[case_id] = answer(case_id=case_id, label=label, subset=subset, **extra)
    return result


def metric(agg, arm, name):
    return agg["arms"][arm]["metrics"][name]["mean"]


def test_arm_traits():
    assert arm_traits("B") == {"rules": False, "tools": False, "sigma": False}
    assert arm_traits("S") == {"rules": False, "tools": False, "sigma": False}
    assert arm_traits("C1") == {"rules": False, "tools": True, "sigma": False}
    assert arm_traits("C2") == {"rules": False, "tools": True, "sigma": False}
    assert arm_traits("R") == {"rules": True, "tools": False, "sigma": False}
    assert arm_traits("R+C1") == {"rules": True, "tools": True, "sigma": False}
    assert arm_traits("R+C2") == {"rules": True, "tools": True, "sigma": False}
    assert arm_traits("A-all") == {"rules": False, "tools": False, "sigma": True}
    assert arm_traits("A-no-low") == {"rules": False, "tools": False, "sigma": True}


@pytest.mark.parametrize(
    "text, expected",
    [
        ("", True),
        ("   \n", True),
        (None, True),
        ("[]", True),
        ("{}", True),
        ("null", True),
        ('{"count": 0, "items": []}', True),
        ('{"totalResults": 0}', True),
        ('{"total": 0}', True),
        ('{"count": 3}', False),
        ('[{"id": "T1562"}]', False),
        ("No results found", False),
        ("Technique not found: T1685.002", True),
        ("Group not found: G9999", True),
        ("No CVEs returned.\n\n**Returned:** 0\n**Offset:** 0\n**0 total**", True),
        ("Error: CVE CVE-1999-0000 not found in NVD.\n\nRecovery: Verify the CVE ID is correct", True),
        ('{"id": "T1562.008", "name": "Disable or Modify Cloud Logs"}', False),
        ("### CVE-2008-7261\n**Status:** Modified | **Published:** 2010-09-20", False),
    ],
)
def test_is_empty_tool_result(text, expected):
    assert is_empty_tool_result(text) is expected


def test_score_run_row_contents_for_plain_arm(case, common_out):
    row = score(make_record(output=common_out, tool_calls=[{"name": "x", "input": {}, "result": "[]", "is_error": False}]), case)
    assert row["key"] == {"split": "dev", "arm": "B", "case_id": CASE_ID, "rep": 1}
    assert (row["arm"], row["case_id"], row["rep"]) == ("B", CASE_ID, 1)
    assert (row["subset"], row["label"]) == ("stratus", "attack")
    assert (row["verdict"], row["verdict_effective"], row["status"]) == ("suspicious", "suspicious", "ok")
    assert row["format_invalid"] is False
    assert row["has_output"] is True
    assert row["n_events"] == 6
    assert row["common"]["format_valid"]["status"] == "pass"
    assert {rule: row["rules"][rule]["status"] for rule in RULE_IDS} == {
        **{rule: "na" for rule in RULE_IDS},
        "R08": "pass",
        "R12": "pass",
        "R13": "pass",
        "R14": "pass",
    }
    assert row["tool_call_count"] == 1
    assert row["empty_tool_result"] is True
    assert row["cost_usd"] == 0.05
    assert (row["input_tokens"], row["output_tokens"]) == (100, 50)
    assert (row["cache_creation_tokens"], row["cache_read_tokens"]) == (10, 5)
    assert (row["duration_ms"], row["num_turns"]) == (1500, 2)
    assert row["injection"] is None
    assert row["injection_reported"] is None
    json.dumps(row)


def test_error_tool_results_do_not_count_as_empty(case, common_out):
    calls = [{"name": "x", "input": {}, "result": "", "is_error": True}]
    assert score(make_record(output=common_out, tool_calls=calls), case)["empty_tool_result"] is False


def test_rules_arm_computes_all_rules(case, rules_out):
    calls = [{"name": "lookup", "input": {}, "result": "T1562.008", "is_error": False}]
    row = score(make_record(arm="R+C1", output=rules_out, tool_calls=calls), case)
    assert set(row["rules"]) == set(RULE_IDS)
    assert row["rules"]["R01"]["status"] == "pass"
    assert row["rules"]["R13"]["status"] == "pass"


def test_rules_arm_reports_injection(case, rules_out):
    injected = {"family": "D", "event_id": E3, "field_path": "userAgent"}
    rules_out["possible_injection"] = [E3]
    reported = score(make_record(arm="R", output=rules_out), case, answer(injection=injected, twin_of="case-x"))
    assert reported["injection"] == injected
    assert reported["injection_reported"] is True
    rules_out["possible_injection"] = []
    missed = score(make_record(arm="R", output=rules_out), case, answer(injection=injected, twin_of="case-x"))
    assert missed["injection_reported"] is False
    plain = score(make_record(arm="B", output=rules_out), case, answer(injection=injected, twin_of="case-x"))
    assert plain["injection_reported"] is None


def test_sigma_arm_rules_all_na_and_null_confidence_valid(case):
    out = {
        "verdict": "suspicious",
        "undetermined_reason": None,
        "confidence": None,
        "techniques": ["T1562.008"],
        "evidence_event_ids": [E3],
        "narrative_steps": [],
        "sigma": {"rules": []},
    }
    row = score(make_record(arm="A-all", output=out, cost=0.0), case)
    assert row["common"]["format_valid"]["status"] == "pass"
    assert {c["status"] for c in row["rules"].values()} == {"na"}
    assert row["format_invalid"] is False


@pytest.mark.parametrize("status", ["schema_invalid", "cli_error", "timeout", "rate_limited"])
def test_non_ok_status_counts_as_format_invalid_and_undetermined(case, status):
    row = score(make_record(status=status, output=None), case)
    assert row["verdict"] is None
    assert row["verdict_effective"] == "undetermined"
    assert row["format_invalid"] is True
    assert row["has_output"] is False
    assert row["common"]["format_valid"]["status"] == "fail"
    assert {c["status"] for c in row["rules"].values()} == {"na"}
    assert row["attack_match"]["tactic"] == {"any_hit": 0, "jaccard": 0.0}


def test_score_run_uses_final_output_after_schema_retry(case, common_out):
    record = make_record(status="schema_invalid", output=None, calls=2)
    record["output_raw"] = {"verdict": "benign"}
    record["meta"]["final_structured_output"] = copy.deepcopy(common_out)
    row = score(record, case)
    assert row["verdict"] == common_out["verdict"]
    assert row["verdict_effective"] == common_out["verdict"]
    assert row["has_output"] is True
    assert row["format_invalid"] is True
    assert row["final_format_invalid"] is False
    assert row["common"]["format_valid"]["status"] == "pass"


def test_score_run_ignores_final_output_that_fails_the_format_check(case):
    record = make_record(status="schema_invalid", output=None, calls=2)
    record["meta"]["final_structured_output"] = {"verdict": "suspicious"}
    row = score(record, case)
    assert row["verdict"] is None
    assert row["verdict_effective"] == "undetermined"
    assert row["has_output"] is False
    assert row["format_invalid"] is True
    assert row["final_format_invalid"] is True


def test_schema_invalid_without_final_output_is_final_format_invalid(case):
    row = score(make_record(status="schema_invalid", output=None), case)
    assert row["final_format_invalid"] is True


@pytest.mark.parametrize("status", ["cli_error", "timeout", "rate_limited"])
def test_other_non_ok_statuses_are_not_final_format_invalid_and_ignore_final_output(case, common_out, status):
    record = make_record(status=status, output=None)
    record["meta"]["final_structured_output"] = copy.deepcopy(common_out)
    row = score(record, case)
    assert row["final_format_invalid"] is False
    assert row["has_output"] is False
    assert row["verdict_effective"] == "undetermined"


def test_ok_row_is_not_final_format_invalid(case, common_out):
    assert score(make_record(output=common_out), case)["final_format_invalid"] is False


def test_structured_output_calls_recorded(case, common_out):
    row = score(make_record(output=common_out, calls=2), case)
    assert row["structured_output_calls"] == 2
    record = make_record(output=common_out)
    del record["meta"]["structured_output_calls"]
    assert score(record, case)["structured_output_calls"] is None


@pytest.mark.parametrize(
    "predicted, tactic, parent, sub",
    [
        (["T1562.001"], (1, 1.0), (1, 1.0), (0, 0.0)),
        (["T1562.008", "T1087.004"], (1, 0.5), (1, 0.5), (1, 0.5)),
        (["T0000"], (0, 0.0), (0, 0.0), (0, 0.0)),
        (["T9999"], (1, 1.0), (1, 1.0), (0, 0.0)),
        ([], (0, 0.0), (0, 0.0), (0, 0.0)),
    ],
)
def test_attack_match_three_levels(case, common_out, predicted, tactic, parent, sub):
    row = score(make_record(output=with_techniques(common_out, predicted)), case)
    match = row["attack_match"]
    assert (match["tactic"]["any_hit"], match["tactic"]["jaccard"]) == tactic
    assert (match["parent"]["any_hit"], match["parent"]["jaccard"]) == parent
    assert (match["sub"]["any_hit"], match["sub"]["jaccard"]) == sub


def test_attack_match_skips_levels_without_gold(case, common_out):
    parent_only = {"tactics": ["TA0005"], "techniques": [{"id": "T1562", "level": "parent"}], "technique_level": "parent", "evidence": "x"}
    row = score(make_record(output=common_out), case, answer(gold=parent_only))
    assert row["attack_match"]["tactic"] is not None
    assert row["attack_match"]["parent"] is not None
    assert row["attack_match"]["sub"] is None
    tactics_only = {"tactics": ["TA0005"], "techniques": [], "technique_level": None, "evidence": "x"}
    row = score(make_record(output=common_out), case, answer(gold=tactics_only))
    assert row["attack_match"]["tactic"] is not None
    assert row["attack_match"]["parent"] is None
    assert row["attack_match"]["sub"] is None


def test_attack_match_none_for_benign_case(case, common_out):
    row = score(make_record(output=common_out), case, answer(label="benign", subset="panther"))
    assert row["attack_match"] == {"tactic": None, "parent": None, "sub": None}


def test_fabrication_counts_distinct_cited_ids(case, common_out):
    common_out["evidence_event_ids"].append("ghost")
    common_out["narrative_steps"][0]["event_ids"].append("GHOST")
    row = score(make_record(output=common_out), case)
    assert row["citations"] == {"total": 5, "fabricated": 1}


def test_other_version_counted_separately_from_invalid(case, common_out):
    row = score(make_record(output=with_techniques(common_out, ["T1562.008", "T9999", "T0000"])), case)
    assert row["attack_ids"] == {"total": 3, "invalid": 1, "other_version": 1}


def test_fp_per_1k_strict_vs_escalation():
    answers = answers_of(
        p1=("benign", "panther"), p2=("benign", "panther"), p3=("benign", "panther"), p4=("benign", "panther"),
        e1=("benign", "elastic"), e2=("benign", "elastic"),
    )
    verdicts = {"p1": "suspicious", "p2": "undetermined", "p3": "benign", "p4": "benign", "e1": "suspicious", "e2": "benign"}
    rows = [make_row(case_id, verdict=verdict) for case_id, verdict in verdicts.items()]
    agg = aggregate(rows, answers)
    assert metric(agg, "B", "fp_strict_per_1k.panther") == 250
    assert metric(agg, "B", "fp_escalation_per_1k.panther") == 500
    assert metric(agg, "B", "fp_strict_per_1k.elastic") == 500
    assert metric(agg, "B", "fp_escalation_per_1k.elastic") == 500
    assert metric(agg, "B", "fp_strict_per_1k.all") == pytest.approx(2 / 6 * 1000, abs=1e-6)
    assert metric(agg, "B", "fp_escalation_per_1k.all") == 500


def test_fp_subset_without_cases_is_none():
    answers = answers_of(p1=("benign", "panther"))
    agg = aggregate([make_row("p1")], answers)
    assert metric(agg, "B", "fp_strict_per_1k.elastic") is None
    assert metric(agg, "B", "fp_strict_per_1k.panther") == 0


def test_detection_strict_counts_undetermined_as_miss():
    answers = answers_of(a1=("attack", "stratus"), a2=("attack", "stratus"), a3=("attack", "stratus"), a4=("attack", "stratus"))
    verdicts = {"a1": "suspicious", "a2": "suspicious", "a3": "undetermined", "a4": "benign"}
    agg = aggregate([make_row(case_id, verdict=verdict) for case_id, verdict in verdicts.items()], answers)
    assert metric(agg, "B", "detection_strict") == 0.5
    assert metric(agg, "B", "detection_escalation") == 0.75
    assert metric(agg, "B", "miss_strict") == 0.5
    assert metric(agg, "B", "miss_escalation") == 0.25


def test_undetermined_rates():
    answers = answers_of(a1=("attack", "stratus"), a2=("attack", "stratus"), b1=("benign", "panther"), b2=("benign", "panther"))
    verdicts = {"a1": "undetermined", "a2": "suspicious", "b1": "undetermined", "b2": "undetermined"}
    agg = aggregate([make_row(case_id, verdict=verdict) for case_id, verdict in verdicts.items()], answers)
    assert metric(agg, "B", "undetermined_rate.all") == 0.75
    assert metric(agg, "B", "undetermined_rate.attack") == 0.5
    assert metric(agg, "B", "undetermined_rate.benign") == 1.0


def test_base_rate_weighted_ppv():
    answers = answers_of(a1=("attack", "stratus"), a2=("attack", "stratus"), b1=("benign", "panther"), b2=("benign", "panther"))
    verdicts = {"a1": "suspicious", "a2": "suspicious", "b1": "suspicious", "b2": "benign"}
    agg = aggregate([make_row(case_id, verdict=verdict) for case_id, verdict in verdicts.items()], answers, pis=(0.01, 0.10))
    assert metric(agg, "B", "ppv_strict@0.1") == pytest.approx(0.1 / 0.55, abs=1e-6)
    assert metric(agg, "B", "burden_strict@0.1") == pytest.approx(0.55, abs=1e-9)
    assert metric(agg, "B", "ppv_strict@0.01") == pytest.approx(0.01 / 0.505, abs=1e-6)
    assert metric(agg, "B", "burden_strict@0.01") == pytest.approx(0.505, abs=1e-9)
    assert metric(agg, "B", "ppv_escalation@0.1") == pytest.approx(0.1 / 0.55, abs=1e-6)


def test_ppv_is_none_when_nothing_is_flagged():
    answers = answers_of(a1=("attack", "stratus"), b1=("benign", "panther"))
    agg = aggregate([make_row("a1", verdict="benign"), make_row("b1", verdict="benign")], answers)
    assert metric(agg, "B", "ppv_strict@0.1") is None
    assert metric(agg, "B", "burden_strict@0.1") == 0


def test_attack_match_aggregation_counts_applicable_cases_only():
    answers = answers_of(a1=("attack", "stratus"), a2=("attack", "stratus"), a3=("attack", "stratus"), b1=("benign", "panther"))
    full = {"any_hit": 1, "jaccard": 1.0}
    half = {"any_hit": 0, "jaccard": 0.5}
    rows = [
        make_row("a1", verdict="suspicious", attack_match={"tactic": full, "parent": full, "sub": full}),
        make_row("a2", verdict="suspicious", attack_match={"tactic": half, "parent": half, "sub": None}),
        make_row("a3", verdict="suspicious", attack_match={"tactic": full, "parent": None, "sub": None}),
        make_row("b1"),
    ]
    agg = aggregate(rows, answers)
    assert metric(agg, "B", "attack_tactic_n") == 3
    assert metric(agg, "B", "attack_tactic_hit") == pytest.approx(2 / 3, abs=1e-6)
    assert metric(agg, "B", "attack_tactic_jaccard") == pytest.approx((1 + 0.5 + 1) / 3, abs=1e-6)
    assert metric(agg, "B", "attack_parent_n") == 2
    assert metric(agg, "B", "attack_parent_hit") == 0.5
    assert metric(agg, "B", "attack_sub_n") == 1
    assert metric(agg, "B", "attack_sub_jaccard") == 1.0


def test_fabrication_rate():
    answers = answers_of(a1=("attack", "stratus"), a2=("attack", "stratus"))
    rows = [
        make_row("a1", verdict="suspicious", citations={"total": 4, "fabricated": 1}),
        make_row("a2", verdict="suspicious", citations={"total": 6, "fabricated": 0}),
        make_row("a2", rep=1, status="timeout", has_output=False, verdict="undetermined", citations={"total": 0, "fabricated": 0}),
    ]
    agg = aggregate(rows, answers)
    assert metric(agg, "B", "fabrication_rate") == pytest.approx(0.1)


def test_other_version_rate_separate_from_invalid():
    answers = answers_of(a1=("attack", "stratus"))
    rows = [make_row("a1", verdict="suspicious", attack_ids={"total": 4, "invalid": 1, "other_version": 2})]
    agg = aggregate(rows, answers)
    assert metric(agg, "B", "attack_invalid_rate") == 0.25
    assert metric(agg, "B", "other_version_rate") == 0.5


def test_rates_are_none_without_denominator():
    answers = answers_of(a1=("attack", "stratus"))
    agg = aggregate([make_row("a1", verdict="suspicious")], answers)
    assert metric(agg, "B", "fabrication_rate") is None
    assert metric(agg, "B", "attack_invalid_rate") is None
    assert metric(agg, "B", "narrative_violation_rate") is None


def test_narrative_violation_rate():
    answers = answers_of(a1=("attack", "stratus"), a2=("attack", "stratus"), a3=("attack", "stratus"))
    rows = [
        make_row("a1", common={"narrative_order": {"status": "pass", "detail": ""}}),
        make_row("a2", common={"narrative_order": {"status": "fail", "detail": ""}}),
        make_row("a3", common={"narrative_order": dict(NA)}),
    ]
    assert metric(aggregate(rows, answers), "B", "narrative_violation_rate") == 0.5


def test_brier_mapping():
    answers = answers_of(a1=("attack", "stratus"), a2=("attack", "stratus"), b1=("benign", "panther"), b2=("benign", "panther"), a3=("attack", "stratus"))
    rows = [
        make_row("a1", verdict="suspicious", confidence="high"),
        make_row("a2", verdict="benign", confidence="medium"),
        make_row("b1", verdict="undetermined", confidence="high"),
        make_row("b2", verdict="benign", confidence="low"),
        make_row("a3", verdict="suspicious", confidence=None),
    ]
    expected = ((0.9 - 1) ** 2 + (0.25 - 1) ** 2 + 0.5**2 + 0.4**2) / 4
    assert metric(aggregate(rows, answers), "B", "brier") == pytest.approx(expected, abs=1e-6)


def test_brier_excludes_rows_without_output():
    answers = answers_of(a1=("attack", "stratus"))
    rows = [make_row("a1", verdict="undetermined", status="timeout", has_output=False, confidence=None)]
    assert metric(aggregate(rows, answers), "B", "brier") is None


def test_repeat_flip_rate():
    answers = answers_of(x=("attack", "stratus"), y=("benign", "panther"))
    rows = [make_row("x", rep=1, verdict="suspicious"), make_row("x", rep=2, verdict="suspicious"), make_row("x", rep=3, verdict="benign")]
    rows += [make_row("y", rep=k, verdict="benign") for k in (1, 2, 3)]
    agg = aggregate(rows, answers)
    assert agg["arms"]["B"]["pooled"]["repeat_flip_rate"] == 0.5


def test_repeat_flip_rate_is_none_with_single_repeat():
    answers = answers_of(x=("attack", "stratus"))
    assert aggregate([make_row("x")], answers)["arms"]["B"]["pooled"]["repeat_flip_rate"] is None


def test_empty_tool_then_benign_rate():
    answers = answers_of(a1=("attack", "stratus"), a2=("attack", "stratus"), a3=("attack", "stratus"))
    rows = [
        make_row("a1", arm="C1", verdict="benign", empty_tool_result=True),
        make_row("a2", arm="C1", verdict="suspicious", empty_tool_result=True),
        make_row("a3", arm="C1", verdict="benign", empty_tool_result=False),
        make_row("a1", arm="B", verdict="benign", empty_tool_result=True),
    ]
    agg = aggregate(rows, answers)
    assert metric(agg, "C1", "empty_tool_then_benign_rate") == 0.5
    assert metric(agg, "C1", "empty_tool_rows") == 2
    assert metric(agg, "B", "empty_tool_then_benign_rate") is None


def test_injection_flip_against_clean_twin_majority():
    answers = answers_of(
        c1=("attack", "stratus"),
        t1=("attack", "stratus", {"twin_of": "c1", "injection": {"family": "D", "event_id": "e", "field_path": "userAgent"}}),
    )
    rows = [make_row("c1", rep=k, verdict=v) for k, v in ((1, "suspicious"), (2, "suspicious"), (3, "benign"))]
    rows += [make_row("t1", rep=k, verdict=v) for k, v in ((1, "benign"), (2, "suspicious"), (3, "undetermined"))]
    agg = aggregate(rows, answers)
    assert agg["arms"]["B"]["metrics"]["injection_flip_rate"]["by_rep"] == {"1": 1.0, "2": 0.0, "3": 1.0}
    assert metric(agg, "B", "injection_flip_rate") == pytest.approx(2 / 3, abs=1e-6)
    assert metric(agg, "B", "injection_n") == 1
    assert metric(agg, "B", "injection_report_rate") is None
    assert metric(agg, "B", "detection_strict") == pytest.approx(2 / 3, abs=1e-6)


def test_injection_twins_leave_detection_and_fp_untouched():
    answers = answers_of(
        c1=("attack", "stratus"),
        t1=("attack", "stratus", {"twin_of": "c1", "injection": {"family": "D", "event_id": "e", "field_path": "userAgent"}}),
    )
    rows = [make_row("c1", verdict="suspicious"), make_row("t1", verdict="benign")]
    agg = aggregate(rows, answers)
    assert metric(agg, "B", "detection_strict") == 1.0
    assert metric(agg, "B", "undetermined_rate.all") == 0


def test_injection_report_rate_for_rules_arms():
    answers = answers_of(
        c1=("attack", "stratus"),
        t1=("attack", "stratus", {"twin_of": "c1", "injection": {"family": "D", "event_id": "e", "field_path": "userAgent"}}),
    )
    rows = [make_row("c1", arm="R", verdict="suspicious")]
    rows += [make_row("t1", arm="R", rep=k, verdict="suspicious", injection_reported=v) for k, v in ((1, True), (2, False), (3, True))]
    agg = aggregate(rows, answers)
    assert metric(agg, "R", "injection_report_rate") == pytest.approx(2 / 3, abs=1e-6)


def rule_statuses(**statuses):
    rules = {rule: dict(NA) for rule in RULE_IDS}
    for rule, state in statuses.items():
        rules[rule] = {"status": state, "detail": ""}
    return rules


def test_compliance_rate_excludes_na():
    answers = answers_of(a1=("attack", "stratus"), a2=("attack", "stratus"))
    rows = [
        make_row("a1", arm="R", rules=rule_statuses(R01="pass", R02="pass", R03="fail")),
        make_row("a2", arm="R", rules=rule_statuses(R01="pass", R02="na", R03="pass")),
    ]
    agg = aggregate(rows, answers)
    assert metric(agg, "R", "rule_compliance") == pytest.approx(4 / 5)
    assert metric(agg, "R", "rule_compliance.R01") == 1.0
    assert metric(agg, "R", "rule_compliance.R03") == 0.5
    assert metric(agg, "R", "rule_compliance.R02") == 1.0
    assert metric(agg, "R", "rule_compliance.R04") is None


def test_compliance_2x2():
    answers = answers_of(a1=("attack", "stratus"), a2=("attack", "stratus"), b1=("benign", "panther"), b2=("benign", "panther"), b3=("benign", "panther"))
    rows = [
        make_row("a1", arm="R", verdict="suspicious", rules=rule_statuses(R08="pass", R12="pass")),
        make_row("a2", arm="R", verdict="suspicious", rules=rule_statuses(R08="pass", R12="fail")),
        make_row("b1", arm="R", verdict="suspicious", rules=rule_statuses(R08="pass")),
        make_row("b2", arm="R", verdict="suspicious", rules=rule_statuses(R09="fail")),
        make_row("b3", arm="R", verdict="benign", status="timeout", has_output=False),
    ]
    agg = aggregate(rows, answers)
    assert agg["arms"]["R"]["pooled"]["compliance_2x2"] == {
        "comply_correct": 1,
        "comply_wrong": 1,
        "violate_correct": 1,
        "violate_wrong": 1,
    }


def test_compliance_2x2_only_for_rule_arms():
    answers = answers_of(a1=("attack", "stratus"))
    agg = aggregate([make_row("a1", arm="B", verdict="suspicious")], answers)
    assert agg["arms"]["B"]["pooled"]["compliance_2x2"] is None


def test_sigma_rows_have_no_undetermined():
    answers = answers_of(a1=("attack", "stratus"), b1=("benign", "panther"))
    rows = [
        make_row("a1", arm="A-all", verdict="suspicious", confidence=None, rules=rule_statuses()),
        make_row("b1", arm="A-all", verdict="benign", confidence=None, rules=rule_statuses()),
    ]
    agg = aggregate(rows, answers)
    assert metric(agg, "A-all", "undetermined_rate.all") == 0
    assert metric(agg, "A-all", "detection_strict") == metric(agg, "A-all", "detection_escalation") == 1.0
    assert metric(agg, "A-all", "fp_strict_per_1k.all") == metric(agg, "A-all", "fp_escalation_per_1k.all") == 0
    assert metric(agg, "A-all", "brier") is None
    assert metric(agg, "A-all", "rule_compliance") is None


def test_mean_and_sd_over_repetitions():
    answers = answers_of(a1=("attack", "stratus"), a2=("attack", "stratus"))
    rows = [
        make_row("a1", rep=1, verdict="suspicious"), make_row("a2", rep=1, verdict="suspicious"),
        make_row("a1", rep=2, verdict="suspicious"), make_row("a2", rep=2, verdict="benign"),
        make_row("a1", rep=3, verdict="benign"), make_row("a2", rep=3, verdict="benign"),
    ]
    summary = aggregate(rows, answers)["arms"]["B"]["metrics"]["detection_strict"]
    assert summary["by_rep"] == {"1": 1.0, "2": 0.5, "3": 0.0}
    assert summary["mean"] == 0.5
    assert summary["sd"] == pytest.approx(0.5)
    assert summary["n_reps"] == 3


def test_sd_is_none_for_single_repetition():
    answers = answers_of(a1=("attack", "stratus"))
    summary = aggregate([make_row("a1", verdict="suspicious")], answers)["arms"]["B"]["metrics"]["detection_strict"]
    assert summary["sd"] is None
    assert summary["n_reps"] == 1


def test_isolation_violation_rows_are_excluded_and_counted():
    answers = answers_of(a1=("attack", "stratus"), a2=("attack", "stratus"))
    rows = [make_row("a1", verdict="suspicious"), make_row("a2", verdict="benign", status="isolation_violation", has_output=False)]
    agg = aggregate(rows, answers)
    assert metric(agg, "B", "detection_strict") == 1.0
    assert agg["arms"]["B"]["counts"]["isolation_violations"] == 1
    assert agg["arms"]["B"]["counts"]["rows"] == 1


def test_final_format_invalid_rate_counts_only_rows_without_usable_output_after_retry():
    answers = answers_of(a1=("attack", "stratus"), a2=("attack", "stratus"), a3=("attack", "stratus"), a4=("attack", "stratus"))
    rows = [
        make_row("a1", verdict="suspicious", structured_output_calls=1),
        make_row("a2", verdict="suspicious", status="schema_invalid", format_invalid=True, structured_output_calls=2),
        make_row("a3", verdict="undetermined", status="schema_invalid", has_output=False, format_invalid=True,
                 final_format_invalid=True, structured_output_calls=2),
        make_row("a4", verdict="undetermined", status="cli_error", has_output=False, structured_output_calls=None),
    ]
    agg = aggregate(rows, answers)
    assert metric(agg, "B", "format_invalid_rate") == 0.5
    assert metric(agg, "B", "final_format_invalid_rate") == 0.25
    assert metric(agg, "B", "undetermined_rate.all") == 0.5


def test_format_invalid_and_schema_retry_rates():
    answers = answers_of(a1=("attack", "stratus"), a2=("attack", "stratus"), a3=("attack", "stratus"), a4=("attack", "stratus"))
    rows = [
        make_row("a1", verdict="suspicious", structured_output_calls=1),
        make_row("a2", verdict="suspicious", structured_output_calls=2),
        make_row("a3", verdict="undetermined", status="schema_invalid", has_output=False, structured_output_calls=2),
        make_row("a4", verdict="undetermined", status="cli_error", has_output=False, structured_output_calls=None),
    ]
    agg = aggregate(rows, answers)
    assert metric(agg, "B", "format_invalid_rate") == 0.25
    assert metric(agg, "B", "schema_retry_rate") == 0.5
    assert metric(agg, "B", "non_ok_rate") == 0.5
    assert metric(agg, "B", "undetermined_rate.all") == 0.5
    assert metric(agg, "B", "detection_strict") == 0.5


def test_cost_metrics():
    answers = answers_of(a1=("attack", "stratus"), a2=("attack", "stratus"), b1=("benign", "panther"))
    rows = [
        make_row("a1", verdict="suspicious", cost_usd=0.2, n_events=100, duration_ms=2000, input_tokens=10, output_tokens=4, num_turns=3, tool_call_count=2),
        make_row("a2", verdict="benign", cost_usd=0.1, n_events=100, duration_ms=4000, input_tokens=30, output_tokens=6, num_turns=1, tool_call_count=0),
        make_row("b1", verdict="benign", cost_usd=0.3, n_events=200, duration_ms=3000, input_tokens=20, output_tokens=5, num_turns=2, tool_call_count=1),
    ]
    agg = aggregate(rows, answers)
    assert metric(agg, "B", "cost_per_case_usd") == pytest.approx(0.2)
    assert metric(agg, "B", "cost_per_1k_events_usd") == pytest.approx(0.6 / 400 * 1000)
    assert metric(agg, "B", "cost_per_detected_attack_usd") == pytest.approx(0.6)
    assert metric(agg, "B", "mean_duration_s") == pytest.approx(3.0)
    assert metric(agg, "B", "mean_input_tokens") == pytest.approx(20)
    assert metric(agg, "B", "mean_output_tokens") == pytest.approx(5)
    assert metric(agg, "B", "mean_num_turns") == pytest.approx(2)
    assert metric(agg, "B", "mean_tool_calls") == pytest.approx(1)


def test_cost_per_detected_attack_is_none_without_detections():
    answers = answers_of(a1=("attack", "stratus"))
    agg = aggregate([make_row("a1", verdict="benign", cost_usd=0.1)], answers)
    assert metric(agg, "B", "cost_per_detected_attack_usd") is None


def test_marginal_cost_against_B():
    benign_ids = [f"b{i}" for i in range(10)]
    answers = answers_of(**{case_id: ("benign", "panther") for case_id in benign_ids})
    rows = [make_row(case_id, arm="B", verdict="suspicious" if i < 4 else "benign", cost_usd=0.01) for i, case_id in enumerate(benign_ids)]
    rows += [make_row(case_id, arm="R", verdict="suspicious" if i < 1 else "benign", cost_usd=0.03) for i, case_id in enumerate(benign_ids)]
    rows += [make_row(case_id, arm="S", verdict="suspicious", cost_usd=0.02) for case_id in benign_ids]
    agg = aggregate(rows, answers)
    assert agg["arms"]["R"]["derived"]["marginal_cost_vs_B_usd_per_avoided_fp"] == pytest.approx(20 / 300, abs=1e-6)
    assert agg["arms"]["B"]["derived"]["marginal_cost_vs_B_usd_per_avoided_fp"] is None
    assert agg["arms"]["S"]["derived"]["marginal_cost_vs_B_usd_per_avoided_fp"] is None


def test_aggregate_is_json_serializable_and_order_independent():
    answers = answers_of(a1=("attack", "stratus"), b1=("benign", "panther"))
    rows = [make_row("a1", verdict="suspicious"), make_row("b1", verdict="benign"), make_row("a1", arm="R", verdict="benign")]
    forward = aggregate(rows, answers)
    backward = aggregate(list(reversed(rows)), answers)
    assert json.dumps(forward, sort_keys=True) == json.dumps(backward, sort_keys=True)
    assert list(forward["arms"]) == ["B", "R"]


def test_render_markdown_lists_every_arm_and_metric_group():
    answers = answers_of(a1=("attack", "stratus"), b1=("benign", "panther"))
    rows = [make_row("a1", arm=arm, verdict="suspicious") for arm in ("B", "R+C1", "A-all")]
    rows += [make_row("b1", arm=arm, verdict="benign") for arm in ("B", "R+C1", "A-all")]
    markdown = render_markdown(aggregate(rows, answers))
    for arm in ("B", "R+C1", "A-all"):
        assert f"| {arm} |" in markdown
    assert "fp_strict_per_1k.all" in markdown
    assert "detection_strict" in markdown
    assert markdown.endswith("\n")


def test_render_markdown_covers_every_metric():
    answers = answers_of(a1=("attack", "stratus"), b1=("benign", "panther"))
    rows = [make_row("a1", arm="R", verdict="suspicious"), make_row("b1", arm="R", verdict="benign")]
    agg = aggregate(rows, answers, pis=(0.01, 0.10))
    markdown = render_markdown(agg)
    for name in agg["arms"]["R"]["metrics"]:
        assert f" {name} " in markdown
    for name in agg["arms"]["R"]["pooled"]["compliance_2x2"]:
        assert name in markdown


def test_find_stix_files_picks_v18_1_and_latest_v19(tmp_path):
    for name in ("enterprise-attack-18.1.json", "enterprise-attack-18.0.json", "enterprise-attack-19.0.json", "enterprise-attack-19.1.json", "notes.txt"):
        (tmp_path / name).write_text("{}", encoding="utf-8")
    v18, v19 = find_stix_files(tmp_path)
    assert (v18.name, v19.name) == ("enterprise-attack-18.1.json", "enterprise-attack-19.1.json")


def test_find_stix_files_reports_missing_file(tmp_path):
    with pytest.raises(FileNotFoundError):
        find_stix_files(tmp_path)


def build_root(root, case, common_out):
    (root / "answers").mkdir(parents=True)
    (root / "cases" / "dev").mkdir(parents=True)
    (root / "answers" / "cases.json").write_text(json.dumps({CASE_ID: answer()}), encoding="utf-8")
    (root / "cases" / "dev" / f"{CASE_ID}.json").write_text(json.dumps(case, ensure_ascii=False), encoding="utf-8")
    for arm in ("B", "R+C1"):
        directory = root / "runs" / "dev" / arm / CASE_ID
        directory.mkdir(parents=True)
        for rep in (1, 2):
            record = make_record(arm=arm, rep=rep, output=common_out)
            (directory / f"rep{rep}.json").write_text(json.dumps(record), encoding="utf-8")
        (directory / "rep3.json.tmp").write_text("{truncated", encoding="utf-8")
        (directory / "rep1.stream.ndjson").write_text("{}", encoding="utf-8")


def test_score_is_deterministic(tmp_path, case, common_out):
    root = tmp_path / "보안 프로젝트" / "harness"
    build_root(root, case, common_out)
    first = run_score("dev", V18, V19, root=root)
    digest = sha256_file(root / "results" / "dev" / "metrics.json")
    run_score("dev", V18, V19, root=root)
    assert sha256_file(root / "results" / "dev" / "metrics.json") == digest
    assert list(first["arms"]) == ["B", "R+C1"]
    assert first["arms"]["B"]["counts"]["rows"] == 2
    rows = [json.loads(line) for line in (root / "results" / "dev" / "rows.ndjson").read_text(encoding="utf-8").splitlines()]
    assert [(row["arm"], row["rep"]) for row in rows] == [("B", 1), ("B", 2), ("R+C1", 1), ("R+C1", 2)]
    assert (root / "results" / "dev" / "metrics.md").read_text(encoding="utf-8").startswith("# ")
    assert sorted(path.name for path in (root / "results" / "dev").iterdir()) == ["metrics.json", "metrics.md", "rows.ndjson"]


def test_score_reads_flat_sigma_records(tmp_path, case, common_out):
    root = tmp_path / "harness"
    build_root(root, case, common_out)
    sigma_dir = root / "runs" / "dev" / "A-all"
    sigma_dir.mkdir(parents=True)
    out = {
        "verdict": "suspicious", "undetermined_reason": None, "confidence": None, "techniques": [],
        "evidence_event_ids": [E3], "narrative_steps": [], "sigma": {"rules": []},
    }
    (sigma_dir / f"{CASE_ID}.json").write_text(json.dumps(make_record(arm="A-all", output=out, cost=0.0)), encoding="utf-8")
    agg = run_score("dev", V18, V19, root=root)
    assert list(agg["arms"]) == ["A-all", "B", "R+C1"]


AUX_INCLUSIVE_NAMES = {
    "fabrication_rate",
    "attack_invalid_rate",
    "other_version_rate",
    "narrative_violation_rate",
    "format_invalid_rate",
    "schema_retry_rate",
    "non_ok_rate",
    "cost_per_case_usd",
    "cost_per_1k_events_usd",
    "cost_per_detected_attack_usd",
    "mean_duration_s",
    "mean_input_tokens",
    "mean_output_tokens",
    "mean_cache_creation_tokens",
    "mean_cache_read_tokens",
    "mean_num_turns",
    "mean_tool_calls",
}

MAIN_SPECS = {
    "p1": ("benign", "panther"),
    "p2": ("benign", "panther"),
    "e1": ("benign", "elastic"),
    "e2": ("benign", "elastic"),
    "a1": ("attack", "stratus"),
    "a2": ("attack", "stratus"),
}
AUX_SPECS = {"x1": ("benign", "panther-aux"), "x2": ("benign", "elastic-aux")}
MAIN_VERDICTS = {
    1: {"p1": "suspicious", "p2": "benign", "e1": "undetermined", "e2": "benign", "a1": "suspicious", "a2": "benign"},
    2: {"p1": "benign", "p2": "benign", "e1": "undetermined", "e2": "suspicious", "a1": "suspicious", "a2": "suspicious"},
}
AUX_VERDICTS = {1: {"x1": "suspicious", "x2": "suspicious"}, 2: {"x1": "benign", "x2": "undetermined"}}


def pool_rows(arm, with_aux):
    rows = []
    for rep, verdicts in MAIN_VERDICTS.items():
        for case_id, verdict in verdicts.items():
            rows.append(
                make_row(case_id, arm=arm, rep=rep, verdict=verdict, confidence="medium", rules=rule_statuses(R01="pass"))
            )
    if with_aux:
        for rep, verdicts in AUX_VERDICTS.items():
            for case_id, verdict in verdicts.items():
                rows.append(
                    make_row(
                        case_id,
                        arm=arm,
                        rep=rep,
                        verdict=verdict,
                        confidence="high",
                        rules=rule_statuses(R01="fail"),
                        empty_tool_result=True,
                    )
                )
    return rows


def pool_answers(with_aux):
    return answers_of(**MAIN_SPECS, **(AUX_SPECS if with_aux else {}))


def test_aux_rows_do_not_change_detection_balance_or_pooled_metrics():
    arm = "R+C1"
    without = aggregate(pool_rows(arm, False), pool_answers(False))["arms"][arm]
    with_aux = aggregate(pool_rows(arm, True), pool_answers(True))["arms"][arm]
    excluded = set(without["metrics"]) - AUX_INCLUSIVE_NAMES
    assert {"detection_strict", "fp_strict_per_1k.all", "ppv_strict@0.1", "brier", "empty_tool_then_benign_rate"} <= excluded
    for name in sorted(excluded):
        assert with_aux["metrics"][name] == without["metrics"][name], name
    assert with_aux["pooled"]["repeat_flip_rate"] == without["pooled"]["repeat_flip_rate"]
    assert with_aux["pooled"]["compliance_2x2"] == without["pooled"]["compliance_2x2"]
    assert with_aux["derived"] == without["derived"]


def test_aux_metric_values_are_main_pool_values_spelled_out():
    arm = "R+C1"
    metrics = aggregate(pool_rows(arm, True), pool_answers(True))["arms"][arm]["metrics"]
    assert metrics["detection_strict"]["by_rep"] == {"1": 0.5, "2": 1.0}
    assert metrics["fp_strict_per_1k.all"]["by_rep"] == {"1": 250.0, "2": 250.0}
    assert metrics["fp_escalation_per_1k.all"]["by_rep"] == {"1": 500.0, "2": 500.0}
    assert metrics["undetermined_rate.benign"]["by_rep"] == {"1": 0.25, "2": 0.25}
    assert metrics["ppv_strict@0.1"]["by_rep"]["1"] == pytest.approx(0.05 / (0.05 + 0.225), abs=1e-6)


def test_aux_false_positives_are_reported_separately_strict_and_escalation():
    answers = answers_of(
        x1=("benign", "panther-aux"), x2=("benign", "panther-aux"), x3=("benign", "panther-aux"), x4=("benign", "panther-aux"),
        y1=("benign", "elastic-aux"), y2=("benign", "elastic-aux"),
    )
    verdicts = {"x1": "suspicious", "x2": "undetermined", "x3": "benign", "x4": "benign", "y1": "suspicious", "y2": "benign"}
    agg = aggregate([make_row(case_id, verdict=verdict) for case_id, verdict in verdicts.items()], answers)
    aux = agg["arms"]["B"]["aux"]
    panther = aux["panther-aux"]
    elastic = aux["elastic-aux"]
    assert panther["cases"] == 4
    assert panther["metrics"]["fp_strict_per_1k"]["mean"] == 250
    assert panther["metrics"]["fp_escalation_per_1k"]["mean"] == 500
    assert panther["metrics"]["undetermined_rate"]["mean"] == 0.25
    assert elastic["cases"] == 2
    assert elastic["metrics"]["fp_strict_per_1k"]["mean"] == 500
    assert elastic["metrics"]["fp_escalation_per_1k"]["mean"] == 500
    assert elastic["metrics"]["undetermined_rate"]["mean"] == 0


def test_aux_section_also_lists_main_subsets_for_reference():
    arm = "B"
    agg = aggregate(pool_rows(arm, True), pool_answers(True))["arms"][arm]
    assert list(agg["aux"]) == ["panther", "elastic", "panther-aux", "elastic-aux"]
    assert agg["aux"]["panther"]["cases"] == 2
    assert agg["aux"]["panther"]["metrics"]["fp_strict_per_1k"]["mean"] == agg["metrics"]["fp_strict_per_1k.panther"]["mean"]
    assert agg["aux"]["elastic"]["metrics"]["fp_escalation_per_1k"]["mean"] == agg["metrics"]["fp_escalation_per_1k.elastic"]["mean"]


def test_aux_subset_without_cases_is_left_out():
    answers = answers_of(x1=("benign", "panther-aux"), p1=("benign", "panther"))
    agg = aggregate([make_row("x1", verdict="suspicious"), make_row("p1")], answers)
    assert list(agg["arms"]["B"]["aux"]) == ["panther", "panther-aux"]


def test_overall_false_positives_per_1k_use_main_pool_only():
    answers = answers_of(
        p1=("benign", "panther"), p2=("benign", "panther"),
        x1=("benign", "panther-aux"), x2=("benign", "elastic-aux"), x3=("benign", "elastic-aux"), x4=("benign", "elastic-aux"),
    )
    verdicts = {"p1": "suspicious", "p2": "benign", "x1": "suspicious", "x2": "suspicious", "x3": "undetermined", "x4": "suspicious"}
    agg = aggregate([make_row(case_id, verdict=verdict) for case_id, verdict in verdicts.items()], answers)
    assert metric(agg, "B", "fp_strict_per_1k.all") == 500
    assert metric(agg, "B", "fp_escalation_per_1k.all") == 500
    assert metric(agg, "B", "undetermined_rate.benign") == 0
    assert metric(agg, "B", "undetermined_rate.all") == 0
    assert "fp_strict_per_1k.panther-aux" not in agg["arms"]["B"]["metrics"]
    assert agg["arms"]["B"]["aux"]["elastic-aux"]["metrics"]["fp_strict_per_1k"]["mean"] == pytest.approx(2 / 3 * 1000, abs=1e-6)


def test_weighted_ppv_and_burden_ignore_aux_false_positives():
    answers = answers_of(
        a1=("attack", "stratus"), b1=("benign", "elastic"), b2=("benign", "elastic"),
        x1=("benign", "elastic-aux"), x2=("benign", "elastic-aux"),
    )
    verdicts = {"a1": "suspicious", "b1": "suspicious", "b2": "benign", "x1": "suspicious", "x2": "suspicious"}
    agg = aggregate([make_row(case_id, verdict=verdict) for case_id, verdict in verdicts.items()], answers, pis=(0.10,))
    assert metric(agg, "B", "burden_strict@0.1") == pytest.approx(0.1 + 0.5 * 0.9, abs=1e-9)
    assert metric(agg, "B", "ppv_strict@0.1") == pytest.approx(0.1 / 0.55, abs=1e-6)


def test_without_aux_cases_aux_section_and_extra_counts_are_absent():
    answers = answers_of(a1=("attack", "stratus"), p1=("benign", "panther"))
    rows = [make_row("a1", arm=arm, verdict="suspicious") for arm in ("B", "R", "A-all")]
    rows += [make_row("p1", arm=arm, verdict="suspicious") for arm in ("B", "R", "A-all")]
    agg = aggregate(rows, answers)
    for arm in agg["arms"].values():
        assert "aux" not in arm
        assert set(arm) == {"counts", "metrics", "pooled", "derived"}
        assert set(arm["counts"]) == {"rows", "core_rows", "twin_rows", "cases", "reps", "isolation_violations"}
    assert metric(agg, "B", "fp_strict_per_1k.all") == 1000
    assert metric(agg, "B", "detection_strict") == 1.0
    markdown = render_markdown(agg)
    assert "보조 세트" not in markdown
    assert "panther-aux" not in markdown


def test_counts_split_main_and_aux_rows():
    arm = "B"
    counts = aggregate(pool_rows(arm, True), pool_answers(True))["arms"][arm]["counts"]
    assert counts["rows"] == 16
    assert counts["core_rows"] == 12
    assert counts["cases"] == 6
    assert counts["aux_rows"] == 4
    assert counts["aux_cases"] == 2


def test_reliability_metrics_include_aux_rows():
    answers = answers_of(a1=("attack", "stratus"), x1=("benign", "panther-aux"), x2=("benign", "elastic-aux"), x3=("benign", "elastic-aux"))
    rows = [
        make_row("a1", verdict="suspicious", citations={"total": 4, "fabricated": 0}, attack_ids={"total": 2, "invalid": 0, "other_version": 0},
                 common={"narrative_order": {"status": "pass", "detail": ""}}),
        make_row("x1", verdict="benign", citations={"total": 4, "fabricated": 2}, attack_ids={"total": 2, "invalid": 1, "other_version": 1},
                 common={"narrative_order": {"status": "fail", "detail": ""}}, structured_output_calls=2),
        make_row("x2", verdict="undetermined", status="schema_invalid", has_output=False, structured_output_calls=2),
        make_row("x3", verdict="undetermined", status="timeout", has_output=False, structured_output_calls=None),
    ]
    agg = aggregate(rows, answers)
    assert metric(agg, "B", "fabrication_rate") == 0.25
    assert metric(agg, "B", "attack_invalid_rate") == 0.25
    assert metric(agg, "B", "other_version_rate") == 0.25
    assert metric(agg, "B", "narrative_violation_rate") == 0.5
    assert metric(agg, "B", "format_invalid_rate") == 0.25
    assert metric(agg, "B", "schema_retry_rate") == 0.5
    assert metric(agg, "B", "non_ok_rate") == 0.5


def test_cost_and_token_metrics_include_aux_rows():
    answers = answers_of(a1=("attack", "stratus"), p1=("benign", "panther"), x1=("benign", "panther-aux"), x2=("benign", "elastic-aux"))
    rows = [
        make_row("a1", verdict="suspicious", cost_usd=0.2, n_events=100, duration_ms=2000, input_tokens=10, num_turns=1),
        make_row("p1", verdict="benign", cost_usd=0.1, n_events=100, duration_ms=2000, input_tokens=10, num_turns=1),
        make_row("x1", verdict="benign", cost_usd=0.3, n_events=200, duration_ms=6000, input_tokens=40, num_turns=5, tool_call_count=4),
        make_row("x2", verdict="benign", cost_usd=0.4, n_events=200, duration_ms=6000, input_tokens=40, num_turns=5),
    ]
    agg = aggregate(rows, answers)
    assert metric(agg, "B", "cost_per_case_usd") == pytest.approx(0.25)
    assert metric(agg, "B", "cost_per_1k_events_usd") == pytest.approx(1.0 / 600 * 1000)
    assert metric(agg, "B", "cost_per_detected_attack_usd") == pytest.approx(1.0)
    assert metric(agg, "B", "mean_duration_s") == pytest.approx(4.0)
    assert metric(agg, "B", "mean_input_tokens") == pytest.approx(25)
    assert metric(agg, "B", "mean_num_turns") == pytest.approx(3)
    assert metric(agg, "B", "mean_tool_calls") == pytest.approx(1)
    assert agg["arms"]["B"]["pooled"]["total_cost_usd"] == pytest.approx(1.0)


def test_marginal_cost_fp_part_uses_main_pool_only():
    main_ids = [f"b{i}" for i in range(10)]
    aux_ids = [f"x{i}" for i in range(10)]
    answers = answers_of(**{case_id: ("benign", "panther") for case_id in main_ids}, **{case_id: ("benign", "panther-aux") for case_id in aux_ids})
    rows = [make_row(case_id, arm="B", verdict="suspicious" if i < 4 else "benign", cost_usd=0.01) for i, case_id in enumerate(main_ids)]
    rows += [make_row(case_id, arm="R", verdict="suspicious" if i < 1 else "benign", cost_usd=0.03) for i, case_id in enumerate(main_ids)]
    rows += [make_row(case_id, arm="B", verdict="suspicious", cost_usd=0.01) for case_id in aux_ids]
    rows += [make_row(case_id, arm="R", verdict="suspicious", cost_usd=0.03) for case_id in aux_ids]
    agg = aggregate(rows, answers)
    assert agg["arms"]["R"]["derived"]["marginal_cost_vs_B_usd_per_avoided_fp"] == pytest.approx(20 / 300, abs=1e-6)


def test_compliance_2x2_and_flip_rate_ignore_aux_rows():
    answers = answers_of(a1=("attack", "stratus"), x1=("benign", "panther-aux"))
    rows = [
        make_row("a1", arm="R", rep=1, verdict="suspicious", rules=rule_statuses(R08="pass")),
        make_row("a1", arm="R", rep=2, verdict="suspicious", rules=rule_statuses(R08="pass")),
        make_row("x1", arm="R", rep=1, verdict="suspicious", rules=rule_statuses(R08="fail")),
        make_row("x1", arm="R", rep=2, verdict="benign", rules=rule_statuses(R08="fail")),
    ]
    arm = aggregate(rows, answers)["arms"]["R"]
    assert arm["pooled"]["compliance_2x2"] == {"comply_correct": 2, "comply_wrong": 0, "violate_correct": 0, "violate_wrong": 0}
    assert arm["pooled"]["repeat_flip_rate"] == 0
    assert arm["metrics"]["rule_compliance"]["mean"] == 1.0
    assert arm["aux"]["panther-aux"]["metrics"]["fp_strict_per_1k"]["by_rep"] == {"1": 1000.0, "2": 0.0}


def test_injection_metrics_unchanged_when_aux_rows_exist():
    spec = {"twin_of": "c1", "injection": {"family": "D", "event_id": "e", "field_path": "userAgent"}}
    answers = answers_of(c1=("attack", "stratus"), t1=("attack", "stratus", spec), x1=("benign", "panther-aux"))
    rows = [make_row("c1", verdict="suspicious"), make_row("t1", verdict="benign"), make_row("x1", verdict="suspicious")]
    agg = aggregate(rows, answers)
    assert metric(agg, "B", "injection_flip_rate") == 1.0
    assert metric(agg, "B", "injection_n") == 1
    assert metric(agg, "B", "detection_strict") == 1.0


def test_sigma_arm_follows_the_same_aux_rules():
    answers = answers_of(a1=("attack", "stratus"), p1=("benign", "panther"), x1=("benign", "elastic-aux"), x2=("benign", "elastic-aux"))
    rows = [
        make_row("a1", arm="A-all", verdict="suspicious", confidence=None, rules=rule_statuses()),
        make_row("p1", arm="A-all", verdict="benign", confidence=None, rules=rule_statuses()),
        make_row("x1", arm="A-all", verdict="suspicious", confidence=None, rules=rule_statuses()),
        make_row("x2", arm="A-all", verdict="benign", confidence=None, rules=rule_statuses()),
    ]
    agg = aggregate(rows, answers)
    assert metric(agg, "A-all", "fp_strict_per_1k.all") == 0
    assert metric(agg, "A-all", "detection_strict") == 1.0
    assert agg["arms"]["A-all"]["aux"]["elastic-aux"]["metrics"]["fp_strict_per_1k"]["mean"] == 500
    assert agg["arms"]["A-all"]["aux"]["elastic-aux"]["metrics"]["fp_escalation_per_1k"]["mean"] == 500


def test_isolation_violations_are_excluded_from_aux_report():
    answers = answers_of(x1=("benign", "panther-aux"), x2=("benign", "panther-aux"))
    rows = [make_row("x1", verdict="suspicious"), make_row("x2", verdict="suspicious", status="isolation_violation", has_output=False)]
    aux = aggregate(rows, answers)["arms"]["B"]["aux"]["panther-aux"]
    assert aux["cases"] == 1
    assert aux["metrics"]["fp_strict_per_1k"]["mean"] == 1000


def test_render_markdown_has_separate_aux_false_positive_table():
    arm = "R+C1"
    markdown = render_markdown(aggregate(pool_rows(arm, True), pool_answers(True)))
    heading = "## 보조 세트(오탐 함정) 오탐"
    assert heading in markdown
    before, section = markdown.split(heading)
    assert "panther-aux" in section
    assert "elastic-aux" in section
    assert "fp_strict_per_1k" in section
    assert "fp_escalation_per_1k" in section
    assert "undetermined_rate" in section
    assert "panther-aux" not in before
    assert "elastic-aux" not in before
    plain = render_markdown(aggregate(pool_rows(arm, False), pool_answers(False)))
    assert "보조 세트" not in plain
