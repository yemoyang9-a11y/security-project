import csv
import json
import shutil
from pathlib import Path

import pytest

from cth import labels
from cth.attack import AttackIndex
from cth.io import read_ndjson, write_ndjson_atomic
from cth.labels import invictus_labels, stratus_gold

FIXTURES = Path(__file__).parent / "fixtures"

INDEX_YAML = """\
AWS:
  impact:
    - id: aws.impact.hijack
      mitreAttackTactics:
        - Impact
      frameworkmappings:
        - framework: Catalog
          techniques:
            - name: Resource Hijacking
              id: T1496.A008
              url: https://example.test/a
            - name: Resource Hijacking again
              id: T1496.A007
              url: https://example.test/b
  defense-evasion:
    - id: aws.defense-evasion.stop-logging
      mitreAttackTactics:
        - Defense Evasion
      frameworkmappings:
        - framework: Catalog
          techniques:
            - name: Disable or Modify Cloud Logs
              id: T1562.008
              url: https://example.test/c
        - framework: Other
          techniques:
            - name: Impair Defenses
              id: T1562
              url: https://example.test/d
    - id: aws.defense-evasion.no-mapping
      mitreAttackTactics:
        - Defense Evasion
        - Persistence
    - id: aws.defense-evasion.bogus-ids
      mitreAttackTactics:
        - Defense Evasion
      frameworkmappings:
        - framework: Catalog
          techniques:
            - name: Unknown
              id: T9999
              url: https://example.test/e
            - name: Odd
              id: X-1234
              url: https://example.test/f
            - name: Odd suffix on unknown parent
              id: T9998.A001
              url: https://example.test/g
            - name: Fine
              id: T1078.004
              url: https://example.test/h
    - id: aws.defense-evasion.parent-only
      mitreAttackTactics:
        - Defense Evasion
      frameworkmappings:
        - framework: Catalog
          techniques:
            - name: Valid Accounts
              id: T1078.A001
              url: https://example.test/i
Azure:
  impact:
    - id: azure.impact.ignored
      mitreAttackTactics:
        - Impact
"""


@pytest.fixture(scope="module")
def v18():
    return AttackIndex.from_bundle(FIXTURES / "mini-stix-v18.json")


@pytest.fixture
def gold(tmp_path, v18):
    path = tmp_path / "index.yaml"
    path.write_text(INDEX_YAML, encoding="utf-8")
    return stratus_gold(path, v18)


def test_stratus_gold_keys_are_entry_ids_for_aws_only(gold):
    assert set(gold) == {
        "aws.impact.hijack",
        "aws.defense-evasion.stop-logging",
        "aws.defense-evasion.no-mapping",
        "aws.defense-evasion.bogus-ids",
        "aws.defense-evasion.parent-only",
    }


def test_stratus_gold_collapses_ttc_suffix_to_parent(gold):
    entry = gold["aws.impact.hijack"]
    assert entry["tactics"] == ["TA0040"]
    assert entry["techniques"] == [{"id": "T1496", "level": "parent"}]
    assert entry["technique_level"] == "parent"
    assert "T1496.A008" in entry["evidence"]
    assert "T1496.A007" in entry["evidence"]


def test_stratus_gold_keeps_mitre_subtechnique_and_level_prefers_sub(gold):
    entry = gold["aws.defense-evasion.stop-logging"]
    assert entry["techniques"] == [
        {"id": "T1562.008", "level": "sub"},
        {"id": "T1562", "level": "parent"},
    ]
    assert entry["technique_level"] == "sub"


def test_stratus_gold_no_mapping_has_empty_techniques_and_null_level(gold):
    entry = gold["aws.defense-evasion.no-mapping"]
    assert entry["tactics"] == ["TA0005", "TA0003"]
    assert entry["techniques"] == []
    assert entry["technique_level"] is None
    assert entry["evidence"]


def test_stratus_gold_drops_ids_invalid_in_v18_and_says_why(gold):
    entry = gold["aws.defense-evasion.bogus-ids"]
    assert entry["techniques"] == [{"id": "T1078.004", "level": "sub"}]
    assert "T9999: v18.1에서 무효라 제외" in entry["evidence"]
    assert "X-1234" in entry["evidence"]
    assert "T9998" in entry["evidence"]


def test_stratus_gold_parent_only_level(gold):
    entry = gold["aws.defense-evasion.parent-only"]
    assert entry["techniques"] == [{"id": "T1078", "level": "parent"}]
    assert entry["technique_level"] == "parent"


def test_stratus_gold_unknown_tactic_name_raises(tmp_path, v18):
    path = tmp_path / "index.yaml"
    path.write_text(
        "AWS:\n  x:\n    - id: aws.x.y\n      mitreAttackTactics:\n        - Not A Tactic\n",
        encoding="utf-8",
    )
    with pytest.raises(KeyError):
        stratus_gold(path, v18)


def _record(uid, user_agent="MISSING", event_name="DescribeInstances"):
    event = {"eventName": event_name}
    if user_agent != "MISSING":
        event["userAgent"] = user_agent
    return {"uid": uid, "source": "invictus", "unit": "f.json", "event": event}


STRATUS_UA = "stratus-red-team_0123abcd"
TERRAFORM_UA = (
    "APN/1.0 HashiCorp/1.0 Terraform/1.5.7 (+https://www.terraform.io) terraform-provider-aws/5.0.0"
)
OVERLAP_UA = f"{TERRAFORM_UA} {STRATUS_UA}"


def _label_of(records):
    labeled, _ = invictus_labels(records)
    return {row["uid"]: row["label"] for row in labeled}


def test_invictus_labels_classify_by_user_agent():
    records = [
        _record("a", STRATUS_UA),
        _record("b", TERRAFORM_UA),
        _record("c", "cloudtrail.amazonaws.com"),
        _record("d", "AWS Internal"),
        _record("e", "Boto3/1.28.0 Python/3.11 Linux"),
        _record("f"),
        _record("g", ""),
        _record("h", "TERRAFORM/1.0"),
    ]
    assert _label_of(records) == {
        "a": "attack",
        "b": "preparation",
        "c": "background",
        "d": "background",
        "e": "background-unverified",
        "f": "background-unverified",
        "g": "background-unverified",
        "h": "preparation",
    }


def test_invictus_labels_cover_every_record_in_order_with_reason():
    records = [_record("a", STRATUS_UA), _record("b", "AWS Internal"), _record("c", TERRAFORM_UA)]
    labeled, _ = invictus_labels(records)
    assert [row["uid"] for row in labeled] == ["a", "b", "c"]
    assert all(set(row) == {"uid", "label", "reason"} and row["reason"] for row in labeled)


def test_invictus_overlap_goes_to_manual_review():
    records = [
        _record("a", STRATUS_UA),
        _record("o", OVERLAP_UA, event_name="CreateBucket"),
        _record("c", "AWS Internal"),
    ]
    labeled, review = invictus_labels(records)
    assert {row["uid"]: row["label"] for row in labeled}["o"] == "overlap"
    assert len(review) == 1
    row = review[0]
    assert row["uid"] == "o"
    assert row["eventName"] == "CreateBucket"
    assert row["userAgent"] == OVERLAP_UA
    assert set(row) == {"uid", "eventName", "userAgent", "suggested"}


def test_invictus_no_overlap_gives_empty_manual_review():
    _, review = invictus_labels([_record("a", STRATUS_UA), _record("b", TERRAFORM_UA)])
    assert review == []


@pytest.fixture
def workspace(tmp_path, monkeypatch):
    root = tmp_path / "보안 프로젝트" / "cloudtrail harness"
    stix = tmp_path / "stix"
    stix.mkdir(parents=True)
    shutil.copy(FIXTURES / "mini-stix-v18.json", stix / "enterprise-attack-18.1.json")
    shutil.copy(FIXTURES / "mini-stix-v19.json", stix / "enterprise-attack-19.0.json")
    index = root / "data" / "raw" / "stratus@abc1234" / "docs" / "index.yaml"
    index.parent.mkdir(parents=True)
    index.write_text(INDEX_YAML, encoding="utf-8")
    stratus_units = [
        "aws.impact.hijack",
        "aws.defense-evasion.stop-logging",
        "aws.defense-evasion.stop-logging",
        "aws.defense-evasion.no-mapping",
        "aws.defense-evasion.bogus-ids",
    ]
    write_ndjson_atomic(
        root / "data" / "clean" / "stratus.ndjson",
        [{"uid": f"s{i}", "source": "stratus", "unit": unit, "event": {}} for i, unit in enumerate(stratus_units)],
    )
    write_ndjson_atomic(
        root / "data" / "clean" / "invictus.ndjson",
        [_record("a", STRATUS_UA), _record("o", OVERLAP_UA), _record("b", "AWS Internal")],
    )
    monkeypatch.setattr(labels, "ROOT", root)
    monkeypatch.setattr(labels, "STIX_DIR", stix)
    return root


def test_main_writes_answer_files(workspace, capsys):
    assert labels.main() == 0
    answers = workspace / "answers"
    gold = json.loads((answers / "gold.json").read_text(encoding="utf-8"))
    assert sorted(gold) == [
        "aws.defense-evasion.bogus-ids",
        "aws.defense-evasion.no-mapping",
        "aws.defense-evasion.stop-logging",
        "aws.impact.hijack",
    ]
    crosswalk = json.loads((answers / "attack-crosswalk.json").read_text(encoding="utf-8"))
    assert crosswalk["T1685.002"] == {"v18_ids": ["T1562.008"], "rule": "revoked-by"}
    rows = list(read_ndjson(answers / "invictus-labels.ndjson"))
    assert [row["label"] for row in rows] == ["attack", "overlap", "background"]
    with open(answers / "invictus-manual-review.csv", encoding="utf-8", newline="") as f:
        review = list(csv.DictReader(f))
    assert [row["uid"] for row in review] == ["o"]
    assert list(review[0]) == ["uid", "eventName", "userAgent", "suggested"]
    summary = json.loads(capsys.readouterr().out)
    assert summary["gold_entries"] == 4
    assert summary["index_entries_without_detonation_logs"] == ["aws.defense-evasion.parent-only"]
    assert summary["gold_technique_levels"] == {"sub": 2, "parent": 1, "none": 1}
    assert summary["gold_without_tactics"] == []
    assert summary["crosswalk_by_rule"] == {
        "same-stix-id": 1,
        "revoked-by": 1,
        "v18-revoked-chain": 3,
    }
    assert summary["invictus_labels"] == {"attack": 1, "overlap": 1, "background": 1}
    assert summary["invictus_manual_review_rows"] == 1


def test_main_picks_newest_v19_bundle(workspace):
    stix = labels.STIX_DIR
    shutil.copy(FIXTURES / "mini-stix-v19.json", stix / "enterprise-attack-19.10.json")
    (stix / "enterprise-attack-19.2.json").write_text("not json", encoding="utf-8")
    assert labels.main() == 0
    assert labels._newest_v19(stix).name == "enterprise-attack-19.10.json"


def test_main_fails_when_a_detonation_unit_has_no_index_entry(workspace):
    write_ndjson_atomic(
        workspace / "data" / "clean" / "stratus.ndjson",
        [{"uid": "s0", "source": "stratus", "unit": "aws.impact.not-in-index", "event": {}}],
    )
    with pytest.raises(KeyError, match="aws.impact.not-in-index"):
        labels.main()
