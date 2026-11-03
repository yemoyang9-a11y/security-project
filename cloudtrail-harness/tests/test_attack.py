from pathlib import Path

import pytest

from cth.attack import (
    AttackIndex,
    Resolution,
    build_crosswalk,
    build_reference,
    normalize_tid,
    resolve,
)

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture(scope="module")
def v18():
    return AttackIndex.from_bundle(FIXTURES / "mini-stix-v18.json")


@pytest.fixture(scope="module")
def v19():
    return AttackIndex.from_bundle(FIXTURES / "mini-stix-v19.json")


@pytest.mark.parametrize(
    "raw, expected",
    [
        ("t1562.008", "T1562.008"),
        (" T1078.004 - Cloud Accounts", "T1078.004"),
        ("T1562", "T1562"),
        ("T1562.008: Disable or Modify Cloud Logs", "T1562.008"),
        ("T1562.008.", "T1562.008"),
        ("TA0005", None),
        ("T15", None),
        ("T1562.08", None),
        ("T1562.0080", None),
        ("T15620", None),
        ("", None),
        ("Disable Cloud Logs", None),
        ("ATT&CK T1562", None),
        ("T١٥٦٢", None),
    ],
)
def test_normalize_tid_variants(raw, expected):
    assert normalize_tid(raw) == expected


def test_normalize_tid_none_input():
    assert normalize_tid(None) is None


def test_valid_revoked_deprecated(v18, v19):
    assert v18.is_valid("T1562.008")
    assert not v19.is_valid("T1562.008")
    assert not v18.is_valid("T1500")
    assert not v18.is_valid("T1600")
    assert not v18.is_valid("T9999")
    assert v19.is_valid("T1685.002")
    assert not v18.is_valid("T1685.002")


def test_tactics_from_kill_chain_phases(v18):
    assert v18.tactics_of("T1078") == frozenset({"TA0003", "TA0005"})
    assert v18.tactics_of("T1562.008") == frozenset({"TA0005"})
    assert v18.tactics_of("T9999") == frozenset()


def test_tactic_by_name(v18):
    assert v18.tactic_by_name("Defense Evasion") == "TA0005"
    assert v18.tactic_by_name("defense evasion") == "TA0005"
    with pytest.raises(KeyError):
        v18.tactic_by_name("Not A Tactic")


def test_parent(v18):
    assert v18.parent("T1562.008") == "T1562"
    assert v18.parent("T1562") == "T1562"


def test_techniques_platform_filter_excludes_revoked_and_deprecated(v18):
    iaas = [t["id"] for t in v18.techniques("IaaS")]
    assert iaas == [
        "T1078",
        "T1078.004",
        "T1496",
        "T1501",
        "T1512",
        "T1556.009",
        "T1562",
        "T1562.008",
    ]
    assert "T1003" not in iaas
    assert "T1500" not in iaas
    assert "T1600" not in iaas


def test_techniques_without_platform_returns_every_valid_one(v18):
    ids = [t["id"] for t in v18.techniques(None)]
    assert "T1003" in ids
    assert "T1500" not in ids


def test_resolve_valid_in_v18(v18, v19):
    assert resolve("T1562.008", v18, v19) == Resolution("valid", frozenset({"T1562.008"}))


def test_resolve_normalizes_input(v18, v19):
    assert resolve(" t1562.008 - Disable or Modify Cloud Logs", v18, v19).status == "valid"
    assert resolve(" t1685.002 - New Cloud Log Technique", v18, v19) == Resolution(
        "other_version", frozenset({"T1562.008"})
    )


def test_resolve_v19_id_via_revoked_by(v18, v19):
    assert resolve("T1685.002", v18, v19) == Resolution("other_version", frozenset({"T1562.008"}))


def test_resolve_v19_id_with_same_stix_id_as_v18(v18, v19):
    assert resolve("T1556.010", v18, v19) == Resolution("other_version", frozenset({"T1556.009"}))


def test_resolve_revoked_in_v18_follows_chain(v18, v19):
    assert resolve("T1500", v18, v19) == Resolution("other_version", frozenset({"T1501"}))
    assert resolve("T1510", v18, v19) == Resolution("other_version", frozenset({"T1512"}))


@pytest.mark.parametrize("raw", ["T9999", "T1700", "T1701", "T1600", "TA0005", "garbage", "", "T1685"])
def test_resolve_unknown_is_invalid(raw, v18, v19):
    assert resolve(raw, v18, v19) == Resolution("invalid", frozenset())


def test_build_crosswalk_rules(v18, v19):
    assert build_crosswalk(v18, v19) == {
        "T1500": {"v18_ids": ["T1501"], "rule": "v18-revoked-chain"},
        "T1510": {"v18_ids": ["T1512"], "rule": "v18-revoked-chain"},
        "T1511": {"v18_ids": ["T1512"], "rule": "v18-revoked-chain"},
        "T1556.010": {"v18_ids": ["T1556.009"], "rule": "same-stix-id"},
        "T1685.002": {"v18_ids": ["T1562.008"], "rule": "revoked-by"},
    }


def test_crosswalk_agrees_with_resolve(v18, v19):
    for tid, entry in build_crosswalk(v18, v19).items():
        assert resolve(tid, v18, v19) == Resolution("other_version", frozenset(entry["v18_ids"]))


def test_build_reference_includes_only_platform_and_strips_citations(v18):
    text = build_reference(v18, platform="IaaS")
    assert "### T1562 Impair Defenses\n전술: TA0005 Defense Evasion\n" in text
    assert "### T1078 Valid Accounts\n전술: TA0003 Persistence, TA0005 Defense Evasion\n" in text
    assert "T1003" not in text
    assert "T1500" not in text
    assert "T1600" not in text
    assert "Citation" not in text
    assert "https://example.test/logging" not in text
    assert "Cloud logging is a common target." in text
    assert "Second paragraph" not in text
    ids_in_order = [line.split()[1] for line in text.splitlines() if line.startswith("### ")]
    assert ids_in_order == sorted(ids_in_order)


def test_valid_object_wins_when_a_revoked_one_shares_its_id():
    def pattern(stix_suffix, revoked):
        obj = {
            "type": "attack-pattern",
            "id": f"attack-pattern--{stix_suffix}",
            "name": "Shared",
            "external_references": [{"source_name": "mitre-attack", "external_id": "T1800"}],
        }
        if revoked:
            obj["revoked"] = True
        return obj

    for objects in ([pattern("a", True), pattern("b", False)], [pattern("b", False), pattern("a", True)]):
        assert AttackIndex(objects).is_valid("T1800")
