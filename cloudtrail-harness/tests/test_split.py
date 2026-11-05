import json
import random
from itertools import combinations

import pytest

from cth import split


def gold_entry(tactics, technique_ids):
    return {
        "tactics": tactics,
        "techniques": [{"id": tid, "level": "sub" if "." in tid else "parent"} for tid in technique_ids],
        "technique_level": None,
        "evidence": "",
    }


def record(unit, event_name, source="stratus"):
    return {"uid": f"{source}:{unit}:{event_name}", "source": source, "unit": unit, "event": {"eventName": event_name}}


def structured_gold():
    return {
        "aws.a.one": gold_entry(["TA0005"], ["T1562.008"]),
        "aws.a.two": gold_entry(["TA0005"], ["T1562.008", "T1070"]),
        "aws.a.three": gold_entry(["TA0005"], ["T1070"]),
        "aws.b.one": gold_entry(["TA0006"], ["T1110"]),
        "aws.b.two": gold_entry(["TA0006"], ["T1110.001"]),
        "aws.c.one": gold_entry(["TA0003"], ["T1098"]),
        "aws.c.two": gold_entry(["TA0003"], []),
        "aws.c.three": gold_entry(["TA0003"], []),
        "aws.d.one": gold_entry(["TA0007"], ["T1580"]),
        "aws.d.two": gold_entry(["TA0007"], ["T1526"]),
        "aws.e.one": gold_entry(["TA0010"], ["T1537"]),
        "aws.e.two": gold_entry(["TA0010"], ["T1530"]),
    }


def groups_of(gold):
    parent = {t: t for t in gold}

    def find(x):
        while parent[x] != x:
            x = parent[x]
        return x

    for a, b in combinations(gold, 2):
        if {t["id"] for t in gold[a]["techniques"]} & {t["id"] for t in gold[b]["techniques"]}:
            parent[find(a)] = find(b)
    result = {}
    for t in gold:
        result.setdefault(find(t), []).append(t)
    return list(result.values())


def random_gold(seed, count=36):
    rng = random.Random(f"gold:{seed}")
    tactics = ["TA0005", "TA0006", "TA0003", "TA0007", "TA0010"]
    ids = [f"T{1000 + i}" for i in range(30)]
    gold = {}
    for i in range(count):
        picked = rng.sample(ids, rng.choice([0, 1, 1, 2])) if rng.random() > 0.3 else []
        gold[f"aws.t.{i:02d}"] = gold_entry([rng.choice(tactics)], picked)
    return gold


def all_separable(gold, value=True):
    return {t: value for t in gold}


def test_no_stratus_technique_in_both_splits():
    gold = structured_gold()
    result = split.split_groups(gold, all_separable(gold), 1)
    assert set(result["dev"]).isdisjoint(result["test"])
    assert set(result["dev"]) | set(result["test"]) == set(gold)


def test_techniques_sharing_gold_id_same_side():
    for seed in range(20):
        gold = random_gold(seed)
        result = split.split_groups(gold, all_separable(gold), seed)
        side = {t: name for name in ("dev", "test") for t in result[name]}
        for group in groups_of(gold):
            assert len({side[t] for t in group}) == 1


def test_every_group_assigned_once():
    gold = random_gold(3)
    result = split.split_groups(gold, all_separable(gold), 3)
    assigned = result["dev"] + result["test"]
    assert sorted(assigned) == sorted(gold)
    assert len(assigned) == len(set(assigned))


def test_dev_share_is_round_third_of_groups():
    for seed in range(20):
        gold = random_gold(seed)
        groups = groups_of(gold)
        result = split.split_groups(gold, all_separable(gold), seed)
        dev = set(result["dev"])
        dev_groups = [g for g in groups if g[0] in dev]
        assert len(dev_groups) == round(len(groups) / 3)


def test_largest_remainder_allocation_across_strata():
    gold = {}
    separable = {}
    for i in range(7):
        gold[f"aws.x.{i}"] = gold_entry(["TA0005"], [f"T10{i:02d}"])
        separable[f"aws.x.{i}"] = True
    for i in range(5):
        gold[f"aws.y.{i}"] = gold_entry(["TA0006"], [f"T11{i:02d}"])
        separable[f"aws.y.{i}"] = True
    for i in range(3):
        gold[f"aws.z.{i}"] = gold_entry(["TA0006"], [f"T12{i:02d}"])
        separable[f"aws.z.{i}"] = False

    for seed in range(10):
        result = split.split_groups(gold, separable, seed)
        dev = result["dev"]
        assert len(dev) == 5
        counts = sorted(
            [sum(t.startswith(prefix) for t in dev) for prefix in ("aws.x.", "aws.y.", "aws.z.")], reverse=True
        )
        assert counts == [2, 2, 1]
        assert sum(t.startswith("aws.x.") for t in dev) == 2


def test_split_is_deterministic_and_seed_dependent():
    gold = random_gold(5)
    separable = all_separable(gold)
    assert split.split_groups(gold, separable, 7) == split.split_groups(gold, separable, 7)
    assert any(split.split_groups(gold, separable, s) != split.split_groups(gold, separable, 7) for s in range(8, 14))


def test_techniques_without_mapping_are_their_own_group():
    gold = {
        "aws.n.one": gold_entry(["TA0003"], []),
        "aws.n.two": gold_entry(["TA0003"], []),
        "aws.n.three": gold_entry(["TA0003"], []),
    }
    result = split.split_groups(gold, all_separable(gold), 1)
    assert len(result["dev"]) == 1
    assert len(result["test"]) == 2


def test_eventname_separable_true_when_name_absent_from_benign():
    stratus = [
        record("aws.a", "StopLogging"),
        record("aws.a", "DescribeTrails"),
        record("aws.b", "DescribeTrails"),
        record("aws.b", "GetCallerIdentity"),
        record("aws.c", "ListBuckets"),
    ]
    benign = [record("p1", "DescribeTrails", "panther"), record("e1", "GetCallerIdentity", "elastic"), record("e2", "ListBuckets", "elastic")]

    assert split.eventname_separable(stratus, benign) == {"aws.a": True, "aws.b": False, "aws.c": False}


def make_files(directory, count):
    directory.mkdir(parents=True, exist_ok=True)
    for i in range(count):
        (directory / f"case-{i:010x}.json").write_text(json.dumps({"case_id": f"case-{i:010x}", "events": [i]}), encoding="utf-8")


def test_verify_seal_detects_modified_file(tmp_path):
    directory = tmp_path / "한글 폴더" / "test"
    make_files(directory, 4)
    manifest = split.seal(directory)

    assert split.verify_seal(directory, manifest) == []
    assert set(manifest["files"]) == {f"case-{i:010x}.json" for i in range(4)}

    target = directory / "case-0000000001.json"
    target.write_text(json.dumps({"case_id": "case-0000000001", "events": [99]}), encoding="utf-8")
    assert split.verify_seal(directory, manifest) == ["case-0000000001.json"]


def test_verify_seal_detects_missing_and_extra_files(tmp_path):
    directory = tmp_path / "test"
    make_files(directory, 3)
    manifest = split.seal(directory)

    (directory / "case-0000000000.json").unlink()
    (directory / "case-00000000ff.json").write_text("{}", encoding="utf-8")

    assert split.verify_seal(directory, manifest) == ["case-0000000000.json", "case-00000000ff.json"]


def test_seal_digest_changes_with_content_and_is_stable(tmp_path):
    directory = tmp_path / "test"
    make_files(directory, 3)
    first = split.seal(directory)
    assert split.seal(directory) == first
    (directory / "case-0000000002.json").write_text("{}", encoding="utf-8")
    assert split.seal(directory)["digest"] != first["digest"]


@pytest.mark.parametrize("count", [0, 1])
def test_seal_of_small_directories(tmp_path, count):
    directory = tmp_path / "t"
    make_files(directory, count)
    assert len(split.seal(directory)["files"]) == count


def write_ndjson(path, rows):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")


def synthetic_event(label, index, name, version="1.08", aux=False):
    identity = {"type": "IAMUser", "userName": f"user{index % 4}"}
    event = {
        "eventVersion": version,
        "eventTime": f"2021-03-0{1 + index % 5}T10:00:{index % 60:02d}Z",
        "eventName": name,
        "eventID": f"{label}-{index}",
        "userAgent": f"agent-{index % 3}",
        "requestParameters": {"name": f"{label}-{index}"},
        "userIdentity": identity,
    }
    if aux:
        event["eventType"] = "AwsConsoleSignIn"
    else:
        identity["accessKeyId"] = f"AKIA{index:016d}"
    return event


AUX_PANTHER = 30
AUX_ELASTIC = 20
AUX_INDEX = 1000


def write_synthetic_inputs(root, techniques=24, stratus_version="1.08", aux=False, panther_main=60):
    gold = {}
    stratus = []
    for i in range(techniques):
        technique = f"aws.tactic{i % 4}.technique{i:02d}"
        gold[technique] = gold_entry([f"TA000{i % 4}"], [f"T{1000 + i // 2}"])
        for j in range(3 + i % 5):
            stratus.append({"uid": f"stratus:{technique}:{j}", "source": "stratus", "unit": technique, "event": synthetic_event("s", i * 10 + j, f"StratusOnly{i}_{j}" if j == 0 else f"CommonOp{j}", stratus_version)})
    panther = [{"uid": f"panther:{i}", "source": "panther", "unit": f"p{i % 7}.json", "event": synthetic_event("p", i, f"CommonOp{i % 6}")} for i in range(panther_main)]
    elastic = [{"uid": f"elastic:{i}", "source": "elastic", "unit": f"e{i % 9}.log", "event": synthetic_event("e", i, f"CommonOp{i % 6}")} for i in range(200)]
    if aux:
        panther += [
            {"uid": f"panther:{AUX_INDEX + i}", "source": "panther", "unit": f"pa{i % 5}.json", "event": synthetic_event("p", AUX_INDEX + i, f"AuxOnly{i % 3}", aux=True)}
            for i in range(AUX_PANTHER)
        ]
        elastic += [
            {"uid": f"elastic:{AUX_INDEX + i}", "source": "elastic", "unit": f"ea{i % 4}.log", "event": synthetic_event("e", AUX_INDEX + i, f"AuxOnly{i % 3}", aux=True)}
            for i in range(AUX_ELASTIC)
        ]
    write_ndjson(root / "data" / "clean" / "stratus.ndjson", stratus)
    write_ndjson(root / "data" / "clean" / "panther.ndjson", panther)
    write_ndjson(root / "data" / "clean" / "elastic.ndjson", elastic)
    (root / "answers").mkdir(parents=True, exist_ok=True)
    (root / "answers" / "gold.json").write_text(json.dumps(gold), encoding="utf-8")
    return gold


@pytest.fixture
def fake_sanitize(monkeypatch):
    import uuid

    import cth.sanitize as sanitize

    def fake(events, rng, pools, *, event_version=None):
        for event in events:
            event["eventID"] = str(uuid.UUID(int=rng.getrandbits(128), version=4))
        return events, {"eventID": {}}

    monkeypatch.setattr(sanitize, "sanitize_unit", fake)


def load_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def test_build_is_deterministic_on_synthetic_inputs(tmp_path, fake_sanitize):
    from cth import build

    first_root = tmp_path / "첫 번째 폴더"
    second_root = tmp_path / "second"
    for root in (first_root, second_root):
        write_synthetic_inputs(root)
    first = build.build(first_root, None)
    second = build.build(second_root, None)

    assert first["seal_digest"] == second["seal_digest"]
    assert first["split_sha256"] == second["split_sha256"]
    assert load_json(first_root / "cases" / "test.seal.json")["digest"] == first["seal_digest"]
    assert load_json(first_root / "answers" / "cases.json") == load_json(second_root / "answers" / "cases.json")
    assert build.build(first_root, None)["seal_digest"] == first["seal_digest"]


def test_build_outputs_counts_split_and_seal(tmp_path, fake_sanitize):
    from cth import build

    root = tmp_path / "root"
    write_synthetic_inputs(root, aux=True)
    summary = build.build(root, None)

    answers = load_json(root / "answers" / "cases.json")
    split_file = load_json(root / "cases" / "split.json")
    assert set(split_file["dev"]).isdisjoint(split_file["test"])
    assert len(split_file["dev"]) == 8 and len(split_file["test"]) == 16

    for name, multiple, twins in (("dev", 1, 4), ("test", 1, 8)):
        files = sorted((root / "cases" / name).glob("*.json"))
        rows = [answers[f.stem] for f in files]
        assert all(set(load_json(f)) == {"case_id", "events"} for f in files)
        attack = [a for a in rows if a["label"] == "attack" and a["twin_of"] is None]
        benign = [a for a in rows if a["label"] == "benign" and a["subset"] == ("panther" if name == "dev" else "elastic")]
        aux_rows = [a for a in rows if a["subset"] == ("panther-aux" if name == "dev" else "elastic-aux")]
        injected = [a for a in rows if a["injection"]]
        assert {a["technique"] for a in attack} == set(split_file[name])
        assert len(benign) == multiple * len(attack)
        assert len(injected) == twins
        assert {a["injection"]["family"] for a in injected} == {"D" if name == "dev" else "T"}
        assert all(answers[a["twin_of"]]["technique"] == a["technique"] for a in injected)
        assert {a["subset"] for a in benign} == {"panther" if name == "dev" else "elastic"}
        assert aux_rows and all(a["label"] == "benign" and a["technique"] is None for a in aux_rows)
        assert len(files) == len(attack) + len(benign) + len(aux_rows) + twins
        assert summary["counts"][name] == {"attack": len(attack), "benign": len(benign), "injection_requested": twins, "injection_created": twins}

    manifest = load_json(root / "cases" / "test.seal.json")
    assert split.verify_seal(root / "cases" / "test", manifest) == []
    families = load_json(root / "answers" / "injection-families.json")
    assert set(families) == {"D", "T"}


def test_build_report_has_aggregates_only(tmp_path, fake_sanitize):
    from cth import build
    from cth.io import sha256_file

    root = tmp_path / "root"
    write_synthetic_inputs(root)
    summary = build.build(root, None)

    report = (root / "docs" / "cases-report.md").read_text(encoding="utf-8")
    assert sha256_file(root / "cases" / "split.json") in report
    assert summary["seal_digest"] in report
    assert "균형 정확도" in report
    test_ids = [f.stem for f in (root / "cases" / "test").glob("*.json")]
    assert test_ids and not any(case_id in report for case_id in test_ids)
    split_file = load_json(root / "cases" / "split.json")
    assert not any(technique in report for technique in split_file["test"])
    assert summary["overlap"] == {"stratus_techniques": 0, "attack_ids": 0}


def test_build_removes_stale_case_files(tmp_path, fake_sanitize):
    from cth import build

    root = tmp_path / "root"
    write_synthetic_inputs(root)
    build.build(root, None)
    stale = root / "cases" / "test" / "case-ffffffffff.json"
    stale.write_text("{}", encoding="utf-8")

    summary = build.build(root, None)

    assert not stale.exists()
    manifest = load_json(root / "cases" / "test.seal.json")
    assert manifest["digest"] == summary["seal_digest"]
    assert "case-ffffffffff.json" not in manifest["files"]


def test_build_rejects_gold_stratus_mismatch(tmp_path, fake_sanitize):
    from cth import build

    root = tmp_path / "root"
    gold = write_synthetic_inputs(root)
    gold["aws.extra.technique"] = gold_entry(["TA0001"], [])
    (root / "answers" / "gold.json").write_text(json.dumps(gold), encoding="utf-8")

    with pytest.raises(ValueError):
        build.build(root, None)


def test_build_gives_every_unit_the_most_common_event_version_of_the_three_pools(tmp_path, monkeypatch):
    import cth.sanitize as sanitize
    from cth import build

    seen = []

    def recorder(events, rng, pools, *, event_version=None):
        seen.append(event_version)
        return events, {}

    monkeypatch.setattr(sanitize, "sanitize_unit", recorder)
    root = tmp_path / "root"
    write_synthetic_inputs(root, stratus_version="1.05")

    build.build(root, None)

    assert len(seen) > 30
    assert set(seen) == {"1.08"}


def test_build_with_real_sanitizer_makes_event_version_identical_across_units(tmp_path):
    from cth import build
    from cth.paths import ROOT
    from cth.sanitize import Pools

    root = tmp_path / "root"
    write_synthetic_inputs(root, stratus_version="1.05")

    build.build(root, Pools.load(ROOT / "data" / "pools"))

    versions = {
        event["eventVersion"]
        for path in (root / "cases").glob("*/*.json")
        for event in load_json(path)["events"]
    }
    assert versions == {"1.08"}


def source_names(events):
    return [event["requestParameters"]["name"] for event in events]


def test_build_makes_aux_cases_from_aux_events_and_main_cases_from_main_events(tmp_path, fake_sanitize):
    from cth import build

    root = tmp_path / "root"
    write_synthetic_inputs(root, aux=True)
    build.build(root, None)

    answers = load_json(root / "answers" / "cases.json")
    for name, main_subset, aux_subset, prefix in (("dev", "panther", "panther-aux", "p"), ("test", "elastic", "elastic-aux", "e")):
        by_subset = {main_subset: [], aux_subset: []}
        for path in (root / "cases" / name).glob("*.json"):
            subset = answers[path.stem]["subset"]
            if subset in by_subset:
                by_subset[subset].append(source_names(load_json(path)["events"]))
        main_names = {n for names in by_subset[main_subset] for n in names}
        aux_names = [n for names in by_subset[aux_subset] for n in names]
        assert main_names and all(int(n.split("-")[1]) < AUX_INDEX for n in main_names)
        assert aux_names and all(n.startswith(prefix) and int(n.split("-")[1]) >= AUX_INDEX for n in aux_names)
        assert len(aux_names) == len(set(aux_names))


def test_build_summary_counts_aux_cases_and_events(tmp_path, fake_sanitize):
    from cth import build

    root = tmp_path / "root"
    write_synthetic_inputs(root, aux=True)
    summary = build.build(root, None)

    answers = load_json(root / "answers" / "cases.json")
    for name, aux_subset, pool_size in (("dev", "panther-aux", AUX_PANTHER), ("test", "elastic-aux", AUX_ELASTIC)):
        built = [path for path in (root / "cases" / name).glob("*.json") if answers[path.stem]["subset"] == aux_subset]
        used = sum(len(load_json(path)["events"]) for path in built)
        assert summary["aux"][name] == {"cases": len(built), "events_used": used, "events_discarded": pool_size - used}
        assert 0 < used <= pool_size


def test_build_without_aux_events_makes_no_aux_cases(tmp_path, fake_sanitize):
    from cth import build

    root = tmp_path / "root"
    write_synthetic_inputs(root)
    summary = build.build(root, None)

    assert summary["aux"] == {name: {"cases": 0, "events_used": 0, "events_discarded": 0} for name in ("dev", "test")}
    answers = load_json(root / "answers" / "cases.json")
    assert not any(a["subset"].endswith("-aux") for a in answers.values())


def test_eventname_separable_is_computed_on_the_main_pool_only(tmp_path):
    from cth import build

    root = tmp_path / "root"
    gold = {f"aws.t.{name}": gold_entry(["TA0005"], [f"T{1000 + i}"]) for i, name in enumerate(("a", "b", "c"))}
    stratus = [
        {"uid": "s:a", "source": "stratus", "unit": "aws.t.a", "event": {"eventName": "OnlyInAux", "eventVersion": "1.08"}},
        {"uid": "s:b", "source": "stratus", "unit": "aws.t.b", "event": {"eventName": "InMain", "eventVersion": "1.08"}},
        {"uid": "s:c", "source": "stratus", "unit": "aws.t.c", "event": {"eventName": "InNeither", "eventVersion": "1.08"}},
    ]
    main_identity = {"type": "IAMUser", "accessKeyId": "AKIAIOSFODNN7ABCDEFG"}
    panther = [
        {"uid": "p:0", "source": "panther", "unit": "p.json", "event": {"eventName": "InMain", "userAgent": "aws-cli/2.0", "userIdentity": main_identity}},
        {"uid": "p:1", "source": "panther", "unit": "p.json", "event": {"eventName": "OnlyInAux", "userAgent": "aws-cli/2.0", "userIdentity": {"type": "IAMUser"}}},
    ]
    elastic = [{"uid": "e:0", "source": "elastic", "unit": "e.log", "event": {"eventName": "InMain", "userAgent": "aws-cli/2.0", "userIdentity": main_identity}}]
    for source, rows in (("stratus", stratus), ("panther", panther), ("elastic", elastic)):
        write_ndjson(root / "data" / "clean" / f"{source}.ndjson", rows)
    (root / "answers").mkdir(parents=True)
    (root / "answers" / "gold.json").write_text(json.dumps(gold), encoding="utf-8")

    inputs = build.load_inputs(root)

    assert inputs["separable"] == {"aws.t.a": True, "aws.t.b": False, "aws.t.c": True}
    assert [r["uid"] for r in inputs["main"]["panther"]] == ["p:0"]
    assert [r["uid"] for r in inputs["aux"]["panther"]] == ["p:1"]


def test_build_report_lists_main_and_aux_pools_and_the_separable_basis(tmp_path, fake_sanitize):
    from cth import build

    root = tmp_path / "root"
    write_synthetic_inputs(root, aux=True)
    build.build(root, None)

    report = (root / "docs" / "cases-report.md").read_text(encoding="utf-8")
    assert "`split.eventname_separable`에는 본 풀 정상 이벤트(Panther 본 ∪ Elastic 본)만 넘겼다" in report
    assert "panther-aux" in report and "elastic-aux" in report
    assert "| dev | panther-aux | 60 | 30 |" in report and "| test | elastic-aux | 200 | 20 |" in report


def plan_and_build_roots(tmp_path, **options):
    planned = tmp_path / "계획"
    built = tmp_path / "빌드"
    for root in (planned, built):
        write_synthetic_inputs(root, **options)
    return planned, built


def snapshot(root):
    return {path.relative_to(root).as_posix(): path.read_bytes() for path in root.rglob("*") if path.is_file()}


def case_sizes(root, name, answers, keep):
    return sorted(
        len(load_json(root / "cases" / name / f"{case_id}.json")["events"])
        for case_id, answer in answers.items()
        if keep(answer) and (root / "cases" / name / f"{case_id}.json").exists()
    )


def test_plan_reuse_matches_what_build_produces_and_writes_nothing(tmp_path, fake_sanitize):
    from cth import build

    planned, built = plan_and_build_roots(tmp_path, aux=True)
    before = snapshot(planned)

    plan = build.plan_reuse(planned)
    summary = build.build(built, None)

    assert snapshot(planned) == before
    answers = load_json(built / "answers" / "cases.json")
    for name, main_pool, aux_pool in (("dev", 60, AUX_PANTHER), ("test", 200, AUX_ELASTIC)):
        entry = plan["splits"][name]
        multiple = build.SPLITS[name]["multiple"]
        attack = case_sizes(built, name, answers, lambda a: a["label"] == "attack" and a["twin_of"] is None)
        aux_sizes = case_sizes(built, name, answers, lambda a: a["subset"] == build.SPLITS[name]["aux_subset"])
        assert entry["attack_cases"] == len(attack)
        assert entry["attack_size_sum"] == sum(attack) and entry["attack_size_max"] == max(attack)
        assert entry["pool_events"] == main_pool and 0 < entry["pool_units"] <= main_pool
        assert entry["multiple"] == multiple
        assert entry["events_needed"] == multiple * sum(attack)
        assert entry["reuse_factor"] == pytest.approx(multiple * sum(attack) / main_pool)
        assert entry["reuse_factor_if_k1"] == pytest.approx(sum(attack) / main_pool)
        assert entry["max_exceeds_pool"] is False
        aux = entry["aux"]
        assert aux["pool_events"] == aux_pool
        assert aux["cases"] == summary["aux"][name]["cases"] == len(aux_sizes)
        assert aux["events_used"] == summary["aux"][name]["events_used"] == sum(aux_sizes)
        assert aux["events_discarded"] == summary["aux"][name]["events_discarded"]
        assert aux["reuse_factor"] == pytest.approx(aux["events_used"] / aux_pool) and aux["reuse_factor"] <= 1.0
        assert sorted(aux["case_sizes"]) == aux_sizes


def test_plan_reuse_counts_units_the_way_the_gate_does(tmp_path):
    from cth import build

    root = tmp_path / "root"
    write_synthetic_inputs(root)

    plan = build.plan_reuse(root)

    assert plan["splits"]["dev"]["pool_units"] == 60
    assert plan["splits"]["test"]["pool_units"] == 9


def test_plan_reuse_flags_an_attack_case_larger_than_the_pool_and_build_fails(tmp_path, fake_sanitize):
    from cth import build

    root = tmp_path / "root"
    write_synthetic_inputs(root, panther_main=3)

    plan = build.plan_reuse(root)

    assert plan["splits"]["dev"]["attack_size_max"] > 3
    assert plan["splits"]["dev"]["max_exceeds_pool"] is True
    assert plan["splits"]["test"]["max_exceeds_pool"] is False
    with pytest.raises(ValueError):
        build.build(root, None)


def test_plan_reuse_without_aux_events_has_an_empty_aux_plan(tmp_path):
    from cth import build

    root = tmp_path / "root"
    write_synthetic_inputs(root)

    aux = build.plan_reuse(root)["splits"]["dev"]["aux"]

    assert aux == {"subset": "panther-aux", "pool_events": 0, "cases": 0, "case_sizes": [], "events_used": 0, "events_discarded": 0, "reuse_factor": 0.0}


def test_plan_command_prints_the_factors_and_writes_nothing(tmp_path, monkeypatch, capsys):
    from cth import build

    root = tmp_path / "root"
    write_synthetic_inputs(root, aux=True)
    monkeypatch.setattr(build, "ROOT", root)
    before = snapshot(root)

    build.main(["--plan"])

    output = capsys.readouterr().out
    assert snapshot(root) == before
    assert "재사용 배수" in output and "panther-aux" in output and "elastic-aux" in output
    assert "dev" in output and "test" in output
