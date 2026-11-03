import json
import sys
from pathlib import Path

import yaml

from cth.fetch import RAW_DIR
from cth.io import sha256_json, write_json_atomic, write_ndjson_atomic
from cth.paths import ROOT

CLEAN_DIR = ROOT / "data" / "clean"
SOURCE_SUBDIRS = {
    "stratus": "docs/detonation-logs",
    "panther": "rules/aws_cloudtrail_rules",
    "elastic": "packages/aws/data_stream/cloudtrail/_dev/test/pipeline",
    "invictus": "CloudTrail",
}
EXPECTED_RANGES = {
    ("stratus", "units"): (36, 36),
    ("stratus", "events"): (311, 311),
    ("invictus", "units"): (55, 55),
    ("invictus", "events"): (2900, 2900),
    ("elastic", "units"): (121, 121),
    ("panther", "events"): (227, 278),
}
TIMESTAMP_TAG = "tag:yaml.org,2002:timestamp"


class _PlainLoader(yaml.SafeLoader):
    pass


_PlainLoader.yaml_implicit_resolvers = {
    first_char: [(tag, pattern) for tag, pattern in resolvers if tag != TIMESTAMP_TAG]
    for first_char, resolvers in yaml.SafeLoader.yaml_implicit_resolvers.items()
}


def _record(source, unit, index, event):
    return {"uid": f"{source}:{unit}:{index:05d}", "source": source, "unit": unit, "event": event}


def _unwrap(value):
    if isinstance(value, list):
        return value
    if "Records" in value:
        return value["Records"]
    return [value]


def _events_from_text(text):
    try:
        return _unwrap(json.loads(text))
    except json.JSONDecodeError:
        return [event for line in text.splitlines() if line.strip() for event in _unwrap(json.loads(line))]


def _load_files(directory, pattern, source, unit_of):
    records = []
    for path in sorted(Path(directory).glob(pattern)):
        events = _events_from_text(path.read_text(encoding="utf-8"))
        unit = unit_of(path)
        records.extend(_record(source, unit, index, event) for index, event in enumerate(events))
    return records


def load_stratus(directory):
    return _load_files(directory, "*.json", "stratus", lambda path: path.stem)


def load_invictus(directory):
    return _load_files(directory, "*.json", "invictus", lambda path: path.name)


def load_elastic(directory):
    return _load_files(directory, "test-*.log", "elastic", lambda path: path.name)


def _strip_p_keys(value, removed, depth=0):
    if isinstance(value, dict):
        kept = {}
        for key, item in value.items():
            if isinstance(key, str) and key.startswith("p_"):
                removed["top_level" if depth == 0 else "nested"] += 1
            else:
                kept[key] = _strip_p_keys(item, removed, depth + 1)
        return kept
    if isinstance(value, list):
        return [_strip_p_keys(item, removed, depth + 1) for item in value]
    return value


def load_panther(directory):
    removed = {"top_level": 0, "nested": 0}
    excluded = {
        "expected_not_false": 0,
        "log_not_dict": 0,
        "no_eventname_key": 0,
        "same_as_expected_true_event": 0,
        "duplicate": 0,
    }
    tests = []
    for path in sorted(Path(directory).glob("*.yml")):
        document = yaml.load(path.read_text(encoding="utf-8"), Loader=_PlainLoader) or {}
        tests.extend((path.name, test) for test in document.get("Tests") or [])

    expected_true_hashes = set()
    for _, test in tests:
        if test.get("ExpectedResult") is not False and isinstance(test.get("Log"), dict):
            expected_true_hashes.add(sha256_json(_strip_p_keys(test["Log"], removed)))

    kept_hashes = set()
    per_unit_count = {}
    records = []
    for unit, test in tests:
        if test.get("ExpectedResult") is not False:
            excluded["expected_not_false"] += 1
            continue
        if not isinstance(test.get("Log"), dict):
            excluded["log_not_dict"] += 1
            continue
        event = _strip_p_keys(test["Log"], removed)
        digest = sha256_json(event)
        if "eventName" not in event:
            excluded["no_eventname_key"] += 1
        elif digest in expected_true_hashes:
            excluded["same_as_expected_true_event"] += 1
        elif digest in kept_hashes:
            excluded["duplicate"] += 1
        else:
            kept_hashes.add(digest)
            index = per_unit_count.get(unit, 0)
            per_unit_count[unit] = index + 1
            records.append(_record("panther", unit, index, event))

    counts = {
        "total_tests": len(tests),
        "units": len(per_unit_count),
        "events": len(records),
        "excluded": excluded,
        "p_keys_removed": removed,
    }
    return records, counts


def count_differences(counts):
    differences = {}
    for (source, field), (low, high) in EXPECTED_RANGES.items():
        actual = counts[source][field]
        if not low <= actual <= high:
            expected = str(low) if low == high else f"{low}..{high}"
            differences[f"{source}.{field}"] = {"expected": expected, "actual": actual}
    return differences


def _summarize(records):
    return {"units": len({r["unit"] for r in records}), "events": len(records)}


def main():
    manifest = json.loads((RAW_DIR / "manifest.json").read_text(encoding="utf-8"))

    def source_dir(name):
        return RAW_DIR / f"{name}@{manifest[name]['commit'][:7]}" / SOURCE_SUBDIRS[name]

    panther, panther_counts = load_panther(source_dir("panther"))
    loaded = {
        "stratus": load_stratus(source_dir("stratus")),
        "panther": panther,
        "elastic": load_elastic(source_dir("elastic")),
        "invictus": load_invictus(source_dir("invictus")),
    }
    for name, records in loaded.items():
        write_ndjson_atomic(CLEAN_DIR / f"{name}.ndjson", records)
    counts = {name: _summarize(records) for name, records in loaded.items()}
    counts["panther"] = panther_counts
    write_json_atomic(CLEAN_DIR / "counts.json", counts)
    print(json.dumps(counts, indent=2))
    differences = count_differences(counts)
    if differences:
        print("COUNT MISMATCH:", json.dumps(differences, indent=2), file=sys.stderr)
        return 3
    return 0


if __name__ == "__main__":
    sys.exit(main())
