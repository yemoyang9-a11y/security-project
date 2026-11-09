import hashlib
import json

import pytest

from cth import freeze, paths


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def test_file_hashes_returns_sha256_per_relative_path(tmp_path):
    (tmp_path / "a").mkdir()
    (tmp_path / "a" / "x.txt").write_bytes(b"hello")
    (tmp_path / "y.txt").write_bytes(b"world")
    assert freeze.file_hashes(tmp_path, ["a/x.txt", "y.txt"]) == {"a/x.txt": sha(b"hello"), "y.txt": sha(b"world")}


def test_file_hashes_raises_on_missing_file(tmp_path):
    with pytest.raises(FileNotFoundError):
        freeze.file_hashes(tmp_path, ["nope.txt"])


def test_diff_manifest_reports_changed_added_and_removed_entries():
    recorded = {"files": {"a": "1", "b": "2", "c": "3"}, "cli_version": "9"}
    current = {"files": {"a": "1", "b": "X", "d": "4"}, "cli_version": "10"}
    assert freeze.diff_manifest(recorded, current) == [
        "cli_version: 9 -> 10",
        "files.b: 2 -> X",
        "files.c: 3 -> (없음)",
        "files.d: (없음) -> 4",
    ]


def test_diff_manifest_is_empty_for_equal_manifests():
    manifest = {"files": {"a": "1"}, "model": "m"}
    assert freeze.diff_manifest(manifest, json.loads(json.dumps(manifest))) == []


def test_combined_digest_changes_when_either_manifest_changes(tmp_path):
    common = tmp_path / "common.json"
    rules = tmp_path / "rules.json"
    common.write_text('{"a": 1}\n', encoding="utf-8")
    rules.write_text('{"b": 2}\n', encoding="utf-8")
    first = freeze.combined_digest(common, rules)
    assert first == sha((sha(common.read_bytes()) + "\n" + sha(rules.read_bytes()) + "\n").encode("utf-8"))
    rules.write_text('{"b": 3}\n', encoding="utf-8")
    assert freeze.combined_digest(common, rules) != first


def test_common_manifest_covers_the_common_contract_and_only_common_arms():
    manifest = freeze.common_manifest()
    for part in ("arms/common/task.md", "arms/common/case-header.md", "arms/common/schema.common.json",
                 "arms/S/attack-reference-v18.1.md", "arms/mcp/c1.json", "arms/mcp/c2.json",
                 "arms/_tools/attack.tools.json", "arms/_tools/nvd.tools.json", "arms/arms.json", "arms/recipe.json"):
        assert part in manifest["files"]
    assert manifest["cli_version"] == paths.CLI_VERSION
    assert manifest["model"] == paths.MODEL_ID
    assert set(manifest["arm_fingerprints"]) == {"B", "S", "C1", "C2"}


def test_rules_manifest_covers_rules_schema_checks_and_scoring_and_rule_arms():
    manifest = freeze.rules_manifest()
    for part in ("rules/rules-v0.md", "arms/common/schema.rules.json", "src/cth/metrics.py", "src/cth/score.py",
                 "src/cth/checks/common.py", "src/cth/checks/rules.py"):
        assert part in manifest["files"]
    assert set(manifest["arm_fingerprints"]) == {"R", "R+C1", "R+C2"}


def test_manifest_matches_itself_when_recomputed():
    assert freeze.diff_manifest(freeze.common_manifest(), freeze.common_manifest()) == []
