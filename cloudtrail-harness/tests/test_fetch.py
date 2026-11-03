import hashlib
import json
import urllib.error

from cth import fetch

COMMIT = "abc1234" + "0" * 33


class FakeResponse:
    def __init__(self, body):
        self.body = body

    def read(self):
        return self.body

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class FakeOpener:
    def __init__(self, routes):
        self.routes = routes
        self.urls = []

    def open(self, request, timeout=None):
        url = request.full_url
        self.urls.append(url)
        if url not in self.routes:
            raise urllib.error.HTTPError(url, 404, "not found", {}, None)
        return FakeResponse(self.routes[url])


def build_repo(owner, repo, ref, files, truncated_root=False):
    api = f"https://api.github.com/repos/{owner}/{repo}"
    routes = {f"{api}/commits/{ref}": json.dumps({"sha": COMMIT}).encode()}

    def build(prefix, sha):
        children = {}
        for path in files:
            if path.startswith(prefix):
                head, _, tail = path[len(prefix):].partition("/")
                children[head] = bool(tail)
        entries = []
        flat = []
        for name, is_dir in sorted(children.items()):
            if is_dir:
                child_sha = f"tree-{prefix}{name}"
                sub_flat = build(prefix + name + "/", child_sha)
                entries.append({"path": name, "type": "tree", "sha": child_sha})
                flat.append({"path": name, "type": "tree", "sha": child_sha})
                flat.extend({**e, "path": f"{name}/{e['path']}"} for e in sub_flat)
            else:
                blob = {"path": name, "type": "blob", "sha": f"blob-{prefix}{name}"}
                entries.append(blob)
                flat.append(blob)
        routes[f"{api}/git/trees/{sha}"] = json.dumps({"truncated": False, "tree": entries}).encode()
        recursive = {"truncated": truncated_root and sha == COMMIT, "tree": [] if truncated_root and sha == COMMIT else flat}
        routes[f"{api}/git/trees/{sha}?recursive=1"] = json.dumps(recursive).encode()
        return flat

    build("", COMMIT)
    for path, body in files.items():
        routes[f"https://raw.githubusercontent.com/{owner}/{repo}/{COMMIT}/{path}"] = body
    return routes


STRATUS_FILES = {
    "docs/detonation-logs/aws.defense-evasion.cloudtrail-stop.json": b'[{"eventName":"StopLogging"}]',
    "docs/detonation-logs/aws.persistence.iam-backdoor-user.json": b'[{"eventName":"CreateUser"}]',
    "docs/index.yaml": b"- id: x\n",
    "docs/other.md": b"ignored",
    "LICENSE": b"\nApache License\nVersion 2.0\n",
    "src/main.go": b"package main",
}
STRATUS_PREFIXES = ["docs/detonation-logs/", "docs/index.yaml", "LICENSE"]
STRATUS_EXPECTED_PATHS = [
    "LICENSE",
    "docs/detonation-logs/aws.defense-evasion.cloudtrail-stop.json",
    "docs/detonation-logs/aws.persistence.iam-backdoor-user.json",
    "docs/index.yaml",
]


def stratus_opener(truncated_root=False):
    return FakeOpener(build_repo("DataDog", "stratus-red-team", "main", STRATUS_FILES, truncated_root))


def test_list_tree_filters_prefixes():
    opener = stratus_opener()
    paths = fetch.list_tree("DataDog", "stratus-red-team", COMMIT, STRATUS_PREFIXES, opener)
    assert paths == STRATUS_EXPECTED_PATHS
    assert len([u for u in opener.urls if "/git/trees/" in u]) == 1


def test_list_tree_walks_subtrees_when_root_listing_is_truncated():
    opener = stratus_opener(truncated_root=True)
    paths = fetch.list_tree("DataDog", "stratus-red-team", COMMIT, STRATUS_PREFIXES, opener)
    assert paths == STRATUS_EXPECTED_PATHS


def test_resolve_commit_returns_full_sha():
    opener = stratus_opener()
    assert fetch.resolve_commit("DataDog", "stratus-red-team", "main", opener) == COMMIT


def test_fetch_source_writes_under_source_at_commit(tmp_path):
    section = fetch.fetch_source("stratus", stratus_opener(), tmp_path)
    written = tmp_path / "stratus@abc1234" / "docs" / "detonation-logs" / "aws.persistence.iam-backdoor-user.json"
    assert written.read_bytes() == STRATUS_FILES["docs/detonation-logs/aws.persistence.iam-backdoor-user.json"]
    assert section["commit"] == COMMIT
    assert not (tmp_path / "stratus@abc1234" / "src").exists()


def test_manifest_entry_sha256_matches_bytes(tmp_path):
    section = fetch.fetch_source("stratus", stratus_opener(), tmp_path)
    entry = next(e for e in section["files"] if e["path"] == "docs/index.yaml")
    body = STRATUS_FILES["docs/index.yaml"]
    assert entry == {
        "source": "stratus",
        "repo": "DataDog/stratus-red-team",
        "commit": COMMIT,
        "path": "docs/index.yaml",
        "local_path": "stratus@abc1234/docs/index.yaml",
        "sha256": hashlib.sha256(body).hexdigest(),
        "bytes": len(body),
    }


def test_license_file_and_first_nonblank_line_are_recorded(tmp_path):
    section = fetch.fetch_source("stratus", stratus_opener(), tmp_path)
    assert section["license_file"] == "LICENSE"
    assert section["license_first_line"] == "Apache License"


def test_fetch_source_rejects_parent_directory_paths(tmp_path):
    files = {"docs/detonation-logs/../../escape.json": b"x", "LICENSE": b"MIT"}
    opener = FakeOpener(build_repo("DataDog", "stratus-red-team", "main", files))
    try:
        fetch.fetch_source("stratus", opener, tmp_path)
    except ValueError:
        pass
    else:
        raise AssertionError("expected ValueError")
    assert not (tmp_path / "escape.json").exists()


def test_panther_selects_only_yml_rules_and_license():
    paths = [
        "LICENSE.txt",
        "rules/aws_cloudtrail_rules/aws_a.yml",
        "rules/aws_cloudtrail_rules/aws_a.py",
        "rules/aws_cloudtrail_rules/README.md",
    ]
    assert fetch.select_paths("panther", paths) == ["LICENSE.txt", "rules/aws_cloudtrail_rules/aws_a.yml"]


def test_attack_selects_18_1_and_highest_19_numerically():
    paths = [
        "LICENSE.txt",
        "enterprise-attack/enterprise-attack-18.0.json",
        "enterprise-attack/enterprise-attack-18.1.json",
        "enterprise-attack/enterprise-attack-19.2.json",
        "enterprise-attack/enterprise-attack-19.10.json",
        "enterprise-attack/enterprise-attack-20.0.json",
        "enterprise-attack/enterprise-attack.json",
        "mobile-attack/mobile-attack-19.99.json",
    ]
    assert fetch.select_paths("attack", paths) == [
        "LICENSE.txt",
        "enterprise-attack/enterprise-attack-18.1.json",
        "enterprise-attack/enterprise-attack-19.10.json",
    ]


def test_invictus_selects_json_logs_readme_and_license_only():
    paths = ["CloudTrail/a.json", "CloudTrail/b.json", "LICENSE", "README.md", "notes.txt"]
    assert fetch.select_paths("invictus", paths) == ["CloudTrail/a.json", "CloudTrail/b.json", "LICENSE", "README.md"]


def test_crosswalk_candidates_match_name_keywords():
    paths = [
        "enterprise-attack/enterprise-attack-18.1.json",
        "docs/ATT&CK-v18-changelog.md",
        "data/Crosswalk.csv",
        "mapping/techniques.json",
        "tools/diff.py",
        "README.md",
    ]
    assert fetch.crosswalk_candidates(paths) == [
        "data/Crosswalk.csv",
        "docs/ATT&CK-v18-changelog.md",
        "mapping/techniques.json",
        "tools/diff.py",
    ]


def sections_with(stratus=36, elastic=127, sigmahq=58, invictus=55):
    def entries(paths):
        return [{"path": p} for p in paths]

    return {
        "stratus": {"files": entries(f"docs/detonation-logs/t{i}.json" for i in range(stratus))},
        "elastic": {
            "files": entries(
                [f"packages/aws/data_stream/cloudtrail/_dev/test/pipeline/test-{i}.log" for i in range(elastic)]
                + [
                    "packages/aws/data_stream/cloudtrail/_dev/test/pipeline/test-0.log-expected.json",
                    "packages/aws/data_stream/cloudtrail/_dev/test/pipeline/test-common-config.yml",
                ]
            )
        },
        "sigmahq": {"files": entries(f"rules/cloud/aws/cloudtrail/r{i}.yml" for i in range(sigmahq))},
        "invictus": {"files": entries([f"CloudTrail/l{i}.json" for i in range(invictus)] + ["README.md", "LICENSE"])},
    }


def test_count_differences_empty_when_all_match():
    assert fetch.count_differences(sections_with()) == {}


def test_count_differences_reports_actual_and_expected():
    assert fetch.count_differences(sections_with(elastic=126, invictus=56)) == {
        "elastic": {"expected": 127, "actual": 126},
        "invictus": {"expected": 55, "actual": 56},
    }


def test_copy_stix_copies_enterprise_files_with_original_names_and_matching_sha256(tmp_path):
    raw = tmp_path / "raw"
    folder = raw / "attack@abc1234" / "enterprise-attack"
    folder.mkdir(parents=True)
    bodies = {"enterprise-attack-18.1.json": b'{"v":"18.1"}', "enterprise-attack-19.1.json": b'{"v":"19.1"}'}
    entries = []
    for name, body in bodies.items():
        (folder / name).write_bytes(body)
        entries.append(
            {
                "path": f"enterprise-attack/{name}",
                "local_path": f"attack@abc1234/enterprise-attack/{name}",
                "sha256": hashlib.sha256(body).hexdigest(),
            }
        )
    (raw / "attack@abc1234" / "LICENSE.txt").write_bytes(b"license")
    entries.append({"path": "LICENSE.txt", "local_path": "attack@abc1234/LICENSE.txt", "sha256": "x"})
    copied = fetch.copy_stix({"files": entries}, raw, tmp_path / "stix")
    assert copied == {name: hashlib.sha256(body).hexdigest() for name, body in bodies.items()}
    assert sorted(p.name for p in (tmp_path / "stix").iterdir()) == sorted(bodies)
