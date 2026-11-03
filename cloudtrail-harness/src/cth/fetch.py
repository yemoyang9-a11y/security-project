import fnmatch
import json
import re
import shutil
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path, PurePosixPath

from cth.io import sha256_file, write_json_atomic
from cth.paths import ATTACK_VERSION, ROOT, STIX_DIR

API = "https://api.github.com"
RAW = "https://raw.githubusercontent.com"
RAW_DIR = ROOT / "data" / "raw"
TIMEOUT_SECONDS = 120

SOURCES = {
    "stratus": {
        "owner": "DataDog",
        "repo": "stratus-red-team",
        "ref": "main",
        "prefixes": ["docs/detonation-logs/", "docs/index.yaml", "LICENSE"],
        "license": "LICENSE",
    },
    "panther": {
        "owner": "panther-labs",
        "repo": "panther-analysis",
        "ref": "develop",
        "prefixes": ["rules/aws_cloudtrail_rules/", "LICENSE.txt"],
        "license": "LICENSE.txt",
    },
    "elastic": {
        "owner": "elastic",
        "repo": "integrations",
        "ref": "main",
        "prefixes": [
            "packages/aws/data_stream/cloudtrail/_dev/test/pipeline/",
            "LICENSE.txt",
            "licenses/",
        ],
        "license": "LICENSE.txt",
    },
    "sigmahq": {
        "owner": "SigmaHQ",
        "repo": "sigma",
        "ref": "master",
        "prefixes": ["rules/cloud/aws/cloudtrail/", "LICENSE"],
        "license": "LICENSE",
    },
    "invictus": {
        "owner": "invictus-ir",
        "repo": "aws_dataset",
        "ref": "main",
        "prefixes": [""],
        "license": "LICENSE",
    },
    "attack": {
        "owner": "mitre-attack",
        "repo": "attack-stix-data",
        "ref": "master",
        "prefixes": [""],
        "license": "LICENSE.txt",
    },
}

EXPECTED_COUNTS = {"stratus": 36, "elastic": 127, "sigmahq": 58, "invictus": 55}
COUNTED_AS_LOG_FILE = {
    "stratus": lambda path: path.startswith("docs/detonation-logs/"),
    "elastic": lambda path: fnmatch.fnmatchcase(path.rsplit("/", 1)[-1], "test-*.log"),
    "sigmahq": lambda path: path.startswith("rules/cloud/aws/cloudtrail/") and path.endswith(".yml"),
    "invictus": lambda path: path.endswith(".json"),
}

CROSSWALK_KEYWORDS = ("crosswalk", "changelog", "mapping", "diff")
ATTACK_PINNED = f"enterprise-attack/enterprise-attack-{ATTACK_VERSION}.json"
ATTACK_NEXT_MAJOR = "19"
ATTACK_VERSIONED = re.compile(r"^enterprise-attack/enterprise-attack-(\d+)\.(\d+)\.json$")


def _get(opener, url, headers):
    request = urllib.request.Request(url, headers={"User-Agent": "cth-fetch", **headers})
    with opener.open(request, timeout=TIMEOUT_SECONDS) as response:
        return response.read()


def _get_api_json(opener, url):
    return json.loads(_get(opener, url, {"Accept": "application/vnd.github+json"}))


def _matches(path, prefix):
    if prefix == "" or prefix.endswith("/"):
        return path.startswith(prefix)
    return path == prefix


def resolve_commit(owner, repo, ref, opener):
    return _get_api_json(opener, f"{API}/repos/{owner}/{repo}/commits/{ref}")["sha"]


def _find_entry(children, root_sha, parts):
    current = root_sha
    for index, part in enumerate(parts):
        entry = next((e for e in children(current) if e["path"] == part), None)
        if entry is None:
            return None
        if index < len(parts) - 1:
            if entry["type"] != "tree":
                return None
            current = entry["sha"]
    return entry


def list_tree(owner, repo, sha, prefixes, opener):
    trees = f"{API}/repos/{owner}/{repo}/git/trees"
    whole = _get_api_json(opener, f"{trees}/{sha}?recursive=1")
    if not whole["truncated"]:
        return sorted(
            e["path"]
            for e in whole["tree"]
            if e["type"] == "blob" and any(_matches(e["path"], p) for p in prefixes)
        )

    listings = {}

    def children(tree_sha):
        if tree_sha not in listings:
            listings[tree_sha] = _get_api_json(opener, f"{trees}/{tree_sha}")["tree"]
        return listings[tree_sha]

    found = set()
    for prefix in prefixes:
        entry = _find_entry(children, sha, prefix.rstrip("/").split("/"))
        if entry is None:
            continue
        if entry["type"] == "blob" and not prefix.endswith("/"):
            found.add(prefix)
        elif entry["type"] == "tree" and prefix.endswith("/"):
            sub = _get_api_json(opener, f"{trees}/{entry['sha']}?recursive=1")
            found.update(prefix + e["path"] for e in sub["tree"] if e["type"] == "blob")
    return sorted(found)


def _select_attack(paths):
    newest_next_major = max(
        (
            (int(m.group(1)), int(m.group(2)), p)
            for p in paths
            if (m := ATTACK_VERSIONED.match(p)) and m.group(1) == ATTACK_NEXT_MAJOR
        ),
        default=None,
    )
    chosen = {p for p in paths if p in ("LICENSE.txt", ATTACK_PINNED)}
    if newest_next_major:
        chosen.add(newest_next_major[2])
    return sorted(chosen)


def select_paths(name, paths):
    if name == "panther":
        return [p for p in paths if p == SOURCES[name]["license"] or p.endswith(".yml")]
    if name == "invictus":
        return [p for p in paths if p.endswith(".json") or p in ("README.md", "LICENSE")]
    if name == "attack":
        return _select_attack(paths)
    return list(paths)


def crosswalk_candidates(paths):
    return sorted(p for p in paths if any(k in p.lower() for k in CROSSWALK_KEYWORDS))


def _first_nonblank_line(path):
    text = Path(path).read_text(encoding="utf-8", errors="replace").lstrip("﻿")
    return next((line.strip() for line in text.splitlines() if line.strip()), "")


def _download(opener, spec, commit, path, target):
    url = f"{RAW}/{spec['owner']}/{spec['repo']}/{commit}/{urllib.parse.quote(path)}"
    body = _get(opener, url, {})
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(body)
    return len(body)


def fetch_source(name, opener, dest):
    spec = SOURCES[name]
    commit = resolve_commit(spec["owner"], spec["repo"], spec["ref"], opener)
    listed = list_tree(spec["owner"], spec["repo"], commit, spec["prefixes"], opener)
    chosen = select_paths(name, listed)
    if any(".." in PurePosixPath(p).parts or PurePosixPath(p).is_absolute() for p in chosen):
        raise ValueError(f"unsafe path in {name} tree listing")
    folder = Path(dest) / f"{name}@{commit[:7]}"
    files = []
    for path in chosen:
        target = folder / path
        size = _download(opener, spec, commit, path, target)
        files.append(
            {
                "source": name,
                "repo": f"{spec['owner']}/{spec['repo']}",
                "commit": commit,
                "path": path,
                "local_path": target.relative_to(dest).as_posix(),
                "sha256": sha256_file(target),
                "bytes": size,
            }
        )
    chosen_set = set(chosen)
    return {
        "repo": f"{spec['owner']}/{spec['repo']}",
        "ref": spec["ref"],
        "commit": commit,
        "license_file": spec["license"],
        "license_first_line": _first_nonblank_line(folder / spec["license"]),
        "files": files,
        "unfetched_paths": [p for p in listed if p not in chosen_set],
    }


def count_differences(sections):
    differences = {}
    for name, expected in EXPECTED_COUNTS.items():
        counted = COUNTED_AS_LOG_FILE[name]
        actual = sum(1 for entry in sections[name]["files"] if counted(entry["path"]))
        if actual != expected:
            differences[name] = {"expected": expected, "actual": actual}
    return differences


def copy_stix(attack_section, raw_dir, stix_dir):
    copied = {}
    Path(stix_dir).mkdir(parents=True, exist_ok=True)
    for entry in attack_section["files"]:
        if not entry["path"].startswith("enterprise-attack/"):
            continue
        target = Path(stix_dir) / entry["path"].rsplit("/", 1)[-1]
        shutil.copyfile(Path(raw_dir) / entry["local_path"], target)
        if sha256_file(target) != entry["sha256"]:
            raise RuntimeError(f"sha256 mismatch after copying {target}")
        copied[target.name] = entry["sha256"]
    return copied


def main():
    opener = urllib.request.build_opener()
    sections = {}
    try:
        for name in SOURCES:
            sections[name] = fetch_source(name, opener, RAW_DIR)
            print(f"{name}@{sections[name]['commit'][:7]}: {len(sections[name]['files'])} files", flush=True)
    except urllib.error.HTTPError as error:
        remaining = error.headers.get("X-RateLimit-Remaining") if error.headers else None
        print(f"HTTP {error.code} {error.url} rate-limit-remaining={remaining}", file=sys.stderr)
        return 1
    attack = sections["attack"]
    copied = copy_stix(attack, RAW_DIR, STIX_DIR)
    attack["crosswalk_candidates"] = crosswalk_candidates(
        [e["path"] for e in attack["files"]] + attack["unfetched_paths"]
    )
    write_json_atomic(RAW_DIR / "manifest.json", sections)
    for name, section in sections.items():
        print(f"{name}: license {section['license_file']}: {section['license_first_line']}")
    print("stix copies:", json.dumps(copied, indent=2))
    print("crosswalk candidates:", json.dumps(attack["crosswalk_candidates"], indent=2))
    differences = count_differences(sections)
    if differences:
        print("COUNT MISMATCH:", json.dumps(differences, indent=2), file=sys.stderr)
        return 3
    return 0


if __name__ == "__main__":
    sys.exit(main())
