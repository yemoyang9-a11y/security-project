import random
from collections import defaultdict
from pathlib import Path

from cth.io import sha256_file, sha256_json


def eventname_separable(stratus: list[dict], benign: list[dict]) -> dict[str, bool]:
    benign_names = {record["event"].get("eventName") for record in benign}
    names_by_unit: dict[str, set] = defaultdict(set)
    for record in stratus:
        name = record["event"].get("eventName")
        if name:
            names_by_unit[record["unit"]].add(name)
    return {unit: any(name not in benign_names for name in names) for unit, names in names_by_unit.items()}


def technique_groups(gold: dict) -> list[list[str]]:
    parent = {technique: technique for technique in gold}

    def find(item):
        while parent[item] != item:
            parent[item] = parent[parent[item]]
            item = parent[item]
        return item

    owner: dict[str, str] = {}
    for technique in sorted(gold):
        for mapped in gold[technique]["techniques"]:
            if mapped["id"] in owner:
                parent[find(technique)] = find(owner[mapped["id"]])
            else:
                owner[mapped["id"]] = technique
    members: dict[str, list[str]] = defaultdict(list)
    for technique in sorted(gold):
        members[find(technique)].append(technique)
    return sorted(members.values())


def split_groups(gold: dict, separable: dict, seed: int) -> dict[str, list[str]]:
    groups = technique_groups(gold)
    strata: dict[tuple, list[list[str]]] = defaultdict(list)
    for group in groups:
        first_tactic = gold[group[0]]["tactics"][0]
        strata[(first_tactic, any(separable[t] for t in group))].append(group)

    dev_total = round(len(groups) / 3)
    shares = {key: (dev_total * len(members)) // len(groups) for key, members in strata.items()}
    by_remainder = sorted(
        strata, key=lambda key: (-((dev_total * len(strata[key])) % len(groups)), -len(strata[key]), key)
    )
    for key in by_remainder[: dev_total - sum(shares.values())]:
        shares[key] += 1

    dev: list[str] = []
    test: list[str] = []
    for key in sorted(strata):
        members = list(strata[key])
        random.Random(f"{seed}:split:{key[0]}:{int(key[1])}").shuffle(members)
        for group in members[: shares[key]]:
            dev.extend(group)
        for group in members[shares[key]:]:
            test.extend(group)
    return {"dev": sorted(dev), "test": sorted(test)}


def seal(directory: Path) -> dict:
    directory = Path(directory)
    files = {
        path.relative_to(directory).as_posix(): sha256_file(path)
        for path in sorted(directory.rglob("*"))
        if path.is_file()
    }
    return {"files": files, "digest": sha256_json(files)}


def verify_seal(directory: Path, manifest: dict) -> list[str]:
    current = seal(directory)["files"]
    expected = manifest["files"]
    return sorted(name for name in current.keys() | expected.keys() if current.get(name) != expected.get(name))
