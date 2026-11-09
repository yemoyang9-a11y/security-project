import argparse
import hashlib
import json
import sys
from pathlib import Path

from cth import arms, paths
from cth.prompt import arm_fingerprint

COMMON_FILES = (
    "arms/common/task.md",
    "arms/common/case-header.md",
    "arms/common/schema.common.json",
    "arms/S/attack-reference-v18.1.md",
    "arms/mcp/c1.json",
    "arms/mcp/c2.json",
    "arms/_tools/attack.tools.json",
    "arms/_tools/nvd.tools.json",
    "arms/arms.json",
    "arms/recipe.json",
)
RULES_FILES = (
    "rules/rules-v0.md",
    "arms/common/schema.rules.json",
    "src/cth/metrics.py",
    "src/cth/score.py",
)
COMMON_ARMS = ("B", "S", "C1", "C2")
RULE_ARMS = ("R", "R+C1", "R+C2")
MISSING = "(없음)"


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def file_hashes(root, relative_paths) -> dict[str, str]:
    root = Path(root)
    return {rel: sha256_bytes((root / rel).read_bytes()) for rel in relative_paths}


def _manifest(root, files, arm_names) -> dict:
    return {
        "files": file_hashes(root, files),
        "arm_fingerprints": {name: arm_fingerprint(arms.get_arm(name)) for name in arm_names},
        "cli_version": paths.CLI_VERSION,
        "model": paths.MODEL_ID,
    }


def common_manifest(root=None) -> dict:
    return _manifest(root or paths.ROOT, COMMON_FILES, COMMON_ARMS)


def rules_manifest(root=None) -> dict:
    root = Path(root or paths.ROOT)
    checks = sorted(path.relative_to(root).as_posix() for path in (root / "src" / "cth" / "checks").glob("*.py"))
    return _manifest(root, (*RULES_FILES, *checks), RULE_ARMS)


def _flatten(node, prefix=""):
    if isinstance(node, dict):
        for key, value in node.items():
            yield from _flatten(value, f"{prefix}.{key}" if prefix else str(key))
    else:
        yield prefix, node


def diff_manifest(recorded: dict, current: dict) -> list[str]:
    before, after = dict(_flatten(recorded)), dict(_flatten(current))
    return [
        f"{key}: {before.get(key, MISSING)} -> {after.get(key, MISSING)}"
        for key in sorted(set(before) | set(after))
        if before.get(key, MISSING) != after.get(key, MISSING)
    ]


def combined_digest(common_path, rules_path) -> str:
    parts = [sha256_bytes(Path(path).read_bytes()) for path in (common_path, rules_path)]
    return sha256_bytes(("\n".join(parts) + "\n").encode("utf-8"))


def write_manifest(path, manifest: dict) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(manifest, indent=2, ensure_ascii=False, sort_keys=True) + "\n", encoding="utf-8", newline="\n")


def check_frozen(freeze_dir) -> list[str]:
    freeze_dir = Path(freeze_dir)
    problems = []
    for name, build in (("common", common_manifest), ("rules", rules_manifest)):
        path = freeze_dir / f"{name}.json"
        if not path.is_file():
            continue
        problems += [f"{name}.{line}" for line in diff_manifest(json.loads(path.read_text(encoding="utf-8")), build())]
    return problems


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="cth.freeze")
    parser.add_argument("command", choices=("common", "rules", "check"))
    command = parser.parse_args(argv).command
    freeze_dir = paths.ROOT / "freeze"
    if command == "common":
        write_manifest(freeze_dir / "common.json", common_manifest())
        print(f"공통 계약 동결: {freeze_dir / 'common.json'}")
        return 0
    if command == "rules":
        if not (freeze_dir / "common.json").is_file():
            print("freeze/common.json이 없다. 먼저 공통 계약을 동결한다.", file=sys.stderr)
            return 1
        write_manifest(freeze_dir / "rules.json", rules_manifest())
        digest = combined_digest(freeze_dir / "common.json", freeze_dir / "rules.json")
        (freeze_dir / "digest.txt").write_text(digest + "\n", encoding="utf-8", newline="\n")
        print(f"규칙·채점 코드 동결, digest {digest}")
        return 0
    problems = check_frozen(freeze_dir)
    print("\n".join(problems) if problems else "동결 후 바뀐 것이 없다.")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
