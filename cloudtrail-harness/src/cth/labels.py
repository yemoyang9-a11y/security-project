import csv
import json
import re
from collections import Counter
from pathlib import Path

import yaml

from cth.attack import AttackIndex, build_crosswalk
from cth.io import read_ndjson, write_json_atomic, write_ndjson_atomic
from cth.paths import ROOT, STIX_DIR

_MITRE_ID = re.compile(r"T[0-9]{4}(?:\.[0-9]{3})?")
_SUFFIXED_ID = re.compile(r"T[0-9]{4}\.A[0-9]{3}")
_ATTACK_USER_AGENT = re.compile(r"stratus-red-team")
_PREPARATION_USER_AGENT = re.compile(r"(?i)terraform")
_OVERLAP_SUGGESTION = "preparation"
_REVIEW_FIELDS = ["uid", "eventName", "userAgent", "suggested"]


def _gold_id(raw: str, v18: AttackIndex) -> str | None:
    if _MITRE_ID.fullmatch(raw):
        return raw
    if _SUFFIXED_ID.fullmatch(raw):
        return v18.parent(raw)
    return None


def _gold_entry(item: dict, v18: AttackIndex) -> dict:
    tactic_names = item.get("mitreAttackTactics") or []
    tactics = list(dict.fromkeys(v18.tactic_by_name(name) for name in tactic_names))
    techniques, seen, notes = [], set(), []
    for mapping in item.get("frameworkmappings") or []:
        framework = mapping.get("framework")
        for technique in mapping.get("techniques") or []:
            raw = str(technique["id"])
            gold_id = _gold_id(raw, v18)
            if gold_id is None:
                notes.append(f"{raw}: ID 형식을 알 수 없어 제외 ({framework})")
                continue
            if not v18.is_valid(gold_id):
                notes.append(f"{gold_id}: v18.1에서 무효라 제외 ({framework} {raw})")
                continue
            if gold_id == raw:
                notes.append(f"{raw} ({framework})")
            else:
                notes.append(f"{raw} → {gold_id} (.A### 접미사를 상위 기법으로 접음; {framework})")
            if gold_id not in seen:
                seen.add(gold_id)
                techniques.append({"id": gold_id, "level": "sub" if "." in gold_id else "parent"})
    levels = {t["level"] for t in techniques}
    return {
        "tactics": tactics,
        "techniques": techniques,
        "technique_level": "sub" if "sub" in levels else "parent" if levels else None,
        "evidence": (
            f"전술: mitreAttackTactics [{', '.join(tactic_names)}]. "
            f"기법: {' | '.join(notes) if notes else 'frameworkmappings 없음'}"
        ),
    }


def stratus_gold(index_yaml: Path, v18: AttackIndex) -> dict[str, dict]:
    with open(index_yaml, encoding="utf-8") as f:
        index = yaml.safe_load(f)
    return {
        item["id"]: _gold_entry(item, v18)
        for items in index["AWS"].values()
        for item in items
    }


def _is_aws_service_user_agent(user_agent: str) -> bool:
    text = user_agent.strip()
    return text.endswith(".amazonaws.com") or text == "AWS Internal"


def _invictus_label(user_agent: str) -> tuple[str, str]:
    attack = bool(_ATTACK_USER_AGENT.search(user_agent))
    preparation = bool(_PREPARATION_USER_AGENT.search(user_agent))
    if attack and preparation:
        return "overlap", "userAgent에 stratus-red-team과 terraform 패턴이 함께 있음"
    if attack:
        return "attack", "userAgent가 stratus-red-team 패턴과 일치"
    if preparation:
        return "preparation", "userAgent가 terraform 패턴과 일치"
    if _is_aws_service_user_agent(user_agent):
        return "background", "userAgent가 AWS 서비스 호출자"
    return "background-unverified", "두 패턴에 걸리지 않았고 AWS 서비스 userAgent도 아님"


def invictus_labels(records: list[dict]) -> tuple[list[dict], list[dict]]:
    labeled, review = [], []
    for record in records:
        event = record["event"]
        user_agent = event.get("userAgent") or ""
        label, reason = _invictus_label(user_agent)
        labeled.append({"uid": record["uid"], "label": label, "reason": reason})
        if label == "overlap":
            review.append(
                {
                    "uid": record["uid"],
                    "eventName": event.get("eventName", ""),
                    "userAgent": user_agent,
                    "suggested": _OVERLAP_SUGGESTION,
                }
            )
    return labeled, review


def _newest_v19(stix_dir: Path) -> Path:
    def version(path: Path) -> tuple:
        return tuple(int(part) for part in path.stem.removeprefix("enterprise-attack-").split("."))

    return max(stix_dir.glob("enterprise-attack-19.*.json"), key=version)


def _stratus_index_yaml(raw_dir: Path) -> Path:
    matches = sorted(raw_dir.glob("stratus@*/docs/index.yaml"))
    if len(matches) != 1:
        raise FileNotFoundError(
            f"{raw_dir}에서 stratus@*/docs/index.yaml이 정확히 1개여야 하는데 {len(matches)}개다"
        )
    return matches[0]


def _write_review_csv(path: Path, rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=_REVIEW_FIELDS)
        writer.writeheader()
        writer.writerows(rows)


def main() -> int:
    v18_path = STIX_DIR / "enterprise-attack-18.1.json"
    v19_path = _newest_v19(STIX_DIR)
    v18 = AttackIndex.from_bundle(v18_path)
    v19 = AttackIndex.from_bundle(v19_path)

    index_gold = stratus_gold(_stratus_index_yaml(ROOT / "data" / "raw"), v18)
    units = sorted({r["unit"] for r in read_ndjson(ROOT / "data" / "clean" / "stratus.ndjson")})
    gold = {unit: index_gold[unit] for unit in units}
    crosswalk = build_crosswalk(v18, v19)
    labeled, review = invictus_labels(list(read_ndjson(ROOT / "data" / "clean" / "invictus.ndjson")))

    answers = ROOT / "answers"
    write_json_atomic(answers / "gold.json", gold)
    write_json_atomic(answers / "attack-crosswalk.json", crosswalk)
    write_ndjson_atomic(answers / "invictus-labels.ndjson", labeled)
    _write_review_csv(answers / "invictus-manual-review.csv", review)

    levels = Counter(entry["technique_level"] or "none" for entry in gold.values())
    summary = {
        "v18_file": v18_path.name,
        "v19_file": v19_path.name,
        "gold_entries": len(gold),
        "index_entries_without_detonation_logs": sorted(set(index_gold) - set(gold)),
        "gold_technique_levels": {key: levels.get(key, 0) for key in ("sub", "parent", "none")},
        "gold_without_tactics": [key for key, entry in gold.items() if not entry["tactics"]],
        "crosswalk_entries": len(crosswalk),
        "crosswalk_by_rule": dict(Counter(entry["rule"] for entry in crosswalk.values())),
        "invictus_labels": dict(Counter(row["label"] for row in labeled)),
        "invictus_manual_review_rows": len(review),
    }
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
