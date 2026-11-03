import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

_TID = re.compile(r"^\s*[Tt]([0-9]{4})(?:\.([0-9]{3}))?(?![0-9]|\.[0-9])")
_CITATION = re.compile(r"\(Citation: (?:[^()]|\([^()]*\))*\)")
_MARKDOWN_LINK = re.compile(r"\[([^\]]+)\]\([^)]*\)")


def normalize_tid(s: str) -> str | None:
    m = _TID.match(s or "")
    if not m:
        return None
    return f"T{m.group(1)}" + (f".{m.group(2)}" if m.group(2) else "")


@dataclass(frozen=True)
class Resolution:
    status: Literal["valid", "other_version", "invalid"]
    ids: frozenset


@dataclass(frozen=True)
class _Technique:
    tid: str
    stix_id: str
    name: str
    description: str
    platforms: tuple
    tactics: frozenset
    is_subtechnique: bool
    revoked: bool
    deprecated: bool

    @property
    def valid(self) -> bool:
        return not (self.revoked or self.deprecated)


def _mitre_id(obj: dict) -> str | None:
    for ref in obj.get("external_references", []):
        if ref.get("source_name") == "mitre-attack":
            return ref.get("external_id")
    return None


class AttackIndex:
    def __init__(self, objects: list[dict]):
        tactic_ids = {}
        self._tactic_by_name = {}
        self._tactic_name_by_id = {}
        for obj in objects:
            if obj.get("type") == "x-mitre-tactic":
                tactic_id = _mitre_id(obj)
                tactic_ids[obj["x_mitre_shortname"]] = tactic_id
                self._tactic_by_name[obj["name"].lower()] = tactic_id
                self._tactic_name_by_id[tactic_id] = obj["name"]

        self._by_tid = {}
        self._by_stix = {}
        for obj in objects:
            if obj.get("type") != "attack-pattern" or _mitre_id(obj) is None:
                continue
            phases = (
                phase["phase_name"]
                for phase in obj.get("kill_chain_phases", [])
                if phase.get("kill_chain_name") == "mitre-attack"
            )
            technique = _Technique(
                tid=_mitre_id(obj),
                stix_id=obj["id"],
                name=obj.get("name", ""),
                description=obj.get("description", ""),
                platforms=tuple(obj.get("x_mitre_platforms", [])),
                tactics=frozenset(tactic_ids[p] for p in phases if p in tactic_ids),
                is_subtechnique=bool(obj.get("x_mitre_is_subtechnique")),
                revoked=bool(obj.get("revoked")),
                deprecated=bool(obj.get("x_mitre_deprecated")),
            )
            self._by_stix[technique.stix_id] = technique
            current = self._by_tid.get(technique.tid)
            if current is None or (not current.valid and technique.valid):
                self._by_tid[technique.tid] = technique

        self._replaced_by = {}
        self._replaces = {}
        for obj in objects:
            if obj.get("type") == "relationship" and obj.get("relationship_type") == "revoked-by":
                self._replaced_by.setdefault(obj["source_ref"], []).append(obj["target_ref"])
                self._replaces.setdefault(obj["target_ref"], []).append(obj["source_ref"])

    @classmethod
    def from_bundle(cls, path) -> "AttackIndex":
        with open(path, encoding="utf-8") as f:
            return cls(json.load(f)["objects"])

    def tids(self) -> set:
        return set(self._by_tid)

    def is_valid(self, tid: str) -> bool:
        technique = self._by_tid.get(tid)
        return technique is not None and technique.valid

    def tactics_of(self, tid: str) -> frozenset:
        technique = self._by_tid.get(tid)
        return technique.tactics if technique else frozenset()

    def tactic_by_name(self, name: str) -> str:
        return self._tactic_by_name[name.lower()]

    def parent(self, tid: str) -> str:
        return tid.split(".")[0]

    def techniques(self, platform: str | None) -> list[dict]:
        rows = [
            {
                "id": t.tid,
                "name": t.name,
                "description": t.description,
                "platforms": list(t.platforms),
                "tactics": sorted(t.tactics),
                "is_subtechnique": t.is_subtechnique,
            }
            for t in self._by_tid.values()
            if t.valid and (platform is None or platform in t.platforms)
        ]
        return sorted(rows, key=lambda row: row["id"])

    def tactic_label(self, tactic_id: str) -> str:
        return f"{tactic_id} {self._tactic_name_by_id.get(tactic_id, '')}".strip()

    def live_successors(self, tid: str) -> frozenset:
        start = self._by_tid.get(tid)
        if start is None:
            return frozenset()
        live, seen = set(), set()
        pending = list(self._replaced_by.get(start.stix_id, []))
        while pending:
            stix_id = pending.pop()
            if stix_id in seen:
                continue
            seen.add(stix_id)
            technique = self._by_stix.get(stix_id)
            if technique is None:
                continue
            if technique.valid:
                live.add(technique.tid)
            else:
                pending.extend(self._replaced_by.get(stix_id, []))
        return frozenset(live)

    def valid_predecessors(self, tid: str) -> list[str]:
        technique = self._by_tid.get(tid)
        if technique is None or not technique.valid:
            return []
        return [
            self._by_stix[stix_id].tid
            for stix_id in self._replaces.get(technique.stix_id, [])
            if stix_id in self._by_stix
        ]

    def stix_id_of(self, tid: str) -> str | None:
        technique = self._by_tid.get(tid)
        return technique.stix_id if technique is not None and technique.valid else None

    def valid_tid_of_stix_id(self, stix_id: str | None) -> str | None:
        technique = self._by_stix.get(stix_id)
        return technique.tid if technique is not None and technique.valid else None


def _from_v18_revoked_chain(tid, v18, v19):
    return v18.live_successors(tid)


def _from_same_stix_id(tid, v18, v19):
    old_tid = v18.valid_tid_of_stix_id(v19.stix_id_of(tid))
    return frozenset({old_tid}) if old_tid else frozenset()


def _from_v19_revoked_by(tid, v18, v19):
    return frozenset(old for old in v19.valid_predecessors(tid) if v18.is_valid(old))


_MAPPING_RULES = (
    ("v18-revoked-chain", _from_v18_revoked_chain),
    ("same-stix-id", _from_same_stix_id),
    ("revoked-by", _from_v19_revoked_by),
)


def _map_to_v18(tid: str, v18: AttackIndex, v19: AttackIndex):
    for rule, find in _MAPPING_RULES:
        ids = find(tid, v18, v19)
        if ids:
            return rule, ids
    return None


def resolve(raw: str, v18: AttackIndex, v19: AttackIndex) -> Resolution:
    tid = normalize_tid(raw)
    if tid is None:
        return Resolution("invalid", frozenset())
    if v18.is_valid(tid):
        return Resolution("valid", frozenset({tid}))
    found = _map_to_v18(tid, v18, v19)
    if found is None:
        return Resolution("invalid", frozenset())
    return Resolution("other_version", found[1])


def build_crosswalk(v18: AttackIndex, v19: AttackIndex) -> dict[str, dict]:
    crosswalk = {}
    for tid in sorted(v18.tids() | v19.tids()):
        if v18.is_valid(tid):
            continue
        found = _map_to_v18(tid, v18, v19)
        if found is not None:
            rule, ids = found
            crosswalk[tid] = {"v18_ids": sorted(ids), "rule": rule}
    return crosswalk


def _first_paragraph(description: str) -> str:
    paragraphs = [p for p in re.split(r"\n\s*\n", description) if p.strip()]
    first = paragraphs[0] if paragraphs else ""
    first = _CITATION.sub("", first)
    first = _MARKDOWN_LINK.sub(r"\1", first)
    return re.sub(r"\s+", " ", first).strip()


def build_reference(v18: AttackIndex, platform: str = "IaaS") -> str:
    blocks = []
    for technique in v18.techniques(platform):
        tactics = ", ".join(v18.tactic_label(t) for t in technique["tactics"])
        blocks.append(
            f"### {technique['id']} {technique['name']}\n"
            f"전술: {tactics}\n\n"
            f"{_first_paragraph(technique['description'])}\n"
        )
    return "\n".join(blocks)
