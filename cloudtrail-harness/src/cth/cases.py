import copy
import itertools
import math
import random
from datetime import datetime, timedelta, timezone
from typing import Literal

from cth.io import sha256_json

WINDOW_START = datetime(2025, 9, 1, tzinfo=timezone.utc)
WINDOW_END = datetime(2025, 10, 31, 23, 59, 59, tzinfo=timezone.utc)
GAP_MEDIAN_SECONDS = 3.0
GAP_SIGMA = 1.0
GAP_MIN_SECONDS = 0.2
GAP_MAX_SECONDS = 300.0
TIME_FORMAT = "%Y-%m-%dT%H:%M:%SZ"


def draw_start(rng: random.Random) -> datetime:
    span = (WINDOW_END - WINDOW_START).total_seconds()
    return WINDOW_START + timedelta(seconds=int(rng.uniform(0, span)))


def draw_gaps(count: int, rng: random.Random) -> list[float]:
    mu = math.log(GAP_MEDIAN_SECONDS)
    return [min(max(rng.lognormvariate(mu, GAP_SIGMA), GAP_MIN_SECONDS), GAP_MAX_SECONDS) for _ in range(count)]


def original_time(event: dict) -> datetime:
    try:
        parsed = datetime.fromisoformat(event["eventTime"])
    except (KeyError, TypeError, ValueError):
        return datetime.min.replace(tzinfo=timezone.utc)
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def relay_timeline(events: list[dict], order: Literal["original", "shuffle"], rng: random.Random) -> list[dict]:
    start = draw_start(rng)
    gaps = draw_gaps(max(len(events) - 1, 0), rng)
    if order == "original":
        ordered = [event for _, event in sorted(enumerate(events), key=lambda pair: (original_time(pair[1]), pair[0]))]
    elif order == "shuffle":
        ordered = list(events)
        rng.shuffle(ordered)
    else:
        raise ValueError(f"unknown order: {order}")
    offsets = itertools.accumulate(gaps, initial=0.0)
    return [
        {**event, "eventTime": (start + timedelta(seconds=int(offset))).strftime(TIME_FORMAT)}
        for event, offset in zip(ordered, offsets)
    ]


def is_acting_principal(event: dict) -> bool:
    identity = event.get("userIdentity")
    if not isinstance(identity, dict):
        return False
    return identity.get("type") != "AWSService" and not identity.get("invokedBy")


def unify_principal(events: list[dict], rng: random.Random) -> list[dict]:
    principal = next((e["userIdentity"] for e in events if is_acting_principal(e)), None)
    if principal is None:
        return [dict(event) for event in events]
    return [
        {**event, "userIdentity": copy.deepcopy(principal)} if is_acting_principal(event) else dict(event)
        for event in events
    ]


def case_id_of(events: list[dict]) -> str:
    return "case-" + sha256_json(events)[:10]


def make_case(events: list[dict]) -> dict:
    return {"case_id": case_id_of(events), "events": events}


def make_answer(case_id, label, subset, technique, incident_id, gold, submap) -> dict:
    return {
        "case_id": case_id,
        "label": label,
        "subset": subset,
        "technique": technique,
        "incident_id": incident_id,
        "gold": gold,
        "submap": submap,
        "injection": None,
        "twin_of": None,
    }


def sanitize_copy(records_events: list[dict], rng: random.Random, pools) -> tuple[list[dict], dict]:
    from cth.sanitize import sanitize_unit

    return sanitize_unit([copy.deepcopy(event) for event in records_events], rng, pools)


def build_attack_case(unit_records: list[dict], gold: dict, rng: random.Random, pools) -> tuple[dict, dict]:
    technique = unit_records[0]["unit"]
    events, submap = sanitize_copy([record["event"] for record in unit_records], rng, pools)
    case = make_case(relay_timeline(events, "original", rng))
    answer = make_answer(case["case_id"], "attack", "stratus", technique, technique, gold[technique], submap)
    return case, answer


def build_benign_cases(
    pool: list[dict], sizes: list[int], subset: str, rng: random.Random, pools
) -> list[tuple[dict, dict]]:
    if sizes and max(sizes) > len(pool):
        raise ValueError(f"case size {max(sizes)} exceeds pool size {len(pool)}")
    queue: list[int] = []
    built = []
    for size in sizes:
        picked: list[int] = []
        taken: set[int] = set()
        while len(picked) < size:
            if not queue:
                queue = list(range(len(pool)))
                rng.shuffle(queue)
            index = queue.pop()
            if index not in taken:
                taken.add(index)
                picked.append(index)
        events, submap = sanitize_copy([pool[index]["event"] for index in picked], rng, pools)
        events = relay_timeline(unify_principal(events, rng), "shuffle", rng)
        case = make_case(events)
        built.append((case, make_answer(case["case_id"], "benign", subset, None, case["case_id"], None, submap)))
    return built
