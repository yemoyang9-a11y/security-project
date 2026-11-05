import copy
import itertools
import math
import random
import re
from datetime import datetime, timedelta, timezone
from typing import Literal

from cth.io import sha256_json
from cth.pool import is_service_name

WINDOW_START = datetime(2025, 9, 1, tzinfo=timezone.utc)
WINDOW_END = datetime(2025, 10, 31, 23, 59, 59, tzinfo=timezone.utc)
GAP_MEDIAN_SECONDS = 3.0
GAP_SIGMA = 1.0
GAP_MIN_SECONDS = 0.2
GAP_MAX_SECONDS = 300.0
TIME_FORMAT = "%Y-%m-%dT%H:%M:%SZ"
REWRITE_EXEMPT_FIELDS = frozenset({"userIdentity", "userAgent", "sourceIPAddress", "awsRegion", "recipientAccountId"})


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


def is_actor_event(event: dict) -> bool:
    return is_acting_principal(event) and not is_service_name(event.get("userAgent"))


def reference_event(events: list[dict]) -> dict | None:
    for qualifies in (is_actor_event, is_acting_principal):
        for event in events:
            if qualifies(event):
                return event
    return None


def unify_principal(events: list[dict], rng: random.Random) -> list[dict]:
    reference = reference_event(events)
    if reference is None:
        return [dict(event) for event in events]
    return [
        {**event, "userIdentity": copy.deepcopy(reference["userIdentity"])} if is_acting_principal(event) else dict(event)
        for event in events
    ]


def is_text(value) -> bool:
    return isinstance(value, str) and bool(value)


def rewrite_text(node, patterns: list[tuple[re.Pattern, object]]):
    if isinstance(node, str):
        for pattern, replacement in patterns:
            node = pattern.sub(replacement, node)
        return node
    if isinstance(node, list):
        return [rewrite_text(item, patterns) for item in node]
    if isinstance(node, dict):
        return {key: rewrite_text(item, patterns) for key, item in node.items()}
    return node


def align_origin(event: dict, region, account, address) -> dict:
    changed = dict(event)
    patterns = []
    old_region = event.get("awsRegion")
    if is_text(region) and is_text(old_region) and old_region != region:
        pattern = re.compile(rf"(?<![A-Za-z0-9]){re.escape(old_region)}([a-z])?(?![A-Za-z0-9])")
        patterns.append((pattern, lambda match: region + (match.group(1) or "")))
        changed["awsRegion"] = region
    old_account = event.get("recipientAccountId")
    if is_text(account) and is_text(old_account) and old_account != account:
        patterns.append((re.compile(rf"(?<!\d){re.escape(old_account)}(?!\d)"), lambda match: account))
        changed["recipientAccountId"] = account
    own_address = event.get("sourceIPAddress")
    if is_actor_event(event) and is_text(address) and not is_service_name(address) and is_text(own_address) and not is_service_name(own_address):
        changed["sourceIPAddress"] = address
    if not patterns:
        return changed
    return {key: item if key in REWRITE_EXEMPT_FIELDS else rewrite_text(item, patterns) for key, item in changed.items()}


def unify_origin(events: list[dict]) -> list[dict]:
    if not events:
        return []
    reference = reference_event(events) or events[0]
    region, account, address = reference.get("awsRegion"), reference.get("recipientAccountId"), reference.get("sourceIPAddress")
    return [align_origin(event, region, account, address) for event in events]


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


def sanitize_copy(records_events: list[dict], rng: random.Random, pools, event_version=None) -> tuple[list[dict], dict]:
    from cth.sanitize import sanitize_unit

    return sanitize_unit([copy.deepcopy(event) for event in records_events], rng, pools, event_version=event_version)


def build_attack_case(
    unit_records: list[dict], gold: dict, rng: random.Random, pools, event_version=None
) -> tuple[dict, dict]:
    technique = unit_records[0]["unit"]
    events, submap = sanitize_copy([record["event"] for record in unit_records], rng, pools, event_version)
    case = make_case(relay_timeline(events, "original", rng))
    answer = make_answer(case["case_id"], "attack", "stratus", technique, technique, gold[technique], submap)
    return case, answer


def build_benign_case(records: list[dict], subset: str, rng: random.Random, pools, event_version=None) -> tuple[dict, dict]:
    events, submap = sanitize_copy([record["event"] for record in records], rng, pools, event_version)
    events = relay_timeline(unify_origin(unify_principal(events, rng)), "shuffle", rng)
    case = make_case(events)
    return case, make_answer(case["case_id"], "benign", subset, None, case["case_id"], None, submap)


def build_benign_cases(
    pool: list[dict], sizes: list[int], subset: str, rng: random.Random, pools, event_version=None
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
        built.append(build_benign_case([pool[index] for index in picked], subset, rng, pools, event_version))
    return built


def aux_case_sizes(attack_sizes: list[int], pool_size: int, rng: random.Random) -> list[int]:
    order = list(attack_sizes)
    rng.shuffle(order)
    remaining = pool_size
    chosen = []
    for size in order:
        if size <= remaining:
            chosen.append(size)
            remaining -= size
    return chosen


def build_aux_cases(
    pool: list[dict], attack_sizes: list[int], subset: str, rng: random.Random, pools, event_version=None
) -> list[tuple[dict, dict]]:
    sizes = aux_case_sizes(attack_sizes, len(pool), rng)
    order = list(range(len(pool)))
    rng.shuffle(order)
    built = []
    start = 0
    for size in sizes:
        built.append(build_benign_case([pool[index] for index in order[start:start + size]], subset, rng, pools, event_version))
        start += size
    return built
