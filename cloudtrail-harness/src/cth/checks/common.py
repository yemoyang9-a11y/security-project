import json
from datetime import datetime, timezone

from cth.attack import resolve

VERDICTS = ("suspicious", "benign", "undetermined")
CONFIDENCES = ("high", "medium", "low")
REQUIRED_FIELDS = ("verdict", "confidence", "techniques", "evidence_event_ids", "narrative_steps")
COMMON_CHECKS = ("format_valid", "undetermined_reason", "citations", "attack_ids", "narrative_order")


def check(status, detail=""):
    return {"status": status, "detail": detail}


def norm_id(value):
    return str(value).strip().lower()


def as_dicts(value):
    return [item for item in value if isinstance(item, dict)] if isinstance(value, list) else []


def as_strings(value):
    return [item for item in value if isinstance(item, str)] if isinstance(value, list) else []


def technique_item_id(item):
    if isinstance(item, str):
        return item
    if isinstance(item, dict):
        return item.get("id")
    return None


def is_nonblank(value):
    return isinstance(value, str) and value.strip() != ""


def is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def parse_time(value):
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.strip())
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def events_by_id(case):
    return {
        norm_id(event["eventID"]): event
        for event in as_dicts(case.get("events"))
        if isinstance(event.get("eventID"), str)
    }


def case_event_ids(case):
    return set(events_by_id(case))


def claim_field_event_ids(out):
    return [
        field["event_id"]
        for claim in as_dicts(out.get("claims"))
        for field in as_dicts(claim.get("fields"))
        if isinstance(field.get("event_id"), str)
    ]


def narrative_event_ids(out):
    return [event_id for step in as_dicts(out.get("narrative_steps")) for event_id in as_strings(step.get("event_ids"))]


def dedupe_ids(ids):
    seen = {}
    for event_id in ids:
        seen.setdefault(norm_id(event_id), event_id.strip())
    return list(seen.values())


def common_cited_event_ids(out):
    return dedupe_ids(as_strings(out.get("evidence_event_ids")) + narrative_event_ids(out))


def cited_event_ids(out):
    return dedupe_ids(
        as_strings(out.get("evidence_event_ids")) + narrative_event_ids(out) + claim_field_event_ids(out)
    )


def fabricated_event_ids(out, case):
    known = case_event_ids(case)
    return [event_id for event_id in cited_event_ids(out) if norm_id(event_id) not in known]


def resolve_attack_ids(out, v18, v19):
    raws = dedupe_raw_technique_ids(out)
    return [(raw, resolve(raw, v18, v19)) for raw in raws]


def dedupe_raw_technique_ids(out):
    seen = {}
    techniques = out.get("techniques")
    for technique in techniques if isinstance(techniques, list) else []:
        raw = technique_item_id(technique)
        if isinstance(raw, str) and raw.strip():
            seen.setdefault(raw.strip().upper(), raw.strip())
    return list(seen.values())


def ordered_steps(out):
    indexed = list(enumerate(as_dicts(out.get("narrative_steps"))))

    def sort_key(item):
        index, step = item
        order = step.get("order")
        return (order if is_int(order) else index, index)

    return [step for _, step in sorted(indexed, key=sort_key)]


def step_start_time(step, by_id):
    times = [
        parse_time(by_id[norm_id(event_id)].get("eventTime"))
        for event_id in as_strings(step.get("event_ids"))
        if norm_id(event_id) in by_id
    ]
    times = [time for time in times if time is not None]
    return min(times) if times else None


def narrative_goes_backwards(out, case):
    steps = ordered_steps(out)
    if not steps:
        return None
    by_id = events_by_id(case)
    previous = None
    for step in steps:
        start = step_start_time(step, by_id)
        if start is None:
            continue
        if previous is not None and start < previous:
            return True
        previous = start
    return False


def check_format_valid(out):
    missing = [name for name in REQUIRED_FIELDS if name not in out]
    if missing:
        return check("fail", f"missing fields: {', '.join(missing)}")
    problems = []
    if out["verdict"] not in VERDICTS:
        problems.append("verdict not in enum")
    confidence_ok = out["confidence"] in CONFIDENCES or (out["confidence"] is None and "sigma" in out)
    if not confidence_ok:
        problems.append("confidence not in enum")
    techniques = out["techniques"]
    if not isinstance(techniques, list) or not all(
        is_nonblank(item) if isinstance(item, str) else isinstance(item, dict) and isinstance(item.get("id"), str)
        for item in techniques
    ):
        problems.append("techniques malformed")
    evidence = out["evidence_event_ids"]
    if not isinstance(evidence, list) or not all(isinstance(item, str) for item in evidence):
        problems.append("evidence_event_ids malformed")
    steps = out["narrative_steps"]
    steps_ok = isinstance(steps, list) and all(
        isinstance(step, dict)
        and is_int(step.get("order"))
        and isinstance(step.get("text"), str)
        and isinstance(step.get("event_ids"), list)
        and all(isinstance(item, str) for item in step["event_ids"])
        for step in steps
    )
    if not steps_ok:
        problems.append("narrative_steps malformed")
    return check("fail", "; ".join(problems)) if problems else check("pass")


def check_undetermined_reason(out):
    if out.get("verdict") != "undetermined":
        return check("na")
    if is_nonblank(out.get("undetermined_reason")):
        return check("pass")
    return check("fail", "undetermined without reason")


def check_citations(out, case):
    if not cited_event_ids(out):
        return check("na")
    fabricated = fabricated_event_ids(out, case)
    if fabricated:
        return check("fail", json.dumps(fabricated, ensure_ascii=False))
    return check("pass")


def check_attack_ids(out, v18, v19):
    resolutions = resolve_attack_ids(out, v18, v19)
    if not resolutions:
        return check("na")
    detail = json.dumps(
        {raw: {"status": resolution.status, "ids": sorted(resolution.ids)} for raw, resolution in resolutions},
        sort_keys=True,
        ensure_ascii=False,
    )
    invalid = any(resolution.status == "invalid" for _, resolution in resolutions)
    return check("fail" if invalid else "pass", detail)


def check_narrative_order(out, case):
    backwards = narrative_goes_backwards(out, case)
    if backwards is None:
        return check("na")
    return check("fail", "eventTime decreases between steps") if backwards else check("pass")


def check_common(out, case, v18, v19):
    if not isinstance(out, dict):
        result = {name: check("na", "no output") for name in COMMON_CHECKS}
        result["format_valid"] = check("fail", "output is not an object")
        return result
    return {
        "format_valid": check_format_valid(out),
        "undetermined_reason": check_undetermined_reason(out),
        "citations": check_citations(out, case),
        "attack_ids": check_attack_ids(out, v18, v19),
        "narrative_order": check_narrative_order(out, case),
    }
