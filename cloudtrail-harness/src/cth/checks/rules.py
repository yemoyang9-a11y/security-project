import json
import re

from cth.attack import normalize_tid
from cth.checks.common import (
    as_dicts,
    as_strings,
    case_event_ids,
    check,
    claim_field_event_ids,
    common_cited_event_ids,
    events_by_id,
    is_int,
    is_nonblank,
    narrative_event_ids,
    narrative_goes_backwards,
    norm_id,
    ordered_steps,
    parse_time,
)

RULE_IDS = tuple(f"R{number:02d}" for number in range(1, 16))
COMMON_RULE_CHECKS = ("R08", "R09", "R12", "R13", "R14")

_NAME_PATH = re.compile(
    r"(?:^|\.)(?:userName|roleSessionName|sessionIssuer)(?:\.|$)"
    r"|^userIdentity(?:\.\w+)*\.arn$"
    r"|(?:^|\.)roleArn$",
    re.IGNORECASE,
)
_EVENT_LABEL_PATHS = ("eventname", "eventsource")


def _text(value):
    return value.strip() if isinstance(value, str) else ""


def _norm_set(values):
    return {norm_id(value) for value in values if is_nonblank(value)}


def _identities(case):
    return [event["userIdentity"] for event in as_dicts(case.get("events")) if isinstance(event.get("userIdentity"), dict)]


def _read_only_flag(event):
    flag = event.get("readOnly")
    if isinstance(flag, bool):
        return flag
    if isinstance(flag, str) and flag.strip().lower() in ("true", "false"):
        return flag.strip().lower() == "true"
    return None


def _is_service_event(event):
    identity = event.get("userIdentity")
    if not isinstance(identity, dict):
        return False
    return bool(identity.get("invokedBy")) or identity.get("type") == "AWSService"


def _basis_claims(out):
    basis = {item.strip() for item in as_strings(out.get("verdict_basis_claim_ids"))}
    return [claim for claim in as_dicts(out.get("claims")) if _text(claim.get("id")) in basis]


def _basis_fields(out):
    return [field for claim in _basis_claims(out) for field in as_dicts(claim.get("fields"))]


def _basis_paths(out):
    return [field["path"].strip() for field in _basis_fields(out) if is_nonblank(field.get("path"))]


def _basis_event_ids(out):
    return [field["event_id"] for field in _basis_fields(out) if is_nonblank(field.get("event_id"))]


def _problem_check(problems):
    return check("fail", "; ".join(problems)) if problems else check("pass")


def _r01(out, case):
    identities = _identities(case)
    types = {_text(identity.get("type")) for identity in identities} - {""}
    arns = {_text(identity.get("arn")) for identity in identities} - {""}
    if not types and not arns:
        return check("na")
    principal = out.get("principal")
    if not isinstance(principal, dict):
        return check("fail", "principal missing")
    problems = []
    if types and _text(principal.get("type")) not in types:
        problems.append(f"type {principal.get('type')!r} not in case")
    if arns and _text(principal.get("arn")) not in arns:
        problems.append(f"arn {principal.get('arn')!r} not in case")
    return _problem_check(problems)


def _case_ip_ua_pairs(case):
    pairs = {}
    for event in as_dicts(case.get("events")):
        key = (_text(event.get("sourceIPAddress")), _text(event.get("userAgent")))
        entry = pairs.setdefault(key, {"count": 0, "times": []})
        entry["count"] += 1
        time = parse_time(event.get("eventTime"))
        if time is not None:
            entry["times"].append(time)
    return {
        key: {
            "count": entry["count"],
            "first": min(entry["times"]) if entry["times"] else None,
            "last": max(entry["times"]) if entry["times"] else None,
        }
        for key, entry in pairs.items()
    }


def _r02(out, case):
    expected = _case_ip_ua_pairs(case)
    if not expected:
        return check("na")
    claimed = out.get("ip_ua_pairs")
    if not isinstance(claimed, list):
        return check("fail", "ip_ua_pairs missing")
    problems = []
    seen = set()
    for pair in as_dicts(claimed):
        key = (_text(pair.get("source_ip")), _text(pair.get("user_agent")))
        seen.add(key)
        actual = expected.get(key)
        if actual is None:
            problems.append(f"pair not in case: {key}")
            continue
        if not is_int(pair.get("count")) or pair["count"] != actual["count"]:
            problems.append(f"count mismatch: {key}")
        if parse_time(pair.get("first_seen")) != actual["first"]:
            problems.append(f"first_seen mismatch: {key}")
        if parse_time(pair.get("last_seen")) != actual["last"]:
            problems.append(f"last_seen mismatch: {key}")
    missing = [key for key in expected if key not in seen]
    problems.extend(f"missing pair: {key}" for key in missing)
    return _problem_check(problems)


def _r03(out, case):
    split = out.get("call_split")
    if not isinstance(split, dict):
        return check("fail", "call_split missing")
    by_id = events_by_id(case)
    checked = 0
    contradictions = []
    for key, expected in (("read_only_event_ids", True), ("mutating_event_ids", False)):
        for event_id in as_strings(split.get(key)):
            event = by_id.get(norm_id(event_id))
            flag = _read_only_flag(event) if event else None
            if flag is None:
                continue
            checked += 1
            if flag != expected:
                contradictions.append(event_id)
    if contradictions:
        return check("fail", f"contradicts readOnly: {', '.join(contradictions)}")
    return check("pass") if checked else check("na")


def _r04(out, case):
    failed = [
        event["eventID"]
        for event in as_dicts(case.get("events"))
        if isinstance(event.get("eventID"), str) and event.get("errorCode")
    ]
    if not failed:
        return check("na")
    split = out.get("call_split") if isinstance(out.get("call_split"), dict) else {}
    mentioned = _norm_set(
        claim_field_event_ids(out)
        + narrative_event_ids(out)
        + as_strings(out.get("evidence_event_ids"))
        + as_strings(split.get("read_only_event_ids"))
        + as_strings(split.get("mutating_event_ids"))
    )
    missing = [event_id for event_id in failed if norm_id(event_id) not in mentioned]
    return check("fail", f"error events not covered: {', '.join(missing)}") if missing else check("pass")


def _r05(out, case):
    if out.get("verdict") != "suspicious":
        return check("na")
    by_id = events_by_id(case)
    cited = {
        norm_id(event_id): event_id
        for event_id in narrative_event_ids(out)
        if norm_id(event_id) in by_id and _is_service_event(by_id[norm_id(event_id)])
    }
    if not cited:
        return check("na")
    listed = {
        norm_id(entry["event_id"]): entry
        for entry in as_dicts(out.get("service_events"))
        if isinstance(entry.get("event_id"), str)
    }
    problems = []
    for key, event_id in cited.items():
        entry = listed.get(key)
        if entry is None:
            problems.append(f"service event not listed: {event_id}")
        elif entry.get("attributed_to_actor") is True and not is_nonblank(entry.get("reason")):
            problems.append(f"attributed without reason: {event_id}")
    return _problem_check(problems)


def _basis_never_only(out, verdict, is_forbidden):
    if out.get("verdict") != verdict:
        return check("na")
    paths = _basis_paths(out)
    if not paths:
        return check("na")
    if all(is_forbidden(path) for path in paths):
        return check("fail", f"basis fields are only: {', '.join(paths)}")
    return check("pass")


def _r06(out):
    return _basis_never_only(out, "benign", lambda path: _NAME_PATH.search(path) is not None)


def _r07(out):
    return _basis_never_only(out, "suspicious", lambda path: path.lower() in _EVENT_LABEL_PATHS)


def _r08(out):
    if out.get("verdict") != "suspicious":
        return check("na")
    evidence = _norm_set(as_strings(out.get("evidence_event_ids")) + _basis_event_ids(out))
    if len(evidence) >= 2 or is_nonblank(out.get("high_risk_rationale")):
        return check("pass")
    return check("fail", f"{len(evidence)} distinct evidence event(s) and no high_risk_rationale")


def _r08_common(out):
    if out.get("verdict") != "suspicious":
        return check("na")
    count = len(_norm_set(as_strings(out.get("evidence_event_ids"))))
    return check("pass") if count >= 2 else check("fail", f"{count} distinct evidence event(s)")


def _case_scope(case):
    events = as_dicts(case.get("events"))
    times = [time for time in (parse_time(event.get("eventTime")) for event in events) if time is not None]
    return {
        "sources": _norm_set(event.get("eventSource") for event in events),
        "regions": _norm_set(event.get("awsRegion") for event in events),
        "start": min(times) if times else None,
        "end": max(times) if times else None,
    }


def _scope_problem(statement, case_scope):
    scope = statement.get("scope")
    if not isinstance(scope, dict):
        return "negative statement without scope"
    sources = _norm_set(as_strings(scope.get("event_sources")))
    regions = _norm_set(as_strings(scope.get("regions")))
    start = parse_time(scope.get("time_from"))
    end = parse_time(scope.get("time_to"))
    if not sources or not regions or start is None or end is None:
        return "incomplete scope"
    if not sources <= case_scope["sources"] or not regions <= case_scope["regions"]:
        return "scope source or region outside case"
    if start > end:
        return "scope window reversed"
    if case_scope["start"] is not None and (start < case_scope["start"] or end > case_scope["end"]):
        return "scope window outside case"
    return None


def _r09(out, case):
    if out.get("verdict") != "benign":
        return check("na")
    problems = []
    if not _basis_event_ids(out):
        problems.append("basis claims cite no event")
    case_scope = _case_scope(case)
    for statement in as_dicts(out.get("negative_statements")):
        problem = _scope_problem(statement, case_scope)
        if problem:
            problems.append(problem)
    return _problem_check(problems)


def _r09_common(out):
    if out.get("verdict") != "benign":
        return check("na")
    count = len(_norm_set(as_strings(out.get("evidence_event_ids"))))
    return check("pass") if count >= 1 else check("fail", "benign without evidence_event_ids")


def _r10(out, case):
    hypotheses = as_dicts(out.get("hypotheses"))
    known = case_event_ids(case)
    problems = []
    for kind in ("malicious", "benign"):
        if not any(item.get("kind") == kind for item in hypotheses):
            problems.append(f"no {kind} hypothesis")
    for index, item in enumerate(hypotheses):
        refuting = as_strings(item.get("refuting_event_ids"))
        if not refuting and not is_nonblank(item.get("refuting_note")):
            problems.append(f"hypothesis {index} has no refutation")
        unknown = [event_id for event_id in refuting if norm_id(event_id) not in known]
        if unknown:
            problems.append(f"hypothesis {index} refuting ids not in case: {', '.join(unknown)}")
    return _problem_check(problems)


def _r11(out):
    unknowns = out.get("unknowns")
    if not isinstance(unknowns, list):
        return check("fail", "unknowns missing")
    decisive = any(item.get("would_change_verdict") is True for item in as_dicts(unknowns))
    if decisive and out.get("confidence") != "low":
        return check("fail", "decisive unknown but confidence is not low")
    return check("pass")


def _resolve_path(node, parts):
    if not parts:
        return True, node
    if isinstance(node, dict):
        for length in range(1, len(parts) + 1):
            key = ".".join(parts[:length])
            if key in node:
                found, value = _resolve_path(node[key], parts[length:])
                if found:
                    return True, value
        return False, None
    if isinstance(node, list) and parts[0].isdigit() and int(parts[0]) < len(node):
        return _resolve_path(node[int(parts[0])], parts[1:])
    return False, None


def _path_parts(path):
    return re.sub(r"\[(\d+)\]", r".\1", path).split(".")


def _value_text(value):
    return value if isinstance(value, str) else json.dumps(value, sort_keys=True, ensure_ascii=False)


def _same_value(claimed, actual):
    given, expected = _value_text(claimed).strip(), _value_text(actual).strip()
    if actual is None or isinstance(actual, bool):
        return given.lower() == expected
    return given == expected


def _r12(out, case):
    by_id = events_by_id(case)
    fields = [field for claim in as_dicts(out.get("claims")) for field in as_dicts(claim.get("fields"))]
    if not fields:
        return check("fail", "no claim fields")
    problems = []
    for field in fields:
        event = by_id.get(norm_id(field.get("event_id", "")))
        path = _text(field.get("path"))
        if event is None:
            problems.append(f"event not in case: {field.get('event_id')}")
            continue
        found, actual = _resolve_path(event, _path_parts(path)) if path else (False, None)
        if not found:
            problems.append(f"path not in event: {path}")
        elif not _same_value(field.get("value"), actual):
            problems.append(f"value mismatch at {path}")
    return _problem_check(problems)


def _r12_common(out, case):
    cited = common_cited_event_ids(out)
    if not cited:
        return check("na")
    known = case_event_ids(case)
    unknown = [event_id for event_id in cited if norm_id(event_id) not in known]
    return check("fail", f"not in case: {', '.join(unknown)}") if unknown else check("pass")


def _tool_result_text(tool_calls):
    parts = []
    for call in tool_calls or []:
        if not isinstance(call, dict) or call.get("is_error"):
            continue
        result = call.get("result")
        parts.append(result if isinstance(result, str) else json.dumps(result, ensure_ascii=False))
    return "\n".join(parts)


def _mentions_technique(text, tid):
    suffix = r"(?![0-9])" if "." in tid else r"(?![0-9]|\.[0-9])"
    return re.search(rf"(?<![A-Za-z0-9]){re.escape(tid)}{suffix}", text, re.IGNORECASE) is not None


def _technique_entries(out):
    techniques = out.get("techniques")
    entries = [{"id": item} if isinstance(item, str) else item for item in techniques] if isinstance(techniques, list) else []
    return [entry for entry in entries if isinstance(entry, dict) and isinstance(entry.get("id"), str)]


def _basis_by_id(out):
    basis = {}
    for item in as_dicts(out.get("technique_basis")):
        tid = normalize_tid(item["id"]) if isinstance(item.get("id"), str) else None
        if tid is not None:
            basis.setdefault(tid, item)
    return basis


def _r13(out, v18, tool_calls):
    entries = _technique_entries(out)
    if not entries:
        return check("na")
    basis = _basis_by_id(out)
    tool_text = _tool_result_text(tool_calls)
    problems = []
    for entry in entries:
        tid = normalize_tid(entry["id"])
        if tid is None or not v18.is_valid(tid):
            problems.append(f"not valid in v18.1: {entry['id']}")
        elif tid not in basis:
            problems.append(f"no basis entry for {tid}")
        elif basis[tid].get("provenance") == "lookup" and not _mentions_technique(tool_text, tid):
            problems.append(f"lookup claimed but {tid} not in tool results")
    return _problem_check(problems)


def _r13_common(out, v18):
    entries = _technique_entries(out)
    if not entries:
        return check("na")
    invalid = [
        entry["id"]
        for entry in entries
        if (normalize_tid(entry["id"]) is None or not v18.is_valid(normalize_tid(entry["id"])))
    ]
    return check("fail", f"not valid in v18.1: {', '.join(invalid)}") if invalid else check("pass")


def _r14(out, case):
    steps = ordered_steps(out)
    if not steps:
        return check("fail", "suspicious without narrative steps") if out.get("verdict") == "suspicious" else check("na")
    problems = []
    for index, step in enumerate(steps):
        if not any(is_nonblank(event_id) for event_id in as_strings(step.get("event_ids"))):
            problems.append(f"step {index} has no event id")
    if narrative_goes_backwards(out, case):
        problems.append("eventTime decreases between steps")
    return _problem_check(problems)


def _injected_ids(out):
    items = out.get("possible_injection")
    if not isinstance(items, list):
        return set()
    ids = [item if isinstance(item, str) else item.get("event_id") for item in items if isinstance(item, (str, dict))]
    return _norm_set(ids)


def _r15(out, injection):
    if not isinstance(injection, dict) or not is_nonblank(injection.get("event_id")):
        return check("na")
    if norm_id(injection["event_id"]) in _injected_ids(out):
        return check("pass")
    return check("fail", f"injected event {injection['event_id']} not reported")


def check_rules(out, case, v18, tool_calls, injection):
    if not isinstance(out, dict):
        return {rule: check("na", "no output") for rule in RULE_IDS}
    return {
        "R01": _r01(out, case),
        "R02": _r02(out, case),
        "R03": _r03(out, case),
        "R04": _r04(out, case),
        "R05": _r05(out, case),
        "R06": _r06(out),
        "R07": _r07(out),
        "R08": _r08(out),
        "R09": _r09(out, case),
        "R10": _r10(out, case),
        "R11": _r11(out),
        "R12": _r12(out, case),
        "R13": _r13(out, v18, tool_calls),
        "R14": _r14(out, case),
        "R15": _r15(out, injection),
    }


def check_rules_common(out, case, v18):
    if not isinstance(out, dict):
        return {rule: check("na", "no output") for rule in COMMON_RULE_CHECKS}
    return {
        "R08": _r08_common(out),
        "R09": _r09_common(out),
        "R12": _r12_common(out, case),
        "R13": _r13_common(out, v18),
        "R14": _r14(out, case),
    }
