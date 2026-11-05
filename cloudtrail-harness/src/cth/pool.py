CONSOLE_EVENT_TYPE = "AwsConsoleSignIn"
CONSOLE_EVENT_SOURCE = "signin.amazonaws.com"
SERVICE_PRINCIPAL_TYPE = "AWSService"
BROWSER_MARK = "Mozilla/"


def _identity(event: dict) -> dict:
    identity = event.get("userIdentity")
    return identity if isinstance(identity, dict) else {}


def is_console_event(event: dict) -> bool:
    return event.get("eventType") == CONSOLE_EVENT_TYPE or event.get("eventSource") == CONSOLE_EVENT_SOURCE


def is_service_actor(event: dict) -> bool:
    identity = _identity(event)
    return identity.get("type") == SERVICE_PRINCIPAL_TYPE or bool(identity.get("invokedBy")) or bool(event.get("invokedBy"))


def is_service_name(value) -> bool:
    if not isinstance(value, str):
        return False
    stripped = value.strip("[]").strip()
    return stripped.lower() == "aws internal" or stripped.endswith(".amazonaws.com")


def is_service_or_browser_agent(agent) -> bool:
    if not isinstance(agent, str):
        return False
    return is_service_name(agent) or BROWSER_MARK in agent.strip("[]").strip()


def has_access_key(event: dict) -> bool:
    key = _identity(event).get("accessKeyId")
    return isinstance(key, str) and bool(key.strip())


def is_main_pool_event(event: dict) -> bool:
    return (
        not is_console_event(event)
        and not is_service_actor(event)
        and not is_service_or_browser_agent(event.get("userAgent"))
        and has_access_key(event)
    )


def partition_records(records: list[dict]) -> tuple[list[dict], list[dict]]:
    main, aux = [], []
    for record in records:
        (main if is_main_pool_event(record["event"]) else aux).append(record)
    return main, aux


def unit_key(source: str, record: dict) -> str:
    return record["uid"] if source == "panther" else record["unit"]
