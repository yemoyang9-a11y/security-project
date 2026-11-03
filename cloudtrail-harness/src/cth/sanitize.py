import json
import random
import re
import uuid
from collections import Counter
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from ipaddress import ip_address
from pathlib import Path

CATEGORIES = (
    "stratus_name",
    "account_id",
    "region",
    "user_agent",
    "principal_name",
    "principal_id",
    "source_ip",
    "access_key_id",
    "event_id",
    "request_id",
    "shared_event_id",
)
DROPPED_FIELDS = ("tlsDetails", "sessionCredentialFromConsole", "vpcEndpointId", "edgeDeviceDetails")
ACCOUNT_FIELDS = frozenset({"accountId", "recipientAccountId", "awsAccountId", "vpcEndpointAccountId"})
UNTOUCHED_BY_SCAN = frozenset({"eventID", "requestID", "sharedEventID", "eventTime", "userAgent", "sourceIPAddress", "eventVersion"})
READ_ONLY_PREFIXES = ("Get", "List", "Describe", "Head", "Lookup")
MANAGED_NAME_PREFIXES = ("awsservicerolefor", "awsreservedsso_", "aws-", "aws_")
COMMON_EXAMPLE_ACCOUNTS = frozenset(
    {"123456789012", "111111111111", "222222222222", "333333333333", "444444444444", "555555555555", "666666666666",
     "777777777777", "888888888888", "999999999999", "000000000000", "012345678901", "210987654321", "123456789123",
     "111122223333", "111122223334", "444455556666", "987654321098", "123123123123", "121212121212"}
)
DOCUMENTATION_NETWORKS = ("192.0.2", "198.51.100", "203.0.113")
DOCUMENTATION_NETWORK_HOSTS = 254 * len(DOCUMENTATION_NETWORKS)
KEY_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
FIRST_NAMES = ("alex", "blake", "casey", "devon", "emery", "finley", "harper", "jordan", "kai", "logan", "morgan", "noel", "parker", "quinn", "reese", "riley", "sam", "taylor")
LAST_NAMES = ("adler", "brooks", "chen", "diaz", "ellis", "foster", "garcia", "hayes", "iyer", "jensen", "khan", "lopez", "meyer", "nakamura", "ortiz", "patel", "rossi", "silva")
TEAMS = ("platform", "data", "billing", "security", "web", "analytics", "payments", "mobile", "infra", "search")
FUNCTIONS = ("deploy", "reader", "writer", "batch", "sync", "report", "ingest", "backup", "audit", "build")
CONSONANTS = "bdfgklmnprstvz"
VOWELS = "aeiou"
CANONICAL_KEY_ORDER = (
    "eventVersion", "userIdentity", "eventTime", "eventSource", "eventName", "awsRegion", "sourceIPAddress", "userAgent",
    "errorCode", "errorMessage", "requestParameters", "responseElements", "additionalEventData", "requestID", "eventID",
    "readOnly", "resources", "eventType", "apiVersion", "managementEvent", "recipientAccountId", "sharedEventID",
    "vpcEndpointAccountId", "eventCategory", "serviceEventDetails",
)
KEY_RANK = {key: position for position, key in enumerate(CANONICAL_KEY_ORDER)}

STRATUS_TOKEN = re.compile(r"[\w.\-]*stratus[\w.\-]*", re.IGNORECASE)
ARN_ACCOUNT = re.compile(r"(arn:aws[a-z\-]*:[a-z0-9\-]+:[a-z0-9\-]*:)(\d+|[xX]+|redacted)(?=:)")
ARN_REGION = re.compile(r"arn:aws[a-z\-]*:[a-z0-9\-]+:([a-z0-9\-]+):")
ARN_NAMES = re.compile(r"(?<=:)(user|role|assumed-role|federated-user)/([\w+=,.@\-/]+)")
ARN_IDENTITY = re.compile(r"^arn:aws[a-z\-]*:(?:iam|sts)::[^:]*:(user|role|assumed-role|federated-user)/(.+)$")
ACCESS_KEY = re.compile(r"(?<![A-Za-z0-9])(AKIA|ASIA)[A-Z0-9]{16}(?![A-Za-z0-9])")
UNIQUE_ID = re.compile(r"(?<![A-Za-z0-9])(AIDA|AROA|AIPA|ANPA|ANVA|AGPA|APKA|ASCA|ABIA|ACCA)[A-Z0-9]{17}(?![A-Za-z0-9])")
ACCOUNT_VALUE = re.compile(r"\d{12}")
EMBEDDABLE_ACCOUNT = re.compile(r"\d{9,}")


@dataclass(frozen=True)
class Pools:
    cli_user_agents: tuple[str, ...]
    sdk_user_agents: tuple[str, ...]
    browser_user_agents: tuple[str, ...]
    regions: tuple[str, ...]

    @classmethod
    def load(cls, directory) -> "Pools":
        base = Path(directory)

        def read(name):
            return json.loads((base / name).read_text(encoding="utf-8"))

        agents = read("user_agents.json")
        return cls(
            cli_user_agents=tuple(agents["aws_cli"]),
            sdk_user_agents=tuple(agents["boto3"]),
            browser_user_agents=tuple(read("browser_user_agents.json")["user_agents"]),
            regions=tuple(read("regions.json")["regions"]),
        )


def most_common_event_version(events: Iterable[dict]) -> str:
    counts = Counter(
        event["eventVersion"]
        for event in events
        if isinstance(event.get("eventVersion"), str) and event["eventVersion"]
    )
    if not counts:
        raise ValueError("no event carries an eventVersion")
    return max(counts.items(), key=lambda pair: (pair[1], pair[0]))[0]


def sanitize_unit(
    events: list[dict], rng: random.Random, pools: Pools, *, event_version: str | None = None
) -> tuple[list[dict], dict]:
    if event_version is None:
        try:
            event_version = most_common_event_version(events)
        except ValueError:
            event_version = None
    sanitizer = _Sanitizer(events, rng, pools, event_version)
    cleaned = [sanitizer.event(event) for event in events]
    return cleaned, sanitizer.submap()


def _is_service_name(text: str) -> bool:
    return text == "" or text.lower() == "aws internal" or text.endswith(".amazonaws.com")


def _is_managed_name(name: str) -> bool:
    return name.lower().startswith(MANAGED_NAME_PREFIXES)


def _strings(node, key=None) -> Iterator[tuple[str | None, str]]:
    if isinstance(node, str):
        yield key, node
    elif isinstance(node, list):
        for item in node:
            yield from _strings(item)
    elif isinstance(node, dict):
        for child_key, child in node.items():
            yield from _strings(child, child_key)


def _principal_block_names(block: dict, default_kind: str) -> Iterator[tuple[str, str]]:
    user_name = block.get("userName")
    if isinstance(user_name, str) and user_name:
        yield user_name, default_kind
    arn = block.get("arn")
    match = ARN_IDENTITY.match(arn) if isinstance(arn, str) else None
    if match:
        kind, rest = match.groups()
        parts = rest.split("/")
        if kind == "assumed-role":
            yield parts[0], "role"
            if len(parts) > 1:
                yield parts[-1], "session"
        else:
            yield parts[-1], "role" if kind == "role" else "user"
    principal_id = block.get("principalId")
    if isinstance(principal_id, str) and ":" in principal_id:
        yield principal_id.split(":", 1)[1], "session"


def _identity_names(identity) -> Iterator[tuple[str, str]]:
    if not isinstance(identity, dict) or identity.get("type") == "AWSService":
        return
    yield from _principal_block_names(identity, "user")
    context = identity.get("sessionContext")
    issuer = context.get("sessionIssuer") if isinstance(context, dict) else None
    if isinstance(issuer, dict):
        yield from _principal_block_names(issuer, "role")


def _has_digit_run(digits: str) -> bool:
    return any(digits[i : i + 5] in "0123456789" or digits[i : i + 5] in "9876543210" for i in range(len(digits) - 4))


class _Sanitizer:
    def __init__(self, events: list[dict], rng: random.Random, pools: Pools, event_version: str | None):
        self.rng = rng
        self.pools = pools
        self.version = event_version
        self.maps: dict[str, dict[str, str]] = {category: {} for category in CATEGORIES}
        self.used_pseudonyms: set[str] = set()
        self.used_ips: set[str] = set()
        self.reserved_accounts: set[str] = set(COMMON_EXAMPLE_ACCOUNTS)
        self.known_accounts: dict[str, None] = {}
        self.extra_regions: dict[str, None] = {}
        self.api_agent: str | None = None
        self.browser_agent: str | None = None
        self.fallback_account: str | None = None
        self.fallback_region: str | None = None
        self.temporary_credentials = False
        self.prescan(events)
        self.region_pattern = self.build_region_pattern()
        self.account_pattern = self.build_account_pattern()

    def prescan(self, events: list[dict]) -> None:
        for event in events:
            for name, kind in _identity_names(event.get("userIdentity")):
                if name not in self.maps["principal_name"] and not _is_managed_name(name):
                    self.maps["principal_name"][name] = self.pseudonym(kind)
            region = event.get("awsRegion")
            if isinstance(region, str) and region:
                self.extra_regions[region] = None
            for key, node in event.items():
                if key not in UNTOUCHED_BY_SCAN:
                    self.scan_strings(node, key)
        self.reserved_accounts.update(self.known_accounts)

    def scan_strings(self, node, key) -> None:
        for field, text in _strings(node, key):
            if ACCOUNT_VALUE.fullmatch(text) or (field in ACCOUNT_FIELDS and EMBEDDABLE_ACCOUNT.fullmatch(text)):
                self.known_accounts[text] = None
            for match in ARN_REGION.finditer(text):
                self.extra_regions[match.group(1)] = None
            for match in ARN_ACCOUNT.finditer(text):
                if match.group(2).isdigit() and len(match.group(2)) >= 9:
                    self.known_accounts[match.group(2)] = None

    def build_region_pattern(self) -> re.Pattern:
        names = sorted({*self.pools.regions, *self.extra_regions}, key=len, reverse=True)
        alternation = "|".join(re.escape(name) for name in names)
        return re.compile(rf"(?<![A-Za-z0-9])({alternation})([a-z])?(?![A-Za-z0-9])")

    def build_account_pattern(self) -> re.Pattern | None:
        if not self.known_accounts:
            return None
        alternation = "|".join(sorted(self.known_accounts, key=len, reverse=True))
        return re.compile(rf"(?<!\d)({alternation})(?!\d)")

    def submap(self) -> dict:
        return {category: dict(mapping) for category, mapping in self.maps.items()}

    def random_chars(self, count: int, alphabet: str = KEY_ALPHABET) -> str:
        return "".join(self.rng.choice(alphabet) for _ in range(count))

    def new_uuid(self) -> str:
        return str(uuid.UUID(int=self.rng.getrandbits(128), version=4))

    def pseudonym(self, kind: str) -> str:
        while True:
            if kind == "role":
                candidate = f"{self.rng.choice(TEAMS)}-{self.rng.choice(FUNCTIONS)}-role"
            else:
                candidate = f"{self.rng.choice(FIRST_NAMES)}.{self.rng.choice(LAST_NAMES)}"
            if candidate not in self.used_pseudonyms:
                self.used_pseudonyms.add(candidate)
                return candidate
            candidate = f"{candidate}{self.rng.randint(2, 99)}"
            if candidate not in self.used_pseudonyms:
                self.used_pseudonyms.add(candidate)
                return candidate

    def pseudo_word(self) -> str:
        return "".join(self.rng.choice(CONSONANTS) + self.rng.choice(VOWELS) for _ in range(self.rng.randint(2, 3)))

    def resource_name(self) -> str:
        return f"{self.pseudo_word()}-{self.pseudo_word()}-{self.rng.getrandbits(24):06x}"

    def fresh_account(self) -> str:
        while True:
            digits = str(self.rng.randint(1, 9)) + self.random_chars(11, "0123456789")
            if digits in self.reserved_accounts or len(set(digits)) < 5 or _has_digit_run(digits):
                continue
            self.reserved_accounts.add(digits)
            return digits

    def account(self, original: str) -> str:
        mapping = self.maps["account_id"]
        if original not in mapping:
            mapping[original] = self.fresh_account()
        return mapping[original]

    def unit_account(self) -> str:
        if self.known_accounts:
            return self.account(next(iter(self.known_accounts)))
        if self.fallback_account is None:
            self.fallback_account = self.fresh_account()
        return self.fallback_account

    def unit_region(self) -> str:
        if self.extra_regions:
            return self.region(next(iter(self.extra_regions)))
        if self.fallback_region is None:
            self.fallback_region = self.rng.choice(self.pools.regions)
        return self.fallback_region

    def unit_ip(self) -> str:
        known = self.maps["source_ip"]
        return next(iter(known.values())) if known else self.documentation_ip()

    def region(self, original: str) -> str:
        mapping = self.maps["region"]
        if original not in mapping:
            taken = set(mapping.values())
            choices = [region for region in self.pools.regions if region not in taken] or list(self.pools.regions)
            mapping[original] = self.rng.choice(choices)
        return mapping[original]

    def stratus_name(self, original: str) -> str:
        mapping = self.maps["stratus_name"]
        if original not in mapping:
            mapping[original] = self.resource_name()
        return mapping[original]

    def unique_id(self, original: str, default_prefix: str) -> str:
        mapping = self.maps["principal_id"]
        if original not in mapping:
            match = UNIQUE_ID.fullmatch(original)
            prefix = original[:4] if match else default_prefix
            mapping[original] = prefix + self.random_chars(17)
        return mapping[original]

    def access_key(self, original: str) -> str:
        if not original:
            return original
        mapping = self.maps["access_key_id"]
        if original not in mapping:
            prefix = original[:4] if ACCESS_KEY.fullmatch(original) else ("ASIA" if self.temporary_credentials else "AKIA")
            mapping[original] = prefix + self.random_chars(16)
        return mapping[original]

    def principal_id(self, text: str) -> str:
        if not text:
            return text
        head, separator, tail = text.partition(":")
        if not head:
            return text
        new_head = self.account(head) if ACCOUNT_VALUE.fullmatch(head) else self.unique_id(head, "AROA" if separator else "AIDA")
        return new_head + separator + self.maps["principal_name"].get(tail, tail)

    def api_user_agent(self) -> str:
        if self.api_agent is None:
            family = self.pools.cli_user_agents if self.rng.random() < 0.5 else self.pools.sdk_user_agents
            self.api_agent = self.rng.choice(family)
        return self.api_agent

    def browser_user_agent(self) -> str:
        if self.browser_agent is None:
            self.browser_agent = self.rng.choice(self.pools.browser_user_agents)
        return self.browser_agent

    def user_agent(self, original: str, console: bool) -> str:
        if _is_service_name(original):
            return original
        mapping = self.maps["user_agent"]
        if original not in mapping:
            browser = console or "Mozilla/" in original
            mapping[original] = self.browser_user_agent() if browser else self.api_user_agent()
        return mapping[original]

    def documentation_ip(self) -> str:
        while True:
            candidate = f"{self.rng.choice(DOCUMENTATION_NETWORKS)}.{self.rng.randint(1, 254)}"
            if candidate not in self.used_ips or len(self.used_ips) >= DOCUMENTATION_NETWORK_HOSTS:
                self.used_ips.add(candidate)
                return candidate

    def source_ip(self, original: str) -> str:
        if _is_service_name(original):
            return original
        mapping = self.maps["source_ip"]
        if original not in mapping:
            try:
                ipv6 = ip_address(original).version == 6
            except ValueError:
                ipv6 = False
            if ipv6:
                mapping[original] = "2001:db8:" + ":".join(f"{self.rng.getrandbits(16):x}" for _ in range(6))
            else:
                mapping[original] = self.documentation_ip()
        return mapping[original]

    def remembered_uuid(self, category: str, original) -> str:
        if not isinstance(original, str) or not original:
            return self.new_uuid()
        mapping = self.maps[category]
        if original not in mapping:
            mapping[original] = self.new_uuid()
        return mapping[original]

    def new_event_id(self, original) -> str:
        new = self.new_uuid()
        if isinstance(original, str) and original:
            self.maps["event_id"][original] = new
        return new

    def apply_names(self, text: str) -> str:
        names = self.maps["principal_name"]
        if not names:
            return text
        if text in names:
            return names[text]
        if ":" not in text:
            return text
        return ARN_NAMES.sub(lambda m: m.group(1) + "/" + "/".join(names.get(part, part) for part in m.group(2).split("/")), text)

    def string(self, text: str) -> str:
        text = self.apply_names(text)
        if "arn:" in text:
            text = ARN_ACCOUNT.sub(lambda m: m.group(1) + self.account(m.group(2)), text)
        if "stratus" in text.lower():
            text = STRATUS_TOKEN.sub(lambda m: self.stratus_name(m.group(0)), text)
        text = self.region_pattern.sub(lambda m: self.region(m.group(1)) + (m.group(2) or ""), text)
        if self.account_pattern is not None:
            text = self.account_pattern.sub(lambda m: self.account(m.group(1)), text)
        text = ACCESS_KEY.sub(lambda m: self.access_key(m.group(0)), text)
        return UNIQUE_ID.sub(lambda m: self.unique_id(m.group(0), m.group(1)), text)

    def value(self, node, key=None):
        if isinstance(node, str):
            return self.string_for_key(node, key)
        if isinstance(node, list):
            return [self.value(item) for item in node]
        if isinstance(node, dict):
            return {self.key(child_key): self.value(child, child_key) for child_key, child in node.items()}
        return node

    def key(self, text):
        if isinstance(text, str) and "stratus" in text.lower():
            return STRATUS_TOKEN.sub(lambda m: self.stratus_name(m.group(0)), text)
        return text

    def string_for_key(self, text: str, key) -> str:
        if key in ACCOUNT_FIELDS:
            return self.account(text) if text and text.lower() != "aws" else text
        if key == "accessKeyId":
            return self.access_key(text)
        if key == "principalId":
            return self.principal_id(text)
        return self.string(text)

    def top_level(self, key: str, node, event: dict):
        console = event.get("eventType") == "AwsConsoleSignIn" or event.get("eventSource") == "signin.amazonaws.com"
        if key == "eventID":
            return self.new_event_id(node)
        if key == "requestID":
            return self.remembered_uuid("request_id", node)
        if key == "sharedEventID":
            return self.remembered_uuid("shared_event_id", node)
        if key == "eventVersion" and self.version is not None:
            return self.version
        if key == "eventTime":
            return node
        if key == "awsRegion" and isinstance(node, str) and node:
            return self.region(node)
        if key == "userAgent" and isinstance(node, str):
            return self.user_agent(node, console)
        if key == "sourceIPAddress" and isinstance(node, str):
            return self.source_ip(node)
        return self.value(node, key)

    def event(self, event: dict) -> dict:
        identity = event.get("userIdentity")
        self.temporary_credentials = isinstance(identity, dict) and "sessionContext" in identity
        cleaned = {key: self.top_level(key, node, event) for key, node in event.items() if key not in DROPPED_FIELDS}
        if "eventName" not in event:
            return cleaned
        self.fill_envelope(cleaned)
        return dict(sorted(cleaned.items(), key=lambda pair: KEY_RANK.get(pair[0], len(KEY_RANK))))

    def recipient_account(self, cleaned: dict) -> str:
        identity = cleaned.get("userIdentity")
        account = identity.get("accountId") if isinstance(identity, dict) else None
        if isinstance(account, str) and ACCOUNT_VALUE.fullmatch(account):
            return account
        return self.unit_account()

    def fill_envelope(self, cleaned: dict) -> None:
        if "eventID" not in cleaned:
            cleaned["eventID"] = self.new_uuid()
        if "requestID" not in cleaned:
            cleaned["requestID"] = self.new_uuid()
        if "eventVersion" not in cleaned and self.version is not None:
            cleaned["eventVersion"] = self.version
        if "eventType" not in cleaned:
            signin = cleaned.get("eventSource") == "signin.amazonaws.com"
            cleaned["eventType"] = "AwsConsoleSignIn" if signin else "AwsApiCall"
        if "eventCategory" not in cleaned:
            cleaned["eventCategory"] = "Data" if cleaned.get("managementEvent") is False else "Management"
        if "managementEvent" not in cleaned:
            cleaned["managementEvent"] = cleaned["eventCategory"] != "Data"
        if "recipientAccountId" not in cleaned:
            cleaned["recipientAccountId"] = self.recipient_account(cleaned)
        if "readOnly" not in cleaned:
            cleaned["readOnly"] = str(cleaned["eventName"]).startswith(READ_ONLY_PREFIXES)
        for field in ("requestParameters", "responseElements"):
            cleaned.setdefault(field, None)
        if "awsRegion" not in cleaned:
            cleaned["awsRegion"] = self.unit_region()
        self.fill_origin(cleaned)

    def fill_origin(self, cleaned: dict) -> None:
        agent = cleaned.get("userAgent")
        source = cleaned.get("sourceIPAddress")
        if "sourceIPAddress" not in cleaned:
            serviced = isinstance(agent, str) and bool(agent) and _is_service_name(agent)
            cleaned["sourceIPAddress"] = agent if serviced else self.unit_ip()
            source = cleaned["sourceIPAddress"]
        if "userAgent" not in cleaned:
            serviced = isinstance(source, str) and bool(source) and _is_service_name(source)
            console = cleaned.get("eventType") == "AwsConsoleSignIn"
            cleaned["userAgent"] = source if serviced else (self.browser_user_agent() if console else self.api_user_agent())
