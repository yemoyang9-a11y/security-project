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
    "placeholder",
    "resource_name",
)
DROPPED_FIELDS = ("tlsDetails", "sessionCredentialFromConsole", "vpcEndpointId", "edgeDeviceDetails", "additionalEventData")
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
LOWERCASE = "abcdefghijklmnopqrstuvwxyz"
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
HEX_RESOURCE_ID = re.compile(r"(?<![A-Za-z0-9])([a-z]{1,10}-)([0-9a-fA-F]{17}|[0-9a-fA-F]{8})(?![A-Za-z0-9])")
PLACEHOLDER_RUN = re.compile(r"[A-Za-z0-9_]*EXAMPLE[A-Za-z0-9_]*")
PLACEHOLDER_SPAN = re.compile(r"EXAMPLE[A-Z_]*")
HEX_LOWER = "0123456789abcdef"
UPPER_DIGITS = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
ALNUM = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
WORD_PART = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|[0-9]+")
FORBIDDEN_WORDS = frozenset(
    {"malicious", "test", "testing", "bob", "alice", "example", "demo", "sample", "dummy", "fake", "foo", "bar", "evil",
     "attacker", "hacker", "backdoor", "exfiltration", "exfiltrate", "pwncloud", "ransom", "victim", "nuke"}
)
NAME_KEYS = frozenset(
    {"username", "newusername", "userid", "groupname", "newgroupname", "rolename", "policyname", "virtualmfadevicename",
     "instanceprofilename", "aliasname", "rolesessionname",
     "bucketname", "bucket", "s3bucket", "s3bucketname", "outputs3bucketname", "outputs3keyprefix", "targetbucket",
     "targetprefix", "digests3bucket", "previousdigests3bucket", "x-amz-copy-source",
     "functionname", "logstreamname", "loggroupname", "loggroup", "secretid", "secretidlist",
     "names", "name", "newname", "documentname", "trailname", "stackname", "stacksetname", "repositoryname",
     "tablename", "databasename", "alarmnames", "statementid", "sid", "id", "workgroup", "computername", "targetid",
     "dbinstanceidentifier", "dbclusteridentifier", "dbsnapshotidentifier", "dbclustersnapshotidentifier",
     "sourcedbsnapshotidentifier", "targetdbsnapshotidentifier", "sourcedbinstanceidentifier",
     "globalclusteridentifier", "dbsecuritygroupname", "dbname", "dbsubnetgroupname", "dbparametergroupname",
     "optiongroupname", "masterusername", "endpoint", "readerendpoint", "address",
     "snstopicname", "queuename", "keyname", "description", "groupdescription", "dbsubnetgroupdescription",
     "comment", "value", "values"}
)
UNSCRUBBED_KEYS = frozenset({"eventName", "eventSource", "eventType", "eventCategory", "errorCode", "apiVersion", "eventVersion"})
KEPT_NAMES = frozenset(
    {"default", "root", "true", "false", "none", "all", "pending", "running",
     "shutting-down", "terminated", "stopping", "stopped", "name", "hidden_due_to_security_reasons", "redacted", "*"}
)
FILTER_KEYS = frozenset({"name", "tag-key", "tag-value", "instanceids", "instance-id", "resource-id", "vpc-id"})
COMMON_WORDS = frozenset(
    {"default", "table", "policy", "bucket", "cluster", "instance", "function", "user", "group", "secret", "queue",
     "topic", "region", "database", "logs", "admin", "master", "none", "active", "enabled", "disabled", "running",
     "pending", "stopped", "available"}
)
KEPT_PATH_WORDS = frozenset(
    {"aws", "lambda", "service-role", "aws-service-role", "aws-reserved", "user", "role", "group", "policy", "root",
     "default", "latest"}
)
MANAGED_NAME = re.compile(r"^(?:AWS[-_A-Z0-9]|aws[-_])")
SDK_SESSION_NAME = re.compile(
    r"(?<![A-Za-z0-9])(?:aws-go-sdk|botocore-session|aws-sdk-(?:java|dotnet|js))-(?P<digits>\d{6,})(?![A-Za-z0-9])"
)
DEFAULT_NAME = re.compile(r"^default(?:[-.:_]|$)", re.IGNORECASE)
AWS_ID_NAME = re.compile(
    r"^(?:i|ami|sg|sgr|vpc|vpce|subnet|vol|snap|eni|eni-attach|rtb|igw|acl|dopt|fs|fsmt|lt|tmf|tmfr|tmt|tms|rqlc|r"
    r"|vpc-cidr-assoc|eipalloc|nat|pcx|tgw|db)-[0-9A-Za-z]+$"
)
FILTER_ID_NAME = re.compile(r"^[a-z]+(?:-[a-z]+)*-ids?$")
OPAQUE_ID = re.compile(r"^[0-9A-Fa-f:.-]{8,}$")
OPAQUE_TOKEN = re.compile(r"^[A-Za-z0-9+/=]{40,}$")
ZONE_NAME = re.compile(r"^[a-z]{2}(?:-[a-z]+)+-\d[a-z]$")
INSTANCE_SESSION = re.compile(r"^i-[0-9a-fA-F]{8,17}$")
ARN_ANY = re.compile(r"arn:aws[a-z\-]*:[a-z0-9\-]+:[a-z0-9\-]*:[0-9a-z*\-]*:[^\s\"',;)\]}\\]+")
ARN_TYPE = re.compile(r"^([A-Za-z0-9._\-]+[:/])(.*)$", re.DOTALL)
PATH_SEPARATOR = re.compile(r"([/:])")
PROTECTED_PREFIX = re.compile(r"^/aws/[a-z0-9\-]+/")
S3_HOST = re.compile(r"(?<![\w.\-])([A-Za-z0-9][\w.\-]*?)\.(s3(?:[.\-][a-z0-9\-]+)*\.amazonaws\.com)")
RDS_HOST = re.compile(r"(?<![\w.\-])([A-Za-z0-9][\w\-]*)\.((?:cluster-(?:ro-)?)?[a-z0-9]+\.[a-z0-9\-]+\.rds\.amazonaws\.com)")
SQS_URL = re.compile(r"(https://sqs\.[a-z0-9\-]+\.amazonaws\.com/[0-9a-z]+/)([^\s\"'/]+)")
SSH_KEY = re.compile(r"^(ssh-[a-z0-9\-]+ [A-Za-z0-9+/=]+) (.+)$")
STRATUS_WORDS = re.compile(r"stratus[-_ ]?red[-_ ]?team|stratus", re.IGNORECASE)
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


def forbidden_words(text: str) -> set[str]:
    return {part.lower() for part in WORD_PART.findall(text)} & FORBIDDEN_WORDS


def _is_service_name(text: str) -> bool:
    return text == "" or text.lower() == "aws internal" or text.endswith(".amazonaws.com")


def _is_managed_name(name: str) -> bool:
    return name.lower().startswith(MANAGED_NAME_PREFIXES) and "@" not in name and not SDK_SESSION_NAME.fullmatch(name)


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
            if len(parts) > 1 and not INSTANCE_SESSION.match(parts[-1]):
                yield parts[-1], "session"
        else:
            yield parts[-1], "role" if kind == "role" else "user"
    principal_id = block.get("principalId")
    if isinstance(principal_id, str) and ":" in principal_id:
        session = principal_id.split(":", 1)[1]
        if not INSTANCE_SESSION.match(session):
            yield session, "session"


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
        self.parts: dict[str, str] = {}
        self.generated: set[str] = set()
        self.known_names: dict[str, None] = {}
        self.known_pattern: re.Pattern | None = None
        self.principal_pattern: re.Pattern | None = None
        self.prescan(events)
        self.region_pattern = self.build_region_pattern()
        self.account_pattern = self.build_account_pattern()

    def prescan(self, events: list[dict]) -> None:
        for event in events:
            for name, kind in _identity_names(event.get("userIdentity")):
                self.register_principal(name, kind)
            for _, text in _strings(event):
                for match in SDK_SESSION_NAME.finditer(text):
                    self.register_principal(match.group(0), "session")
            region = event.get("awsRegion")
            if isinstance(region, str) and region:
                self.extra_regions[region] = None
            for key, node in event.items():
                if key not in UNTOUCHED_BY_SCAN:
                    self.scan_strings(node, key)
        self.reserved_accounts.update(self.known_accounts)
        self.principal_pattern = self.build_principal_pattern()
        for event in events:
            for key, node in event.items():
                self.collect_names(node, key, False)
        self.known_pattern = self.build_known_pattern()

    def register_principal(self, name: str, kind: str) -> None:
        if name in self.maps["principal_name"] or _is_managed_name(name):
            return
        pseudonym = self.pseudonym(kind)
        sdk_session = SDK_SESSION_NAME.fullmatch(name)
        self.maps["principal_name"][name] = f"{pseudonym}-{sdk_session.group('digits')}" if sdk_session else pseudonym

    def collect_names(self, node, key, tagged: bool) -> None:
        if isinstance(node, str):
            lowered = key.lower() if isinstance(key, str) else ""
            if lowered in NAME_KEYS or lowered == "key":
                self.register_name(node, lowered == "key" and tagged)
        elif isinstance(node, list):
            for item in node:
                self.collect_names(item, key, tagged)
        elif isinstance(node, dict):
            pair = "value" in node or "values" in node
            for child_key, child in node.items():
                self.collect_names(child, child_key, pair)

    def register_name(self, text: str, tag_key: bool) -> None:
        if len(text) < 4 or "arn:" in text or "://" in text or "stratus" in text.lower():
            return
        if text in self.maps["principal_name"] or text.lower() in COMMON_WORDS or self.keeps_whole(text, tag_key):
            return
        self.known_names[text] = None

    def build_principal_pattern(self) -> re.Pattern | None:
        names = [name for name in self.maps["principal_name"] if len(name) >= 5 and name.lower() not in COMMON_WORDS]
        if not names:
            return None
        alternation = "|".join(re.escape(name) for name in sorted(names, key=len, reverse=True))
        return re.compile(rf"(?<![A-Za-z0-9])(?:{alternation})(?![A-Za-z0-9])")

    def build_known_pattern(self) -> re.Pattern | None:
        if not self.known_names:
            return None
        alternation = "|".join(re.escape(name) for name in sorted(self.known_names, key=len, reverse=True))
        return re.compile(rf"(?<![A-Za-z0-9])(?:{alternation})(?![A-Za-z0-9])")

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
                return self.claim_pseudonym(candidate)
            candidate = f"{candidate}{self.rng.randint(2, 99)}"
            if candidate not in self.used_pseudonyms:
                return self.claim_pseudonym(candidate)

    def claim_pseudonym(self, candidate: str) -> str:
        self.used_pseudonyms.add(candidate)
        self.generated.update(re.findall(r"[A-Za-z]+", candidate))
        return candidate

    def fresh_part(self, part: str) -> str:
        for _ in range(50):
            letters = "".join(self.rng.choice(LOWERCASE) for _ in part)
            if len(part) > 1 and part.isupper():
                letters = letters.upper()
            elif part[0].isupper():
                letters = letters.capitalize()
            if letters.lower() not in FORBIDDEN_WORDS and letters not in self.generated:
                break
        return letters

    def word(self, part: str) -> str:
        if part[0].isdigit() or part in self.generated:
            return part
        if part not in self.parts:
            self.parts[part] = self.fresh_part(part)
            self.generated.add(self.parts[part])
        return self.parts[part]

    def keeps_whole(self, text: str, tag_key: bool = False) -> bool:
        lowered = text.lower()
        return (
            not text
            or lowered in KEPT_NAMES
            or lowered in FILTER_KEYS
            or (tag_key and lowered.startswith("tag:"))
            or text in self.used_pseudonyms
            or text.isdigit()
            or bool(MANAGED_NAME.match(text) or DEFAULT_NAME.match(text) or AWS_ID_NAME.match(text))
            or bool(FILTER_ID_NAME.match(text) or ZONE_NAME.match(text) or UNIQUE_ID.fullmatch(text))
            or (bool(OPAQUE_ID.match(text)) and any(char.isdigit() for char in text))
            or bool(OPAQUE_TOKEN.match(text))
        )

    def name(self, text: str, tag_key: bool = False) -> str:
        if self.keeps_whole(text, tag_key):
            return text
        protected = PROTECTED_PREFIX.match(text)
        head = protected.group(0) if protected else ""
        body = text[len(head):]
        renamed = WORD_PART.sub(lambda m: self.word(m.group(0)), body)
        if renamed != body:
            self.maps["resource_name"][text] = head + renamed
        return head + renamed

    def fresh_word(self) -> str:
        word = self.fresh_part("a" * self.rng.randint(5, 9))
        self.generated.add(word)
        return word

    def path_component(self, component: str) -> str:
        if not component or component.startswith("$") or component.lower() in KEPT_PATH_WORDS:
            return component
        if ".amazonaws.com" in component:
            return component
        return self.name(component)

    def path(self, text: str) -> str:
        pieces = PATH_SEPARATOR.split(text)
        return "".join(piece if index % 2 else self.path_component(piece) for index, piece in enumerate(pieces))

    def arn(self, text: str) -> str:
        parts = text.split(":", 5)
        if len(parts) < 6 or parts[4] == "aws" or not parts[5]:
            return text
        resource = parts[5]
        if parts[2] in ("s3", "sns", "sqs"):
            head, tail = "", resource
        else:
            match = ARN_TYPE.match(resource)
            if match is None:
                return text
            head, tail = match.groups()
        if head.rstrip(":/") == "alias" and tail.startswith("aws/"):
            return text
        return ":".join(parts[:5]) + ":" + head + self.path(tail)

    def scrub(self, text: str) -> str:
        def swap(match):
            part = match.group(0)
            if part.lower() not in FORBIDDEN_WORDS:
                return part
            renamed = self.word(part)
            self.maps["resource_name"][part] = renamed
            return renamed

        return WORD_PART.sub(swap, text)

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
            remainder = STRATUS_WORDS.sub("", original).strip("-_. ")
            remainder = re.sub(r"[-_.]{2,}", lambda m: m.group(0)[0], remainder)
            mapping[original] = self.name(remainder) if re.search(r"[A-Za-z]", remainder) else self.fresh_word()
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
        return new_head + separator + self.string(self.maps["principal_name"].get(tail, tail))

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
        if ":" in text:
            text = ARN_NAMES.sub(lambda m: m.group(1) + "/" + "/".join(names.get(part, part) for part in m.group(2).split("/")), text)
        if self.principal_pattern is not None:
            text = self.principal_pattern.sub(lambda m: names[m.group(0)], text)
        return text

    def string(self, text: str, scrub: bool = True) -> str:
        text = self.apply_names(text)
        if "arn:" in text:
            text = ARN_ACCOUNT.sub(lambda m: m.group(1) + self.account(m.group(2)), text)
        if "stratus" in text.lower():
            text = STRATUS_TOKEN.sub(lambda m: self.stratus_name(m.group(0)), text)
        if "arn:" in text:
            text = ARN_ANY.sub(lambda m: self.arn(m.group(0)), text)
        if ".amazonaws.com" in text:
            text = S3_HOST.sub(lambda m: self.name(m.group(1)) + "." + m.group(2), text)
            text = RDS_HOST.sub(lambda m: self.name(m.group(1)) + "." + m.group(2), text)
            text = SQS_URL.sub(lambda m: m.group(1) + self.name(m.group(2)), text)
        if text.startswith("ssh-"):
            text = SSH_KEY.sub(lambda m: m.group(1) + " " + self.name(m.group(2)), text)
        if self.known_pattern is not None:
            text = self.known_pattern.sub(lambda m: self.name(m.group(0)), text)
        text = self.region_pattern.sub(lambda m: self.region(m.group(1)) + (m.group(2) or ""), text)
        if self.account_pattern is not None:
            text = self.account_pattern.sub(lambda m: self.account(m.group(1)), text)
        text = ACCESS_KEY.sub(lambda m: self.access_key(m.group(0)), text)
        text = UNIQUE_ID.sub(lambda m: self.unique_id(m.group(0), m.group(1)), text)
        text = HEX_RESOURCE_ID.sub(lambda m: m.group(1) + m.group(2).lower(), text)
        if "EXAMPLE" in text:
            text = PLACEHOLDER_RUN.sub(lambda m: self.placeholder(m.group(0)), text)
        return self.scrub(text) if scrub else text

    def named(self, text: str, tag_key: bool = False) -> str:
        text = self.apply_names(text)
        if "stratus" in text.lower():
            text = STRATUS_TOKEN.sub(lambda m: self.stratus_name(m.group(0)), text)
        if "arn:" not in text and "://" not in text and not text.endswith(".amazonaws.com"):
            text = self.name(text, tag_key)
        return self.string(text)

    def placeholder(self, run: str) -> str:
        mapping = self.maps["placeholder"]
        if run not in mapping:
            rest = PLACEHOLDER_SPAN.sub("", run)
            if rest and re.fullmatch(r"[0-9a-f]+", rest):
                alphabet = HEX_LOWER
            elif re.fullmatch(r"[A-Z0-9_]*", rest):
                alphabet = UPPER_DIGITS
            else:
                alphabet = ALNUM
            mapping[run] = PLACEHOLDER_SPAN.sub(lambda m: self.random_chars(len(m.group(0)), alphabet), run)
        return mapping[run]

    def value(self, node, key=None, tagged: bool = False):
        if isinstance(node, str):
            return self.string_for_key(node, key, tagged)
        if isinstance(node, list):
            return [self.value(item, key, tagged) for item in node]
        if isinstance(node, dict):
            pair = "value" in node or "values" in node
            children = ((self.key(child_key), self.value(child, child_key, pair)) for child_key, child in node.items())
            return dict(sorted(children, key=lambda item: item[0]))
        return node

    def key(self, text):
        if isinstance(text, str) and "stratus" in text.lower():
            return STRATUS_TOKEN.sub(lambda m: self.stratus_name(m.group(0)), text)
        return text

    def string_for_key(self, text: str, key, tagged: bool = False) -> str:
        if key in ACCOUNT_FIELDS:
            return self.account(text) if text and text.lower() != "aws" else text
        if key == "accessKeyId":
            return self.access_key(text)
        if key in ("principalId", "assumedRoleId"):
            return self.principal_id(text)
        lowered = key.lower() if isinstance(key, str) else ""
        if lowered in NAME_KEYS or lowered == "key":
            return self.named(text, lowered == "key" and tagged)
        return self.string(text, key not in UNSCRUBBED_KEYS)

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
