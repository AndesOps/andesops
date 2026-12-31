"""Team policy: what is critical, what blocks a pipeline and which exceptions were accepted."""

import re
import tomllib
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import date, datetime
from pathlib import Path
from typing import Any

from andesops.dependencies import resource_type
from andesops.plan import Change, Plan
from andesops.risk import LEVELS, RiskReport

MAX_POLICY_BYTES = 256 * 1024
MAX_RULES = 200
MAX_PATTERNS = 100
OPERATIONS = {
    "create": frozenset({"create", "create-then-forget", "forget-then-create"}),
    "update": frozenset({"update"}),
    "delete": frozenset({"delete"}),
    "replace": frozenset({"replace-delete-first", "replace-create-first"}),
    "forget": frozenset({"forget", "create-then-forget", "forget-then-create"}),
}


class PolicyError(Exception):
    """An invalid policy; messages name the entry, never plan content."""


@dataclass(frozen=True, slots=True)
class Rule:
    name: str
    operations: frozenset[str]
    types: tuple[re.Pattern[str], ...]
    addresses: tuple[re.Pattern[str], ...]
    expires: date | None = None

    def matches(self, change: Change, *, moved: bool = False) -> bool:
        """With `moved`, the address before a move also counts."""
        addresses = [change.address]
        if moved and change.previous_address is not None:
            addresses.append(change.previous_address)
        return (
            (not self.operations or change.operation in self.operations)
            and (not self.types or _any(self.types, resource_type(change.address)))
            and (not self.addresses or any(_any(self.addresses, item) for item in addresses))
        )


@dataclass(frozen=True, slots=True)
class Policy:
    fail_on: str | None = None
    deny: tuple[Rule, ...] = ()
    accept: tuple[Rule, ...] = ()
    critical: tuple[Rule, ...] = ()

    @property
    def blocks(self) -> bool:
        """Whether it can block; a policy can also just say what is critical."""
        return self.fail_on is not None or bool(self.deny)


@dataclass(frozen=True, slots=True)
class PolicyMatch:
    resource_index: int
    rule: str


@dataclass(frozen=True, slots=True)
class PolicyResult:
    fail_on: str | None
    denied: tuple[PolicyMatch, ...]
    # Changes at or above fail_on that no exception covers.
    above_threshold: tuple[int, ...]
    accepted: tuple[PolicyMatch, ...]
    inactive_exceptions: tuple[str, ...]

    @property
    def blocked(self) -> bool:
        return bool(self.denied or self.above_threshold)


def _any(patterns: Iterable[re.Pattern[str]], value: str) -> bool:
    return any(pattern.fullmatch(value) for pattern in patterns)


def _strings(entry: dict[str, Any], key: str, where: str) -> list[str]:
    value = entry.get(key, [])
    if (
        not isinstance(value, list) or len(value) > MAX_PATTERNS or (key in entry and not value)
        or not all(isinstance(item, str) and 0 < len(item) <= 512 for item in value)
    ):
        raise PolicyError(f"{where}: {key} must be a list of 1 to {MAX_PATTERNS} strings.")
    return value


def _patterns(entry: dict[str, Any], key: str, where: str) -> tuple[re.Pattern[str], ...]:
    """Only * is special, because addresses contain brackets, dots and quotes."""
    result = []
    for text in _strings(entry, key, where):
        parts = re.split(r"\*+", text)
        if len(parts) > 5:
            raise PolicyError(f"{where}: use at most four * in each of {key}.")
        result.append(re.compile(".*".join(re.escape(part) for part in parts)))
    return tuple(result)


def _text(entry: dict[str, Any], key: str, where: str) -> str:
    value = entry.get(key)
    if not isinstance(value, str) or not value.strip() or len(value) > 200 or (
        not value.isprintable()
    ):
        raise PolicyError(f"{where}: {key} is required, in one line of up to 200 characters.")
    return value


def _rule(entry: object, where: str, section: str) -> Rule:
    if not isinstance(entry, dict):
        raise PolicyError(f"{where}: expected a table.")
    exception = section == "accept"
    allowed = {"name", "types", "addresses"}
    if section != "critical":
        allowed.add("operations")
    if exception:
        allowed |= {"reason", "expires"}
    if entry.keys() - allowed:
        raise PolicyError(f"{where}: unknown key; allowed keys are {', '.join(sorted(allowed))}.")
    name = _text(entry, "name", where)
    operations = _strings(entry, "operations", where)
    if not set(operations) <= OPERATIONS.keys():
        raise PolicyError(f"{where}: operations must be among {', '.join(OPERATIONS)}.")
    types, addresses = _patterns(entry, "types", where), _patterns(entry, "addresses", where)
    expires = None
    if exception:
        _text(entry, "reason", where)
        expires = entry.get("expires")
        if type(expires) is not date:
            raise PolicyError(f"{where}: expires is required, as a date such as 2027-01-31.")
        if not operations or not addresses:
            raise PolicyError(f"{where}: operations and addresses are required.")
    elif not (operations or types or addresses):
        conditions = "types or addresses" if section == "critical" else (
            "operations, types or addresses")
        raise PolicyError(f"{where}: at least one of {conditions} is required.")
    covered = frozenset(value for item in operations for value in OPERATIONS[item])
    return Rule(name, covered, types, addresses, expires)


def parse_policy(data: dict[str, Any]) -> Policy:
    if data.keys() - {"version", "fail_on", "critical", "deny", "accept"}:
        raise PolicyError(
            "Unknown key; allowed keys are version, fail_on, critical, deny and accept.")
    if type(data.get("version")) is not int or data["version"] != 1:
        raise PolicyError("version = 1 is required.")
    fail_on = data.get("fail_on")
    if fail_on is not None and fail_on not in ("high", "medium"):
        raise PolicyError('fail_on must be "high" or "medium".')
    rules: dict[str, tuple[Rule, ...]] = {}
    for section in ("critical", "deny", "accept"):
        entries = data.get(section, [])
        if not isinstance(entries, list) or len(entries) > MAX_RULES:
            raise PolicyError(f"{section} must be a list of up to {MAX_RULES} tables.")
        rules[section] = tuple(
            _rule(entry, f"{section} {number}", section)
            for number, entry in enumerate(entries, start=1))
    if fail_on is None and not rules["deny"] and not rules["critical"]:
        raise PolicyError(
            "The policy has no effect; set fail_on or add a deny or critical rule.")
    return Policy(fail_on, rules["deny"], rules["accept"], rules["critical"])


def load_policy(path: Path) -> Policy:
    try:
        with path.open("rb") as source:
            raw = source.read(MAX_POLICY_BYTES + 1)
        if len(raw) > MAX_POLICY_BYTES:
            raise PolicyError("The policy exceeds the supported file size.")
        data = tomllib.loads(raw.decode())
    except (OSError, ValueError, RecursionError):
        raise PolicyError("Unable to read or parse the policy as TOML.") from None
    return parse_policy(data)


def plan_date(timestamp: str | None) -> date | None:
    """Use the time of the plan, so that the same input always gives the same result."""
    try:
        return datetime.fromisoformat(timestamp).date() if timestamp else None
    except ValueError:
        return None


def critical_resources(policy: Policy, plan: Plan) -> dict[int, str]:
    """Managed resources that the team marked, changed or not, and the first rule for each."""
    found: dict[int, str] = {}
    for change in plan.changes:
        if change.mode == "managed":
            rule = next((r for r in policy.critical if r.matches(change, moved=True)), None)
            if rule is not None:
                found[change.index] = rule.name
    return found


def unmatched_critical(policy: Policy, plan: Plan) -> tuple[str, ...]:
    """Critical rules without any resource, which can reveal a mistake in a pattern."""
    managed = [change for change in plan.changes if change.mode == "managed"]
    return tuple(rule.name for rule in policy.critical
                 if not any(rule.matches(change, moved=True) for change in managed))


def evaluate(policy: Policy, plan: Plan, risk: RiskReport) -> PolicyResult:
    changes = {change.index: change for change in plan.changes}
    today = plan_date(plan.timestamp)
    active = [rule for rule in policy.accept
              if today is not None and rule.expires is not None and today <= rule.expires]
    blocking = LEVELS[: LEVELS.index(policy.fail_on) + 1] if policy.fail_on else ()
    denied: list[PolicyMatch] = []
    accepted: list[PolicyMatch] = []
    above: list[int] = []
    for item in risk.assessments:
        change = changes[item.resource_index]
        # An exception only lifts the threshold for a change; it never overrides a deny rule.
        denied += [PolicyMatch(change.index, rule.name)
                   for rule in policy.deny if rule.matches(change, moved=True)]
        if item.attention in blocking:
            exception = next((rule for rule in active if rule.matches(change)), None)
            if exception is None:
                above.append(change.index)
            else:
                accepted.append(PolicyMatch(change.index, exception.name))
    return PolicyResult(
        policy.fail_on, tuple(denied), tuple(above), tuple(accepted),
        tuple(rule.name for rule in policy.accept if rule not in active))
