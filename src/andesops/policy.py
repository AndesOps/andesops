"""Team policy: what is critical, what blocks a pipeline and which exceptions were accepted."""

import re
import tomllib
from collections.abc import Iterable
from dataclasses import dataclass, replace
from datetime import date, datetime
from pathlib import Path
from typing import Any

from andesops.review.risk import LEVELS, RECOMMENDATIONS, RiskReport
from andesops.rules.evidence import Signal
from andesops.terraform.dependencies import resource_type
from andesops.terraform.plan import Change, Plan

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
# What the team marks as critical is decided in another part of the policy.
ADJUSTABLE = RECOMMENDATIONS.keys() - {"AO-RISK-009"}


class PolicyError(Exception):
    """An invalid policy; messages name the entry, never plan content."""


@dataclass(frozen=True, slots=True)
class Rule:
    name: str
    operations: frozenset[str]
    types: tuple[re.Pattern[str], ...]
    addresses: tuple[re.Pattern[str], ...]
    expires: date | None = None
    # Only to adjust the attention of these rules.
    rules: frozenset[str] = frozenset()
    attention: str = ""

    def matches(self, change: Change, *, wide: bool = False) -> bool:
        """With `wide`, the address before a move and the azurerm type of azapi also count."""
        addresses, types = [change.address], [resource_type(change.address)]
        if wide:
            addresses += [change.previous_address] if change.previous_address else []
            types += [change.kind] if change.kind else []
        return (
            (not self.operations or change.operation in self.operations)
            and (not self.types or any(_any(self.types, item) for item in types))
            and (not self.addresses or any(_any(self.addresses, item) for item in addresses))
        )


@dataclass(frozen=True, slots=True)
class Policy:
    fail_on: str | None = None
    deny: tuple[Rule, ...] = ()
    accept: tuple[Rule, ...] = ()
    critical: tuple[Rule, ...] = ()
    adjust: tuple[Rule, ...] = ()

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
    if section == "adjust":
        allowed |= {"reason", "rules", "attention"}
    if entry.keys() - allowed:
        raise PolicyError(f"{where}: unknown key; allowed keys are {', '.join(sorted(allowed))}.")
    name = _text(entry, "name", where)
    operations = _strings(entry, "operations", where)
    if not set(operations) <= OPERATIONS.keys():
        raise PolicyError(f"{where}: operations must be among {', '.join(OPERATIONS)}.")
    types, addresses = _patterns(entry, "types", where), _patterns(entry, "addresses", where)
    expires = None
    rules, attention = frozenset(_strings(entry, "rules", where)), entry.get("attention", "")
    if section == "adjust":
        _text(entry, "reason", where)
        if not rules or not rules <= ADJUSTABLE:
            raise PolicyError(f"{where}: rules must be identifiers such as AO-AZURE-111; "
                              "AO-RISK-009 cannot be adjusted.")
        if attention not in LEVELS:
            raise PolicyError(f'{where}: attention must be "high", "medium" or "low".')
    elif exception:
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
    return Rule(name, covered, types, addresses, expires, rules, attention)


def parse_policy(data: dict[str, Any]) -> Policy:
    if data.keys() - {"version", "fail_on", "critical", "deny", "accept", "adjust"}:
        raise PolicyError(
            "Unknown key; allowed keys are version, fail_on, critical, deny, accept and adjust.")
    if type(data.get("version")) is not int or data["version"] != 1:
        raise PolicyError("version = 1 is required.")
    fail_on = data.get("fail_on")
    if fail_on is not None and fail_on not in ("high", "medium"):
        raise PolicyError('fail_on must be "high" or "medium".')
    rules: dict[str, tuple[Rule, ...]] = {}
    for section in ("critical", "deny", "accept", "adjust"):
        entries = data.get(section, [])
        if not isinstance(entries, list) or len(entries) > MAX_RULES:
            raise PolicyError(f"{section} must be a list of up to {MAX_RULES} tables.")
        rules[section] = tuple(
            _rule(entry, f"{section} {number}", section)
            for number, entry in enumerate(entries, start=1))
    if fail_on is None and not (rules["deny"] or rules["critical"] or rules["adjust"]):
        raise PolicyError(
            "The policy has no effect; set fail_on or add a deny, critical or adjust rule.")
    return Policy(fail_on, rules["deny"], rules["accept"], rules["critical"],
                  rules["adjust"])


def load_policy(path: Path) -> Policy:
    try:
        with path.open("rb") as source:
            raw = source.read(MAX_POLICY_BYTES + 1)
        if len(raw) > MAX_POLICY_BYTES:
            raise PolicyError("The policy exceeds the supported file size.")
        # Some Windows editors start the file with a byte order mark.
        data = tomllib.loads(raw.decode("utf-8-sig"))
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
            rule = next((r for r in policy.critical if r.matches(change, wide=True)), None)
            if rule is not None:
                found[change.index] = rule.name
    return found


def adjusted(policy: Policy, change: Change, signal: Signal) -> Signal:
    """The signal with the attention that the team chose; the highest of several counts."""
    found = [rule for rule in policy.adjust
             if signal.rule_id in rule.rules and rule.matches(change, wide=True)]
    if not found:
        return signal
    rule = min(found, key=lambda item: LEVELS.index(item.attention))
    return signal if rule.attention == signal.attention else replace(
        signal, attention=rule.attention, adjusted_from=signal.attention, adjusted_by=rule.name)


def unmatched_critical(policy: Policy, plan: Plan) -> tuple[str, ...]:
    """Critical rules without any resource, which can reveal a mistake in a pattern."""
    managed = [change for change in plan.changes if change.mode == "managed"]
    return tuple(rule.name for rule in policy.critical
                 if not any(rule.matches(change, wide=True) for change in managed))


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
                   for rule in policy.deny if rule.matches(change, wide=True)]
        if item.attention in blocking:
            exception = next((rule for rule in active if rule.matches(change)), None)
            if exception is None:
                above.append(change.index)
            else:
                accepted.append(PolicyMatch(change.index, exception.name))
    return PolicyResult(
        policy.fail_on, tuple(denied), tuple(above), tuple(accepted),
        tuple(rule.name for rule in policy.accept if rule not in active))
