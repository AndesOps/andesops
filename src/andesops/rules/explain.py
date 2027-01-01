"""Explain a rule in the terminal, with the words of the guide."""

import re
from dataclasses import dataclass

from andesops.rules.guide import TEXT

GUIDE = "https://github.com/AndesOps/andesops/blob/main/docs/rules.md"


@dataclass(frozen=True, slots=True)
class Rule:
    title: str
    attention: str
    # Why it matters, and what to check.
    text: str


def _rules() -> dict[str, Rule]:
    found = {}
    for section in re.split(r"^#{2,3} ", TEXT, flags=re.M):
        name, _, body = section.partition("\n")
        if match := re.match(r"\s*\*\*(.+?)\*\* · (.+)\n", body):
            # Links and emphasis mean nothing in a terminal.
            text = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", body[match.end():])
            found[name] = Rule(match[1], match[2], text.replace("**", "").replace("`", "").strip())
    return found


RULES = _rules()


def explain(name: str) -> str | None:
    """The explanation of one rule, or None if it does not exist; `azure-101` is enough."""
    wanted = "AO-" + name.strip().upper().removeprefix("AO-")
    rule = RULES.get(wanted)
    if rule is None:
        return None
    return (f"{wanted}: {rule.title}\nUsual attention: {rule.attention}\n\n{rule.text}\n\n"
            f"More: {GUIDE}#{wanted.lower()}")


def listing() -> str:
    return "\n".join([
        *(f"{name}  {rule.attention:<16}{rule.title}" for name, rule in RULES.items()),
        "", "Use andesops explain RULE to know why one matters and what to check."])
