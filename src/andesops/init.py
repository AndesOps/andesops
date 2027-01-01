"""Write the first policy of a team from three questions."""

import json
import re
import shlex
import sys
import tomllib
from collections.abc import Callable
from pathlib import Path

from andesops.policy import MAX_PATTERNS, PolicyError, parse_policy

# Where deleting or replacing usually means losing data.
DATA_TYPES = (
    "azurerm_cosmosdb_account", "azurerm_cosmosdb_*_database", "azurerm_cosmosdb_mongo_collection",
    "azurerm_cosmosdb_sql_container", "azurerm_key_vault", "azurerm_mongo_cluster",
    "azurerm_mssql_database", "azurerm_mssql_managed_database", "azurerm_mssql_managed_instance",
    "azurerm_mssql_server", "azurerm_mysql_flexible_database", "azurerm_mysql_flexible_server",
    "azurerm_postgresql_flexible_server", "azurerm_postgresql_flexible_server_database",
    "azurerm_storage_account", "azurerm_storage_container", "azurerm_storage_share",
)
GUIDE = "https://github.com/AndesOps/andesops/blob/main/docs/policy.md"
_NAME = r"[A-Za-z_][\w-]*(?:\[[^\[\]]+\])?"
_MODULE = re.compile(rf"module\.{_NAME}(?:\.module\.{_NAME})*")
_RESOURCE = re.compile(rf"(?:module\.{_NAME}\.)*[a-z][a-z0-9_]*\.{_NAME}")

Ask = Callable[[str], str]


def patterns(address: str) -> list[str] | None:
    """What to write for a module or a resource with all its instances, or None if it is neither."""
    if not address.isprintable() or len(address) > 500:
        return None
    if "*" in address:
        # It is already a pattern; at least the kind of address must be recognizable.
        return [address] if "." in address and address.count("*") <= 4 else None
    instances = [] if address.endswith("]") else [f"{address}[*"]
    if _MODULE.fullmatch(address):
        return [f"{address}.*", *instances]
    return [address, *instances] if _RESOURCE.fullmatch(address) else None


def _critical(ask: Ask) -> list[str]:
    print("1. What must not fail? Write a module or a resource as it appears in the plan, such as\n"
          "   module.production or azurerm_mssql_server.main. One per line; empty to continue.")
    found: list[str] = []
    while len(found) < MAX_PATTERNS - 1 and (answer := ask("   > ").strip()):
        new = patterns(answer)
        if new is None:
            print("   That is not an address. It looks like module.NAME or TYPE.NAME.")
            continue
        found += [item for item in new if item not in found]
    return found


def _choice(ask: Ask, question: str, options: dict[str, str]) -> str:
    """The first option is the answer to an empty line."""
    while True:
        answer = ask(question).strip().lower() or next(iter(options))
        if answer in options:
            return options[answer]
        print(f"   Answer one of: {', '.join(options)}.")


def _list(values: list[str] | tuple[str, ...]) -> str:
    # Without its Unicode escapes, a JSON string is also a TOML string.
    lines = "".join(f"  {json.dumps(value, ensure_ascii=False)},\n" for value in values)
    return f"[\n{lines}]"


def policy_text(critical: list[str], protect_data: bool, fail_on: str) -> str:
    parts = [f"# What AndesOps must know about this project. Every option: {GUIDE}\nversion = 1\n"]
    if fail_on:
        parts.append("# Stop the pipeline when a change needs at least this attention.\n"
                     f'fail_on = "{fail_on}"\n')
    if critical:
        parts.append("# Changes to these resources, and to what they depend on, need more "
                     "attention.\n[[critical]]\n"
                     f'name = "Must not fail"\naddresses = {_list(critical)}\n')
    if protect_data:
        parts.append("# Always stop the pipeline, in every environment. To limit it, add a line "
                     "such as\n# addresses = [\"module.production.*\"]\n[[deny]]\n"
                     'name = "Data is never deleted by a pipeline"\n'
                     f'operations = ["delete", "replace"]\ntypes = {_list(DATA_TYPES)}\n')
    return "\n".join(parts)


def init(path: Path, ask: Ask) -> int:
    if path.exists() or path.is_symlink():
        print("AndesOps: that file already exists and was not changed.", file=sys.stderr)
        return 3
    try:
        critical = _critical(ask)
        protect = _choice(
            ask, "\n2. Always stop a pipeline that deletes or replaces an Azure database, storage\n"
            "   account or key vault? [y/N] ", {"n": "", "no": "", "y": "yes", "yes": "yes"})
        fail_on = _choice(
            ask, "\n3. When should other changes stop the pipeline?\n"
            "   1 = never, only inform (recommended to start)\n   2 = when something is high\n"
            "   3 = when something is high or medium\n   [1] ",
            {"1": "", "2": "high", "3": "medium"})
    except (EOFError, KeyboardInterrupt):
        print("\nAndesOps: cancelled; no file was written.", file=sys.stderr)
        return 3
    if not (critical or protect or fail_on):
        print("\nNothing was chosen, so a policy is not needed yet and no file was written.")
        return 0
    content = policy_text(critical, bool(protect), fail_on)
    try:
        parse_policy(tomllib.loads(content))
        # Never replace a file, even if it appeared after the first check.
        with path.open("x", encoding="utf-8", newline="\n") as target:
            target.write(content)
    except (OSError, ValueError, PolicyError):
        print("AndesOps: the policy could not be written.", file=sys.stderr)
        return 3
    print("\nThe policy is ready. Use it with:\n"
          f"  andesops scan --plan plan.json --policy {shlex.quote(str(path))} "
          "--format text --include-addresses\n"
          "Ask for a review of its changes: whoever edits it can weaken it.")
    return 0
