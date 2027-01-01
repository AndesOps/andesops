"""Save the inventory with the Azure CLI of the user, only when they ask for it.

This is the only module that starts another program. AndesOps never sees the credentials: the
Azure CLI signs in, sends the request and writes the answer.
"""

import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

from andesops.inventory.query import URL, request
from andesops.inventory.reader import InventoryError, load_inventory, parse_inventory

TIMEOUT = 300


def _page(az: str, folder: Path, skip: int) -> dict[str, object]:
    question, answer = folder / "request.json", folder / "answer.json"
    question.write_text(request(skip), encoding="utf-8")
    answer.unlink(missing_ok=True)
    try:
        # The errors of the Azure CLI go to the terminal. The answer goes to a file because in
        # Windows the output of a program can lose letters.
        done = subprocess.run(
            [az, "rest", "--method", "post", "--url", URL, "--body", f"@{question}",
             "--output-file", str(answer)],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, timeout=TIMEOUT, check=False)
        page = json.loads(answer.read_bytes()) if done.returncode == 0 else None
    except (OSError, ValueError, subprocess.TimeoutExpired):
        page = None
    if not isinstance(page, dict) or not isinstance(page.get("data"), list):
        raise InventoryError("The Azure CLI could not read the inventory. Sign in with az login "
                             "and try again.")
    return page


def save(path: Path) -> int:
    """Ask for every page, check the answer, write it and return how many resources it has."""
    if path.exists():
        try:
            load_inventory([path])
        except InventoryError:
            raise InventoryError(
                "That file exists and is not an inventory, so it was not changed.") from None
    az = shutil.which("az")
    if az is None:
        raise InventoryError("The Azure CLI is not installed. Install it, or send the request of "
                             "andesops inventory in another way.")
    rows: list[object] = []
    with tempfile.TemporaryDirectory() as folder:
        while True:
            page = _page(az, Path(folder), len(rows))
            data = page["data"]
            assert isinstance(data, list)
            rows += data
            total = page.get("totalRecords")
            if not data or not isinstance(total, int) or len(rows) >= total:
                break
    answer = {"totalRecords": total, "count": len(rows), "data": rows}
    parse_inventory([answer])
    try:
        # Only its owner can read it, where the system has those permissions.
        path.unlink(missing_ok=True)
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with open(descriptor, "w", encoding="utf-8", newline="\n") as target:
            json.dump(answer, target, indent=1)
            target.write("\n")
    except OSError:
        raise InventoryError("The inventory could not be written.") from None
    return len(rows)
