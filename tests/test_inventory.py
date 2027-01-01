"""The inventory of Azure: the request, the saved answer and the command that saves it."""

import contextlib
import copy
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from andesops.cli import main
from andesops.inventory.query import PAGE
from andesops.inventory.reader import COLUMNS, InventoryError, parse_inventory
from andesops.inventory.relations import LABELS, RECORDS, needs

FIXTURES = Path(__file__).parent / "fixtures" / "inventory"
PLAN = FIXTURES / "network.plan.json"
AZURE = json.loads((FIXTURES / "azure.json").read_text(encoding="utf-8"))


def answer(*rows, total=None):
    return {"count": len(rows), "totalRecords": len(rows) if total is None else total,
            "resultTruncated": "false", "data": list(rows)}


def run(*args):
    out, error = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(error):
        code = main([str(item) for item in args])
    return code, out.getvalue() or error.getvalue()


class Folder(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)


class ReaderTests(Folder):
    def scan(self, *pages, encoding="utf-8"):
        command = ["scan", "--plan", PLAN, "--include-addresses"]
        for number, page in enumerate(pages):
            path = self.folder / f"{number}.json"
            path.write_text(json.dumps(page), encoding=encoding)
            command += ["--inventory", path]
        return run(*command)

    def test_pages(self):
        rows = AZURE["data"]
        whole = self.scan(AZURE)
        half = [answer(*rows[:4], total=len(rows)), answer(*rows[4:], total=len(rows))]
        self.assertEqual(whole[0], 0)
        self.assertEqual(self.scan(*half), whole)
        self.assertEqual(self.scan(*half[::-1]), whole)
        for pages in (half[:1], [half[0], half[0]]):
            code, output = self.scan(*pages)
            self.assertEqual(code, 3)
            self.assertIn(f"has 4 of {len(rows)} resources", output)

    def test_the_answer_of_az_graph_query(self):
        """It uses other names for the same answer."""
        other = {"count": AZURE["count"], "data": AZURE["data"], "skip_token": None,
                 "total_records": AZURE["totalRecords"]}
        self.assertEqual(self.scan(other), self.scan(AZURE))

    def test_files_saved_on_windows(self):
        for encoding in ("utf-16", "utf-8-sig"):
            with self.subTest(encoding=encoding):
                self.assertEqual(self.scan(AZURE, encoding=encoding), self.scan(AZURE))

    def test_invalid_inventories(self):
        good = copy.deepcopy(AZURE["data"][0])
        self.assertEqual(len(parse_inventory([answer(good)]).resources), 1)
        pages = [[], {}, {"data": []}, {"data": {}, "totalRecords": 0},
                 {"data": [], "totalRecords": True}, {"data": [], "totalRecords": "0"},
                 answer("text"), answer(good | {"id": "secret"}), answer(good | {"id": None}),
                 answer(good | {"id": good["id"] + "\n"}), answer(good | {"type": None}),
                 answer(good | {"type": "[secret](x)/y"}), answer(good | {"scope": 1}),
                 answer(good | {"links": ["a\nb"]}), answer(good | {"part_of": "secret"})]
        pages += [answer({key: good[key] for key in COLUMNS - {name}}) for name in COLUMNS]
        pages += [answer(good | {name: value}) for name in ("links", "hosts", "principals")
                  for value in ("secret", [1], {"a": 1})]
        for page in pages:
            with self.subTest(page=page):
                with self.assertRaises(InventoryError) as caught:
                    parse_inventory([page])
                self.assertNotIn("secret", str(caught.exception))
                code, output = self.scan(page)
                self.assertEqual(code, 3)
                self.assertTrue(output.startswith("AndesOps: The inventory"))

    def test_unreadable_files(self):
        for path in (self.folder / "missing.json", Path(__file__)):
            self.assertEqual(run("scan", "--plan", PLAN, "--inventory", path),
                             (3, "AndesOps: Unable to read or parse the inventory.\n"))


class RequestTests(unittest.TestCase):
    def ask(self, *args):
        code, output = run("inventory", *args)
        self.assertEqual(code, 0)
        return json.loads(output)

    def test_pages(self):
        first, second = self.ask(), self.ask("--skip", PAGE)
        self.assertEqual(first["options"], {"resultFormat": "objectArray", "$top": 1000, "$skip": 0})
        self.assertEqual(second["options"]["$skip"], 1000)
        self.assertEqual(first["query"], second["query"])
        # Without an order, two pages could repeat or lose resources.
        self.assertTrue(first["query"].endswith("| order by id asc"))

    def test_settings_never_leave_azure(self):
        """Every column is an identifier or an extraction, never a whole group of settings."""
        query = self.ask()["query"]
        for block in query.split("| project ")[1:]:
            for name in ("links", "hosts", "principals"):
                value = block.split(f"{name} = ")[1]
                self.assertTrue(value.startswith(("extract_all(", "dynamic(null)")), name)
        self.assertEqual(query.count("| project "), 2)

    def test_invalid_options(self):
        for args in (["--skip", "-1"], ["--skip", "1000", "--save", "x.json"]):
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as caught:
                main(["inventory", *args])
            self.assertEqual(caught.exception.code, 2)


# It answers like the Azure CLI, two rows at a time, and keeps what it received.
FAKE = '''
import json, sys
from pathlib import Path
folder = Path(__file__).parent
args = sys.argv[1:]
body = Path(args[args.index("--body") + 1].removeprefix("@")).read_text(encoding="utf-8")
skip = json.loads(body)["options"]["$skip"]
with open(folder / "calls.txt", "a", encoding="utf-8") as calls:
    calls.write(json.dumps([skip, *args]) + "\\n")
answer = json.loads((folder / "source.json").read_text(encoding="utf-8"))
page = answer | {"data": answer["data"][skip:skip + 2]}
Path(args[args.index("--output-file") + 1]).write_text(json.dumps(page), encoding="utf-8")
# A complete answer does not count if the program says that it failed.
if (folder / "fail").exists():
    sys.exit(1)
'''


class SaveTests(Folder):
    def setUp(self):
        super().setUp()
        # A name with a space, which is common in Windows.
        self.tools = self.folder / "my tools"
        self.tools.mkdir()
        (self.tools / "fake.py").write_text(FAKE, encoding="utf-8")
        (self.tools / "source.json").write_text(json.dumps(AZURE), encoding="utf-8")
        if os.name == "nt":
            (self.tools / "az.cmd").write_text(
                f'@"{sys.executable}" "%~dp0fake.py" %*\n', encoding="utf-8")
        else:
            tool = self.tools / "az"
            tool.write_text(f'#!/bin/sh\nexec "{sys.executable}" "$(dirname "$0")/fake.py" "$@"\n',
                            encoding="utf-8")
            tool.chmod(0o755)
        path = mock.patch.dict(os.environ, {
            "PATH": f"{self.tools}{os.pathsep}{os.environ['PATH']}"})
        path.start()
        self.addCleanup(path.stop)
        self.target = self.folder / "azure.json"

    def calls(self):
        path = self.tools / "calls.txt"
        return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]

    def test_every_page_is_saved(self):
        code, output = run("inventory", "--save", self.target)
        self.assertEqual(code, 0)
        self.assertIn(f"has {len(AZURE['data'])} resources", output)
        self.assertEqual([call[0] for call in self.calls()], [0, 2, 4, 6, 8])
        # Only one command, which reads.
        for call in self.calls():
            self.assertEqual(call[1:6], [
                "rest", "--method", "post", "--url", "https://management.azure.com/providers/"
                "Microsoft.ResourceGraph/resources?api-version=2022-10-01"])
        saved = json.loads(self.target.read_text(encoding="utf-8"))
        self.assertEqual(saved["data"], AZURE["data"])
        self.assertEqual(run("scan", "--plan", PLAN, "--inventory", self.target),
                         run("scan", "--plan", PLAN, "--inventory", FIXTURES / "azure.json"))
        if os.name != "nt":
            self.assertEqual(self.target.stat().st_mode & 0o777, 0o600)

    def test_an_inventory_can_be_replaced_but_nothing_else(self):
        self.assertEqual(run("inventory", "--save", self.target)[0], 0)
        self.assertEqual(run("inventory", "--save", self.target)[0], 0)
        self.target.write_text("mine", encoding="utf-8")
        code, output = run("inventory", "--save", self.target)
        self.assertEqual(code, 3)
        self.assertIn("is not an inventory, so it was not changed", output)
        self.assertEqual(self.target.read_text(encoding="utf-8"), "mine")

    def test_a_failure_writes_nothing(self):
        (self.tools / "fail").touch()
        code, output = run("inventory", "--save", self.target)
        self.assertEqual(code, 3)
        self.assertIn("az login", output)
        self.assertFalse(self.target.exists())

    def test_an_answer_with_less_than_it_says(self):
        (self.tools / "source.json").write_text(json.dumps(AZURE | {"totalRecords": 99}),
                                                encoding="utf-8")
        code, output = run("inventory", "--save", self.target)
        self.assertEqual(code, 3)
        self.assertIn(f"has {len(AZURE['data'])} of 99 resources", output)
        self.assertFalse(self.target.exists())

    def test_without_the_azure_cli(self):
        with mock.patch.dict(os.environ, {"PATH": str(self.folder)}):
            code, output = run("inventory", "--save", self.target)
        self.assertEqual(code, 3)
        self.assertIn("is not installed", output)

    def test_scan_never_starts_a_program(self):
        with mock.patch("subprocess.run", side_effect=AssertionError):
            code, _ = run("scan", "--plan", PLAN, "--inventory", FIXTURES / "azure.json")
        self.assertEqual(code, 0)


class RelationTests(unittest.TestCase):
    def test_the_table_has_only_types(self):
        for kind in (*LABELS, *RECORDS, *(item for items in RECORDS.values() for item in items)):
            self.assertRegex(kind, r"^(\*|-?microsoft\.[a-z]+/[a-z]+(/[a-z]+)*)$")

    def test_directions(self):
        vm, nic = "microsoft.compute/virtualmachines", "microsoft.network/networkinterfaces"
        vnet, nsg = "microsoft.network/virtualnetworks", "microsoft.network/networksecuritygroups"
        disk, storage = "microsoft.compute/disks", "microsoft.storage/storageaccounts"
        endpoint, alert = "microsoft.network/privateendpoints", "microsoft.insights/metricalerts"
        group, address = "microsoft.insights/actiongroups", "microsoft.network/publicipaddresses"
        for user, used in ((vm, nic), (vm, disk), (vm, storage), (nic, f"{vnet}/subnets"),
                           (nic, nsg), (nic, address), (vnet, nsg), (vnet, vnet),
                           (endpoint, storage), (endpoint, vnet), (alert, group),
                           ("microsoft.any/thing", "microsoft.other/thing")):
            with self.subTest(user=user, used=used):
                self.assertTrue(needs(user, used))
        for user, used in ((nic, vm), (vnet, nic), (nsg, nic), (nsg, f"{vnet}/subnets"),
                           (address, nic), (storage, endpoint), (alert, vm), (disk, vm)):
            with self.subTest(user=user, records=used):
                self.assertFalse(needs(user, used))


if __name__ == "__main__":
    unittest.main()
