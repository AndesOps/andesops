import contextlib
import io
import itertools
import tempfile
import unittest
from fnmatch import fnmatchcase
from pathlib import Path
from unittest.mock import patch

from andesops.cli import main
from andesops.init import DATA_TYPES, init, patterns
from andesops.policy import critical_resources, load_policy
from andesops.rules.azure import resource_types
from andesops.terraform.plan import parse_plan


class InitTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / "andesops.toml"

    def run_init(self, *answers):
        pending = iter(answers)

        def ask(_):
            try:
                return next(pending)
            except StopIteration:
                raise EOFError from None
        out, error = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(error):
            code = init(self.path, ask)
        return code, out.getvalue(), error.getvalue()

    def critical(self, answer, *addresses):
        self.path.unlink(missing_ok=True)
        self.assertEqual(self.run_init(answer, "", "", "")[0], 0)
        plan = parse_plan({"format_version": "1.2", "complete": True, "resource_changes": [
            {"address": address, "mode": "managed", "change": {"actions": ["create"]}}
            for address in addresses]})
        found = critical_resources(load_policy(self.path), plan)
        return [change.address for change in plan.changes if change.index in found]

    def test_every_combination_is_a_valid_policy(self):
        for critical, protect, level in itertools.product(
                ((), ("module.production", 'azurerm_subnet.a["x"]')), ("", "y", "NO", "Yes"),
                ("", "1", "2", "3")):
            with self.subTest(critical=critical, protect=protect, level=level):
                self.path.unlink(missing_ok=True)
                code, out, _ = self.run_init(*critical, "", protect, level)
                self.assertEqual(code, 0)
                chosen = (bool(critical), protect in ("y", "Yes"), level in ("2", "3"))
                self.assertEqual(self.path.exists(), any(chosen))
                if any(chosen):
                    policy = load_policy(self.path)
                    self.assertEqual((bool(policy.critical), bool(policy.deny),
                                      policy.fail_on is not None), chosen)
                    self.assertEqual(policy.fail_on, {"2": "high", "3": "medium"}.get(level))
                else:
                    self.assertIn("no file was written", out)

    def test_addresses_cover_every_instance_and_nothing_else(self):
        inside = ["module.production.t.a", "module.production[0].t.a",
                  'module.production["x"].module.b.t.a']
        self.assertEqual(self.critical(
            "module.production", *inside, "module.production2.t.a", "module.dev.t.a"), inside)
        self.assertEqual(self.critical("t_x.a", "t_x.a", "t_x.a[0]", "t_x.ab", "module.m.t_x.a"),
                         ["t_x.a", "t_x.a[0]"])
        self.assertEqual(self.critical('t_x.a["ñ\\"]', 't_x.a["ñ\\"]', "t_x.a"), ['t_x.a["ñ\\"]'])
        self.assertEqual(self.critical("module.*.t.a", "module.b.t.a", "t.a"), ["module.b.t.a"])

    def test_what_is_not_an_address_is_asked_again(self):
        for text in ("production", "*", "a b.c", "module.", "t.a\x07", "a.*.*.*.*.*", "t." + "a" * 600,
                     't.a"]\nfail_on = "high"'):
            self.assertIsNone(patterns(text), text)
        code, out, _ = self.run_init("production", "module.production", "", "maybe", "n", "9", "1")
        self.assertEqual(code, 0)
        self.assertEqual((out.count("is not an address"), out.count("Answer one of")), (1, 2))

    def test_existing_files_and_cancelling(self):
        self.assertEqual(self.run_init("module.a")[0], 3)
        self.assertFalse(self.path.exists())
        self.path.write_text("mine", encoding="utf-8")
        self.assertEqual(self.run_init("module.a", "", "y", "2")[0], 3)
        self.assertEqual(self.path.read_text(encoding="utf-8"), "mine")
        self.path = self.path.parent / "missing" / "andesops.toml"
        self.assertEqual(self.run_init("module.a", "", "y", "2")[0], 3)

    def test_data_types_exist(self):
        for name in DATA_TYPES:
            self.assertTrue([kind for kind in resource_types.PERSISTENT_DATA
                             if fnmatchcase(kind, name)],
                            name)

    def test_command(self):
        with patch("builtins.input", side_effect=["", "y", ""]), \
                contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(main(["init", "--output", str(self.path)]), 0)
        self.assertEqual(len(load_policy(self.path).deny), 1)


if __name__ == "__main__":
    unittest.main()
