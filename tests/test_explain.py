import contextlib
import io
import unittest
from pathlib import Path

from andesops.cli import main
from andesops.output.text import summary
from andesops.review.risk import RECOMMENDATIONS
from andesops.rules.explain import RULES
from andesops.rules.guide import TEXT

ROOT = Path(__file__).parents[1]


def run(*args):
    out, error = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(error):
        code = main(["explain", *args])
    return code, out.getvalue(), error.getvalue()


class ExplainTests(unittest.TestCase):
    def test_the_package_has_the_same_text_as_the_guide(self):
        # After a change in the guide, copy it to src/andesops/rules_text.py.
        self.assertEqual(TEXT, (ROOT / "docs" / "rules.md").read_text(encoding="utf-8"))

    def test_every_rule_is_explained(self):
        for name, advice in RECOMMENDATIONS.items():
            with self.subTest(name=name):
                code, out, _ = run(name)
                self.assertEqual(code, 0)
                self.assertIn(f"Check: {advice}", " ".join(out.split()))
                self.assertNotRegex(out.partition("More:")[0], r"\*\*|`|\]\(")
        self.assertEqual(len(run()[1].splitlines()), len(RULES) + 2)

    def test_names(self):
        for name in ("AO-AZURE-101", "ao-azure-101", "azure-101"):
            self.assertIn("docs/rules.md#ao-azure-101", run(name)[1])
        for name in ("AO-AZURE-999", "101", "", "ZZLEAK"):
            code, out, error = run(name)
            self.assertEqual((code, out), (3, ""))
            self.assertNotIn("ZZLEAK", error)


class SummaryTests(unittest.TestCase):
    def risk(self, *changes):
        return {"changes": [{"resource_index": index, "attention": attention, "signals": [
            {"attention": attention, "rule_id": rule} for rule in rules]}
            for index, (attention, *rules) in enumerate(changes)]}

    def test_only_long_reviews_have_one(self):
        change = ("high", "AO-RISK-001")
        self.assertEqual(summary(self.risk(*[change] * 5, *[("low", "AO-RISK-008")] * 9)), [])
        [only] = summary(self.risk(*[change] * 6))
        self.assertEqual(only[2:], ("AO-RISK-001", "resource #0", " and 5 more changes"))

    def test_order(self):
        found = summary(self.risk(
            ("medium", "AO-AZURE-119"), *[("high", "AO-RISK-001")] * 4,
            ("high", "AO-AZURE-001", "AO-RISK-001"), ("high", "AO-AZURE-001", "AO-RISK-009")))
        self.assertEqual([item[2] for item in found],
                         ["AO-RISK-009", "AO-AZURE-001", "AO-RISK-001"])


if __name__ == "__main__":
    unittest.main()
