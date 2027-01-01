import unittest

from andesops.analysis import analyze
from andesops.output.markdown import code, render
from andesops.terraform.plan import parse_plan


def report(count, action="delete"):
    raw = {"format_version": "1.2", "complete": True, "resource_changes": [
        {"address": f't.a["`@user` <img> {n}"]', "mode": "managed",
         "change": {"actions": [action]}} for n in range(count)]}
    result = analyze(parse_plan(raw, include_dependencies=True), include_risk=True,
                     include_addresses=True)
    result["decision"] = "advisory"
    return result


class MarkdownTests(unittest.TestCase):
    def test_plan_text_stays_inside_code(self):
        self.assertEqual(code("a"), "`a`")
        self.assertEqual(code('t.a["`@user` <img>"]'), '`` t.a["`@user` <img>"] ``')
        self.assertEqual(code("``"), "``` `` ```")
        self.assertIn('`` t.a["`@user` <img> 0"] ``', render(report(1)))

    def test_long_reviews_are_cut(self):
        text = render(report(60), max_items=5)
        self.assertIn("55 more changes not shown", text)
        first, _, listed = text.partition("more changes\n")
        self.assertEqual((first.count("t.a["), listed.count("t.a[")), (1, 5))

    def test_levels_keep_their_order(self):
        # Reading a report back from JSON sorts its keys.
        result = report(1)
        counts = result["risk_assessment"]["counts"]
        result["risk_assessment"]["counts"] = dict(sorted(counts.items()))
        self.assertIn("1 high · 0 medium · 0 low", render(result))


if __name__ == "__main__":
    unittest.main()
