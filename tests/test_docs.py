import contextlib
import io
import re
import tomllib
import unittest
from pathlib import Path

from andesops.cli import main
from andesops.review.risk import RECOMMENDATIONS

ROOT = Path(__file__).parents[1]
PAGES = [*ROOT.glob("*.md"), *(ROOT / "docs").rglob("*.md")]
RULES = (ROOT / "docs" / "rules.md").read_text(encoding="utf-8")
README = (ROOT / "README.md").read_text(encoding="utf-8")


def anchors(text):
    """The links that GitHub creates for the headings."""
    return {re.sub(r"[^\w\- ]", "", title.lower()).replace(" ", "-")
            for title in re.findall(r"^#+ (.+)$", text, re.M)}


class DocumentationTests(unittest.TestCase):
    def test_every_rule_is_explained(self):
        used = set()
        for path in (ROOT / "src" / "andesops").rglob("*.py"):
            # The copy of the guide names every rule, even one without code.
            if path.name == "guide.py":
                continue
            used |= set(re.findall(r"AO-(?:RISK|AZURE|ENTRA)-\d{3}", path.read_text(encoding="utf-8")))
        exact = (ROOT / "docs" / "risk-assessment.md").read_text(encoding="utf-8")
        self.assertEqual(sorted(used), sorted(re.findall(r"^### (AO-\S+)$", RULES, re.M)))
        self.assertEqual(sorted(used), sorted(re.findall(r"^\| `(AO-\S+)`", exact, re.M)))

    def test_recommendations_match_the_review(self):
        for section in RULES.split("\n### ")[1:]:
            rule, _, text = section.partition("\n")
            check = " ".join(text.split("\n## ")[0].split()).partition("**Check:** ")[2]
            with self.subTest(rule=rule):
                self.assertEqual(check, RECOMMENDATIONS.get(rule, ""))

    def test_internal_links_exist(self):
        for page in PAGES:
            text = page.read_text(encoding="utf-8")
            for link in re.findall(r"\]\(([^)\s]+)\)|(?:src|href)=\"([^\"]+)\"", text):
                link = link[0] or link[1]
                if "://" in link:
                    continue
                with self.subTest(page=page.name, link=link):
                    name, _, anchor = link.partition("#")
                    target = (page.parent / name).resolve() if name else page
                    self.assertTrue(target.exists())
                    if anchor:
                        self.assertIn(anchor, anchors(target.read_text(encoding="utf-8")))

    def test_the_example_is_a_real_review(self):
        plan = ROOT / "tests" / "fixtures" / "azurerm" / "rename.plan.json"
        with contextlib.redirect_stdout(io.StringIO()) as out:
            main(["scan", f"--plan={plan}", "--format=text", "--include-addresses"])
        example = README.split("```text\n")[1].split("```")[0]
        self.assertIn(example, out.getvalue())

    def test_the_version_is_the_current_one(self):
        version = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]["version"]
        tag = "v" + version.replace("a", "-alpha.")
        releases = (ROOT / "docs" / "releases.md").read_text(encoding="utf-8")
        self.assertIn("\npip install andesops\n", README)
        self.assertEqual(set(re.findall(r"andesops-(\d\S+?)-py3", releases)), {version})
        self.assertEqual(set(re.findall(r"andesops==([\w.]+)", releases)), {version})
        for page in (README, releases):
            self.assertEqual(set(re.findall(r"v\d+\.\d+\.\d+-alpha\.\d+", page)), {tag})

    def test_links_of_the_package_page_work_outside_github(self):
        page = (ROOT / "docs" / "package.md").read_text(encoding="utf-8")
        links = re.findall(r"\]\(([^)]+)\)", page)
        self.assertTrue(links)
        for link in links:
            self.assertTrue(link.startswith("https://"), link)
        self.assertNotIn("> [!", page)


if __name__ == "__main__":
    unittest.main()
