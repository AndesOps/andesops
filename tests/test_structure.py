"""The folders of the package depend on each other in one direction only."""

import ast
import unittest
from pathlib import Path

PACKAGE = Path(__file__).parents[1] / "src" / "andesops"
# What each folder may import, besides itself. Modules outside the folders may import them all.
ALLOWED = {
    "rules": set(),
    "inventory": set(),
    "terraform": {"rules"},
    "review": {"rules", "terraform", "inventory"},
    "output": {"rules", "review"},
}


def imported(path: Path) -> set[str]:
    """The folders or modules of the package that a file imports."""
    found = set()
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            names = [alias.name for alias in node.names]
        elif isinstance(node, ast.ImportFrom):
            # A relative import would hide the folder that it uses.
            names = ["andesops.relative" if node.level else f"{node.module}.{alias.name}"
                     for alias in node.names]
        else:
            continue
        found |= {name.split(".")[1] for name in names if name.startswith("andesops.")}
    return found


class StructureTests(unittest.TestCase):
    def test_every_folder_is_known(self):
        folders = {path.parent.relative_to(PACKAGE).parts[0]
                   for path in PACKAGE.rglob("*.py") if path.parent != PACKAGE}
        self.assertEqual(folders, ALLOWED.keys())

    def test_every_folder_is_a_package(self):
        for path in PACKAGE.rglob("*.py"):
            self.assertTrue((path.parent / "__init__.py").is_file(), path)

    def test_imports_follow_one_direction(self):
        for folder, allowed in ALLOWED.items():
            for path in (PACKAGE / folder).rglob("*.py"):
                with self.subTest(path=str(path.relative_to(PACKAGE))):
                    self.assertLessEqual(imported(path), allowed | {folder})


if __name__ == "__main__":
    unittest.main()
