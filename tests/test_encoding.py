"""Files and output as Windows writes them."""

import contextlib
import io
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from andesops.cli import main

ROOT = Path(__file__).parents[1]
RENAME = ROOT / "tests" / "fixtures" / "azurerm" / "rename.plan.json"


class EncodingTests(unittest.TestCase):
    def scan(self, *args):
        with contextlib.redirect_stdout(io.StringIO()) as out:
            code = main(["scan", *map(str, args)])
        return code, out.getvalue()

    def test_a_saved_review_keeps_every_symbol(self):
        env = os.environ | {"PYTHONPATH": str(ROOT / "src"), "PYTHONIOENCODING": "cp1252"}
        for name in ("json", "text", "markdown"):
            with self.subTest(format=name):
                args = ["--plan", str(RENAME), f"--format={name}", "--include-addresses"]
                result = subprocess.run([sys.executable, "-m", "andesops", "scan", *args],
                                        capture_output=True, env=env, timeout=60)
                self.assertEqual((result.returncode, result.stderr), (0, b""))
                saved = result.stdout.decode("utf-8").replace("\r\n", "\n")
                self.assertEqual(saved, self.scan(*args)[1])

    def test_plans_saved_by_powershell(self):
        expected = self.scan("--plan", RENAME)
        text = RENAME.read_text(encoding="utf-8")
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "plan.json"
            for encoding in ("utf-8", "utf-8-sig", "utf-16"):
                with self.subTest(encoding=encoding):
                    path.write_text(text, encoding=encoding)
                    self.assertEqual(self.scan("--plan", path), expected)

    def test_a_policy_with_a_byte_order_mark(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "andesops.toml"
            path.write_text('version = 1\nfail_on = "high"\n', encoding="utf-8-sig")
            self.assertEqual(self.scan("--plan", RENAME, "--policy", path)[0], 2)


if __name__ == "__main__":
    unittest.main()
