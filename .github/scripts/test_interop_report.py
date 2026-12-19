import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


class ReportTests(unittest.TestCase):
    def test_untrusted_values_and_unhashable_status(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            name = "test|%\r\n::error::forged##[error]<!-- INTEROP_END -->**[link](url)<img>"
            (root / "results-client.json").write_text(json.dumps({"results": [[
                {"name": name, "result": ["bad", "\n::error::forged##[error]<img>"]},
                {"name": "ok", "result": "succeeded"},
            ]]}))
            readme = root / "README.md"
            readme.write_text("<!-- INTEROP_START -->old<!-- INTEROP_END -->")
            result = subprocess.run([sys.executable, str(Path(__file__).with_name("interop_report.py")),
                d, str(root / "summary.md"), str(readme)],
                env={**os.environ, "INTEROP_CLIENTS": "client missing##[error]<img>"},
                capture_output=True, text=True)
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertNotIn("\n::error::forged", result.stdout)
            self.assertNotIn("%", result.stdout)
            self.assertNotIn("##[", result.stdout)
            self.assertNotIn("<img>", result.stdout)
            for path in [root / "summary.md", readme]:
                text = path.read_text()
                self.assertIn("test&#124;::error::forged", text)
                self.assertIn("ok", text)
                self.assertNotIn("##[", text)
                self.assertNotIn("<img>", text)
                self.assertNotIn("**[link]", text)
                self.assertEqual(text.count("<!-- INTEROP_END -->"), int(path == readme))
            self.assertIn("1 failed test(s)", result.stdout)
            self.assertIn("::error title=Interop no result::missing", result.stdout)


if __name__ == "__main__":
    unittest.main()
