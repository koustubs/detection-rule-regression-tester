import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CLI = ROOT / "p19_report.py"
FIXTURE = ROOT / "fixtures" / "synthetic-aggregate.json"


class AggregateReportTests(unittest.TestCase):
    def run_cli(self, path=FIXTURE, *args):
        return subprocess.run([sys.executable, "-I", "-B", str(CLI), str(path), *args],
                              text=True, capture_output=True, check=False, timeout=5)

    def write_and_run(self, body, *args):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "synthetic.json"
            path.write_text(body)
            return self.run_cli(path, *args)

    def test_markdown_entrypoint(self):
        out = self.run_cli()
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertIn("invented, not measured project evidence", out.stdout)
        self.assertIn("| baseline | 2/2 | 6/6 | 6 |", out.stdout)
        self.assertIn("Aggregate recheck: agrees.", out.stdout)

    def test_json_and_drift(self):
        data = json.loads(FIXTURE.read_text())
        data["recheck"]["corrected"]["pass"] = 5
        data["recheck"]["corrected"]["unexpected_missing"] = 1
        out = self.write_and_run(json.dumps(data), "--format", "json")
        self.assertEqual(out.returncode, 1, out.stderr)
        result = json.loads(out.stdout)
        self.assertTrue(result["synthetic"])
        self.assertFalse(result["agreed"])
        self.assertEqual(result["differing_profiles"], ["corrected"])

    def test_inconsistent_total(self):
        data = json.loads(FIXTURE.read_text())
        data["principal"]["baseline"]["decisions_total"] = 7
        self.assertEqual(self.write_and_run(json.dumps(data)).returncode, 2)

    def test_original_raw_fields_are_not_accepted(self):
        data = json.loads(FIXTURE.read_text())
        data["records"] = [{"label": "fixture-private-marker"}]
        out = self.write_and_run(json.dumps(data))
        self.assertEqual(out.returncode, 2)
        self.assertEqual(out.stdout, "")
        self.assertNotIn("fixture-private-marker", out.stderr)

    @unittest.skipUnless(hasattr(os, "mkfifo"), "requires named pipe support")
    def test_non_regular_input_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "fixture.json"
            os.mkfifo(path)
            out = self.run_cli(path)
        self.assertEqual(out.returncode, 2)
        self.assertEqual(out.stdout, "")

    def test_duplicate_key_and_size_are_rejected(self):
        self.assertEqual(self.write_and_run('{"schema": "a", "schema": "b"}').returncode, 2)
        self.assertEqual(self.write_and_run(" " * 16_385).returncode, 2)


if __name__ == "__main__":
    unittest.main()
