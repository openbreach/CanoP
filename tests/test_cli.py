import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from click import unstyle
from click.testing import CliRunner

from canop.cli import cli


class CliTests(unittest.TestCase):
    def test_scan_runs_with_output_discarded(self):
        with tempfile.TemporaryDirectory() as directory:
            Path(directory, "app.py").write_text("value = 1\n", encoding="utf-8")
            result = subprocess.run(
                [sys.executable, "-m", "canop.cli", "scan", directory],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                text=True,
            )
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_no_arguments_shows_help(self):
        result = CliRunner().invoke(cli, [])

        self.assertEqual(result.exit_code, 0)
        self.assertIn("Usage:", result.output)
        self.assertIn("canop scan .", result.output)
        self.assertIn("Taint modes:", result.output)

    def test_version(self):
        result = CliRunner().invoke(cli, ["--version"])

        self.assertEqual(result.exit_code, 0)
        self.assertIn("0.3.5", result.output)

    def test_scan_help_lists_taint_modes(self):
        result = CliRunner().invoke(cli, ["scan", "--help"])

        self.assertEqual(result.exit_code, 0)
        self.assertIn("--taint-mode MODE", result.output)
        self.assertIn("fast", result.output)
        self.assertIn("balanced", result.output)
        self.assertIn("deep", result.output)

    def test_scan_help_lists_taint_engines(self):
        result = CliRunner().invoke(cli, ["scan", "--help"])

        self.assertEqual(result.exit_code, 0)
        self.assertIn("--taint-engine ENGINE", result.output)
        self.assertIn("legacy", result.output)
        self.assertIn("v2", result.output)
        self.assertIn("both", result.output)

    def test_verbose_prints_framework_handler_count(self):
        runner = CliRunner()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "app.py").write_text(
                "from fastapi import FastAPI\napp = FastAPI()\n"
                "@app.get('/item')\ndef item(value: str):\n"
                "    eval(value)\n",
                encoding="utf-8",
            )
            result = runner.invoke(
                cli,
                ["scan", str(root), "--taint-engine", "v2", "--verbose"],
            )

        self.assertEqual(result.exit_code, 0, result.output)
        self.assertIn("Framework handlers detected: 1", result.output)

    def test_taint_mode_requires_a_listed_mode(self):
        result = CliRunner().invoke(cli, ["scan", ".", "--taint-mode"])

        self.assertNotEqual(result.exit_code, 0)
        self.assertIn("requires an argument", result.output)

    def test_scan_exports_json(self):
        runner = CliRunner()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "app.py"
            source.write_text("print('hello')\n", encoding="utf-8")
            output = root / "results.json"

            result = runner.invoke(cli, ["scan", str(root), "--json-out", str(output)])

            self.assertEqual(result.exit_code, 0, result.output)
            output_text = unstyle(result.output)
            self.assertNotIn("Engine", output_text)
            report = json.loads(output.read_text(encoding="utf-8"))
            self.assertEqual(report["findings"], [])
            self.assertEqual(report["security_score"], 100)

    def test_engine_can_be_selected_from_environment(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "app.py").write_text(
                "eval(input())\n",
                encoding="utf-8",
            )
            output = root / "results.json"
            result = CliRunner().invoke(
                cli,
                ["scan", str(root), "--json-out", str(output)],
                env={"CANOP_TAINT_ENGINE": "legacy"},
            )
            self.assertEqual(result.exit_code, 0, result.output)
            report = json.loads(output.read_text(encoding="utf-8"))

        self.assertEqual(
            [
                finding["engine"]
                for finding in report["findings"]
                if finding["rule_id"] == "CANOP-TAINT-CODE-INJECTION"
            ],
            ["taint"],
        )

    def test_v2_is_the_default_engine(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "app.py").write_text("eval(input())\n", encoding="utf-8")
            output = root / "results.json"
            result = CliRunner().invoke(
                cli,
                ["scan", str(root), "--json-out", str(output)],
                env={"CANOP_TAINT_ENGINE": None},
            )
            self.assertEqual(result.exit_code, 0, result.output)
            report = json.loads(output.read_text(encoding="utf-8"))

        self.assertEqual(report["engine"], "taint-v2")
        self.assertEqual([item["engine"] for item in report["findings"]], ["taint-v2"])

    def test_unsupported_project_is_not_reported_as_clean(self):
        with tempfile.TemporaryDirectory() as directory:
            (Path(directory) / "app.js").write_text("eval(userInput)\n", encoding="utf-8")
            result = CliRunner().invoke(cli, ["scan", directory])

        self.assertEqual(result.exit_code, 0, result.output)
        self.assertIn("No Python files were scanned", unstyle(result.output))
        self.assertNotIn("SUCCESS", unstyle(result.output))

    def test_both_engine_deduplicates_and_prefers_v2_trace(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "app.py").write_text(
                "import os\nos.system(input())\n",
                encoding="utf-8",
            )
            output = root / "results.json"
            result = CliRunner().invoke(
                cli,
                [
                    "scan",
                    str(root),
                    "--taint-engine",
                    "both",
                    "--json-out",
                    str(output),
                ],
            )
            self.assertEqual(result.exit_code, 0, result.output)
            report = json.loads(output.read_text(encoding="utf-8"))

        matching = [
            finding
            for finding in report["findings"]
            if finding["rule_id"] == "CANOP-TAINT-COMMAND-INJECTION"
        ]
        self.assertEqual(len(matching), 1)
        self.assertEqual(matching[0]["engine"], "taint-v2")
        self.assertEqual(matching[0]["trace"][-1]["kind"], "sink")

    def test_changed_files_reach_v2_engine(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name in ("changed.py", "unchanged.py"):
                (root / name).write_text(
                    "eval(input())\n",
                    encoding="utf-8",
                )
            output = root / "results.json"
            with patch("canop.scanner._get_changed_files", return_value={"changed.py"}):
                result = CliRunner().invoke(
                    cli,
                    [
                        "scan",
                        str(root),
                        "--changed",
                        "--taint-engine",
                        "v2",
                        "--json-out",
                        str(output),
                    ],
                )
            self.assertEqual(result.exit_code, 0, result.output)
            report = json.loads(output.read_text(encoding="utf-8"))

        v2_paths = {
            finding["path"] for finding in report["findings"] if finding["engine"] == "taint-v2"
        }
        self.assertEqual(v2_paths, {"changed.py"})

    def test_fast_mode_disables_v2_and_warns(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "app.py").write_text("eval(input())\n", encoding="utf-8")
            output = root / "results.json"
            result = CliRunner().invoke(
                cli,
                [
                    "scan",
                    str(root),
                    "--taint-mode",
                    "fast",
                    "--taint-engine",
                    "v2",
                    "--json-out",
                    str(output),
                ],
            )
            self.assertEqual(result.exit_code, 0, result.output)
            report = json.loads(output.read_text(encoding="utf-8"))

        self.assertIn("injection flaws were not checked", unstyle(result.output).replace("\n", " "))
        self.assertNotIn("SUCCESS", unstyle(result.output))
        self.assertNotIn("Engine", unstyle(result.output))
        self.assertNotIn("Python taint", unstyle(result.output))
        self.assertFalse(any(finding["engine"] == "taint-v2" for finding in report["findings"]))


if __name__ == "__main__":
    unittest.main()
