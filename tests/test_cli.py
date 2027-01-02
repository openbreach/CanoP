import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from click import unstyle
from click.testing import CliRunner

from canop import __version__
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
        self.assertIn(__version__, result.output)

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
        self.assertIn("Web handlers  : 1 recognized", result.output)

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
                if finding["rule_id"] == "py.eval"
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
        self.assertNotIn("Security score", unstyle(result.output))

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

        matching = [finding for finding in report["findings"] if finding["rule_id"] == "py.system"]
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

        self.assertIn("Not checked   : injection flaws", unstyle(result.output))
        self.assertNotIn("Engine", unstyle(result.output))
        self.assertNotIn("Python taint", unstyle(result.output))
        self.assertFalse(any(finding["engine"] == "taint-v2" for finding in report["findings"]))

    def scan(self, files, *options):
        """Scan files and return the exit code, the plain output, and the JSON report."""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory, "project")
            root.mkdir()
            for name, content in files.items():
                (root / name).write_text(content, encoding="utf-8")
            report = Path(directory, "report.json")
            arguments = ["scan", str(root), "--json-out", str(report), *options]
            result = CliRunner().invoke(cli, arguments)
            data = json.loads(report.read_text(encoding="utf-8")) if report.exists() else None
        return result.exit_code, unstyle(result.output), data

    def test_scan_that_cannot_run_fails(self):
        # "--changed" needs a Git repository.
        code, output, report = self.scan({"app.py": "x = 1\n"}, "--changed", "--fail-on", "HIGH")

        self.assertEqual(code, 2, output)
        self.assertIn("Scan failed: --changed only works in a Git repository", output)
        self.assertIsNone(report)

    def test_report_that_cannot_be_written_fails(self):
        with tempfile.TemporaryDirectory() as directory:
            result = CliRunner().invoke(cli, ["scan", directory, "--sarif", directory])
        self.assertEqual(result.exit_code, 2, result.output)

    def test_engine_errors_are_not_reported_as_a_clean_scan(self):
        with patch("canop.scanner.TaintEngine.find", side_effect=RuntimeError("broken")):
            code, output, _ = self.scan({"app.py": "x = 1\n"})

        self.assertEqual(code, 2, output)
        self.assertIn("Scan failed: broken", output)

    def test_limits_need_something_to_scan(self):
        for files in ({"app.js": "eval(x)\n"}, {"bad.py": "def broken(:\n"}):
            for options, expected in (
                ((), 0),
                (("--fail-on", "LOW"), 2),
                (("--min-score", "0"), 2),
            ):
                with self.subTest(files=files, options=options):
                    code, output, report = self.scan(files, *options)
                    self.assertEqual(code, expected, output)
                    self.assertIsNone(report["security_score"])
                    self.assertNotIn("Security score", output)

    def test_changed_scan_without_changes_passes(self):
        with patch("canop.scanner._get_changed_files", return_value=set()):
            code, output, _ = self.scan(
                {"app.py": "eval(input())\n"}, "--changed", "--fail-on", "LOW"
            )

        self.assertEqual(code, 0, output)
        self.assertIn("No changed Python files were scanned", output)

    def test_limit_applies_to_everything_shown(self):
        files = {"app.py": "eval(input())\n" * 2 + "open(input())\n"}

        _, output, report = self.scan(files, "--limit", "2")
        self.assertEqual(output.count("DANGER"), 2)
        self.assertIn("1 more finding not shown (1 high). Add --all to see all 3.", output)
        self.assertIn("3 in total, 2 shown above. Add --all to see the other one.", output)
        self.assertNotIn("py.open", output)
        self.assertEqual(len(report["findings"]), 3)

        _, output, _ = self.scan(files, "--limit", "2", "--all")
        self.assertEqual(output.count("DANGER"), 3)
        self.assertIn("py.open", output)

        self.assertNotIn("not shown", output)
        self.assertIn("3 in total, all shown above", output)

        code, output, _ = self.scan(files, "--limit", "0")
        self.assertEqual(code, 2)
        self.assertIn("Invalid value for '--limit'", output)

    def test_ten_findings_are_shown_by_default(self):
        for count, shown in ((10, 10), (11, 10)):
            with self.subTest(count=count):
                code, output, report = self.scan(
                    {"app.py": "eval(input())\n" * count}, "--fail-on", "HIGH"
                )
                self.assertEqual(output.count("DANGER"), shown)
                self.assertEqual("1 more finding not shown" in output, count > shown)
                self.assertEqual("+ 1 more place with this problem" in output, count > shown)
                # Limits and reports count every finding.
                self.assertIn(f"Limit failed: {count} findings", output)
                self.assertEqual((code, len(report["findings"])), (1, count))

    def test_verbose_describes_every_engine(self):
        files = {"app.py": "x = 1\n", "bad.py": "def broken(:\n", ".canop.yml": "max_findings: 1\n"}
        for engine, label in (("legacy", "taint"), ("v2", "taint-v2"), ("both", "taint+taint-v2")):
            with self.subTest(engine=engine):
                _, output, _ = self.scan(files, "--verbose", "--taint-engine", engine)
                self.assertIn(f"Engine        : {label}, balanced mode", output)
                self.assertIn("Settings      : from .canop.yml", output)
                self.assertIn("bad.py: could not be parsed", output)
        _, output, _ = self.scan(files)
        self.assertIn("Not analyzed  : 1 file. Add --verbose to see which.", output)
        self.assertNotIn("Engine", output)

    def test_nothing_but_the_report_is_printed(self):
        # Code that is skipped, and code that Python itself warns about.
        branches = "    if flag:\n        value = 1\n    else:\n        value = 2\n" * 700
        files = {
            "bad.py": "def broken(:\n",
            "big.py": f"def generated(flag):\n{branches}    return value\n",
            "style.py": 'PATTERN = "\\d"\n',
        }
        with tempfile.TemporaryDirectory() as directory:
            for name, content in files.items():
                Path(directory, name).write_text(content, encoding="utf-8")
            result = subprocess.run(
                [sys.executable, "-m", "canop.cli", "scan", directory, "--verbose"],
                capture_output=True,
                text=True,
                env={**os.environ, "COLUMNS": "200"},
            )

        self.assertEqual((result.returncode, result.stderr), (0, ""))
        self.assertIn("Not analyzed  : 1 file\n  bad.py: could not be parsed: ", result.stdout)
        self.assertIn(
            "Partly checked: 1 place in the code\n"
            "  big.py:1 generated (too large or complex to check fully)\n",
            result.stdout,
        )
        self.assertNotIn("_skipped", result.stdout)
        self.assertNotIn("SyntaxWarning", result.stdout)

    def test_sections_are_separated_by_one_empty_line(self):
        for source in ("x = 1\n", "eval(input())\n"):
            for options in ((), ("--fail-on", "LOW"), ("--min-confidence", "low")):
                with self.subTest(source=source, options=options):
                    _, output, _ = self.scan({"app.py": source}, *options)
                    self.assertNotIn("\n\n\n", output)
                    self.assertTrue(output.startswith("\nCanoP is scanning"))
                    self.assertTrue(output.endswith("\n\n"))
                    self.assertRegex(output, r"[┘╯]\n\n(Findings|Scanned) ")
                    if source != "x = 1\n":
                        self.assertRegex(output, r"\n\n(JSON report|Next step)")
                    if options[:1] == ("--fail-on",) and source != "x = 1\n":
                        self.assertIn("\n\nLimit failed", output)

    def test_prescriptions_group_findings_by_rule(self):
        with tempfile.TemporaryDirectory() as directory:
            fixes = Path(directory, "fixes.json")
            self.scan(
                {"app.py": "eval(input())\n" * 2 + "open(input())\n"}, "--prescriptions", str(fixes)
            )
            data = json.loads(fixes.read_text(encoding="utf-8"))

        self.assertEqual(data["canop_version"], __version__)
        self.assertEqual(data["total_prescriptions"], 2)
        first = data["prescriptions"][0]
        self.assertEqual(first["rule_id"], "py.eval")
        self.assertEqual([place["line"] for place in first["locations"]], [1, 2])
        self.assertIn("SECURITY FIX REQUIRED: Code injection. An attacker", first["prompt"])
        self.assertIn("app.py:2", first["prompt"])
        self.assertIn("Recommended fix: Never run input as code", first["prompt"])


if __name__ == "__main__":
    unittest.main()
