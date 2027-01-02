import tempfile
import unittest
from pathlib import Path

import yaml
from click import unstyle
from click.testing import CliRunner

from canop.cli import _DEFAULT_CANOP_YML, _DEFAULT_CANOPIGNORE, cli
from canop.config import Config, ConfigError, load_config

MEDIUM = (
    "from flask import redirect, request\nredirect(request.args['next'])\n"  # Score 89, grade B.
)
HIGH = "open(input())\n"  # Score 79, grade C.


class LoadConfigTests(unittest.TestCase):
    def load(self, text):
        with tempfile.TemporaryDirectory() as directory:
            Path(directory, ".canop.yml").write_text(text, encoding="utf-8")
            return load_config(Path(directory))

    def test_missing_or_empty_file_sets_no_limits(self):
        with tempfile.TemporaryDirectory() as directory:
            self.assertEqual(load_config(Path(directory)), Config())
        self.assertEqual(self.load("# nothing yet\n"), Config())

    def test_all_settings(self):
        config = self.load(
            "min_grade: a+\nfail_on: [critical, MEDIUM]\nignore: [docs/, '*.gen.py']\n"
            "max_findings: 3\n"
        )
        self.assertEqual(config, Config("A+", "MEDIUM", ("docs/", "*.gen.py"), 3))
        self.assertEqual(self.load("fail_on: HIGH\n").fail_on, "HIGH")

    def test_mistakes_are_reported(self):
        for text, message in (
            ("min_grade: E\n", "min_grade accepts A\\+, A, B, C, D, F"),
            ("fail_on: [SEVERE]\n", "fail_on accepts CRITICAL, HIGH, MEDIUM, LOW"),
            ("fail_on: [1]\n", "fail_on must be a list"),
            ("max_findings: -1\n", "max_findings must be 0 or a positive number"),
            ("max_findings: yes\n", "max_findings must be 0 or a positive number"),
            ("ignores: [docs]\n", "unknown settings: ignores"),
            ("- docs\n", "must contain settings"),
            ("min_grade: [\n", "not valid YAML"),
        ):
            with self.subTest(text=text):
                with self.assertRaisesRegex(ConfigError, message):
                    self.load(text)


class LimitTests(unittest.TestCase):
    def scan(self, source, config="", *options, name="app.py"):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory, name)
            path.parent.mkdir(exist_ok=True)
            path.write_text(source, encoding="utf-8")
            if config:
                Path(directory, ".canop.yml").write_text(config, encoding="utf-8")
            result = CliRunner().invoke(cli, ["scan", directory, *options])
        return result.exit_code, " ".join(unstyle(result.output).split())

    def test_settings_decide_the_exit_code(self):
        for source, config, options, expected in (
            (HIGH, "", (), 0),
            (HIGH, "fail_on: [HIGH]\n", (), 1),
            (HIGH, "fail_on: [CRITICAL]\n", (), 0),
            (MEDIUM, "fail_on: [CRITICAL, HIGH]\n", (), 0),
            (HIGH, "min_grade: B\n", (), 1),
            (HIGH, "min_grade: C\n", (), 0),
            (MEDIUM, "min_grade: B\n", (), 0),
            (HIGH * 2, "max_findings: 1\n", (), 1),
            (HIGH * 2, "max_findings: 2\n", (), 0),
            (HIGH * 2, "max_findings: 0\n", (), 0),
            # Options replace the matching setting.
            (HIGH, "fail_on: [HIGH]\n", ("--fail-on", "critical"), 0),
            (HIGH, "min_grade: A+\n", ("--min-score", "79"), 0),
            (HIGH, "min_grade: F\n", ("--min-score", "80"), 1),
            (HIGH, "min_grade: A+\n", ("--fail-on", "CRITICAL"), 1),
        ):
            with self.subTest(source=source, config=config, options=options):
                code, output = self.scan(source, config, *options)
                self.assertEqual(code, expected, output)
                self.assertEqual("Limit failed" in output, expected == 1)

    def test_invalid_settings_stop_the_scan(self):
        code, output = self.scan(HIGH, "min_grade: Z\n")

        self.assertEqual(code, 2, output)
        self.assertIn("Scan failed: .canop.yml: min_grade accepts", output)

    def test_hidden_findings_do_not_pass_silently(self):
        code, output = self.scan(HIGH, "fail_on: [HIGH]\n", name="tests/test_app.py")
        self.assertEqual(code, 0, output)
        self.assertIn("Left out : 1 less certain finding (1 high).", output)
        self.assertIn("1 less certain finding at HIGH or above not counted", output)

        arguments = ("--min-confidence", "low")
        code, output = self.scan(HIGH, "fail_on: [HIGH]\n", *arguments, name="tests/test_app.py")
        self.assertEqual(code, 1, output)


class InitTests(unittest.TestCase):
    def test_created_files_are_used_by_the_scan(self):
        runner = CliRunner()
        with runner.isolated_filesystem():
            self.assertEqual(runner.invoke(cli, ["init"]).exit_code, 0)
            self.assertEqual(
                load_config(Path(".")), Config(min_grade="B", fail_on="HIGH", ignore=("docs/**",))
            )
            for name in ("docs/conf.py", "a/fixtures/data.py", "vendor/lib.py", "api_pb2.py"):
                Path(name).parent.mkdir(parents=True, exist_ok=True)
                Path(name).write_text(HIGH, encoding="utf-8")
            Path("app.py").write_text("x = 1\n", encoding="utf-8")
            clean = runner.invoke(cli, ["scan", "."])
            Path("app.py").write_text(HIGH, encoding="utf-8")
            failed = runner.invoke(cli, ["scan", "."])
            again = runner.invoke(cli, ["init"])

        self.assertEqual(clean.exit_code, 0, clean.output)
        self.assertIn("Ignored       : 4 files", unstyle(clean.output))
        self.assertEqual(failed.exit_code, 1, failed.output)
        self.assertIn("already exists", unstyle(again.output))

    def test_templates_describe_every_setting(self):
        self.assertEqual(set(yaml.safe_load(_DEFAULT_CANOP_YML)), set(Config.__dataclass_fields__))
        self.assertNotRegex(_DEFAULT_CANOPIGNORE, r"\.js|\.lock|package")


if __name__ == "__main__":
    unittest.main()
