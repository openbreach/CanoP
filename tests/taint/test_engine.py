import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from click import unstyle
from click.testing import CliRunner

from canop.cli import cli
from canop.taint.cfg import CFGBuilder
from canop.taint.engine import TaintEngine


class TaintEngineTests(unittest.TestCase):
    def analyze(self, source, mode="balanced"):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "app.py").write_text(source, encoding="utf-8")
            return TaintEngine(mode).analyze_files(root)

    def test_scans_module_nested_and_async_method_scopes(self):
        source = (
            "import os\n"
            "def outer():\n"
            "    def nested():\n"
            "        os.system(input())\n"
            "    return nested\n"
            "class Worker:\n"
            "    async def run(self):\n"
            "        os.system(input())\n"
            "os.system(input())\n"
        )

        findings = self.analyze(source)

        self.assertEqual(len(findings), 3)
        self.assertEqual(
            [finding["line"] for finding in findings],
            [4, 8, 9],
        )
        self.assertTrue(all(finding["engine"] == "taint-v2" for finding in findings))

    def test_legacy_finding_shape_source_location_and_trace(self):
        finding = self.analyze(
            "import os\ncommand = input()\nos.system(command)\n"
        )[0]

        self.assertEqual(
            set(finding),
            {
                "rule_id",
                "path",
                "line",
                "col",
                "severity",
                "confidence",
                "category",
                "message",
                "snippet",
                "cwe",
                "fix_hint",
                "source",
                "sink",
                "trace",
                "engine",
                "taint_mode",
            },
        )
        self.assertEqual(finding["source"], {"kind": "STDIN", "line": 2})
        self.assertEqual(finding["sink"], {"kind": "os.system", "line": 3})
        self.assertEqual(finding["trace"][0]["kind"], "source")
        self.assertEqual(finding["trace"][-1]["kind"], "sink")
        self.assertTrue(
            all(
                {"kind", "description", "line", "variable"}.issubset(step)
                for step in finding["trace"]
            )
        )
        self.assertEqual(finding["col"], 1)

    def test_reports_shortest_trace_and_all_source_labels(self):
        source = (
            "import os, sys\n"
            "value = input()\n"
            "os.system(value + sys.argv[1])\n"
        )

        findings = self.analyze(source)

        self.assertEqual(len(findings), 1)
        finding = findings[0]
        self.assertIn("2 taint labels", finding["message"])
        self.assertEqual(finding["trace"][0]["variable"], "ARGV")
        self.assertEqual(finding["trace"][0]["line"], 3)
        self.assertEqual(
            finding["trace"][0]["col"],
            source.splitlines()[2].index("sys.argv") + 1,
        )

    def test_multiple_hits_with_same_label_report_a_single_label(self):
        findings = self.analyze(
            "import os\nos.system(input() + input())\n"
        )

        self.assertEqual(len(findings), 1)
        finding = findings[0]
        self.assertIn("1 taint label", finding["message"])

    def test_sanitizer_for_other_sink_kind_is_reported_in_trace_and_message(self):
        finding = self.analyze(
            "import html\nimport sqlite3\n"
            "def run(cursor):\n"
            "    cursor.execute(html.escape(input()))\n"
        )[0]

        sanitizer = next(
            step for step in finding["trace"] if step["kind"] == "sanitizer"
        )
        self.assertIn("xss", sanitizer["description"])
        self.assertIn("sql", sanitizer["description"])
        self.assertIn("escaped for xss", finding["message"].lower())

    def test_trace_includes_loop_and_unpack_bindings(self):
        loop_finding = self.analyze(
            "import os\n"
            "def run():\n"
            "    values = [input()]\n"
            "    for command in values:\n"
            "        os.system(command)\n"
        )[0]
        unpack_finding = self.analyze(
            "import os\n"
            "def run():\n"
            "    command, other = input().split()\n"
            "    os.system(command)\n"
        )[0]

        self.assertIn(
            "for iteration",
            [step["note"] for step in loop_finding["trace"]],
        )
        self.assertIn(
            "unpack",
            [step["note"] for step in unpack_finding["trace"]],
        )

    def test_cli_renders_source_to_sink_trace_with_snippets(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "app.py").write_text(
                "import os\nvalue = input()\nos.system(value)\n",
                encoding="utf-8",
            )
            with patch("canop.semgrep_engine.is_semgrep_available", return_value=False):
                result = CliRunner().invoke(
                    cli,
                    ["scan", str(root), "--taint-engine", "v2"],
                )

        self.assertEqual(result.exit_code, 0, result.output)
        self.assertIn("Trace #1: source -> sink", result.output)
        self.assertIn("value = input()", result.output)
        self.assertIn("os.system(value)", result.output)

    def test_cli_trace_block_is_limited_to_twelve_lines(self):
        source = "\n".join(
            [
                "import os",
                "value = input()",
                *("value = value + 'x'" for _ in range(12)),
                "os.system(value)",
            ]
        )
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "app.py").write_text(source, encoding="utf-8")
            sarif_path = root / "trace.sarif"
            with patch("canop.semgrep_engine.is_semgrep_available", return_value=False):
                result = CliRunner().invoke(
                    cli,
                    [
                        "scan",
                        str(root),
                        "--taint-engine",
                        "v2",
                        "--sarif",
                        str(sarif_path),
                    ],
                )
            sarif = json.loads(sarif_path.read_text(encoding="utf-8"))

        self.assertEqual(result.exit_code, 0, result.output)
        lines = result.output.splitlines()
        start = next(index for index, line in enumerate(lines) if "Trace #1:" in line)
        end = next(
            (index for index in range(start, len(lines)) if not lines[index].strip()),
            len(lines),
        )
        self.assertLessEqual(end - start, 12)
        taint_result = next(
            item
            for item in sarif["runs"][0]["results"]
            if item.get("codeFlows")
        )
        flow_locations = taint_result["codeFlows"][0]["threadFlows"][0]["locations"]
        self.assertEqual(len(flow_locations), 12)
        self.assertTrue(
            all(
                location["location"]["physicalLocation"]["region"]["startLine"]
                >= 1
                for location in flow_locations
            )
        )

    def test_modes_and_low_confidence_sources(self):
        source = (
            "import os\n"
            "value = os.environ['UNTRUSTED']\n"
            "eval(value)\n"
        )

        self.assertEqual(self.analyze(source, "balanced"), [])
        deep = self.analyze(source, "deep")
        self.assertEqual(len(deep), 1)
        self.assertEqual(deep[0]["confidence"], "LOW")
        self.assertEqual(deep[0]["taint_mode"], "deep")
        self.assertEqual(self.analyze(source, "fast"), [])

    def test_changed_files_normalize_separators_and_respect_ignores(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / ".canopignore").write_text("ignored.py\n", encoding="utf-8")
            for name in (
                "folder/changed.py",
                "unchanged.py",
                "ignored.py",
                ".git/hidden.py",
                ".venv/site.py",
                "venv/site.py",
                "__pycache__/cached.py",
                "build/generated.py",
                "dist/bundled.py",
                "node_modules/package.py",
            ):
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(
                    "import os\nos.system(input())\n",
                    encoding="utf-8",
                )

            findings = TaintEngine().analyze_files(
                root,
                changed_files={"folder\\changed.py", "ignored.py"},
            )

        self.assertEqual([finding["path"] for finding in findings], ["folder/changed.py"])

    def test_syntax_error_file_does_not_abort_scan(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "bad.py").write_text("def broken(:\n", encoding="utf-8")
            (root / "good.py").write_text(
                "eval(input())\n",
                encoding="utf-8",
            )

            with self.assertLogs("canop.taint.engine", level="WARNING") as logs:
                findings = TaintEngine().analyze_files(root)

        self.assertEqual([finding["path"] for finding in findings], ["good.py"])
        self.assertTrue(any("analysis_skipped bad.py:" in message for message in logs.output))

    def test_scope_exception_is_logged_and_later_functions_are_analyzed(self):
        original_build = CFGBuilder.build

        def build_with_failure(builder, scope):
            if getattr(scope, "name", None) == "broken":
                raise RuntimeError("test-only function failure")
            return original_build(builder, scope)

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "app.py").write_text(
                "import os\n"
                "def broken():\n"
                "    os.system(input())\n"
                "def works():\n"
                "    os.system(input())\n",
                encoding="utf-8",
            )
            with patch("canop.taint.engine.CFGBuilder.build", new=build_with_failure):
                with self.assertLogs("canop.taint.engine", level="WARNING") as logs:
                    findings = TaintEngine().analyze_files(root)

        self.assertEqual([finding["line"] for finding in findings], [5])
        self.assertTrue(
            any("analysis_skipped app.py:2: test-only function failure" in message
                for message in logs.output)
        )

    def test_oversized_cfg_is_skipped_without_losing_other_functions(self):
        branches = "".join(
            "    if flag:\n        value = 'safe'\n    else:\n        value = 'safe'\n"
            for _ in range(700)
        )
        source = (
            "import os\n"
            "def safe_function():\n"
            "    os.system(input())\n"
            "def generated(flag):\n"
            f"{branches}"
            "    return None\n"
        )
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "generated.py").write_text(source, encoding="utf-8")

            with self.assertLogs("canop.taint.engine", level="WARNING") as logs:
                findings = TaintEngine().analyze_files(root)

        self.assertEqual([finding["line"] for finding in findings], [3])
        self.assertTrue(
            any("analysis_skipped generated.py:" in message for message in logs.output)
        )

    def test_finding_order_is_deterministic_across_three_runs(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "source"
            root.mkdir()
            report_path = root.parent / "report.json"
            (root / "z.py").write_text(
                "import os\nos.system(input())\n", encoding="utf-8"
            )
            (root / "a.py").write_text(
                "eval(input())\nexec(input())\n", encoding="utf-8"
            )
            outputs = []
            with patch(
                "canop.semgrep_engine.is_semgrep_available",
                return_value=False,
            ):
                for _ in range(3):
                    result = CliRunner().invoke(
                        cli,
                        [
                            "scan",
                            str(root),
                            "--taint-engine",
                            "v2",
                            "--json-out",
                            str(report_path),
                        ],
                    )
                    self.assertEqual(result.exit_code, 0, result.output)
                    report = json.loads(report_path.read_text(encoding="utf-8"))
                    outputs.append(
                        [
                            (finding["path"], finding["line"], finding["col"], finding["rule_id"])
                            for finding in report["findings"]
                            if finding["engine"] == "taint-v2"
                        ]
                    )

        self.assertEqual(outputs[0], outputs[1])
        self.assertEqual(outputs[1], outputs[2])
        self.assertEqual(
            [item[0] for item in outputs[0]],
            ["a.py", "a.py", "z.py"],
        )

    def test_cli_scans_thirty_vulnerable_and_safe_pairs_and_exports_valid_shapes(self):
        source_cases = (
            ("input()", ""),
            ("sys.argv[1]", "import sys"),
            ("sys.stdin.read()", "import sys"),
            ("request.args.get('q')", "from flask import request"),
            ("request.form.get('q')", "from flask import request"),
        )
        sink_cases = (
            ("eval(value)", ""),
            ("os.system(value)", "import os"),
            ("cursor.execute(value)", "import sqlite3"),
            ("open(value)", ""),
            ("requests.get(value)", "import requests"),
            ("render_template_string(value)", "from flask import render_template_string"),
        )

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            fixtures = root / "fixtures"
            fixtures.mkdir()
            for index, (source_expr, source_import) in enumerate(source_cases):
                for sink_index, (sink_call, sink_import) in enumerate(sink_cases):
                    pair = index * len(sink_cases) + sink_index
                    imports = sorted(
                        set(filter(None, (source_import, sink_import)))
                    )
                    prefix = "".join(f"{item}\n" for item in imports)
                    signature = "def run(cursor):\n"
                    vulnerable = (
                        f"{prefix}{signature}"
                        f"    value = {source_expr}\n"
                        f"    {sink_call}\n"
                    )
                    safe = (
                        f"{prefix}{signature}"
                        "    value = 'constant'\n"
                        f"    {sink_call}\n"
                    )
                    (fixtures / f"vuln_{pair:02}.py").write_text(
                        vulnerable, encoding="utf-8"
                    )
                    (fixtures / f"safe_{pair:02}.py").write_text(
                        safe, encoding="utf-8"
                    )
            json_path = root / "report.json"
            sarif_path = root / "report.sarif"

            with patch("canop.semgrep_engine.is_semgrep_available", return_value=False):
                result = CliRunner().invoke(
                    cli,
                    [
                        "scan",
                        str(fixtures),
                        "--taint-engine",
                        "v2",
                        "--json-out",
                        str(json_path),
                        "--sarif",
                        str(sarif_path),
                    ],
                )
            self.assertEqual(result.exit_code, 0, result.output)
            report = json.loads(json_path.read_text(encoding="utf-8"))
            sarif = json.loads(sarif_path.read_text(encoding="utf-8"))

        self.assertEqual(unstyle(result.output).count("taint engine v2 (beta)"), 1)
        self.assertIn("findings", report)
        self.assertIn("severity_counts", report)
        v2_findings = [
            item for item in report["findings"] if item["engine"] == "taint-v2"
        ]
        self.assertEqual(len(v2_findings), 30)
        required_keys = {
            "rule_id",
            "path",
            "line",
            "col",
            "severity",
            "confidence",
            "category",
            "message",
            "snippet",
            "cwe",
            "fix_hint",
            "source",
            "sink",
            "trace",
            "engine",
            "taint_mode",
        }
        for finding in v2_findings:
            self.assertTrue(required_keys.issubset(finding))
            self.assertEqual(finding["engine"], "taint-v2")
            self.assertIsInstance(finding["trace"], list)
            self.assertGreaterEqual(len(finding["trace"]), 2)
            self.assertEqual(finding["trace"][0]["kind"], "source")
            self.assertEqual(finding["trace"][-1]["kind"], "sink")
            self.assertTrue(
                all(
                    {"kind", "description", "line", "variable"}.issubset(step)
                    for step in finding["trace"]
                )
            )
            self.assertIn(finding["path"], {
                f"vuln_{index:02}.py" for index in range(30)
            })
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertTrue(sarif["$schema"].endswith("sarif-schema-2.1.0.json"))
        self.assertEqual(len(sarif["runs"]), 1)
        sarif_run = sarif["runs"][0]
        driver = sarif_run["tool"]["driver"]
        self.assertEqual(driver["name"], "CanoP")
        self.assertIsInstance(driver["rules"], list)
        rule_ids = {rule["id"] for rule in driver["rules"]}
        sarif_results = sarif_run["results"]
        for item in sarif_results:
            self.assertIn("ruleId", item)
            self.assertIn(item["ruleId"], rule_ids)
            self.assertIn("message", item)
            self.assertIn("level", item)
            self.assertIn("engine", item["properties"])
            location = item["locations"][0]["physicalLocation"]
            self.assertIn("uri", location["artifactLocation"])
            self.assertIsInstance(location["region"]["startLine"], int)
        self.assertEqual(
            sum(
                item["properties"]["engine"] == "taint-v2"
                for item in sarif_results
            ),
            30,
        )
        first_flow = next(
            item
            for item in sarif_results
            if item["properties"]["engine"] == "taint-v2"
        )["codeFlows"][0]["threadFlows"][0]["locations"]
        self.assertEqual(first_flow[0]["location"]["message"]["text"], "Source: STDIN")
        self.assertEqual(first_flow[-1]["location"]["message"]["text"], "Sink: eval")
        self.assertTrue(
            all(
                "physicalLocation" in thread_location["location"]
                for thread_location in first_flow
            )
        )


    def test_cli_fail_on_high_uses_v2_findings(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "app.py").write_text(
                "import sqlite3\n"
                "def run(cursor):\n"
                "    cursor.execute(input())\n",
                encoding="utf-8",
            )
            with patch("canop.semgrep_engine.is_semgrep_available", return_value=False):
                result = CliRunner().invoke(
                    cli,
                    ["scan", str(root), "--taint-engine", "v2", "--fail-on", "HIGH"],
                )

        self.assertEqual(result.exit_code, 1, result.output)
        self.assertIn(
            "found HIGH finding (--fail-on HIGH)",
            unstyle(result.output),
        )


if __name__ == "__main__":
    unittest.main()
