import ast
import json
import tempfile
import time
import unittest
from pathlib import Path

from canop.taint.engine import TaintEngine
from canop.taint.lattice import Hop, Item, Origin
from canop.taint.python_models import ImportMap
from canop.taint.specs import TaintSpecs
from canop.taint.summaries import (
    FuncSummary,
    SinkHit,
    build_function_summaries,
)


class FunctionSummaryTests(unittest.TestCase):
    def analyze(self, source):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "app.py").write_text(source, encoding="utf-8")
            return TaintEngine().analyze_files(root)

    def test_passthrough_helper_return_reaches_sink(self):
        findings = self.analyze(
            "def identity(value):\n"
            "    return value\n"
            "def handler():\n"
            "    eval(identity(input()))\n"
        )

        self.assertEqual(len(findings), 1)
        self.assertEqual(
            findings[0]["rule_id"], "CANOP-TAINT-CODE-INJECTION"
        )

    def test_helper_sanitizer_is_preserved_and_kind_specific(self):
        correct = self.analyze(
            "import html\n"
            "from flask import render_template_string\n"
            "def safe(value):\n"
            "    return html.escape(value)\n"
            "def handler():\n"
            "    render_template_string(safe(input()))\n"
        )
        wrong = self.analyze(
            "import html\n"
            "def safe(value):\n"
            "    return html.escape(value)\n"
            "def handler():\n"
            "    eval(safe(input()))\n"
        )

        self.assertEqual(correct, [])
        self.assertEqual(
            [item["rule_id"] for item in wrong], ["CANOP-TAINT-CODE-INJECTION"]
        )

    def test_helper_sink_is_reported_at_call_site_with_helper_sink_trace(self):
        source = (
            "import os\n"
            "def run_command(value):\n"
            "    os.system(value)\n"
            "def handler():\n"
            "    run_command(input())\n"
        )
        finding = self.analyze(source)[0]

        self.assertEqual(finding["line"], 5)
        self.assertEqual(finding["sink"], {"kind": "os.system", "line": 3})
        self.assertEqual(finding["trace"][-1]["kind"], "sink")
        self.assertEqual(finding["trace"][-1]["line"], 3)

    def test_two_level_helper_chain_reaches_sink(self):
        findings = self.analyze(
            "import os\n"
            "def sink(value):\n"
            "    os.system(value)\n"
            "def middle(value):\n"
            "    sink(value)\n"
            "def handler():\n"
            "    middle(input())\n"
        )

        self.assertEqual(len(findings), 1)
        summaries = [
            item for item in findings[0]["trace"] if item["kind"] == "summary"
        ]
        self.assertGreaterEqual(len(summaries), 1)
        self.assertEqual(findings[0]["trace"][-1]["line"], 3)

    def test_self_and_class_method_calls_resolve(self):
        findings = self.analyze(
            "import os\n"
            "class Worker:\n"
            "    def execute(self, value):\n"
            "        os.system(value)\n"
            "    def via_self(self, value):\n"
            "        self.execute(value)\n"
            "def handler(worker):\n"
            "    Worker.via_self(worker, input())\n"
            "    Worker.execute(worker, input())\n"
        )

        self.assertEqual(len(findings), 2)
        self.assertEqual([item["line"] for item in findings], [8, 9])

    def test_cls_method_calls_resolve(self):
        findings = self.analyze(
            "import os\n"
            "class Worker:\n"
            "    def dangerous(cls, value):\n"
            "        os.system(value)\n"
            "    def dispatch(cls, value):\n"
            "        cls.dangerous(value)\n"
            "def handler(worker):\n"
            "    Worker.dispatch(worker, input())\n"
        )

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["line"], 8)

    def test_nested_function_call_resolves_lexically(self):
        findings = self.analyze(
            "import os\n"
            "def handler():\n"
            "    def dangerous(value):\n"
            "        os.system(value)\n"
            "    dangerous(input())\n"
        )

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["line"], 5)

    def test_redefined_function_nodes_keep_qualified_name_lookup(self):
        findings = self.analyze(
            "import os\n"
            "def handler():\n"
            "    pass\n"
            "def handler():\n"
            "    os.system(input())\n"
        )

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["line"], 5)

    def test_recursive_and_mutually_recursive_summaries_converge(self):
        findings = self.analyze(
            "def recursive(value, again):\n"
            "    if again:\n"
            "        return recursive(value, False)\n"
            "    return value\n"
            "def left(value, again):\n"
            "    if again:\n"
            "        return right(value, False)\n"
            "    return value\n"
            "def right(value, again):\n"
            "    if again:\n"
            "        return left(value, False)\n"
            "    return value\n"
            "def handler():\n"
            "    eval(recursive(input(), True))\n"
            "    eval(left(input(), True))\n"
        )

        self.assertEqual(len(findings), 2)
        self.assertEqual(
            [item["rule_id"] for item in findings],
            ["CANOP-TAINT-CODE-INJECTION"] * 2,
        )

    def test_keyword_arguments_and_default_values(self):
        findings = self.analyze(
            "def identity(value, fallback='safe'):\n"
            "    return value\n"
            "def handler():\n"
            "    eval(identity(value=input(), fallback='clean'))\n"
            "    eval(identity(fallback='clean'))\n"
        )

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["line"], 4)

    def test_varargs_and_starred_arguments_propagate(self):
        findings = self.analyze(
            "def first(value, *values):\n"
            "    return value\n"
            "def handler():\n"
            "    args = (input(),)\n"
            "    eval(first(*args))\n"
        )

        self.assertEqual(len(findings), 1)

    def test_dynamic_keyword_arguments_propagate_conservatively(self):
        findings = self.analyze(
            "def identity(value):\n"
            "    return value\n"
            "def handler():\n"
            "    values = {'value': input()}\n"
            "    eval(identity(**values))\n"
        )

        self.assertEqual(len(findings), 1)

    def test_constant_return_does_not_inherit_argument_taint(self):
        findings = self.analyze(
            "def constant(value):\n"
            "    return 'safe'\n"
            "def handler():\n"
            "    eval(constant(input()))\n"
        )

        self.assertEqual(findings, [])

    def test_real_source_inside_helper_is_retained(self):
        findings = self.analyze(
            "def source():\n"
            "    return input()\n"
            "def handler():\n"
            "    eval(source())\n"
        )

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["source"]["kind"], "STDIN")

    def test_same_helper_only_reports_tainted_call(self):
        findings = self.analyze(
            "def identity(value):\n"
            "    return value\n"
            "def handler():\n"
            "    eval(identity('constant'))\n"
            "    eval(identity(input()))\n"
        )

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["line"], 5)

    def test_caller_sanitizer_for_wrong_kind_still_reports(self):
        findings = self.analyze(
            "import html\n"
            "import os\n"
            "def run(value):\n"
            "    os.system(value)\n"
            "def handler():\n"
            "    run(html.escape(input()))\n"
        )

        self.assertEqual(len(findings), 1)

    def test_helper_sink_records_neutralization_for_other_kinds(self):
        findings = self.analyze(
            "import sqlite3\n"
            "import html\n"
            "def helper(cursor, value):\n"
            "    cursor.execute(html.escape(value))\n"
            "def handler(cursor):\n"
            "    helper(cursor, input())\n"
        )

        self.assertEqual(len(findings), 1)
        sanitizer = next(
            step for step in findings[0]["trace"] if step["kind"] == "sanitizer"
        )
        self.assertIn("xss", sanitizer["description"])
        self.assertIn("sql", sanitizer["description"])

    def test_all_required_sink_kinds_flow_from_handler_to_helper(self):
        cases = (
            (
                "import sqlite3\n"
                "def helper(cursor, value):\n"
                "    cursor.execute(value)\n"
                "def handler(cursor):\n"
                "    helper(cursor, input())\n",
                "CANOP-TAINT-SQL-INJECTION",
            ),
            (
                "import os\n"
                "def helper(value):\n"
                "    os.system(value)\n"
                "def handler():\n"
                "    helper(input())\n",
                "CANOP-TAINT-COMMAND-INJECTION",
            ),
            (
                "def helper(value):\n"
                "    open(value)\n"
                "def handler():\n"
                "    helper(input())\n",
                "py.open",
            ),
            (
                "import requests\n"
                "def helper(value):\n"
                "    requests.get(value)\n"
                "def handler():\n"
                "    helper(input())\n",
                "py.requests.get",
            ),
        )
        for source, rule_id in cases:
            with self.subTest(rule_id=rule_id):
                findings = self.analyze(source)
                self.assertEqual([item["rule_id"] for item in findings], [rule_id])
                expected_line = 5 if "cursor" in source or "requests" in source else (
                    5 if "import os" in source else 4
                )
                self.assertEqual(findings[0]["line"], expected_line)

    def test_no_duplicate_helper_and_caller_findings(self):
        findings = self.analyze(
            "import os\n"
            "def helper(value):\n"
            "    os.system(value)\n"
            "def handler():\n"
            "    helper(input())\n"
        )

        self.assertEqual(len(findings), 1)

    def test_unresolved_call_keeps_default_taint_propagation(self):
        findings = self.analyze(
            "def handler():\n"
            "    eval(unresolved(input()))\n"
        )

        self.assertEqual(len(findings), 1)

    def test_summary_json_round_trip_and_deterministic_output(self):
        source_item = Item(
            "STDIN",
            Origin("STDIN", "call", 2, 4),
            frozenset({"xss"}),
            (Hop(3, "value", "propagation", 5),),
            True,
        )
        summary = FuncSummary(
            qualname="identity",
            params=["value"],
            has_varargs=False,
            param_to_return={0: frozenset({"xss"})},
            intrinsic_return=frozenset({source_item}),
            param_to_sink={
                0: [
                    SinkHit(
                        "cmd",
                        "test.command",
                        "os.system",
                        4,
                        8,
                        frozenset({"xss"}),
                        (Hop(3, "helper", "summary: via helper()", 2),),
                    )
                ]
            },
        )

        serialized = summary.to_json()
        self.assertEqual(FuncSummary.from_json(serialized), summary)
        self.assertEqual(json.loads(serialized), json.loads(summary.to_json()))
        self.assertEqual(FuncSummary.from_json(json.loads(serialized)), summary)

    def test_function_summary_limits_sink_claims_per_parameter(self):
        source = (
            "import os\n"
            "def helper(value):\n"
            + "".join("    os.system(value)\n" for _ in range(10))
        )
        module = ast.parse(source)
        specs = TaintSpecs.load(Path(__file__).parents[2] / "canop" / "rules")
        summaries = build_function_summaries(module, specs)

        self.assertLessEqual(len(summaries.summaries["helper"].param_to_sink[0]), 8)

    def test_summary_traces_show_at_most_three_summary_hops(self):
        findings = self.analyze(
            "import os\n"
            "def sink(value):\n"
            "    os.system(value)\n"
            "def three(value):\n"
            "    sink(value)\n"
            "def two(value):\n"
            "    three(value)\n"
            "def one(value):\n"
            "    two(value)\n"
            "def handler():\n"
            "    one(input())\n"
        )

        self.assertEqual(len(findings), 1)
        count = sum(item["kind"] == "summary" for item in findings[0]["trace"])
        self.assertLessEqual(count, 3)

    def test_large_file_summaries_complete_under_one_second(self):
        source = "".join(
            f"def helper_{index}(value):\n    return value\n"
            for index in range(500)
        )
        module = ast.parse(source)
        specs = TaintSpecs.load(Path(__file__).parents[2] / "canop" / "rules")
        started = time.monotonic()
        summaries = build_function_summaries(
            module, specs, import_map=ImportMap.build(module)
        )
        elapsed = time.monotonic() - started

        self.assertEqual(len(summaries.summaries), 500)
        self.assertLess(elapsed, 1.0)


if __name__ == "__main__":
    unittest.main()
