import ast
import unittest
from pathlib import Path

from canop.taint.cfg import CFGBuilder
from canop.taint.solver import Solver
from canop.taint.specs import SinkSpec, TaintSpecs
from canop.taint.transfer import (
    TransferContext,
    collect_findings,
    eval_expr,
    transfer_node,
)


RULES_DIR = Path(__file__).parents[2] / "canop" / "rules"
SPECS = TaintSpecs.load(RULES_DIR)


def analyze(source, specs=SPECS):
    module = ast.parse(source)
    function = next(
        node for node in module.body if isinstance(node, ast.FunctionDef)
    )
    context = TransferContext.from_module(module, function, specs)
    cfg = CFGBuilder().build(function)
    entry_envs = Solver(
        cfg, lambda node, env: transfer_node(node, env, context)
    ).solve()
    return collect_findings(cfg, entry_envs, context)


class TransferTests(unittest.TestCase):
    def test_sink_classes_have_vulnerable_and_safe_cases(self):
        cases = (
            (
                "code",
                "def f():\n    eval(input())\n",
                ["py.eval"],
                "def f():\n    eval('literal')\n",
                [],
            ),
            (
                "cmd",
                "import os\ndef f():\n    os.system(input())\n",
                ["py.system"],
                "import os\ndef f():\n    os.system('echo safe')\n",
                [],
            ),
            (
                "sql",
                "import sqlite3\ndef f(cursor):\n    cursor.execute(input())\n",
                ["py.sql.execute"],
                "import sqlite3\ndef f(cursor):\n"
                "    cursor.execute('SELECT * FROM users WHERE id = ?', (input(),))\n",
                [],
            ),
            (
                "path",
                "def f():\n    open(input())\n",
                ["py.open"],
                "def f():\n    open('static.txt')\n",
                [],
            ),
            (
                "ssrf",
                "import requests\ndef f():\n    requests.get(input())\n",
                ["py.requests.get"],
                "import requests\ndef f():\n    requests.get('https://example.test')\n",
                [],
            ),
            (
                "xss",
                "from flask import render_template_string\n"
                "def f():\n    render_template_string(input())\n",
                ["flask.render_template_string"],
                "from flask import render_template_string\n"
                "def f():\n    render_template_string('constant')\n",
                [],
            ),
            (
                "deser",
                "import pickle\ndef f():\n    pickle.loads(input())\n",
                ["py.pickle"],
                "import pickle\ndef f():\n    pickle.loads(b'constant')\n",
                [],
            ),
            (
                "redirect",
                "from flask import redirect, request\n"
                "def f():\n    redirect(request.args.get('next'))\n",
                ["flask.redirect"],
                "from flask import redirect\n"
                "def f():\n    redirect('/home')\n",
                [],
            ),
        )
        for kind, vulnerable, expected, safe, safe_expected in cases:
            with self.subTest(kind=kind, case="vulnerable"):
                self.assertEqual(
                    [finding.rule_id for finding in analyze(vulnerable)],
                    expected,
                )
            with self.subTest(kind=kind, case="safe"):
                self.assertEqual(
                    [finding.rule_id for finding in analyze(safe)],
                    safe_expected,
                )

    def test_expression_propagation_formats_and_concatenation(self):
        cases = (
            "value = f'{input()}'\n    eval(value)\n",
            "value = '%s' % input()\n    eval(value)\n",
            "value = '{}'.format(input())\n    eval(value)\n",
            "value = 'prefix' + input()\n    eval(value)\n",
            "value = input() + 'suffix'\n    eval(value)\n",
        )
        for body in cases:
            with self.subTest(body=body):
                self.assertEqual(
                    [item.rule_id for item in analyze("def f():\n    " + body)],
                    ["py.eval"],
                )

    def test_unpack_augmented_assignment_loop_and_conditional(self):
        cases = (
            "value, other = input(), 'safe'\n    eval(value)\n",
            "value = 'safe'\n    value += input()\n    eval(value)\n",
            "value = 'safe'\n    for _ in range(2):\n"
            "        value += input()\n    eval(value)\n",
            "value = input() if flag else 'safe'\n    eval(value)\n",
        )
        for body in cases:
            with self.subTest(body=body):
                source = "def f(flag=False):\n    " + body
                self.assertEqual(
                    [item.rule_id for item in analyze(source)],
                    ["py.eval"],
                )

    def test_walrus_assignment_reaches_sink(self):
        findings = analyze("def f():\n    eval(value := input())\n")

        self.assertEqual([item.rule_id for item in findings], ["py.eval"])

    def test_walrus_in_earlier_argument_reaches_later_nested_sink(self):
        findings = analyze(
            "def f():\n    consume(value := input(), eval(value))\n"
        )

        self.assertEqual([item.rule_id for item in findings], ["py.eval"])

    def test_comparison_result_does_not_inherit_operand_taint(self):
        findings = analyze(
            "def f():\n    value = input() == 'expected'\n    eval(value)\n"
        )

        self.assertEqual(findings, [])

    def test_all_sanitizer_clears_taint(self):
        findings = analyze("def f():\n    eval(int(input()))\n")

        self.assertEqual(findings, [])

    def test_shadowed_cast_and_unimported_sanitizer_do_not_clear_taint(self):
        shadowed_builtin = analyze(
            "def f(int):\n    eval(int(input()))\n"
        )
        shadowed_module = analyze(
            "def f(html):\n    eval(html.escape(input()))\n"
        )

        self.assertEqual(
            [finding.rule_id for finding in shadowed_builtin], ["py.eval"]
        )
        self.assertEqual(
            [finding.rule_id for finding in shadowed_module], ["py.eval"]
        )

    def test_html_escape_only_neutralizes_xss(self):
        source = (
            "import html\n"
            "import sqlite3\n"
            "from flask import render_template_string\n"
            "def f(cursor):\n"
            "    value = input()\n"
            "    safe_html = html.escape(value)\n"
            "    render_template_string(safe_html)\n"
            "    cursor.execute(safe_html)\n"
        )

        self.assertEqual(
            [finding.rule_id for finding in analyze(source)],
            ["py.sql.execute"],
        )

    def test_aliased_imports_resolve_source_and_sink(self):
        source = (
            "import os as operating_system\n"
            "from sys import argv as arguments\n"
            "def f():\n"
            "    operating_system.system(arguments[1])\n"
        )

        self.assertEqual(
            [finding.rule_id for finding in analyze(source)],
            ["py.system"],
        )

    def test_unimported_request_name_is_not_a_source(self):
        findings = analyze("def f(request):\n    eval(request.args)\n")

        self.assertEqual(findings, [])

    def test_open_result_and_read_method_are_not_sources(self):
        findings = analyze(
            "def f():\n    handle = open('static.txt')\n"
            "    eval(handle.read())\n"
        )

        self.assertEqual(findings, [])

    def test_loop_fixpoint_emits_one_finding_per_sink(self):
        findings = analyze(
            "def f(flag):\n    value = input()\n"
            "    while flag:\n        eval(value)\n"
        )

        self.assertEqual([finding.rule_id for finding in findings], ["py.eval"])

    def test_nested_lambda_body_is_not_checked(self):
        findings = analyze(
            "def f():\n    callback = lambda: eval(input())\n"
            "    return callback\n"
        )

        self.assertEqual(findings, [])

    def test_subprocess_condition_distinguishes_shell_and_argument_lists(self):
        safe = analyze(
            "import subprocess\ndef f():\n"
            "    subprocess.run(['echo', input()])\n"
        )
        unsafe = analyze(
            "import subprocess\ndef f():\n"
            "    subprocess.run(['echo', input()], shell=True)\n"
        )

        self.assertEqual(safe, [])
        self.assertEqual(
            [finding.rule_id for finding in unsafe],
            ["py.subprocess.run"],
        )

    def test_yaml_safe_loader_is_not_reported(self):
        findings = analyze(
            "import yaml\ndef f():\n"
            "    yaml.load(input(), Loader=yaml.SafeLoader)\n"
        )

        self.assertEqual(findings, [])

    def test_attribute_and_subscript_assignment_weakly_update_base(self):
        cases = (
            "obj.value = input()\n    eval(obj.value)\n",
            "obj.inner.value = input()\n    eval(obj.inner.value)\n",
            "obj['value'] = input()\n    eval(obj['value'])\n",
        )
        for body in cases:
            with self.subTest(body=body):
                findings = analyze("def f(obj):\n    " + body)
                self.assertEqual(
                    [item.rule_id for item in findings], ["py.eval"]
                )

    def test_annassign_delete_forbind_withenter_and_exceptbind(self):
        cases = (
            (
                "value: str = input()\n    eval(value)\n",
                ["py.eval"],
            ),
            (
                "value = input()\n    del value\n    eval(value)\n",
                [],
            ),
            (
                "for item in [input()]:\n        eval(item)\n",
                ["py.eval"],
            ),
            (
                "with input() as item:\n        eval(item)\n",
                ["py.eval"],
            ),
            (
                "try:\n        pass\n    except Exception as error:\n"
                "        eval(error)\n",
                [],
            ),
        )
        for body, expected in cases:
            with self.subTest(body=body):
                findings = analyze("def f():\n    " + body)
                self.assertEqual(
                    [finding.rule_id for finding in findings], expected
                )

    def test_any_sink_argument_includes_keyword_values(self):
        custom = SinkSpec(
            "test.keyword",
            "dangerous",
            "any",
            "code",
            "HIGH",
            "CWE-95",
        )
        specs = TaintSpecs(
            SPECS.sources,
            SPECS.sinks + (custom,),
            SPECS.sanitizers,
        )

        findings = analyze(
            "def f():\n    dangerous(value=input())\n",
            specs,
        )

        self.assertEqual([finding.rule_id for finding in findings], ["test.keyword"])

    def test_attribute_source_match_precedes_base_taint(self):
        findings = analyze(
            "import sys\ndef f():\n    eval(sys.argv[1])\n"
        )

        self.assertEqual([item.rule_id for item in findings], ["py.eval"])

    def test_source_has_origin_and_trace_to_sink(self):
        finding = analyze("def f():\n    value = input()\n    eval(value)\n")[0]

        self.assertEqual(finding.hits[0].origin.line, 2)
        self.assertEqual(finding.trace[-1].note, "sink")


if __name__ == "__main__":
    unittest.main()
