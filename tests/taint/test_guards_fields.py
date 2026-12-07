import ast
import tempfile
import unittest
from pathlib import Path

from canop.taint.cfg import CFGBuilder
from canop.taint.engine import TaintEngine
from canop.taint.solver import Solver
from canop.taint.specs import TaintSpecs
from canop.taint.transfer import TransferContext, transfer_node


RULES_DIR = Path(__file__).parents[2] / "canop" / "rules"
SPECS = TaintSpecs.load(RULES_DIR)


def analyze(source, mode="balanced"):
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        (root / "app.py").write_text(source, encoding="utf-8")
        return TaintEngine(mode).analyze_files(root)


def rule_ids(source):
    legacy_ids = {
        "CANOP-TAINT-CODE-INJECTION": "py.eval",
        "CANOP-TAINT-COMMAND-INJECTION": "py.system",
        "CANOP-TAINT-SQL-INJECTION": "py.sql.execute",
    }
    return [
        legacy_ids.get(finding["rule_id"], finding["rule_id"])
        for finding in analyze(source)
    ]


class GuardTests(unittest.TestCase):
    def test_allowlist_and_early_return_refine_only_validated_edges(self):
        safe = (
            "import os\n"
            "ALLOWED = ('start', 'stop')\n"
            "def run():\n"
            "    value = input()\n"
            "    if value not in ALLOWED:\n"
            "        return\n"
            "    os.system(value)\n"
        )
        unsafe_edge = (
            "import os\n"
            "ALLOWED = ('start', 'stop')\n"
            "def run():\n"
            "    value = input()\n"
            "    if value not in ALLOWED:\n"
            "        os.system(value)\n"
        )

        self.assertEqual(rule_ids(safe), [])
        self.assertEqual(rule_ids(unsafe_edge), ["py.system"])

    def test_literal_collections_and_module_level_collection_constants(self):
        for expression in (
            "('start', 'stop')",
            "['start', 'stop']",
            "{'start', 'stop'}",
            "{'start': 1, 'stop': 2}",
            "frozenset(('start', 'stop'))",
        ):
            with self.subTest(expression=expression):
                source = (
                    "import os\n"
                    f"ALLOWED = {expression}\n"
                    "def run():\n"
                    "    value = input()\n"
                    "    if value in ALLOWED:\n"
                    "        os.system(value)\n"
                )
                self.assertEqual(rule_ids(source), [])

    def test_user_controlled_allowlist_does_not_validate(self):
        source = (
            "import os\n"
            "def run():\n"
            "    allowed = input()\n"
            "    value = input()\n"
            "    if value in allowed:\n"
            "        os.system(value)\n"
        )

        self.assertEqual(rule_ids(source), ["py.system"])

    def test_module_allowlist_shadowed_by_local_collection_is_not_trusted(self):
        source = (
            "import os\n"
            "ALLOWED = ('start', 'stop')\n"
            "def run():\n"
            "    ALLOWED = input()\n"
            "    value = input()\n"
            "    if value in ALLOWED:\n"
            "        os.system(value)\n"
        )

        self.assertEqual(rule_ids(source), ["py.system"])

    def test_module_allowlist_shadowed_by_local_import_is_not_trusted(self):
        source = (
            "import os\n"
            "ALLOWED = ('start', 'stop')\n"
            "def run():\n"
            "    from os import environ as ALLOWED\n"
            "    value = input()\n"
            "    if value in ALLOWED:\n"
            "        os.system(value)\n"
        )

        self.assertEqual(rule_ids(source), ["py.system"])

    def test_mutated_module_allowlist_is_not_trusted(self):
        source = (
            "import os\n"
            "ALLOWED = []\n"
            "def run():\n"
            "    alias = ALLOWED\n"
            "    alias.append(input())\n"
            "    value = input()\n"
            "    if value in ALLOWED:\n"
            "        os.system(value)\n"
        )

        self.assertEqual(rule_ids(source), ["py.system"])

    def test_type_and_numeric_string_guards_validate_only_true_edges(self):
        for guard in (
            "isinstance(value, int)",
            "isinstance(value, (int, float, bool))",
            "value.isdigit()",
            "value.isnumeric()",
        ):
            with self.subTest(guard=guard):
                safe = (
                    "import os\n"
                    "def run():\n"
                    "    value = input()\n"
                    f"    if {guard}:\n"
                    "        os.system(value)\n"
                )
                unsafe = (
                    "import os\n"
                    "def run():\n"
                    "    value = input()\n"
                    f"    if not ({guard}):\n"
                    "        os.system(value)\n"
                )
                self.assertEqual(rule_ids(safe), [])
                self.assertEqual(rule_ids(unsafe), ["py.system"])

    def test_shadowed_type_checks_and_invalid_type_lists_do_not_validate(self):
        cases = (
            "def run(isinstance):\n"
            "    value = input()\n"
            "    if isinstance(value, int):\n"
            "        os.system(value)\n",
            "def run():\n"
            "    value = input()\n"
            "    isinstance = lambda value, kind: True\n"
            "    if isinstance(value, int):\n"
            "        os.system(value)\n",
            "def run():\n"
            "    value = input()\n"
            "    if isinstance(value, [int]):\n"
            "        os.system(value)\n",
        )
        for body in cases:
            with self.subTest(body=body):
                self.assertEqual(
                    rule_ids("import os\n" + body),
                    ["py.system"],
                )

    def test_negation_and_boolean_composition_follow_sound_rules(self):
        safe_and = (
            "import os\n"
            "def run():\n"
            "    value = input()\n"
            "    if value.isdigit() and value.isalnum():\n"
            "        os.system(value)\n"
        )
        unsafe_and_false = (
            "import os\n"
            "def run():\n"
            "    value = input()\n"
            "    if not (value.isdigit() and value.isalnum()):\n"
            "        os.system(value)\n"
        )
        unsafe_or_true = (
            "import os\n"
            "def run():\n"
            "    value = input()\n"
            "    if value.isdigit() or value.isalnum():\n"
            "        os.system(value)\n"
        )
        unsafe_negated_allowlist = (
            "import os\n"
            "ALLOWED = ('start',)\n"
            "def run():\n"
            "    value = input()\n"
            "    if not (value in ALLOWED):\n"
            "        os.system(value)\n"
        )

        self.assertEqual(rule_ids(safe_and), [])
        self.assertEqual(rule_ids(unsafe_and_false), ["py.system"])
        self.assertEqual(rule_ids(unsafe_or_true), ["py.system"])
        self.assertEqual(rule_ids(unsafe_negated_allowlist), ["py.system"])

    def test_alphanumeric_and_fullmatch_neutralize_only_permitted_kinds(self):
        alnum_command = (
            "import os\n"
            "def run():\n"
            "    value = input()\n"
            "    if value.isalnum():\n"
            "        os.system(value)\n"
        )
        alnum_code = (
            "def run():\n"
            "    value = input()\n"
            "    if value.isalnum():\n"
            "        eval(value)\n"
        )
        fullmatch = (
            "import re\n"
            "import sqlite3\n"
            "def run(cursor):\n"
            "    value = input()\n"
            "    if re.fullmatch(r'^[A-Za-z0-9_]+$', value):\n"
            "        cursor.execute(value)\n"
        )
        invalid_pattern = (
            "import re\n"
            "import sqlite3\n"
            "def run(cursor):\n"
            "    value = input()\n"
            "    if re.fullmatch(r'.*', value):\n"
            "        cursor.execute(value)\n"
        )
        aliased_fullmatch = (
            "from re import fullmatch as matches\n"
            "import sqlite3\n"
            "def run(cursor):\n"
            "    value = input()\n"
            "    if matches(r'^[A-Za-z0-9_]+$', value):\n"
            "        cursor.execute(value)\n"
        )
        unimported_fullmatch = (
            "import sqlite3\n"
            "def run(cursor):\n"
            "    value = input()\n"
            "    if re.fullmatch(r'^[A-Za-z0-9_]+$', value):\n"
            "        cursor.execute(value)\n"
        )

        self.assertEqual(rule_ids(alnum_command), [])
        self.assertEqual(rule_ids(alnum_code), ["py.eval"])
        self.assertEqual(rule_ids(fullmatch), [])
        self.assertEqual(rule_ids(invalid_pattern), ["py.sql.execute"])
        self.assertEqual(rule_ids(aliased_fullmatch), [])
        self.assertEqual(rule_ids(unimported_fullmatch), ["py.sql.execute"])

    def test_unknown_and_validators_in_true_and_do_not_short_circuit(self):
        source = (
            "import os\n"
            "def run():\n"
            "    value = input()\n"
            "    if value.startswith('safe') and value.isdigit():\n"
            "        os.system(value)\n"
        )

        self.assertEqual(rule_ids(source), [])

    def test_unknown_guards_cannot_create_findings_and_lower_confidence_after_merge(self):
        safe = (
            "def run():\n"
            "    if input().startswith('safe'):\n"
            "        eval('constant')\n"
        )
        merged = (
            "def run():\n"
            "    value = input()\n"
            "    if value.startswith('safe'):\n"
            "        pass\n"
            "    eval(value)\n"
        )

        self.assertEqual(rule_ids(safe), [])
        findings = analyze(merged)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["confidence"], "MEDIUM")

    def test_unknown_guard_on_a_field_marks_inherited_container_taint(self):
        source = (
            "from flask import request\n"
            "def run():\n"
            "    values = request.args\n"
            "    if values['path'].startswith('/safe/'):\n"
            "        eval(values['path'])\n"
        )

        findings = analyze(source)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["confidence"], "MEDIUM")

    def test_unknown_guards_preserve_findings_and_lower_confidence(self):
        for guard, tested_path in (
            ("value.startswith('/safe/')", True),
            ("value is None", False),
            ("re.match('.*', value)", False),
            ("re.search('.*', value)", False),
        ):
            with self.subTest(guard=guard):
                imports = "import os\nimport re\n"
                source = (
                    imports
                    + "def run():\n"
                    + "    value = input()\n"
                    + f"    if {guard}:\n"
                    + (
                        "        open(value)\n"
                        if tested_path
                        else "        eval(value)\n"
                    )
                )
                findings = analyze(source)
                self.assertEqual(len(findings), 1)
                self.assertEqual(findings[0]["confidence"], "MEDIUM")

    def test_startswith_does_not_prevent_path_traversal_finding(self):
        source = (
            "def run():\n"
            "    value = input()\n"
            "    path = '/safe/' + value\n"
            "    if path.startswith('/safe/'):\n"
            "        open(path)\n"
        )

        self.assertEqual(rule_ids(source), ["py.open"])


class FieldSensitivityTests(unittest.TestCase):
    def test_dict_literal_fields_keep_taint_separate(self):
        source = (
            "def run():\n"
            "    values = {'unsafe': input(), 'safe': 'literal'}\n"
            "    eval(values['unsafe'])\n"
            "    eval(values['safe'])\n"
        )

        self.assertEqual(rule_ids(source), ["py.eval"])

    def test_strong_field_update_read_alias_and_whole_container(self):
        source = (
            "def run():\n"
            "    values = {}\n"
            "    values['unsafe'] = input()\n"
            "    eval(values['unsafe'])\n"
            "    eval(values['safe'])\n"
            "    eval(values)\n"
        )

        self.assertEqual(rule_ids(source), ["py.eval", "py.eval"])

    def test_dynamic_field_write_and_read_are_conservative(self):
        source = (
            "def run(key):\n"
            "    values = {'known': 'literal'}\n"
            "    values[key] = input()\n"
            "    eval(values['known'])\n"
            "    eval(values[key])\n"
        )

        self.assertEqual(rule_ids(source), ["py.eval", "py.eval"])

    def test_source_containers_remain_whole_tainted(self):
        source = (
            "from flask import request\n"
            "def run():\n"
            "    eval(request.args['id'])\n"
        )

        self.assertEqual(rule_ids(source), ["py.eval"])

    def test_delete_clears_a_constant_field(self):
        source = (
            "def run():\n"
            "    values = {'key': input()}\n"
            "    del values['key']\n"
            "    eval(values['key'])\n"
        )

        self.assertEqual(rule_ids(source), [])

    def test_attribute_fields_do_not_taint_siblings_or_cross_functions(self):
        source = (
            "class Worker:\n"
            "    def first(self):\n"
            "        self.value = input()\n"
            "        eval(self.other)\n"
            "    def second(self):\n"
            "        eval(self.value)\n"
        )

        self.assertEqual(rule_ids(source), [])

    def test_nested_constant_fields_are_tracked_to_depth_two(self):
        source = (
            "def run():\n"
            "    values = {}\n"
            "    values['outer']['inner'] = input()\n"
            "    eval(values['outer']['inner'])\n"
        )

        self.assertEqual(rule_ids(source), ["py.eval"])

    def test_field_count_cap_collapses_fields_into_the_base(self):
        assignments = "".join(
            f"    values['key_{index}'] = input()\n"
            for index in range(65)
        )
        module = ast.parse("def run():\n" + assignments)
        function = module.body[0]
        context = TransferContext.from_module(module, function, SPECS)
        cfg = CFGBuilder().build(function)
        entry_envs = Solver(
            cfg, lambda node, env: transfer_node(node, env, context)
        ).solve()
        exit_env = entry_envs[cfg.exit]

        field_keys = [
            key
            for key in exit_env
            if key.startswith("values[")
        ]
        self.assertLessEqual(len(field_keys), 64)
        self.assertTrue(exit_env["values"])


if __name__ == "__main__":
    unittest.main()
