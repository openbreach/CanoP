import ast
import tempfile
import unittest
from pathlib import Path

from canop.taint.python_models import ImportMap
from canop.taint.specs import _SINK_KINDS, TaintSpecError, TaintSpecs

RULES_DIR = Path(__file__).parents[2] / "canop" / "rules"


class Context:
    def __init__(self, imports=(), params=(), aliases=None):
        self.imports = set(imports)
        self.params = set(params)
        self.aliases = {} if aliases is None else dict(aliases)

    def resolve(self, dotted):
        root, separator, suffix = dotted.partition(".")
        if root in self.params or root not in self.aliases:
            return dotted
        return self.aliases[root] + (separator + suffix if separator else "")


def match_sink(specs, dotted, context):
    return next(specs.match_sinks(dotted, context), None)


def write_catalog(root, sources, sinks, sanitizers):
    (root / "taint-sources.yml").write_text(sources, encoding="utf-8")
    (root / "taint-sinks.yml").write_text(sinks, encoding="utf-8")
    (root / "taint-sanitizers.yml").write_text(sanitizers, encoding="utf-8")


class TaintSpecsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.specs = TaintSpecs.load(RULES_DIR)

    def test_loads_catalog_and_keeps_legacy_sources_and_sinks(self):
        legacy_specs = TaintSpecs.load(RULES_DIR, mode="deep")
        source_names = {(spec.name, spec.kind) for spec in legacy_specs.sources}
        for name, kind in (
            ("input", "call"),
            ("sys.argv", "attr"),
            ("os.environ", "attr"),
            ("os.getenv", "call"),
            ("flask.request", "attr"),
            ("django.request", "attr"),
        ):
            with self.subTest(name=name):
                self.assertIn((name, kind), source_names)

        sink_names = {spec.name for spec in self.specs.sinks}
        self.assertIn("eval", sink_names)
        self.assertIn("exec", sink_names)
        self.assertIn("os.system", sink_names)
        self.assertIn("os.popen", sink_names)
        self.assertIn("subprocess.run", sink_names)
        self.assertIn("*.execute", sink_names)

    def test_catalog_entries_have_required_metadata_and_unique_ids(self):
        all_specs = (*self.specs.sources, *self.specs.sinks, *self.specs.sanitizers)
        ids = [spec.id for spec in all_specs]

        self.assertEqual(len(ids), len(set(ids)))
        self.assertTrue(all(spec.id and spec.name for spec in all_specs))
        self.assertTrue(
            all(
                spec.kind in _SINK_KINDS and spec.severity and spec.cwe.startswith("CWE-")
                for spec in self.specs.sinks
            )
        )

    def test_deep_sources_are_absent_in_balanced_and_present_in_deep(self):
        balanced_names = {spec.name for spec in self.specs.sources}
        deep_names = {spec.name for spec in TaintSpecs.load(RULES_DIR, mode="deep").sources}

        self.assertNotIn("os.environ", balanced_names)
        self.assertNotIn("os.getenv", balanced_names)
        self.assertNotIn("requests.get", balanced_names)
        self.assertIn("os.environ", deep_names)
        self.assertIn("requests.get", deep_names)
        self.assertIn("input", balanced_names)

    def test_invalid_mode_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "unsupported taint mode"):
            TaintSpecs.load(RULES_DIR, mode="fast")

    def test_source_matching_resolves_aliases_and_requires_import_evidence(self):
        aliased = Context(imports={"flask"}, aliases={"req": "flask.request"})
        found = self.specs.match_source("req.args", "attr", aliased)
        self.assertIsNotNone(found)
        self.assertEqual(found.id, "flask.args")

        no_import = Context(aliases={"req": "flask.request"})
        self.assertIsNone(self.specs.match_source("req.args", "attr", no_import))

    def test_module_aliases_match_exact_import_gated_sources_and_sinks(self):
        imports = ImportMap.build(
            ast.parse("import sys as system\nimport os as operating_system\n")
        )

        source = self.specs.match_source("system.argv", "attr", imports)
        sink = match_sink(self.specs, "operating_system.system", imports)

        self.assertEqual(source.id, "py.argv")
        self.assertEqual(sink.id, "py.system")
        self.assertIsNone(match_sink(self.specs, "os.system", Context()))

    def test_source_matching_honors_kind_and_required_parameter(self):
        context = Context(params={"request"})

        self.assertEqual(
            self.specs.match_source("request.GET", "attr", context).id,
            "django.get",
        )
        self.assertIsNone(self.specs.match_source("request.GET", "call", context))
        self.assertIsNone(self.specs.match_source("request.GET", "attr", Context()))

    def test_function_parameter_shadows_import_alias(self):
        imports = ImportMap.build(ast.parse("from flask import request\n"))
        imports.params.add("request")

        self.assertEqual(imports.resolve("request.args"), "request.args")
        self.assertIsNone(self.specs.match_source("request.args", "attr", imports))

    def test_parameter_shadowing_prevents_builtin_and_sink_matches(self):
        context = Context(imports={"subprocess"}, params={"eval"})

        self.assertIsNone(match_sink(self.specs, "eval", context))
        self.assertIsNone(self.specs.match_source("input", "call", Context(params={"input"})))
        self.assertIsNone(
            match_sink(
                self.specs,
                "sp.run",
                Context(
                    imports={"subprocess"},
                    params={"sp"},
                    aliases={"sp": "subprocess"},
                ),
            )
        )

    def test_import_map_resolves_import_aliases(self):
        imports = ImportMap.build(
            ast.parse(
                "import subprocess as sp\n"
                "from os import system as run\n"
                "import package.submodule\n"
                "import package.other as other\n"
            )
        )

        self.assertEqual(imports.resolve("sp.run"), "subprocess.run")
        self.assertEqual(imports.resolve("run"), "os.system")
        self.assertEqual(imports.resolve("package.submodule.call"), "package.submodule.call")
        self.assertEqual(imports.resolve("other.call"), "package.other.call")
        self.assertIn("subprocess", imports.imports)
        self.assertIn("os", imports.imports)

    def test_import_map_keeps_relative_imports_apart_from_libraries(self):
        imports = ImportMap.build(
            ast.parse(
                "from . import helper\n"
                "from ..db import connect\n"
                "try:\n    from shlex import quote\n"
                "except ImportError:\n    from .compat import quote\n"
            )
        )

        self.assertEqual(imports.resolve("helper.run"), ".helper.run")
        self.assertEqual(imports.resolve("connect"), "..db.connect")
        self.assertEqual(imports.resolve("quote"), "shlex.quote")
        self.assertEqual(imports.imports, {"shlex"})

    def test_import_map_does_not_collect_function_local_imports_globally(self):
        imports = ImportMap.build(ast.parse("def f():\n    import subprocess as sp\n"))

        self.assertEqual(imports.resolve("sp.run"), "sp.run")
        self.assertNotIn("subprocess", imports.imports)

    def test_wildcard_sinks_require_the_corresponding_import(self):
        missing_import = Context()

        found = match_sink(
            self.specs, "sp.run", Context(imports={"subprocess"}, aliases={"sp": "subprocess"})
        )
        self.assertEqual(found.id, "py.subprocess.run")
        self.assertIsNone(match_sink(self.specs, "sp.run", missing_import))
        inferred = match_sink(self.specs, "cursor.execute", Context(imports={"requests"}))
        self.assertEqual(inferred.id, "py.sql.execute.inferred")
        self.assertEqual(inferred.condition, "sql_evidence")
        self.assertEqual(inferred.confidence, "MEDIUM")
        self.assertIsNotNone(
            match_sink(
                self.specs,
                "cursor.execute",
                Context(imports={"sqlite3"}, params={"cursor"}),
            )
        )

    def test_sink_conditions_and_argument_selection_are_preserved(self):
        context = Context(imports={"subprocess"})

        found = match_sink(self.specs, "subprocess.run", context)

        self.assertEqual(found.condition, "shell_or_string")
        self.assertEqual(found.arg, 0)

    def test_sanitizer_matching_and_clean_returning_calls(self):
        self.assertEqual(
            self.specs.match_sanitizer("html.escape").neutralizes,
            frozenset({"xss"}),
        )
        self.assertEqual(
            self.specs.match_sanitizer("ast.literal_eval").neutralizes,
            frozenset({"code"}),
        )
        self.assertIsNone(self.specs.match_sanitizer("re.escape"))
        for builtin in (
            "len",
            "bool",
            "isinstance",
            "issubclass",
            "type",
            "id",
            "callable",
            "hash",
            "open",
        ):
            with self.subTest(builtin=builtin):
                self.assertTrue(self.specs.is_clean_call(builtin))
        self.assertTrue(self.specs.is_clean_call("value.startswith", method="startswith"))
        self.assertFalse(self.specs.is_clean_call("value.isdangerous", method="isdangerous"))

    def test_specs_module_remains_ast_independent_and_catalogs_fit_size_limit(self):
        specs_source = (RULES_DIR.parent / "taint" / "specs.py").read_text(encoding="utf-8")
        self.assertNotRegex(specs_source, r"(?m)^\s*(?:import ast|from ast import)")
        total_size = sum(
            (RULES_DIR / filename).stat().st_size
            for filename in (
                "taint-sources.yml",
                "taint-sinks.yml",
                "taint-sanitizers.yml",
            )
        )
        self.assertLess(total_size, 48 * 1024)

    def test_malformed_yaml_reports_file_and_line(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            write_catalog(
                root,
                "sources:\n  - {id: broken\n",
                "sinks: []\n",
                "sanitizers: []\n",
            )

            with self.assertRaisesRegex(TaintSpecError, r"taint-sources\.yml:\d+:\d+"):
                TaintSpecs.load(root)

    def test_schema_errors_and_duplicate_ids_are_reported(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            write_catalog(
                root,
                "sources:\n  - {id: source, kind: attr, name: '*.read', label: X, confidence: HIGH}\n",
                "sinks: []\n",
                "sanitizers: []\n",
            )

            with self.assertRaisesRegex(TaintSpecError, "wildcard sources"):
                TaintSpecs.load(root)

        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            write_catalog(
                root,
                "sources:\n  - {id: duplicate, kind: call, name: input, label: STDIN, confidence: HIGH}\n",
                "sinks:\n  - {id: duplicate, engine: taint, name: eval, arg: 0, kind: code, severity: CRITICAL, cwe: CWE-95}\n",
                "sanitizers: []\n",
            )

            with self.assertRaisesRegex(TaintSpecError, "duplicate.*duplicate"):
                TaintSpecs.load(root)

    def test_wildcard_sink_without_import_requirement_is_rejected(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            write_catalog(
                root,
                "sources: []\n",
                "sinks:\n  - {id: sink, engine: taint, name: '*.execute', arg: 0, kind: sql, severity: HIGH, cwe: CWE-89}\n",
                "sanitizers: []\n",
            )

            with self.assertRaisesRegex(TaintSpecError, "requires_import"):
                TaintSpecs.load(root)

    def test_invalid_wildcard_sink_shape_is_rejected(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            write_catalog(
                root,
                "sources: []\n",
                "sinks:\n"
                "  - {id: sink, engine: taint, name: 'subprocess.*', arg: 0, kind: cmd, "
                "severity: CRITICAL, cwe: CWE-78, requires_import: [subprocess]}\n",
                "sanitizers: []\n",
            )

            with self.assertRaisesRegex(TaintSpecError, "wildcard sinks"):
                TaintSpecs.load(root)

    def test_any_sink_argument_and_typed_sanitizer_kinds_load(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            write_catalog(
                root,
                "sources: []\n",
                "sinks:\n"
                "  - {id: sink, engine: taint, name: dangerous, arg: any, kind: cmd, "
                "severity: HIGH, cwe: CWE-78}\n",
                "sanitizers:\n  - {id: sanitizer, name: clean, neutralizes: [cmd, xss]}\n",
            )

            specs = TaintSpecs.load(root)

        self.assertEqual(specs.sinks[0].arg, "any")
        self.assertEqual(specs.sanitizers[0].neutralizes, frozenset({"cmd", "xss"}))

    def test_duplicate_ids_across_modes_are_rejected_in_every_mode(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            write_catalog(
                root,
                "sources:\n"
                "  - {id: shared, kind: call, name: input, label: STDIN, confidence: HIGH}\n"
                "  - {id: shared, kind: call, name: os.getenv, label: ENVIRONMENT, confidence: LOW, modes: [deep]}\n",
                "sinks: []\n",
                "sanitizers: []\n",
            )

            with self.assertRaisesRegex(TaintSpecError, "duplicate.*shared"):
                TaintSpecs.load(root, mode="balanced")


if __name__ == "__main__":
    unittest.main()
