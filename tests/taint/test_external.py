import tempfile
import unittest
from pathlib import Path

from canop.taint.engine import TaintEngine
from canop.taint.external import CallSite, ProjectFile, ProjectModules
from canop.taint.summaries import FuncSummary, SinkHit

SINK = "import os\n"


def scan(files, provider=None):
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        for name, text in files.items():
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
        findings = TaintEngine(provider=provider).analyze_files(root)
    return [(item["path"], item["line"]) for item in findings]


class OpaqueCallTests(unittest.TestCase):
    def assert_opaque(self, main, **files):
        files = {"app/__init__.py": "", "app/tools.py": "", "app/main.py": SINK + main, **files}
        self.assertEqual(scan(files), [])

    def test_data_passed_to_another_file_is_not_followed(self):
        self.assert_opaque("from app.tools import build\nos.system(build(input()))\n")
        self.assert_opaque("from app import tools\nos.system(tools.build(input()))\n")
        self.assert_opaque("from .tools import build\nos.system(build(input()))\n")
        self.assert_opaque(
            "def run():\n    from .tools import build\n    os.system(build(input()))\n"
        )

    def test_methods_from_a_base_class_in_another_file_are_not_followed(self):
        for call in ("self.build(input())", "super().build(input())", "self.tool.build(input())"):
            with self.subTest(call=call):
                self.assert_opaque(
                    "from .tools import Base\n"
                    f"class Job(Base):\n    def run(self):\n        os.system({call})\n"
                )

    def test_helpers_in_the_same_file_are_still_followed(self):
        main = (
            "from .tools import Base\n"
            "class Job(Base):\n"
            "    def build(self, value):\n        return value\n"
            "    def run(self):\n        os.system(self.build(input()))\n"
        )
        self.assertEqual(scan({"main.py": SINK + main, "tools.py": ""}), [("main.py", 7)])

    def test_installed_libraries_are_still_assumed_to_return_their_input(self):
        main = SINK + "from library import build\nos.system(build(input()))\n"
        self.assertEqual(scan({"main.py": main}), [("main.py", 3)])

    def test_text_built_from_an_imported_constant_is_still_followed(self):
        main = SINK + "from app.tools import COMMAND\nos.system(COMMAND.format(input()))\n"
        files = {"app/__init__.py": "", "app/tools.py": 'COMMAND = "ls {}"\n', "main.py": main}
        self.assertEqual(scan(files), [("main.py", 3)])

    def test_sources_and_sinks_are_matched_before_project_names(self):
        main = "from flask import request\neval(request.args['x'])\n"
        self.assertEqual(scan({"flask/__init__.py": "", "main.py": main}), [("main.py", 2)])


class ProjectModulesTests(unittest.TestCase):
    def test_finds_modules_the_way_python_does(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name in ("app/__init__.py", "app/redis.py", "src/core/x.py", "json.py", "tool.py"):
                (root / name).parent.mkdir(parents=True, exist_ok=True)
                (root / name).write_text("", encoding="utf-8")
            modules = ProjectModules(root)

            for name in ("app", "core", "tool"):
                self.assertTrue(modules.contains(name, root / "app"), name)
            # Files next to this one inside a package need a relative or full import.
            self.assertFalse(modules.contains("redis", root / "app"))
            self.assertFalse(modules.contains("json", root))
            self.assertTrue(ProjectModules(root / "app").contains("app", root / "app"))

    def test_relative_names_become_absolute(self):
        file = ProjectFile("app/web/views.py", ProjectModules(Path(".").resolve()), Recorder(None))

        self.assertEqual(file.callee(".forms.load"), "app.web.forms.load")
        self.assertEqual(file.callee("..db.query"), "app.db.query")


class Recorder:
    def __init__(self, result):
        self.result = result
        self.sites = []

    def summary(self, site):
        self.sites.append(site)
        return self.result


class SummaryProviderTests(unittest.TestCase):
    main = "from tools import run\nrun(input())\n"

    def test_provider_lets_the_engine_follow_the_call(self):
        hit = SinkHit("cmd", "py.system", "os.system", 3, 4)
        provider = Recorder(
            FuncSummary("run", ["value"], False, {}, frozenset(), {0: [hit]}, positional_count=1)
        )

        findings = scan({"main.py": self.main, "tools.py": ""}, provider)

        self.assertEqual(findings, [("main.py", 2)])
        self.assertEqual(set(provider.sites), {CallSite("main.py", 2, "tools.run")})

    def test_unknown_functions_stay_opaque(self):
        provider = Recorder(None)

        self.assertEqual(scan({"main.py": self.main, "tools.py": ""}, provider), [])
        self.assertTrue(provider.sites)


if __name__ == "__main__":
    unittest.main()
