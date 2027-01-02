import tempfile
import unittest
from pathlib import Path

from canop.taint.engine import TaintEngine


class PythonModelsTests(unittest.TestCase):
    def analyze(self, source, mode="balanced"):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "app.py").write_text(source, encoding="utf-8")
            return TaintEngine(mode).analyze_files(root)

    def test_flask_route_url_variable_and_blueprint_route(self):
        source = (
            "from flask import Blueprint, Flask\napp = Flask(__name__)\n"
            "bp = Blueprint('bp', __name__)\n"
            "@{}('/item/<{}>')\ndef item(value):\n    eval(value)\n"
        )
        for decorator in ("app.route", "bp.route", "app.get"):
            for variable, count in (
                ("value", 1),
                ("string:value", 1),
                ("string(length=2):value", 1),
                ("path:value", 1),
                # Flask only accepts numbers, UUIDs, and listed values here.
                ("int:value", 0),
                ("int(min=1):value", 0),
                ("float:value", 0),
                ("uuid:value", 0),
                ("any(a, b):value", 0),
            ):
                with self.subTest(decorator=decorator, variable=variable):
                    findings = self.analyze(source.format(decorator, variable))
                    self.assertEqual(len(findings), count)

    def test_flask_route_without_url_variable_is_safe(self):
        source = (
            "from flask import Flask\napp = Flask(__name__)\n"
            "@app.route('/item')\ndef item():\n    eval('safe')\n"
        )
        self.assertEqual(self.analyze(source), [])

    def test_fastapi_str_and_int_parameters(self):
        vulnerable = (
            "from fastapi import FastAPI\napp = FastAPI()\n"
            "@app.get('/item')\ndef item(value: str):\n    eval(value)\n"
        )
        safe = (
            "from fastapi import FastAPI\napp = FastAPI()\n"
            "@app.get('/item')\ndef item(value: int):\n    eval(value)\n"
        )
        self.assertEqual(len(self.analyze(vulnerable)), 1)
        self.assertEqual(self.analyze(safe), [])

    def test_django_function_and_class_based_request_sources(self):
        cases = (
            "def view(request):\n    eval(request.GET.get('q'))\n",
            "class View:\n    def post(self, request):\n        eval(request.body)\n",
        )
        for source in cases:
            with self.subTest(source=source):
                self.assertEqual(len(self.analyze(source)), 1)

    def test_comprehension_propagates_and_does_not_leak(self):
        source = "def f():\n    values = [item for item in [input()]]\n    eval(values)\n"
        self.assertEqual(len(self.analyze(source)), 1)

        leak = "def f():\n    [item for item in [input()]]\n    eval(item)\n"
        self.assertEqual(self.analyze(leak), [])

    def test_dict_comprehension_joins_key_and_value(self):
        cases = (
            "def f():\n    values = {input(): 'safe' for item in [1]}\n    eval(values)\n",
            "def f():\n    values = {'safe': input() for item in [1]}\n    eval(values)\n",
        )
        for source in cases:
            with self.subTest(source=source):
                self.assertEqual(len(self.analyze(source)), 1)

    def test_walrus_in_comprehension_filter(self):
        source = (
            "def f():\n"
            "    values = [item for item in [input()] if (saved := item)]\n"
            "    eval(saved)\n"
        )
        # PEP 572 binds the name in the containing function.
        self.assertEqual([item["line"] for item in self.analyze(source)], [3])

    def test_context_manager_models_open_and_tainted_context(self):
        open_source = "def f():\n    with open(input()) as handle:\n        eval(handle.read())\n"
        tainted_cm = "def f():\n    with tainted_cm(input()) as value:\n        eval(value)\n"
        self.assertEqual(len(self.analyze(open_source)), 1)
        self.assertEqual(len(self.analyze(tainted_cm)), 1)

        read_clean = "def f():\n    with open(input()) as handle:\n        eval(handle.read())\n"
        findings = self.analyze(read_clean)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["rule_id"], "py.open")

    def test_except_clean_balanced_and_deep_taints_source_calls(self):
        balanced = (
            "def f():\n"
            "    try:\n"
            "        value = input()\n"
            "    except Exception as error:\n"
            "        eval(error)\n"
        )
        deep = (
            "def f():\n"
            "    try:\n"
            "        eval(input())\n"
            "    except Exception as error:\n"
            "        eval(error)\n"
        )
        self.assertEqual(self.analyze(balanced), [])
        self.assertEqual(len(self.analyze(deep, "deep")), 2)

    def test_args_and_kwargs_clean_without_handler_decorator(self):
        source = "def f(*args, **kwargs):\n    eval(args)\n    eval(kwargs)\n"
        self.assertEqual(self.analyze(source), [])

    def test_async_handler_and_async_for_with(self):
        source = (
            "from fastapi import FastAPI\napp = FastAPI()\n"
            "@app.get('/item')\n"
            "async def item(value: str):\n"
            "    async for entry in value:\n"
            "        await eval(entry)\n"
        )
        findings = self.analyze(source)
        self.assertGreaterEqual(len(findings), 1)

    def test_common_helpers_propagate_container_taint(self):
        cases = (
            "value = input().strip()\n",
            "value = '/'.join([input()])\n",
            "value = list(input())\n",
            "value = sorted([input()])[0]\n",
            "value = dict(a=input())\n",
        )
        for setup in cases:
            source = "def f():\n    " + setup + "    eval(value)\n"
            with self.subTest(setup=setup):
                self.assertEqual(len(self.analyze(source)), 1)

    def test_handler_count_is_reported_by_engine(self):
        source = (
            "from fastapi import FastAPI\napp = FastAPI()\n"
            "@app.get('/a')\ndef a(value: str):\n    pass\n"
            "@app.post('/b')\nasync def b(value: str):\n    pass\n"
        )
        engine = TaintEngine()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "app.py").write_text(source, encoding="utf-8")
            engine.analyze_files(root)
        self.assertEqual(engine.framework_handler_count, 2)


if __name__ == "__main__":
    unittest.main()
