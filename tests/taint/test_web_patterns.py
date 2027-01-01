"""Path, URL, and HTML handling seen in real web applications."""

import tempfile
import unittest
from pathlib import Path
from textwrap import dedent, indent
from unittest.mock import patch

from canop.taint.engine import TaintEngine

FLASK = """
import os
import pathlib
from urllib.parse import urlparse
from flask import Flask, Response, jsonify, make_response, redirect, render_template
from flask import request, session, url_for
import requests
from helpers import clean
app = Flask(__name__)
BASE = "/srv/files"
API = "https://api.example.com"
ALLOWED = {"example.com"}

@app.route("/<name>")
def view(name):
    value = request.args.get("value")
"""

VULNERABLE = {
    "html_fstring": ("CWE-79", 'return f"<p>{value}</p>"'),
    "html_direct": ("CWE-79", "return value"),
    "html_route_parameter": ("CWE-79", 'return "Hello " + name'),
    "html_augmented": ("CWE-79", 'page = ""\npage += f"{value}"\nreturn page'),
    "html_format": ("CWE-79", 'return "<p>{}</p>".format(value)'),
    "html_with_status": ("CWE-79", "return value, 200"),
    "html_make_response": ("CWE-79", "return make_response(value)"),
    "html_response": ("CWE-79", 'return Response(value, mimetype="text/html")'),
    "html_from_json": ("CWE-79", 'return "Hi " + request.get_json()["name"]'),
    "pathlib_read": ("CWE-22", "pathlib.Path(value).read_text()"),
    "pathlib_join": ("CWE-22", "(pathlib.Path(BASE) / value).open()"),
    "os_remove": ("CWE-22", "os.remove(os.path.join(BASE, value))"),
    "path_exists": ("CWE-22", "os.path.exists(value)"),
    "query_string": ("CWE-22", "open(request.query_string.decode())"),
    "parent_check_allows_absolute": (
        "CWE-22",
        'if ".." in value:\n    return "no"\nopen(os.path.join(BASE, value))',
    ),
    "prefix_check_before_resolving": (
        "CWE-22",
        'path = BASE + "/" + value\nif not path.startswith(BASE):\n    return "no"\nopen(path)',
    ),
    "redirect_scheme_only": ("CWE-601", 'return redirect("https://" + value)'),
    "redirect_slash_only": ("CWE-601", 'return redirect("/" + value)'),
    "redirect_host_prefix": ("CWE-601", 'return redirect("https://example.com" + value)'),
    "redirect_relative_check": (
        "CWE-601",
        'if urlparse(value).netloc != "":\n    return "no"\nreturn redirect(value)',
    ),
    "redirect_changed_after_check": (
        "CWE-601",
        'url = urlparse(value)\nvalue = request.args["other"]\n'
        'if url.netloc not in ALLOWED:\n    return "no"\nreturn redirect(value)',
    ),
    "redirect_wrong_branch": (
        "CWE-601",
        'if urlparse(value).netloc in ALLOWED:\n    return "no"\nreturn redirect(value)',
    ),
    "visitor_chosen_url": ("CWE-601", "return redirect(get_next_url(value))"),
    "ssrf_host": ("CWE-918", 'requests.get(f"https://{value}/status")'),
}

SAFE = {
    "template": 'return render_template("page.html", value=value)',
    "json": "return jsonify(value)",
    "dictionary": 'return {"value": value}',
    "dictionary_variable": 'data = {"value": value}\nreturn data',
    "request_json": "return request.get_json()",
    "imported_escape": 'return f"<p>{clean(value)}</p>"',
    "plain_text": 'return Response(value, mimetype="text/plain")',
    "plain_text_header": 'return value, 200, {"Content-Type": "text/plain"}',
    "session": 'session["v"] = value\nreturn str(session.get("v"))',
    "own_get_method": "self.get(value)",
    "imported_url_builder": "return redirect(eventreverse(value))",
    "imported_url_getter": "return redirect(get_order_url(value))",
    "url_for": 'return redirect(url_for("view", name=value))',
    "url_for_query": 'return redirect(url_for("view", name="a") + \'?next=\' + value)',
    "local_prefix": 'return redirect("/users/" + value)',
    "fixed_host_redirect": 'return redirect(f"https://example.com/{value}")',
    "fixed_host_request": 'requests.get(f"{API}/users/{value}")',
    "fixed_host_percent": 'requests.get("https://example.com/%s" % value)',
    "host_allowlist": (
        'url = urlparse(value)\nif url.netloc not in ALLOWED or url.scheme != "https":\n'
        '    return "no"\nreturn redirect(value)'
    ),
    "parent_check_with_base": ('if "../" in value:\n    return "no"\nopen(f"{BASE}/{value}")'),
    "parent_and_absolute_check": (
        'if ".." in value or os.path.isabs(value):\n    return "no"\n'
        "open(os.path.join(BASE, value))"
    ),
    "resolved_prefix": (
        "path = os.path.realpath(os.path.join(BASE, value))\n"
        'if not path.startswith(BASE + os.sep):\n    return "no"\nopen(path)'
    ),
    "resolved_pathlib": (
        "base = pathlib.Path(BASE)\npath = (base / value).resolve()\n"
        'if not path.is_relative_to(base):\n    return "no"\npath.read_text()'
    ),
    "resolved_pathlib_text": (
        "base = pathlib.Path(BASE)\npath = (base / value).resolve()\n"
        'if not str(path).startswith(str(base)):\n    return "no"\npath.read_text()'
    ),
}


def analyze(source, **options):
    with tempfile.TemporaryDirectory() as directory:
        for name, text in (source if isinstance(source, dict) else {"app.py": source}).items():
            Path(directory, name).write_text(text, encoding="utf-8")
        return TaintEngine(**options).analyze_files(Path(directory))


class WebPatternTests(unittest.TestCase):
    def test_vulnerable_patterns_are_reported(self):
        for name, (cwe, body) in VULNERABLE.items():
            with self.subTest(name):
                findings = analyze(FLASK + indent(body, "    ") + "\n")
                self.assertIn(cwe, {finding["cwe"] for finding in findings})

    def test_safe_patterns_are_not_reported(self):
        for name, body in SAFE.items():
            with self.subTest(name):
                self.assertEqual(analyze(FLASK + indent(body, "    ") + "\n"), [])

    def test_django_patterns(self):
        source = dedent("""
            from django.http import HttpResponse
            from django.shortcuts import redirect
            from django.urls import reverse
            from django.utils.http import url_has_allowed_host_and_scheme

            def page(request):
                return HttpResponse("Hello " + request.GET["name"])

            def go(request):
                return redirect(request.GET["next"])

            def home(request):
                return redirect(reverse("home", args=[request.GET["id"]]))

            def profile(request):
                return redirect("/people/" + request.user.username)

            def again(request):
                return redirect(request.path)

            def reload(request):
                return redirect(request.get_full_path())

            def checked(request):
                url = request.GET["next"]
                if not url_has_allowed_host_and_scheme(url, allowed_hosts=None):
                    return None
                return redirect(url)
        """)
        self.assertEqual(
            [(f["cwe"], f["line"]) for f in analyze(source)], [("CWE-79", 8), ("CWE-601", 11)]
        )

    def test_fastapi_html_response(self):
        source = dedent("""
            from fastapi import FastAPI
            from fastapi.responses import HTMLResponse
            app = FastAPI()

            @app.get("/")
            def page(name: str):
                return HTMLResponse(content=f"<p>{name}</p>")

            @app.get("/data")
            def data(name: str):
                return name
        """)
        self.assertEqual([(f["cwe"], f["line"]) for f in analyze(source)], [("CWE-79", 8)])

    def test_path_probe_is_dropped_when_the_path_is_used(self):
        body = "if os.path.exists(value):\n    open(value)"
        findings = analyze(FLASK + indent(body, "    ") + "\n")
        self.assertEqual([finding["rule_id"] for finding in findings], ["py.open"])

    def test_parallel_scan_matches_serial_scan(self):
        files = {
            f"app{index}.py": FLASK + indent(body, "    ") + "\n"
            for index, (_, body) in enumerate(VULNERABLE.values())
        }
        files["broken.py"] = "def broken(:\n"
        with patch("canop.taint.engine._PARALLEL_BYTES", 0):
            with self.assertLogs("canop.taint.engine", "WARNING") as logs:
                parallel = analyze(files, parallel=True)
        with self.assertLogs("canop.taint.engine", "WARNING"):
            serial = analyze(files)
        self.assertEqual(parallel, serial)
        self.assertIn("broken.py", logs.output[0])


if __name__ == "__main__":
    unittest.main()
