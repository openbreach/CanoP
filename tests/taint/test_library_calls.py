"""Which library calls are recognized, and which similar ones are left alone."""

import tempfile
import unittest
from pathlib import Path

from canop.taint.engine import TaintEngine


class LibraryCallTests(unittest.TestCase):
    def check(self, *cases):
        """Expect one finding with the given rule, or none, for each named source."""
        engines = {mode: TaintEngine(mode) for mode in ("balanced", "deep")}
        for name, expected, source, *mode in cases:
            with self.subTest(name), tempfile.TemporaryDirectory() as directory:
                Path(directory, "app.py").write_text(source, encoding="utf-8")
                engine = engines[mode[0] if mode else "balanced"]
                findings = engine.analyze_files(Path(directory))
                rules = [finding["rule_id"] for finding in findings]
                self.assertEqual(rules, [expected] if expected else [])

    def test_arguments_passed_by_position_and_name(self):
        self.check(
            (
                "requests request",
                "py.requests.request",
                "import requests\nrequests.request('GET', input())",
            ),
            (
                "requests request kw",
                "py.requests.request",
                "import requests\nrequests.request('GET', url=input())",
            ),
            (
                "requests request method",
                None,
                "import requests\nrequests.request(input(), 'https://a.example/x')",
            ),
            ("httpx.request", "py.httpx.request", "import httpx\nhttpx.request('GET', input())"),
            ("httpx beside requests", "py.httpx.get", "import requests, httpx\nhttpx.get(input())"),
            ("requests get url=", "py.requests.get", "import requests\nrequests.get(url=input())"),
            ("open file=", "py.open", "open(file=input())"),
            (
                "run args=",
                "py.subprocess.run",
                "import subprocess\nsubprocess.run(args=input(), shell=True)",
            ),
            ("run args= list", None, "import subprocess\nsubprocess.run(args=['ls', input()])"),
            ("run list", None, "import subprocess\nsubprocess.run(['ls', input()])"),
            (
                "run list shell",
                "py.subprocess.run",
                "import subprocess\nsubprocess.run(['ls', input()], shell=True)",
            ),
            ("system command=", "py.system", "import os\nos.system(command=input())"),
            (
                "redirect location=",
                "flask.redirect",
                "from flask import Flask, request\napp=Flask(__name__)\n@app.route('/')\ndef v():\n    from flask import redirect\n    return redirect(location=request.args['n'])",
            ),
            ("copy dst", "py.shutil.copy", "import shutil\nshutil.copy('a', input())"),
            ("copy dst=", "py.shutil.copy", "import shutil\nshutil.copy('a', dst=input())"),
            (
                "unpack dir",
                "py.shutil.unpack_archive",
                "import shutil\nshutil.unpack_archive('a.zip', input())",
            ),
            (
                "request.session.get",
                None,
                "import requests\nfrom django.http import HttpResponse\ndef v(request):\n    request.session.get(request.GET['a'])",
            ),
            (
                "requests.Session",
                "py.requests.get",
                "import requests\ns = requests.Session()\ns.get(input())",
            ),
            ("sql keyword", "py.sql.execute", "import psycopg\ncursor.execute(query=input())"),
        )

    def test_commands(self):
        self.check(
            (
                "getoutput",
                "py.subprocess.getoutput",
                "import subprocess\nsubprocess.getoutput(input())",
            ),
            (
                "getstatusoutput",
                "py.subprocess.getstatusoutput",
                "import subprocess\nsubprocess.getstatusoutput(cmd=input())",
            ),
            (
                "create_subprocess_shell",
                "py.asyncio.create_subprocess_shell",
                "import asyncio\nasync def f():\n    await asyncio.create_subprocess_shell(input())",
            ),
            (
                "create_subprocess_exec arg",
                None,
                "import asyncio\nasync def f():\n    await asyncio.create_subprocess_exec('ls', input())",
            ),
            ("execv", "py.os.execv", "import os\nos.execv(input(), ['a'])"),
            ("execvp arg", None, "import os\nos.execvp('ls', ['ls', input()])"),
            ("spawnl", "py.os.spawnl", "import os\nos.spawnl(os.P_WAIT, input(), 'a')"),
            (
                "unrelated run",
                None,
                "import subprocess\nclass App: pass\napp = make()\napp.run(input())",
            ),
            (
                "sp alias",
                "py.subprocess.run",
                "import subprocess as sp\nsp.run(input(), shell=True)",
            ),
            (
                "from import",
                "py.subprocess.run",
                "from subprocess import run as r\nr(input(), shell=True)",
            ),
        )

    def test_http_clients(self):
        self.check(
            ("dict.get + requests", None, "import requests\nd = {}\nd.get(input())"),
            (
                "param.get + requests",
                None,
                "import requests\ndef f(options):\n    options.get(input())",
            ),
            (
                "self.cache.get",
                None,
                "import requests\nclass A:\n    def f(self):\n        self.cache.get(input())",
            ),
            ("os.environ.get", None, "import requests, os\nos.environ.get(input())"),
            (
                "flask session.get",
                None,
                "import requests\nfrom flask import session\nsession.get(input())",
            ),
            (
                "router.get deco",
                None,
                "from fastapi import FastAPI\napp=FastAPI()\nimport requests\nname=input()\n@app.get('/x')\ndef f(): pass",
            ),
            (
                "self.session",
                "py.requests.post",
                "import requests\nclass A:\n    def __init__(self):\n        self.http = requests.Session()\n    def f(self):\n        self.http.post(input())",
            ),
            (
                "with Client",
                "py.httpx.get",
                "import httpx\nwith httpx.Client() as c:\n    c.get(input())",
            ),
            (
                "async with",
                "py.httpx.get",
                "import httpx\nasync def f():\n    async with httpx.AsyncClient() as c:\n        await c.get(input())",
            ),
            (
                "Session().get",
                "py.requests.get",
                "import requests\nrequests.Session().get(input())",
            ),
            (
                "annotated",
                "py.httpx.get",
                "import httpx\ndef f(c: httpx.Client):\n    c.get(input())",
            ),
            (
                "aiohttp",
                "py.aiohttp.get",
                "import aiohttp\nasync def f():\n    async with aiohttp.ClientSession() as s:\n        async with s.get(input()) as r: pass",
            ),
            (
                "aiohttp.request",
                "py.aiohttp.request",
                "import aiohttp\nasync def f():\n    async with aiohttp.request('GET', input()) as r: pass",
            ),
            (
                "session param",
                "py.http.get",
                "import aiohttp\nasync def f(session):\n    await session.get(input())",
            ),
            (
                "redis client",
                None,
                "import requests, redis\nclient = redis.Redis()\nclient.get(input())",
            ),
            (
                "httpx stream",
                "py.httpx.stream",
                "import httpx\nwith httpx.stream('GET', input()) as r: pass",
            ),
            (
                "aiohttp websocket",
                "py.aiohttp.ws_connect",
                "import aiohttp\nasync def f():\n    async with aiohttp.ClientSession() as s:\n        await s.ws_connect(input())",
            ),
            (
                "client of another function",
                None,
                "import requests\ndef a():\n    s = requests.Session()\ndef b(s):\n    s.get(input())",
            ),
            (
                "annotated field",
                "py.httpx.get",
                "import httpx\nclass A:\n    api: httpx.Client | None = None\n    def f(self):\n        self.api.get(input())",
            ),
            (
                "client from another library",
                None,
                "import requests\nclass A:\n    def f(self, redis_client):\n        redis_client.get(input())",
            ),
            (
                "response json",
                None,
                "import requests\nrequests.get('https://a.example/').json().get(input())",
            ),
        )

    def test_web_frameworks(self):
        self.check(
            (
                "flask int",
                None,
                "from flask import Flask, request\napp=Flask(__name__)\n@app.route('/<int:id>')\ndef v(id):\n    open(id)",
            ),
            (
                "flask get int",
                None,
                "from flask import Flask, request\napp=Flask(__name__)\n@app.get('/<int:id>')\ndef v(id):\n    open(id)",
            ),
            (
                "flask mixed",
                "py.open",
                "from flask import Flask, request\napp=Flask(__name__)\n@app.route('/<int:id>/<path:p>')\ndef v(id, p):\n    open(p)",
            ),
            (
                "flask default",
                "py.open",
                "from flask import Flask, request\napp=Flask(__name__)\n@app.route('/<p>')\ndef v(p):\n    open(p)",
            ),
            (
                "mock.patch",
                None,
                "from flask import Flask, request\napp=Flask(__name__)\nfrom unittest import mock\n@mock.patch('a.b')\ndef test_x(m):\n    open(m)",
            ),
            (
                "patch",
                None,
                "from flask import Flask, request\napp=Flask(__name__)\nfrom unittest.mock import patch\n@patch('a.b')\ndef test_x(m):\n    open(m)",
            ),
            (
                "patch return",
                None,
                "from flask import Flask, request\napp=Flask(__name__)\nfrom unittest.mock import patch\n@patch('a.b')\ndef test_x(m):\n    return m",
            ),
            (
                "django self.request.GET",
                "py.open",
                "from django.views import View\nclass V(View):\n    def get(self, request):\n        open(self.request.GET['a'])",
            ),
            (
                "django self.request.GET.get helper",
                "py.open",
                "from django.views import View\nclass V(View):\n    def q(self):\n        open(self.request.GET.get('a'))",
            ),
            (
                "rest_framework data",
                "py.open",
                "from rest_framework.views import APIView\nclass V(APIView):\n    def q(self):\n        open(self.request.data['a'])",
            ),
            (
                "django self.request.user",
                None,
                "from django.views import View\nclass V(View):\n    def q(self):\n        open(self.request.user.name)",
            ),
            (
                "django kwargs",
                "py.open",
                "from django.views import View\nclass V(View):\n    def get(self, request):\n        open(self.kwargs['name'])",
            ),
            (
                "django kwargs pk",
                None,
                "from django.views import View\nclass V(View):\n    def get(self, request):\n        open(self.kwargs['pk'])",
            ),
            (
                "django url param",
                "py.open",
                "from django.http import HttpResponse\ndef v(request, name):\n    return HttpResponse(open(name).read(), content_type='text/plain')",
            ),
            (
                "django url param cbv",
                "py.open",
                "from django.views import View\nclass V(View):\n    def get(self, request, name):\n        open(name)",
            ),
            (
                "django url id",
                None,
                "from django.http import HttpResponse\ndef v(request, user_id):\n    return HttpResponse(open(user_id).read(), content_type='text/plain')",
            ),
            (
                "django url int ann",
                None,
                "from django.http import HttpResponse\ndef v(request, n: int):\n    return HttpResponse(open(n).read(), content_type='text/plain')",
            ),
            (
                "django helper",
                None,
                "from django.http import HttpResponse\ndef helper(request, name):\n    return open(name)",
            ),
            (
                "HttpResponseRedirect",
                "django.http_response_redirect",
                "from django.http import HttpResponseRedirect\ndef v(request):\n    return HttpResponseRedirect(request.GET['next'])",
            ),
            (
                "HttpResponseRedirect safe",
                None,
                "from django.http import HttpResponseRedirect\nfrom django.utils.http import url_has_allowed_host_and_scheme\ndef v(request):\n    n = request.GET['next']\n    if url_has_allowed_host_and_scheme(n, allowed_hosts=None):\n        return HttpResponseRedirect(n)",
            ),
            (
                "HttpResponseRedirect path",
                None,
                "from django.http import HttpResponseRedirect\ndef v(request):\n    return HttpResponseRedirect(request.path)",
            ),
            (
                "fastapi kwonly",
                "py.open",
                "from fastapi import FastAPI\napp=FastAPI()\n@app.get('/')\ndef v(*, name: str):\n    open(name)",
            ),
            (
                "fastapi kwonly int",
                None,
                "from fastapi import FastAPI\napp=FastAPI()\n@app.get('/')\ndef v(*, n: int):\n    open(n)",
            ),
            (
                "fastapi annotated int",
                None,
                "from fastapi import FastAPI\napp=FastAPI()\nfrom typing import Annotated\nfrom fastapi import Path\n@app.get('/{n}')\ndef v(n: Annotated[int, Path()]):\n    open(n)",
            ),
            (
                "fastapi optional int",
                None,
                "from fastapi import FastAPI\napp=FastAPI()\n@app.get('/')\ndef v(n: int | None = None):\n    open(n)",
            ),
            (
                "fastapi RedirectResponse",
                "fastapi.redirect_response",
                "from fastapi import FastAPI\napp=FastAPI()\nfrom fastapi.responses import RedirectResponse\n@app.get('/')\ndef v(u: str):\n    return RedirectResponse(u)",
            ),
            (
                "fastapi RedirectResponse url=",
                "starlette.redirect_response",
                "from fastapi import FastAPI\napp=FastAPI()\nfrom starlette.responses import RedirectResponse\n@app.get('/')\ndef v(u: str):\n    return RedirectResponse(url=u)",
            ),
            (
                "fastapi FileResponse",
                "fastapi.file_response",
                "from fastapi import FastAPI\napp=FastAPI()\nfrom fastapi.responses import FileResponse\n@app.get('/')\ndef v(u: str):\n    return FileResponse(u)",
            ),
            (
                "django view helper in the same file",
                None,
                "from django.http import HttpResponse\ndef v(request):\n    return send(request, 'a.txt')\ndef send(request, name):\n    return HttpResponse(open(name).read(), content_type='text/plain')",
            ),
            (
                "django view kwargs method",
                None,
                "from django.views import View\nclass V(View):\n    def get(self, request):\n        open(self.kwargs.get('pk'))",
            ),
            (
                "fastapi optional text",
                "py.open",
                "from fastapi import FastAPI\napp=FastAPI()\n@app.get('/')\ndef v(n: str | None = None):\n    open(n)",
            ),
            (
                "fastapi union with text",
                "py.open",
                "from fastapi import FastAPI\napp=FastAPI()\nfrom typing import Union\n@app.get('/')\ndef v(n: Union[int, str]):\n    open(n)",
            ),
            (
                "mock.patch.object",
                None,
                "from flask import Flask, request\napp=Flask(__name__)\nfrom unittest import mock\n@mock.patch.object(app, 'get')\ndef test_x(m):\n    open(m)",
            ),
        )

    def test_conditional_expressions(self):
        self.check(
            ("implicit ifexp", None, "import os\nos.system('a' if input() else 'b')"),
            ("ifexp value", "py.system", "import os\nx = input()\nos.system(x if x else 'b')"),
            ("ifexp else", "py.system", "import os\nos.system('a' if 1 else input())"),
            ("named condition", "py.system", "import os\nos.system(x if (x := input()) else 'b')"),
        )

    def test_command_line_options(self):
        self.check(
            (
                "argparse balanced",
                None,
                "import argparse, os\np = argparse.ArgumentParser()\na = p.parse_args()\nos.system(a.cmd)",
            ),
            (
                "argparse deep",
                "py.system",
                "import argparse, os\np = argparse.ArgumentParser()\na = p.parse_args()\nos.system(a.cmd)",
                "deep",
            ),
        )

    def test_safe_patterns_found_in_real_projects(self):
        fastapi = (
            "from fastapi import FastAPI, Request\n"
            "from fastapi.responses import FileResponse, RedirectResponse\n"
            "from app.media import FOLDER, Size, get_folder\n"
            "app = FastAPI()\n"
            "@app.get('/')\n"
        )
        django = (
            "from django.http import HttpResponseRedirect\nfrom utils import safe_for_redirect\n"
        )
        self.check(
            (
                "enum with a default",
                None,
                f"{fastapi}def v(size: Size = Size.small):\n"
                "    return FileResponse(FOLDER / size.value)",
            ),
            (
                "enum in the same file",
                None,
                f"from enum import Enum\nclass Kind(str, Enum):\n    a = 'a'\n{fastapi}"
                "def v(kind: Kind):\n    return FileResponse(FOLDER / kind.value)",
            ),
            (
                "class without a default",
                "fastapi.file_response",
                f"{fastapi}def v(size: Size):\n    return FileResponse(FOLDER / size.value)",
            ),
            (
                "resolved path that stays in its folder",
                None,
                f"{fastapi}def v(name: str):\n    path = get_folder().joinpath(name).resolve()\n"
                "    if not path.is_relative_to(FOLDER):\n        raise ValueError\n"
                "    return FileResponse(path)",
            ),
            (
                "path that was not resolved",
                "fastapi.file_response",
                f"{fastapi}def v(name: str):\n    path = get_folder().joinpath(name)\n"
                "    if not path.is_relative_to(FOLDER):\n        raise ValueError\n"
                "    return FileResponse(path)",
            ),
            (
                "hash",
                None,
                f"import hashlib\n{fastapi}def v(text: str):\n"
                "    name = hashlib.sha256(text.encode()).hexdigest()\n"
                "    return FileResponse(f'cache/{name}.mp3')",
            ),
            (
                "server state",
                None,
                f"{fastapi}def v(request: Request):\n"
                "    return RedirectResponse(request.app.state.home)",
            ),
            (
                "address of the current page",
                None,
                f"{fastapi}def v(request: Request):\n"
                "    return RedirectResponse(f'{request.base_url}login')",
            ),
            (
                "query of the current page",
                "fastapi.redirect_response",
                f"{fastapi}def v(request: Request):\n"
                "    return RedirectResponse(request.url.query)",
            ),
            (
                "django address of the current page",
                None,
                f"{django}def v(request):\n    return HttpResponseRedirect(request.path_info)",
            ),
            (
                "address checked before it is used",
                None,
                f"{django}def v(request):\n    if safe_for_redirect(request.path):\n"
                "        return HttpResponseRedirect(request.path)",
            ),
            (
                "path after a trusted address",
                None,
                "import requests\ndef f(base):\n    requests.get(f'{base}/users/{input()}')",
            ),
            (
                "host after a trusted scheme",
                "py.requests.get",
                "import requests\ndef f(scheme):\n    requests.get(f'{scheme}://{input()}/users')",
            ),
            (
                "end of a trusted address",
                "py.requests.get",
                "import requests\ndef f(base):\n    requests.get(f'{base}{input()}/users')",
            ),
            (
                "imported redirect check",
                None,
                f"{django}def v(request):\n    url = request.GET['next']\n"
                "    if safe_for_redirect(url):\n        return HttpResponseRedirect(url)",
            ),
            (
                "unchecked branch",
                "django.http_response_redirect",
                f"{django}def v(request):\n    url = request.GET['next']\n"
                "    if not safe_for_redirect(url):\n        return HttpResponseRedirect(url)",
            ),
            (
                "value shown in place of a missing one",
                None,
                "import os\nos.system('ls ' + ('-a' if input() else '-l'))",
            ),
        )

    def test_uncertain_sources_and_clients_lower_the_confidence(self):
        for source in (
            "import aiohttp\nasync def f(session):\n    await session.get(input())\n",
            "from django.views import View\nclass V(View):\n    def get(self, request, name):\n"
            "        open(name)\n",
        ):
            with self.subTest(source=source), tempfile.TemporaryDirectory() as directory:
                Path(directory, "app.py").write_text(source, encoding="utf-8")
                findings = TaintEngine().analyze_files(Path(directory))
                self.assertEqual([item["confidence"] for item in findings], ["MEDIUM"])


if __name__ == "__main__":
    unittest.main()
