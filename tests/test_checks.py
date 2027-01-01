"""Secrets, weak cryptography, and insecure settings, with safe look-alikes."""

import ast
import json
import tempfile
import unittest
from pathlib import Path
from textwrap import dedent

from canop.checks import load_checks, run_checks
from canop.scanner import run_scan

# Joined at run time so that secret scanners do not flag this file.
GITHUB = "ghp_" + "a8Kd93LsPq02ZxVbNm47TyUiOpQwErTy5Gh1"
AWS = "AKIA" + "QX7RT2MZP4LKWN9B"
STRIPE = "sk_" + "live_" + "9fKq2LmZx81PvTnR4cYb7WsE"
KEY_BODY = "MIIEpAIBAAKCAQEA7bq2Zk9vQ1xT4nLsW8pRfYc3uHdJ5mGtB6oKzXyVwNaE"

FOUND = {
    "secrets.provider-key": [
        f'TOKEN = "{GITHUB}"',
        f'client(key="{AWS}")',
        f"# old key: {STRIPE}",
    ],
    "secrets.private-key": [
        'KEY = """-----BEGIN RSA ' + f'PRIVATE KEY-----\n{KEY_BODY}\n"""',
    ],
    "secrets.connection-string": ['URL = "postgresql://admin:Xk29vLq@db.corp.net/app"'],
    "secrets.hardcoded-password": [
        'password = "Winter2024!"',
        'connect(host="db", password="Winter2024!")',
        'config = {"db_password": "Winter2024!"}',
        'def connect(password="Winter2024!"):\n    pass',
        'if password == "Winter2024!":\n    pass',
        'self.smtp_password = "Winter2024!"',
    ],
    "secrets.hardcoded-secret": [
        'API_KEY = "9f8a7c6b5d4e3f2a1b0c"',
        'app.config["SECRET_KEY"] = "9f8a7c6b5d4e3f2a1b0c"',
        'app.secret_key = "dev"',
    ],
    "crypto.weak-hash": [
        "import hashlib\nhashlib.md5(data)",
        "from hashlib import sha1\nsignature = sha1(data)",
        "import hashlib\nhashlib.new('MD5')",
        "from Crypto.Hash import MD5\nMD5.new(data)",
    ],
    "crypto.password-hash": [
        "import hashlib\nhashlib.sha256(password.encode())",
        "import hashlib\ndef hash_password(value):\n    return hashlib.md5(value)",
    ],
    "crypto.weak-random": [
        "import random\ntoken = random.randint(0, 9)",
        "from random import choice\nsession_id = ''.join(choice(x) for x in y)",
    ],
    "crypto.weak-cipher": [
        "from Crypto.Cipher import DES\nDES.new(key)",
        "from cryptography.hazmat.primitives.ciphers import algorithms\nalgorithms.ARC4(key)",
    ],
    "crypto.ecb-mode": ["from Crypto.Cipher import AES\nAES.new(key, AES.MODE_ECB)"],
    "crypto.short-key": [
        "from Crypto.PublicKey import RSA\nRSA.generate(1024)",
        "from cryptography.hazmat.primitives.asymmetric import rsa\n"
        "rsa.generate_private_key(public_exponent=65537, key_size=1024)",
    ],
    "crypto.weak-curve": [
        "from cryptography.hazmat.primitives.asymmetric import ec\nec.SECP192R1()",
    ],
    "crypto.timing-compare": [
        "import hmac\nif hmac.new(key, body).hexdigest() == header:\n    pass",
    ],
    "tls.verification-disabled": [
        "import requests\nrequests.get(url, verify=False)",
        "import requests\nsession = requests.Session()\nsession.verify = False",
        "import ssl\nssl._create_default_https_context = ssl._create_unverified_context",
        "import ssl\ncontext.verify_mode = ssl.CERT_NONE",
        "import ssl\ncontext.check_hostname = False",
    ],
    "tls.old-protocol": ["import ssl\nssl.SSLContext(ssl.PROTOCOL_TLSv1)"],
    "ssh.host-key-ignored": [
        "import paramiko\nclient.set_missing_host_key_policy(paramiko.AutoAddPolicy())"
    ],
    "jwt.verification-disabled": [
        'import jwt\njwt.decode(token, options={"verify_signature": False})',
        'import jwt\njwt.decode(token, key, algorithms=["none"])',
    ],
    "config.debug-enabled": [
        "from flask import Flask\napp = Flask(__name__)\napp.run(debug=True)",
        "from flask import Flask\napp.config['DEBUG'] = True",
    ],
    "config.csrf-disabled": ["app.config['WTF_CSRF_ENABLED'] = False"],
    "config.insecure-cookie": [
        "response.set_cookie('theme', value, secure=False)",
        "response.set_cookie('session_id', value)",
        "SESSION_COOKIE_SECURE = False",
    ],
    "config.cors-any-origin": [
        'app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_credentials=True)'
    ],
    "config.bind-all-interfaces": ['app.run(host="0.0.0.0")'],
    "config.world-writable": ["import os\nos.chmod(path, 0o777)"],
    "config.insecure-temp-file": ["import tempfile\ntempfile.mktemp()"],
    "config.autoescape-disabled": [
        "import flask\nimport jinja2\njinja2.Environment(loader=loader)",
        "from jinja2 import Environment\nEnvironment(autoescape=False)",
    ],
    "config.xml-external-entities": [
        "from lxml import etree\netree.XMLParser(resolve_entities=True)",
        "import xml.sax.handler\nparser.setFeature(xml.sax.handler.feature_external_ges, True)",
    ],
    "config.archive-extraction": ["import tarfile\ntarfile.open(path).extractall(target)"],
    "net.clear-text-protocol": ["import telnetlib\ntelnetlib.Telnet(host)"],
}

NOT_FOUND = [
    'password = os.environ["DB_PASSWORD"]',
    'password = ""',
    'password = "changeme"',
    'password = "<your password>"',
    'password = "${DB_PASSWORD}"',
    'password_field = "Winter2024!"',
    'config = {"smtp.password": "APP_SMTP_PASSWORD"}',
    'username_and_password = "username-and-password"',
    'PASSWORD_RESET_TIMEOUT = "Winter2024!"',
    'token_url = "https://example.com/oauth2/token"',
    'token = "access_token"',
    'secret = "projects/app/secrets/name"',
    'api_key = "your-api-key-goes-here-1234"',
    'next_token = "end-of-sequence"',
    'KEY_HEADER = "-----BEGIN RSA ' + 'PRIVATE KEY-----"',
    'URL = "postgresql://user:password@db.corp.net/app"',
    'URL = f"postgresql://{user}:{password}@db.corp.net/app"',
    f'EXAMPLE = "{AWS[:13]}EXAMPLE"',
    "import hashlib\nhashlib.md5(data, usedforsecurity=False)",
    "import hashlib\nchecksum = hashlib.sha256(data)",
    "import hashlib\nhashlib.scrypt(password, salt=salt)",
    "import secrets\ntoken = secrets.token_hex()",
    "import random\ntoken = random.SystemRandom().random()",
    "random = Generator()\ntoken = random.choice(values)",
    "import hmac\nhmac.compare_digest(hmac.new(key, body).hexdigest(), header)",
    "import requests\nrequests.get(url, verify='/etc/ca.pem')",
    "import ssl\nif context.verify_mode == ssl.CERT_NONE:\n    pass",
    'import jwt\njwt.decode(token, key, algorithms=["HS256"])',
    "from flask import Flask\napp.run(debug=False)",
    "DEBUG = True",
    "response.set_cookie('session_id', value, secure=True)",
    "response.set_cookie('session_id', value, **options)",
    "response.set_cookie('theme', value)",
    'app.add_middleware(CORSMiddleware, allow_origins=["*"])',
    "import os\nos.chmod(path, 0o755)",
    "import jinja2\njinja2.Environment(autoescape=True)",
    "import tarfile\ntarfile.open(path).extractall(target, filter='data')",
    "import zipfile\nzipfile.ZipFile(path).extractall(target)",
    "from Crypto.Cipher import AES\nAES.new(key, AES.MODE_GCM)",
    "from Crypto.PublicKey import RSA\nRSA.generate(3072)",
]


def check(source, path="app.py"):
    return run_checks(source, ast.parse(source), path)


class CheckTests(unittest.TestCase):
    def test_every_check_has_an_example(self):
        self.assertEqual(set(load_checks()), {*FOUND, "config.allowed-hosts"})

    def test_problems_are_reported_once(self):
        for rule_id, sources in FOUND.items():
            for source in sources:
                with self.subTest(source=source):
                    self.assertEqual([item["rule_id"] for item in check(source)], [rule_id])

    def test_safe_code_is_not_reported(self):
        for source in NOT_FOUND:
            with self.subTest(source=source):
                self.assertEqual(check(source), [])

    def test_confidence_depends_on_what_the_value_is_used_for(self):
        for source, expected in (
            ("import hashlib\netag = hashlib.md5(body)", "LOW"),
            ("import hashlib\nsignature = hashlib.md5(body)", "MEDIUM"),
            ("import hashlib\nhashlib.md5(password)", "HIGH"),
            ("import hashlib\ndef allow_password(x):\n    return hashlib.md5(x)", "LOW"),
            ('order = {"secret": "6zzjnumtsx136ddy"}', "LOW"),
            ('client_secret = "6zzjnumtsx136ddy"', "MEDIUM"),
            ("import random\ncolor = random.choice(colors)", "LOW"),
            ("import random\ncsrf_token = random.choice(letters)", "MEDIUM"),
            ("import random\nsave(reset_code=random.randint(0, 9))", "MEDIUM"),
            ('import random\ndata = {"otp": random.randint(0, 9)}', "MEDIUM"),
        ):
            with self.subTest(source=source):
                self.assertEqual([item["confidence"] for item in check(source)], [expected])

    def test_django_settings(self):
        source = 'DEBUG = True\nALLOWED_HOSTS = ["*"]\n'
        for path, expected in (
            ("site/settings.py", ["HIGH", "MEDIUM"]),
            ("site/settings/production.py", ["HIGH", "MEDIUM"]),
            ("site/settings/local.py", ["LOW", "LOW"]),
        ):
            with self.subTest(path=path):
                self.assertEqual([item["confidence"] for item in check(source, path)], expected)

    def test_secrets_are_hidden_in_reports(self):
        for source, secret in (
            (f'TOKEN = "{GITHUB}"', GITHUB),
            ('password = "Winter2024!"', "Winter2024!"),
            ('URL = "mysql://app:Xk29vLq@db.corp.net/app"', "Xk29vLq"),
        ):
            with self.subTest(source=source):
                self.assertNotIn(secret, json.dumps(check(source)))

    def test_secrets_near_other_findings_are_hidden(self):
        source = 'password = "Winter2024!"\neval(input("x"))\nsmtp_password = "Summer2025!"\n'
        with tempfile.TemporaryDirectory() as directory:
            Path(directory, "app.py").write_text(source, encoding="utf-8")
            result = run_scan(directory)
        self.assertEqual(len(result["findings"]), 3)
        self.assertNotIn("Winter2024!", json.dumps(result))
        self.assertNotIn("Summer2025!", json.dumps(result))

    def test_settings_in_examples_are_low_confidence(self):
        source = "from flask import Flask\napp.run(debug=True)"
        self.assertEqual(check(source, "examples/app.py")[0]["confidence"], "LOW")


class ScanTests(unittest.TestCase):
    def scan(self, files, **options):
        with tempfile.TemporaryDirectory() as directory:
            for name, source in files.items():
                path = Path(directory, name)
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(dedent(source), encoding="utf-8")
            return run_scan(directory, **options)

    def rules(self, result):
        return [finding["rule_id"] for finding in result["findings"]]

    def test_checks_run_with_every_engine_and_mode(self):
        files = {"app.py": 'password = "Winter2024!"\n'}
        for options in (
            {},
            {"taint_mode": "fast"},
            {"taint_mode": "deep"},
            {"taint_engine": "legacy"},
            {"taint_engine": "both"},
        ):
            with self.subTest(**options):
                result = self.scan(files, **options)
                self.assertEqual(self.rules(result), ["secrets.hardcoded-password"])

    def test_ignore_comments(self):
        result = self.scan(
            {
                "app.py": """
                    eval(input())  # canop: ignore
                    eval(input())  # canop: ignore[CANOP-TAINT-CODE-INJECTION] trusted operator
                    eval(input())  # canop: ignore[other-rule]
                    password = "Winter2024!"  # canop: ignore[secrets.hardcoded-password]
                """
            }
        )
        self.assertEqual([finding["line"] for finding in result["findings"]], [4])

    def test_low_confidence_and_test_files_can_be_hidden(self):
        files = {
            "app.py": "import hashlib\nhashlib.md5(data)\neval(input())\n",
            "tests/test_app.py": "eval(input())\n",
        }
        self.assertEqual(len(self.scan(files)["findings"]), 3)
        result = self.scan(files, min_confidence="MEDIUM")
        self.assertEqual(self.rules(result), ["CANOP-TAINT-CODE-INJECTION"])
        self.assertEqual(result["hidden_findings"], 2)

    def test_injection_into_queries_and_templates(self):
        result = self.scan(
            {
                "app.py": """
                    import ldap3
                    import re
                    from flask import request
                    from jinja2 import Environment, Template
                    from ldap3.utils.conv import escape_filter_chars
                    from lxml import etree

                    def view(tree, connection):
                        name = request.args["name"]
                        tree.xpath(f"//user[@name='{name}']")
                        tree.xpath("//user[@name=$name]", name=name)
                        connection.search("dc=corp", f"(uid={name})")
                        connection.search("dc=corp", f"(uid={escape_filter_chars(name)})")
                        re.search("a", name)
                        Template(name).render()
                        Template("{{ name }}").render(name=name)
                """
            }
        )
        found = sorted((finding["line"], finding["cwe"]) for finding in result["findings"])
        self.assertEqual(found, [(11, "CWE-643"), (13, "CWE-90"), (16, "CWE-1336")])

    def test_request_parameter_needs_a_web_framework(self):
        source = "{}\ndef send(request):\n    open(request.path_name)\n"
        for imports, expected in (("import django", "HIGH"), ("import socket", "LOW")):
            with self.subTest(imports=imports):
                result = self.scan({"app.py": source.format(imports)})
                self.assertEqual([f["confidence"] for f in result["findings"]], [expected])


if __name__ == "__main__":
    unittest.main()
