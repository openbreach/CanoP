import json
import tempfile
import unittest
from pathlib import Path

from canop import __version__
from canop.scanner import export_sarif, run_scan


class ScannerTests(unittest.TestCase):
    def scan_files(self, files, ignore=None, **options):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name, content in files.items():
                file_path = root / name
                file_path.parent.mkdir(parents=True, exist_ok=True)
                file_path.write_text(content, encoding="utf-8")
            if ignore:
                (root / ".canopignore").write_text(ignore, encoding="utf-8")
            return run_scan(str(root), **options)

    def test_finding_lowers_security_score(self):
        result = self.scan_files({"app.py": "import os\nos.system(input())\n"})

        self.assertEqual(len(result["findings"]), 1)
        self.assertEqual(result["findings"][0]["severity"], "CRITICAL")
        self.assertEqual(result["findings"][0]["category"], "command-injection")
        self.assertEqual(result["security_score"], 57)
        self.assertEqual(result["security_grade"], "D")
        self.assertEqual(
            result["score_breakdown"],
            [
                {
                    "severity": "CRITICAL",
                    "title": "Command injection",
                    "findings": 1,
                    "risk_share": 100,
                }
            ],
        )

    def test_safe_code_has_no_findings(self):
        result = self.scan_files({"app.py": "print('hello')\n"})

        self.assertEqual(result["findings"], [])
        self.assertEqual(result["security_score"], 100)
        self.assertEqual(result["security_grade"], "A+")
        self.assertEqual(result["score_breakdown"], [])

    def test_only_python_files_are_scanned(self):
        result = self.scan_files({"app.js": "eval(userInput)\n", "app.py": "x = 1\n"})

        self.assertEqual(result["files_scanned"], 1)
        self.assertEqual(result["findings"], [])

    def test_canopignore_excludes_files(self):
        result = self.scan_files(
            {"ignored.py": "import os\nos.system(input())\n"},
            ignore="ignored.py\n",
        )

        self.assertEqual(result["findings"], [])
        self.assertEqual(result["files_skipped_ignore"], 1)

    def test_sarif_contains_release_metadata_and_findings(self):
        result = self.scan_files({"app.py": "import os\nos.system(input())\n"})

        sarif = export_sarif(result)
        driver = sarif["runs"][0]["tool"]["driver"]

        self.assertEqual(driver["version"], __version__)
        self.assertEqual(driver["informationUri"], "https://github.com/openbreach/CanoP")
        self.assertEqual(len(sarif["runs"][0]["results"]), 1)
        self.assertEqual(driver["rules"][0]["shortDescription"]["text"], "Command injection")
        self.assertIn("run their own commands", driver["rules"][0]["fullDescription"]["text"])
        self.assertIn("shell=False", driver["rules"][0]["help"]["text"])
        json.dumps(sarif)

    def test_legacy_taint_tracks_input_to_os_system(self):
        result = self.scan_files(
            {"app.py": ("import os\ncommand = input()\nos.system('ls ' + command)\n")},
            taint_engine="legacy",
        )

        taint = [f for f in result["findings"] if f["engine"] == "taint"]
        self.assertEqual(len(taint), 1)
        self.assertEqual(taint[0]["rule_id"], "py.system")
        self.assertEqual(taint[0]["source"]["kind"], "python.stdin")
        self.assertEqual(taint[0]["sink"]["kind"], "os.system")

    def test_legacy_taint_tracks_http_request_to_sql(self):
        result = self.scan_files(
            {
                "app.py": (
                    "from flask import request\n"
                    "username = request.args.get('username')\n"
                    "cursor.execute('SELECT * FROM users WHERE name = ' + username)\n"
                )
            },
            taint_engine="legacy",
        )

        taint = [f for f in result["findings"] if f["engine"] == "taint"]
        self.assertEqual(len(taint), 1)
        self.assertEqual(taint[0]["category"], "sql-injection")
        self.assertEqual(taint[0]["sink"]["kind"], "cursor.execute")

    def test_v2_taint_tracks_http_request_to_sql(self):
        result = self.scan_files(
            {
                "app.py": (
                    "import sqlite3\n"
                    "from flask import request\n"
                    "username = request.args.get('username')\n"
                    "cursor.execute('SELECT * FROM users WHERE name = ' + username)\n"
                )
            }
        )

        self.assertEqual(len(result["findings"]), 1)
        self.assertEqual(result["findings"][0]["engine"], "taint-v2")
        self.assertEqual(result["findings"][0]["category"], "sql-injection")
        self.assertEqual(result["findings"][0]["source"]["kind"], "HTTP_REQUEST")

    def test_v2_reports_sql_without_a_database_import(self):
        header = "from flask import request\nfrom myapp.db import get_cursor, db, job\n"
        name = "request.args['name']"
        query = f"'SELECT * FROM users WHERE name = ' + {name}"
        vulnerable = (
            f"get_cursor().execute({query})\n",
            f"db.session.execute({query})\n",
            f"self._dbConn.execute({name})\n",
            f"job.execute({query})\n",
            f"def view(cursor):\n    cursor.executemany({query}, [])\n",
            f"async def view():\n    (await db.acquire()).execute({query})\n",
            f"def run(q):\n    get_cursor().execute(q)\nrun({query})\n",
        )
        safe = (
            f"job.execute({name})\n",
            f"job.execute('update ' + {name})\n",
            f"get_cursor().execute('SELECT 1 FROM t WHERE n = ?', ({name},))\n",
            f"db.session.execute(db.select(db.User).filter_by(name={name}))\n",
            f"db.session.execute(db.select(db.User).where(db.User.name.like({name})))\n",
            f"db.session.execute(db.insert(db.User).values(name={name}))\n",
        )
        for body in vulnerable:
            with self.subTest(body=body):
                findings = self.scan_files({"app.py": header + body})["findings"]
                self.assertEqual([item["category"] for item in findings], ["sql-injection"])
                self.assertEqual(findings[0]["confidence"], "MEDIUM")
        for body in safe:
            with self.subTest(body=body):
                findings = self.scan_files({"app.py": header + body})["findings"]
                self.assertEqual(findings, [])

    def test_v2_reports_chained_sql_call_with_database_import(self):
        source = "import sqlite3\nsqlite3.connect('x').cursor().execute(input())\n"
        findings = self.scan_files({"app.py": source})["findings"]

        self.assertEqual([item["category"] for item in findings], ["sql-injection"])
        self.assertEqual(findings[0]["confidence"], "HIGH")

    def test_python_taint_does_not_report_constant_shell_command(self):
        result = self.scan_files({"app.py": "import os\nos.system('uptime')\n"})

        taint = [f for f in result["findings"] if f["engine"] == "taint-v2"]
        self.assertEqual(taint, [])

    def test_fast_taint_mode_disables_taint_analysis(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "app.py").write_text(
                "import os\ncommand = input()\nos.system(command)\n",
                encoding="utf-8",
            )
            result = run_scan(str(root), taint_mode="fast")

        taint = [f for f in result["findings"] if f["engine"] == "taint-v2"]
        self.assertEqual(taint, [])

    def test_unknown_options_are_rejected(self):
        for options in ({"taint_mode": "typo"}, {"taint_engine": "v3"}, {"min_confidence": "low"}):
            with self.subTest(**options), self.assertRaises(ValueError):
                self.scan_files({"app.py": "eval(input())\n"}, **options)

    def test_engines_agree_on_rule_and_category(self):
        cases = {
            "eval(input())\n": ("py.eval", "code-injection"),
            "import os\nos.system(input())\n": ("py.system", "command-injection"),
            "import sqlite3\ncursor.execute(input())\n": ("py.sql.execute", "sql-injection"),
            # The rule does not depend on the variable name, or on the imports.
            "import sqlite3\ncur.execute(input())\n": ("py.sql.execute", "sql-injection"),
            "cur.execute(input())\n": ("py.sql.execute", "sql-injection"),
        }
        for source, expected in cases.items():
            for engine in ("legacy", "v2", "both"):
                with self.subTest(source=source, engine=engine):
                    findings = self.scan_files({"app.py": source}, taint_engine=engine)["findings"]
                    self.assertEqual(
                        [(item["rule_id"], item["category"]) for item in findings], [expected]
                    )

    def test_ignore_comments_work_for_every_engine(self):
        for comment in ("canop: ignore", "canop: ignore[py.eval] trusted", "canop:ignore"):
            for engine in ("legacy", "v2", "both"):
                with self.subTest(comment=comment, engine=engine):
                    source = (
                        f"eval(input())  # {comment}\nexec(input())  # canop: ignore[py.eval]\n"
                    )
                    findings = self.scan_files({"app.py": source}, taint_engine=engine)["findings"]
                    self.assertEqual([item["rule_id"] for item in findings], ["py.exec"])

    def test_every_engine_exports_the_steps_of_a_flow(self):
        source = "import os\ncommand = input()\n\nos.system(command)\n"
        for engine in ("legacy", "v2"):
            with self.subTest(engine=engine):
                result = self.scan_files({"app.py": source}, taint_engine=engine)
                finding = result["findings"][0]
                self.assertEqual((finding["source"]["line"], finding["sink"]["line"]), (2, 4))
                flow = export_sarif(result)["runs"][0]["results"][0]["codeFlows"][0]
                lines = [
                    step["location"]["physicalLocation"]["region"]["startLine"]
                    for step in flow["threadFlows"][0]["locations"]
                ]
                self.assertEqual((lines[0], lines[-1]), (2, 4))


if __name__ == "__main__":
    unittest.main()
