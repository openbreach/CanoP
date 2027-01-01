import json
import tempfile
import unittest
from pathlib import Path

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
        self.assertEqual(result["security_score"], 49)
        self.assertEqual(result["security_grade"], "F")

    def test_safe_code_has_no_findings(self):
        result = self.scan_files({"app.py": "print('hello')\n"})

        self.assertEqual(result["findings"], [])
        self.assertEqual(result["security_score"], 100)
        self.assertEqual(result["security_grade"], "A+")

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

        self.assertEqual(driver["version"], "0.3.5")
        self.assertEqual(driver["informationUri"], "https://github.com/openbreach/CanoP")
        self.assertEqual(len(sarif["runs"][0]["results"]), 1)
        json.dumps(sarif)

    def test_legacy_taint_tracks_input_to_os_system(self):
        result = self.scan_files(
            {"app.py": ("import os\ncommand = input()\nos.system('ls ' + command)\n")},
            taint_engine="legacy",
        )

        taint = [f for f in result["findings"] if f["engine"] == "taint"]
        self.assertEqual(len(taint), 1)
        self.assertEqual(taint[0]["rule_id"], "CANOP-TAINT-COMMAND-INJECTION")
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


if __name__ == "__main__":
    unittest.main()
