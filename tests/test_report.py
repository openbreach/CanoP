import io
import re
import tempfile
import unittest
from pathlib import Path

from rich.cells import cell_len
from rich.console import Console

from canop.report import (
    in_display_order,
    most_important,
    number,
    print_findings,
    print_summary,
)
from canop.scanner import run_scan

CASES = Path(__file__).parents[1] / "benchmarks" / "python" / "cases"


def show(results, width=100, encoding="utf-8"):
    buffer = io.BytesIO()
    file = io.TextIOWrapper(buffer, encoding=encoding, write_through=True)
    console = Console(file=file, width=width, highlight=False)
    print_findings(console, in_display_order(results), results)
    print_summary(console, results)
    return buffer.getvalue().decode(encoding).replace("\r\n", "\n")


class ReportTests(unittest.TestCase):
    def scan(self, source, **options):
        with tempfile.TemporaryDirectory() as directory:
            Path(directory, "app.py").write_text(source, encoding="utf-8")
            return run_scan(directory, **options)

    def lines(self, source, **options):
        return [line.rstrip() for line in show(self.scan(source), **options).splitlines()]

    def test_a_flow_is_shown_from_input_to_danger(self):
        lines = self.lines(
            "import os\nfrom flask import request\nhost = request.args['host']\n"
            "command = f'ping {host}'\nos.system(command)\n"
        )
        start = lines.index("  #1  app.py:5   py.system")
        self.assertEqual(
            lines[start + 1 : start + 7],
            [
                "      INPUT    3 │ host = request.args['host']",
                "                 └ Comes from a web request, then saved in 'host'",
                "        ↓      4 │ command = f'ping {host}'",
                "                 └ Saved in 'command'",
                "      DANGER   5 │ os.system(command)",
                "                 └ Run as a system command by os.system()",
            ],
        )

    def test_a_flow_on_one_line_shows_its_code_once(self):
        text = "\n".join(self.lines("eval(input())\n"))
        self.assertEqual(text.count("eval(input())"), 1)
        self.assertIn("Comes from user input, then run as Python code by eval()", text)

    def test_a_check_shows_the_line_it_is_about(self):
        for before in ("", "x = 1\n", "x = 1\ny = 2\n"):
            with self.subTest(before=before):
                lines = self.lines(f"{before}password = 'Winter2024!'\nz = 3\n")
                line = before.count("\n") + 1
                self.assertIn(f"       HERE  {line:>3} │ password = '****'", lines)

    def test_each_kind_of_problem_is_explained_once(self):
        results = self.scan("import os\nos.system(input())\nos.popen(input())\neval(input())\n")
        text = show(results)
        self.assertEqual(text.count("An attacker could run their own commands"), 1)
        self.assertIn("Command injection in 2 places", text)
        self.assertEqual([text.index(f"#{index}  ") > 0 for index in (1, 2, 3)], [True] * 3)
        self.assertNotIn("#4  ", text)

    def test_the_same_note_is_not_repeated(self):
        source = (
            "import hashlib\nhashlib.md5(password)\nhashlib.md5(password)\nhashlib.sha1(password)\n"
        )
        text = show(self.scan(source))
        self.assertIn("Weak password hash in 3 places", text)
        self.assertEqual(text.count("│ hashlib.md5(password)"), 2)
        self.assertEqual(text.count("MD5 is too fast"), 1)
        self.assertEqual(text.count("SHA-1 is too fast") + text.count("SHA1 is too fast"), 1)

    def test_long_flows_are_shortened_but_keep_checks(self):
        source = (
            "import html, sqlite3\ndef run(cursor):\n    value = input()\n"
            + "    value = value + 'x'\n"
            + "    value = html.escape(value)\n"
            + "    value = value + 'x'\n" * 5
            + "    cursor.execute(value)\n"
        )
        text = show(self.scan(source))
        self.assertLess(text.count("│ value ="), 8)
        self.assertRegex(
            text, r"more steps, including html\.escape\(\), which makes it safe for HTML"
        )
        self.assertIn("DANGER  11 │ cursor.execute(value)", text)

    def test_code_cannot_control_the_terminal(self):
        text = show(self.scan('eval(input("\x1b[31m [red]x[/red] \u202e"))\n'))
        self.assertIn('eval(input("?[31m [red]x[/red] ?"))', text)
        self.assertNotIn("\x1b", text)
        self.assertNotIn("\u202e", text)

    def test_every_case_fits_every_terminal(self):
        # Covers each rule, source, and kind of step that the benchmark knows.
        for engine in ("v2", "legacy"):
            results = run_scan(str(CASES), taint_mode="deep", taint_engine=engine)
            self.assertGreater(len(results["findings"]), 20)
            for width, encoding in ((40, "utf-8"), (80, "cp1252"), (200, "utf-8")):
                with self.subTest(engine=engine, width=width, encoding=encoding):
                    text = show(results, width, encoding)
                    widest = max(cell_len(line) for line in text.splitlines())
                    self.assertLessEqual(widest, min(width, 100))
                    self.assertIn(f"#{len(results['findings'])}  ", text)
                    # Nothing that only makes sense to people who know the engine.
                    for word in ("sink", "taint", "HTTP_REQUEST", "JoinedStr", "FormattedValue"):
                        self.assertNotIn(f" {word} ", text)
                    if encoding != "utf-8":
                        self.assertTrue(text.isascii(), set(text) - set(map(chr, range(128))))

    def test_summary_says_what_to_fix_first(self):
        results = self.scan("import os\nos.system(input())\nopen(input())\nopen(input())\n")
        text = " ".join(show(results).replace("│", "").split())
        self.assertIn("47 / 100", text)
        self.assertIn("It is not the share of the code that is vulnerable", text)
        self.assertRegex(
            text,
            r"Fix the critical problem to raise the score to \d+, "
            r"then the 2 high ones to raise it to 100\.",
        )
        one = " ".join(show(self.scan("open(input())\n")).split())
        self.assertIn("79 / 100", one)
        self.assertIn("Grade C, needs attention", one)
        self.assertIn("Fix the high problem to raise the score to 100.", one)

    def test_summary_without_findings(self):
        text = " ".join(show(self.scan("x = 1\n")).split())
        self.assertIn("100 / 100", text)
        self.assertIn("This does not prove that the code is secure", text)
        self.assertNotIn("Fix", text)

    def test_the_most_important_findings_are_picked(self):
        kinds = (("CRITICAL", "a", 2), ("HIGH", "b", 5), ("HIGH", "c", 1), ("LOW", "d", 2))
        findings = [
            {"severity": severity, "title": title, "line": line}
            for severity, title, count in kinds
            for line in range(1, count + 1)
        ]

        def pick(limit):
            return " ".join(f"{i['title']}{i['line']}" for i in most_important(findings, limit))

        self.assertEqual(pick(1), "a1")
        self.assertEqual(pick(2), "a1 a2")
        # "c" is as severe as "b", so the many places of "b" do not push it out.
        self.assertEqual(pick(4), "a1 a2 b1 c1")
        self.assertEqual(pick(6), "a1 a2 b1 b2 b3 c1")
        # A milder finding is only shown after every worse one.
        self.assertEqual(pick(8), "a1 a2 b1 b2 b3 b4 b5 c1")
        self.assertEqual(pick(9), "a1 a2 b1 b2 b3 b4 b5 c1 d1")
        self.assertEqual(most_important(findings, 10), findings)
        self.assertEqual(most_important(findings, 99), findings)

    def test_shown_and_remaining_findings_add_up(self):
        results = self.scan(
            "import os\nfrom flask import redirect, request\n"
            + "eval(input())\n" * 4
            + "os.system(input())\n"
            + "open(input())\n" * 5
            + "redirect(request.args['next'])\n" * 3
        )
        total = len(results["findings"])
        self.assertEqual(total, 13)
        for limit in range(1, total + 3):
            with self.subTest(limit=limit):
                file = io.StringIO()
                shown = most_important(in_display_order(results), limit)
                print_findings(Console(file=file, width=100), shown, results)
                text = file.getvalue()
                self.assertEqual(len(re.findall(r"^  #\d+  ", text, re.MULTILINE)), len(shown))
                rest = re.search(
                    r"^(\d+) more findings? not shown \((.+)\)\.(.+)", text, re.MULTILINE
                )
                if limit >= total:
                    self.assertIsNone(rest)
                    self.assertNotIn("more", text)
                    continue
                self.assertEqual(int(rest[1]), total - limit)
                self.assertEqual(sum(map(int, re.findall(r"\d+", rest[2]))), total - limit)
                self.assertEqual(rest[3].strip(), f"Add --all to see all {total}.")
                # Each kind in the list accounts for its own places.
                places = sum(map(int, re.findall(r"in (\d+) places", text)))
                places += len(re.findall(r"CWE-\d+$", text, re.MULTILINE))
                places -= len(re.findall(r"in \d+ places", text))
                more = sum(map(int, re.findall(r"^  \+ (\d+) more place", text, re.MULTILINE)))
                self.assertEqual(places, len(shown) + more)

    def test_numbers(self):
        self.assertEqual(
            [number(1, "fix"), number(2, "fix"), number([], "file"), number(1234, "line")],
            ["1 fix", "2 fixes", "0 files", "1,234 lines"],
        )


if __name__ == "__main__":
    unittest.main()
