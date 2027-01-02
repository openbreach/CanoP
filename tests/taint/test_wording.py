import unittest
from pathlib import Path

from canop.checks import load_checks
from canop.taint.specs import TaintSpecs
from canop.taint.wording import (
    PROBLEMS,
    describe_finding,
    describe_sink,
    describe_source,
    describe_step,
)

RULES = Path(__file__).parents[2] / "canop" / "rules"


class WordingTests(unittest.TestCase):
    def test_every_rule_is_described(self):
        specs = TaintSpecs.load(RULES, mode="deep")
        self.assertLessEqual({spec.kind for spec in specs.sinks}, set(PROBLEMS))
        for label in {spec.label for spec in specs.sources}:
            self.assertNotIn(label, describe_source(label))

    def test_titles_are_unique(self):
        # Findings are grouped by title, in the terminal and for the score.
        titles = [item.title for item in PROBLEMS.values()]
        titles += [rule.title for rule in load_checks().values()]
        self.assertEqual(len(titles), len(set(titles)))

    def test_findings_name_the_source_the_use_and_the_call(self):
        self.assertEqual(
            describe_finding("cmd", ["HTTP_REQUEST"], "os.system"),
            "Data from a web request is run as a system command by os.system().",
        )
        self.assertEqual(
            describe_finding("sql", ["ARGV", "STDIN", "HTTP_REQUEST"], "db.execute", ["xss"]),
            "Data from the command line, user input and a web request is run as part of an SQL "
            "statement by db.execute(). It was made safe for HTML but not for SQL.",
        )
        self.assertEqual(
            describe_finding("xss", ["HTTP_REQUEST"], "return"),
            "Data from a web request is used as HTML without escaping in the returned page.",
        )

    def test_steps(self):
        for kind, note, name, expected in (
            ("propagation", "assignment", "query", "Saved in 'query'"),
            ("propagation", "assignment", "data['x']", "Saved in \"data['x']\""),
            ("propagation", "for iteration", "item", "Looped over as 'item'"),
            ("propagation", "framework source", "name", "Passed to the function as 'name'"),
            ("propagation", "stored by append", "parts", "Added to 'parts' by append()"),
            ("propagation", "call propagation", "text.strip", "Passed through text.strip()"),
            ("propagation", "propagation", "JoinedStr", "Placed inside a text"),
            ("propagation", "propagation", "Await", "Used in an expression"),
            ("propagation", "propagation", "self.name", "Read from 'self.name'"),
            ("propagation", "… 5 more steps", "", "… 5 more steps"),
            ("summary", "via Query.build()", "Query.build", "Passed to Query.build()"),
            (
                "sanitizer",
                "escaped for xss, but not for sql",
                "html.escape",
                "Passed through html.escape(), which makes it safe for HTML but not for SQL",
            ),
            (
                "sanitizer",
                "… 4 more steps; escaped for xss, but not for sql at line 9",
                "html.escape",
                "… 4 more steps, including html.escape(), which makes it safe for HTML but not "
                "for SQL",
            ),
        ):
            with self.subTest(note=note, name=name):
                escaped_for = ["xss"] if "escaped" in note else []
                self.assertEqual(describe_step(kind, note, name, "sql", escaped_for), expected)
        self.assertIn("does not make it safe", describe_step("sanitizer", "sanitizer", "f", "path"))
        self.assertIn("Checked, but", describe_step("propagation", "checked by ok", "x", "sql"))
        self.assertEqual(describe_sink("code", "eval"), "Run as Python code by eval()")


if __name__ == "__main__":
    unittest.main()
