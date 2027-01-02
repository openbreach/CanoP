import unittest

from canop.checks.rules import load_checks
from canop.dedupe import merge_findings
from canop.taint.engine import TaintEngine


def finding(engine, rule_id, line, cwe="CWE-89", sink_line=None, path="app/db.py"):
    return {
        "rule_id": rule_id,
        "path": path,
        "line": line,
        "col": 1,
        "cwe": cwe,
        "sink": None if engine == "checks" else {"line": sink_line or line},
        "engine": engine,
    }


class MergeFindingsTests(unittest.TestCase):
    def kept(self, *findings):
        return [(item["engine"], item["rule_id"]) for item in merge_findings(list(findings))]

    def test_taint_explanation_wins_over_other_engines(self):
        self.assertEqual(
            self.kept(
                finding("checks", "check", 4),
                finding("taint", "old", 4),
                finding("taint-v2", "new", 4),
            ),
            [("taint-v2", "new")],
        )

    def test_report_at_the_sink_is_covered_by_report_at_the_call(self):
        self.assertEqual(
            self.kept(finding("taint-v2", "new", 9, sink_line=4), finding("taint", "old", 4)),
            [("taint-v2", "new")],
        )

    def test_path_separators_do_not_matter(self):
        self.assertEqual(
            self.kept(finding("taint-v2", "new", 4), finding("taint", "old", 4, path="app\\db.py")),
            [("taint-v2", "new")],
        )

    def test_different_problems_are_kept(self):
        self.assertEqual(
            self.kept(
                finding("taint-v2", "sql", 4),
                finding("taint-v2", "sql.other", 4),
                finding("checks", "secret", 4, cwe="CWE-798"),
                finding("taint", "old", 5),
            ),
            [
                ("checks", "secret"),
                ("taint-v2", "sql"),
                ("taint-v2", "sql.other"),
                ("taint", "old"),
            ],
        )


class RuleEngineTests(unittest.TestCase):
    def test_dangerous_calls_are_only_reported_by_taint_analysis(self):
        """A pattern for a taint sink would report it even when the data is safe."""
        specs = TaintEngine().specs
        assert specs is not None
        sinks = {spec.name for spec in specs.sinks}
        checks = load_checks().values()

        self.assertEqual({check.engine for check in checks}, {"pattern"})
        self.assertEqual({call for check in checks for call in check.calls} & sinks, set())


if __name__ == "__main__":
    unittest.main()
