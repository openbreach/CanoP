import tempfile
import unittest
from collections import Counter
from pathlib import Path

from benchmarks.python.mutate import KNOWN_FAILURES, run
from benchmarks.python.run import Case, EngineRun, load_cases, measure, measure_scopes
from canop.taint.engine import _LEGACY_RULE_IDS, TaintEngine


class PythonBenchmarkTests(unittest.TestCase):
    def test_findings_must_match_expected_rule_and_line(self):
        case_path = Path("vulnerable.py")
        case = Case(
            path=case_path,
            kind="cmd",
            expected_rule="EXPECTED-RULE",
            expected_line=4,
            lines=4,
        )
        run = EngineRun(
            engine="v2",
            elapsed_s=0.1,
            locations={
                case_path: Counter(
                    {
                        (4, "WRONG-RULE"): 1,
                        (3, "EXPECTED-RULE"): 1,
                    }
                )
            },
        )

        metrics = measure([case], run)["cmd"]

        self.assertEqual((metrics.tp, metrics.fp, metrics.fn), (0, 2, 1))

    def test_missed_flow_through_another_file_is_not_counted_against_the_engine(self):
        case = Case(Path("main.py"), "cmd", "RULE", 4, 4, "inter-file", (Path("helper.py"),))
        silent = EngineRun("v2", 0.1, {})
        wrong = EngineRun("v2", 0.1, {case.path: Counter({(0, "RULE"): 1})})

        self.assertEqual(measure([case], silent)["cmd"].fn, 0)
        self.assertEqual(measure_scopes([case], silent)["inter-file"].fn, 1)
        self.assertEqual(measure([case], wrong)["cmd"].fp, 1)

    def test_cases_need_a_scope(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "cmd").mkdir()
            (root / "cmd" / "case.py").write_text("# expect: none\nprint()\n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "scope"):
                load_cases(root)

    def test_expected_rules_exist(self):
        specs = TaintEngine().specs
        assert specs is not None
        known = {spec.id for spec in specs.sinks} | set(_LEGACY_RULE_IDS.values())

        expected = {case.expected_rule for case in load_cases() if case.expected_rule}

        self.assertEqual(expected - known, set())

    def test_rewritten_cases_keep_their_results(self):
        totals, failures = run()

        self.assertEqual(failures.keys(), KNOWN_FAILURES)
        for name, count in totals.items():
            self.assertGreaterEqual(count["vulnerable"], 20, name)
            self.assertEqual(count["vulnerable ok"], count["vulnerable"], name)


if __name__ == "__main__":
    unittest.main()
