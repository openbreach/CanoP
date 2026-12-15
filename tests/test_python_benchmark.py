import unittest
from collections import Counter
from pathlib import Path

from benchmarks.python.run import Case, EngineRun, measure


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


if __name__ == "__main__":
    unittest.main()
