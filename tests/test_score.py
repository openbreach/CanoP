import itertools
import random
import unittest

from canop.score import (
    grade_meaning,
    score_after_fixes,
    score_breakdown,
    security_grade,
    security_score,
)

SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW")


def found(severity, title="Problem", confidence="HIGH"):
    return {"severity": severity, "title": title, "confidence": confidence}


def different(severity, count):
    return [found(severity, f"{severity} {index}") for index in range(count)]


class ScoreTests(unittest.TestCase):
    def test_nothing_found_is_a_full_score(self):
        self.assertEqual(security_score([], 0), 100)
        self.assertEqual(security_score([found("INFO")], 10), 100)

    def test_one_problem_in_a_small_project(self):
        for severity, score, grade in (
            ("CRITICAL", 57, "D"),
            ("HIGH", 79, "C"),
            ("MEDIUM", 89, "B"),
            ("LOW", 97, "A"),
        ):
            with self.subTest(severity=severity):
                self.assertEqual(security_score([found(severity)], 500), score)
                self.assertEqual(security_grade(score), grade)

    def test_score_never_reaches_zero(self):
        many = [found(name, f"{name} {index % 20}") for name in SEVERITIES for index in range(5000)]
        self.assertEqual(security_score(many, 100), 1)

    def test_progress_shows_in_a_project_with_many_problems(self):
        many = [*different("CRITICAL", 5), *different("HIGH", 20)] * 10
        scores = [security_score(many[:count], 1_000) for count in (250, 20, 10, 5)]
        self.assertEqual(scores, sorted(set(scores)))

    def test_much_code_does_not_hide_a_serious_problem(self):
        for severity, limit in (("CRITICAL", 64), ("HIGH", 79), ("MEDIUM", 89), ("LOW", 99)):
            with self.subTest(severity=severity):
                self.assertEqual(security_score([found(severity)], 50_000_000), limit)

    def test_the_same_problems_weigh_less_in_more_code(self):
        problems = different("HIGH", 5)
        scores = [security_score(problems, lines) for lines in (1_000, 10_000, 100_000)]
        self.assertEqual(scores, [44, 62, 71])
        self.assertEqual(security_score(problems, 10), security_score(problems, 1_000))

    def test_repeats_weigh_less_than_different_problems(self):
        repeated = [found("HIGH")] * 5
        self.assertGreater(
            security_score(repeated, 1_000), security_score(different("HIGH", 5), 1_000)
        )
        self.assertLess(security_score(repeated, 1_000), security_score(repeated[:1], 1_000))

    def test_uncertain_findings_weigh_less_and_set_no_limit(self):
        scores = [
            security_score([found("CRITICAL", confidence=name)], 1_000)
            for name in ("HIGH", "MEDIUM", "LOW")
        ]
        self.assertEqual(scores, [57, 64, 80])

    def test_another_finding_never_raises_the_score(self):
        chance = random.Random(7)
        kinds = [
            found(severity, title, confidence)
            for severity, title, confidence in itertools.product(
                SEVERITIES, "abcd", ("HIGH", "MEDIUM", "LOW")
            )
        ]
        for lines in (50, 5_000, 800_000):
            for _ in range(100):
                findings = chance.choices(kinds, k=chance.randint(0, 25))
                before = security_score(findings, lines)
                for extra in kinds:
                    after = security_score([*findings, extra], lines)
                    self.assertLessEqual(after, before)
                    self.assertTrue(1 <= after < 100)

    def test_grades(self):
        for score, grade in (
            (100, "A+"),
            (99, "A"),
            (90, "A"),
            (89, "B"),
            (80, "B"),
            (79, "C"),
            (65, "C"),
            (64, "D"),
            (50, "D"),
            (49, "F"),
            (1, "F"),
        ):
            self.assertEqual(security_grade(score), grade)
            self.assertTrue(grade_meaning(grade))

    def test_breakdown_lists_the_worst_first(self):
        findings = [
            found("MEDIUM", "Cookie"),
            *[found("HIGH", "SQL")] * 2,
            found("HIGH", "Path", "MEDIUM"),
            found("CRITICAL", "Command"),
        ]
        self.assertEqual(
            [tuple(item.values()) for item in score_breakdown(findings)],
            [
                ("CRITICAL", "Command", 1, 55),
                ("HIGH", "SQL", 2, 27),
                ("HIGH", "Path", 1, 12),
                ("MEDIUM", "Cookie", 1, 6),
            ],
        )
        self.assertEqual(score_breakdown([]), [])

    def test_score_after_fixes_ends_at_a_full_score(self):
        findings = [*different("CRITICAL", 2), *different("LOW", 1), *different("HIGH", 3)]
        steps = score_after_fixes(findings, 1_000)

        self.assertEqual([step[:2] for step in steps], [("CRITICAL", 2), ("HIGH", 3), ("LOW", 1)])
        scores = [security_score(findings, 1_000), *(step[2] for step in steps)]
        self.assertEqual(scores, sorted(scores))
        self.assertEqual(scores[-1], 100)


if __name__ == "__main__":
    unittest.main()
