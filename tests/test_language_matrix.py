import unittest

from tools.language_matrix import END, START, main, render_table, replace_table


class LanguageMatrixTests(unittest.TestCase):
    def test_readme_matches_languages_file(self):
        self.assertEqual(main([]), 0)

    def test_replaces_only_the_marked_table(self):
        table = render_table(
            [{"name": "Python", "status": "Experimental", "analysis": "Taint", "frameworks": []}]
        )
        result = replace_table(f"before\n{START}\nold\n{END}\nafter\n", table)

        self.assertEqual(result, f"before\n{START}\n{table}\n{END}\nafter\n")
        self.assertIn("| Python | Experimental | Taint | None |", result)

    def test_rejects_missing_markers(self):
        with self.assertRaises(ValueError):
            replace_table("no markers", "table")


if __name__ == "__main__":
    unittest.main()
