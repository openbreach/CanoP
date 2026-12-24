import tempfile
import unittest
from pathlib import Path

from tools.check_boundaries import find_import_violations


class BoundaryCheckTests(unittest.TestCase):
    def test_finds_forbidden_absolute_and_relative_imports(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            taint_root = Path(temp_dir)
            (taint_root / "engine.py").write_text(
                "import rich.console\n"
                "from rich import console\n"
                "from canop import cli\n"
                "from .. import scanner\n"
                "from . import cli\n",
                encoding="utf-8",
            )

            violations = find_import_violations(taint_root)

        self.assertEqual(
            violations,
            [
                (Path("engine.py"), 1, "rich.console"),
                (Path("engine.py"), 2, "rich"),
                (Path("engine.py"), 3, "canop.cli"),
                (Path("engine.py"), 4, "canop.scanner"),
                (Path("engine.py"), 5, "canop.taint.cli"),
            ],
        )

    def test_allows_internal_taint_imports(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            taint_root = Path(temp_dir)
            (taint_root / "engine.py").write_text(
                "from . import transfer\nfrom typing import Iterable\n",
                encoding="utf-8",
            )

            violations = find_import_violations(taint_root)

        self.assertEqual(violations, [])


if __name__ == "__main__":
    unittest.main()
