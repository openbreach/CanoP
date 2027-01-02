import contextlib
import subprocess
import tempfile
import unittest
from pathlib import Path

from canop.files import MAX_FILE_SIZE, find_files, scan_root
from canop.ignore import IgnoreRules
from canop.scanner import _get_changed_files, run_scan

VULNERABLE = "eval(input())\n"


def write(root, *names, text=VULNERABLE):
    for name in names:
        path = Path(root, name)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")


def git(root, *arguments):
    identity = ["-c", "user.name=Test", "-c", "user.email=test@example.com"]
    subprocess.run(["git", *identity, *arguments], cwd=root, check=True, capture_output=True)


class IgnoreRulesTests(unittest.TestCase):
    def test_patterns_work_like_in_gitignore(self):
        # Checked against "git check-ignore".
        cases = (
            (["docs"], ["docs/a.py", "src/docs/a.py"], ["docs.py", "mydocs/a.py"]),
            (["/docs/"], ["docs/a.py"], ["src/docs/a.py"]),
            (["src/gen/"], ["src/gen/a.py", "src/gen/b/c.py"], ["gen/a.py", "lib/src/gen/a.py"]),
            (["gen/"], ["src/gen/a.py"], ["gen.py"]),
            (["*.py", "!keep.py"], ["a.py", "src/a.py"], ["keep.py", "src/keep.py"]),
            (["src/", "!src/keep.py"], ["src/keep.py"], ["keep.py"]),
            (["src/*", "!src/keep.py"], ["src/a.py", "src/b/keep.py"], ["src/keep.py"]),
            (["**/fixtures/"], ["fixtures/a.py", "a/b/fixtures/c.py"], ["fixtures.py"]),
            (["docs/**"], ["docs/a.py", "docs/b/c.py"], ["src/docs/a.py"]),
            (["a/**/z.py"], ["a/z.py", "a/b/c/z.py"], ["z.py", "b/a/z.py"]),
            (["src/*.py"], ["src/a.py"], ["src/b/a.py"]),
            (["test_?.py", "[ab].py", "[!ab]c.py"], ["test_1.py", "a.py", "cc.py"], ["ac.py"]),
            (["# note", "", "  ", "\\#a.py", "\\!b.py"], ["#a.py", "!b.py"], ["a.py", "b.py"]),
            (["a.py  "], ["a.py"], []),
            (["[a.py"], ["[a.py"], ["a.py"]),
        )
        for patterns, ignored, kept in cases:
            rules = IgnoreRules(patterns)
            for path in ignored:
                with self.subTest(patterns=patterns, path=path):
                    self.assertTrue(rules.matches(path))
            for path in kept:
                with self.subTest(patterns=patterns, path=path):
                    self.assertFalse(rules.matches(path))


class FindFilesTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name).resolve()

    def test_counts_match_the_files_that_are_analyzed(self):
        scanned = ["app.py", "bin/a.py", "env/a.py", "obj/a.py", "target/a.py", "vendor/a.py"]
        skipped = [".tox/a.py", ".venv/a.py", "build/a.py", "node_modules/a.py", "py311/lib/a.py"]
        write(self.root, *scanned, *skipped, "notes.txt")
        write(self.root, "py311/pyvenv.cfg", text="home = /usr/bin\n")

        for engine in ("v2", "legacy", "both"):
            with self.subTest(engine=engine):
                result = run_scan(str(self.root), taint_engine=engine)
                self.assertEqual(result["files_scanned"], len(scanned))
                self.assertEqual(sorted(f["path"] for f in result["findings"]), scanned)

    def test_large_files_are_reported_as_not_analyzed(self):
        write(self.root, "big.py", text=VULNERABLE + "#" * MAX_FILE_SIZE)
        write(self.root, "app.py", text="x = 1\n")
        result = run_scan(str(self.root))

        self.assertEqual((result["files_scanned"], result["findings"]), (1, []))
        self.assertEqual(
            result["files_not_analyzed"], [{"path": "big.py", "reason": "larger than 1 MB"}]
        )

    def test_files_that_cannot_be_parsed_give_no_score(self):
        write(self.root, "bad.py", text="def broken(:\n")
        with self.assertLogs("canop.taint.engine", "WARNING"):
            result = run_scan(str(self.root))

        self.assertEqual(result["files_scanned"], 0)
        self.assertEqual((result["security_score"], result["security_grade"]), (None, None))
        self.assertEqual([item["path"] for item in result["files_not_analyzed"]], ["bad.py"])

    def test_declared_encodings_are_used(self):
        (self.root / "bom.py").write_bytes(b"\xef\xbb\xbf" + VULNERABLE.encode())
        latin = f"# coding: latin-1\nname = 'caf\xe9'\n{VULNERABLE}"
        (self.root / "latin.py").write_bytes(latin.encode("latin-1"))

        findings = run_scan(str(self.root), taint_engine="both")["findings"]

        self.assertEqual([item["path"] for item in findings], ["bom.py", "latin.py"])

    def test_both_ignore_settings_apply_to_every_engine(self):
        write(self.root, "app.py", "docs/a.py", "src/gen/a.py")
        write(self.root, ".canopignore", text="src/gen/\n")
        write(self.root, ".canop.yml", text="ignore:\n  - docs\n")
        for engine in ("v2", "legacy", "both"):
            with self.subTest(engine=engine):
                result = run_scan(str(self.root), taint_engine=engine)
                self.assertEqual([f["path"] for f in result["findings"]], ["app.py"])
                self.assertEqual(result["files_skipped_ignore"], 2)

    def test_single_file(self):
        write(self.root, "src/app.py", "src/other.py", "build/tool.py")
        write(self.root, ".canopignore", text="src/other.py\n")

        with contextlib.chdir(self.root):
            inside = run_scan("src/app.py")
            ignored = run_scan("src/other.py")
            # A file that was asked for by name is scanned in any folder.
            build = run_scan("build/tool.py")
        outside = run_scan(str(self.root / "src" / "app.py"))

        self.assertEqual([f["path"] for f in inside["findings"]], ["src/app.py"])
        self.assertEqual((ignored["files_scanned"], ignored["files_skipped_ignore"]), (0, 1))
        self.assertEqual([f["path"] for f in build["findings"]], ["build/tool.py"])
        self.assertEqual([f["path"] for f in outside["findings"]], ["app.py"])
        self.assertEqual(scan_root(self.root), (self.root, None))


class ChangedFilesTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name).resolve()

    def test_modified_staged_and_new_files(self):
        git(self.root, "init", "-q")
        write(self.root, "same.py", "gone.py", "src/edited.py", "src/staged.py", "src/caf\xe9.py")
        write(self.root, ".gitignore", text="secret.py\n")
        git(self.root, "add", ".")
        git(self.root, "commit", "-q", "-m", "first")
        write(self.root, "src/edited.py", "src/staged.py", "src/caf\xe9.py", text="exec(input())\n")
        write(self.root, "src/new.py", "top.py", "secret.py")
        git(self.root, "add", "src/staged.py")
        (self.root / "gone.py").unlink()
        expected = {"src/caf\xe9.py", "src/edited.py", "src/new.py", "src/staged.py", "top.py"}

        self.assertEqual(_get_changed_files(self.root), expected | {"gone.py"})
        for engine in ("v2", "legacy", "both"):
            with self.subTest(engine=engine):
                result = run_scan(str(self.root), changed_only=True, taint_engine=engine)
                self.assertEqual({f["path"] for f in result["findings"]}, expected)
                self.assertEqual(result["files_scanned"], len(expected))

        # Names are relative to the scanned folder.
        below = run_scan(str(self.root / "src"), changed_only=True)
        names = {name.removeprefix("src/") for name in expected - {"top.py"}}
        self.assertEqual({f["path"] for f in below["findings"]}, names)

    def test_repository_without_commits(self):
        git(self.root, "init", "-q")
        write(self.root, "added.py", "untracked.py")
        git(self.root, "add", "added.py")

        self.assertEqual(_get_changed_files(self.root), {"added.py", "untracked.py"})

    def test_folder_outside_git(self):
        with self.assertRaisesRegex(RuntimeError, "only works in a Git repository"):
            run_scan(str(self.root), changed_only=True)


class FindFilesOrderTests(unittest.TestCase):
    def test_order_is_stable(self):
        with tempfile.TemporaryDirectory() as directory:
            write(directory, "b.py", "a/z.py", "a.py")
            self.assertEqual(find_files(Path(directory)).paths, ["a.py", "a/z.py", "b.py"])


if __name__ == "__main__":
    unittest.main()
