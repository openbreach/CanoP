import unittest

from tests.taint.test_external import scan

HEADER = (
    "from pathlib import Path\n"
    "from fastapi import APIRouter\n"
    "from pydantic import UUID4\n"
    "from slugify import slugify\n"
    "from settings import ALLOWED, base\n"
    "router = APIRouter()\n"
    'BASE = Path("/srv")\n'
)


class PathCheckTests(unittest.TestCase):
    """Each safe pattern comes from a real project, next to a similar unsafe one."""

    def reported(self, body, parameters="name: str"):
        lines = "".join(f"    {line}\n" for line in body.split("\n"))
        source = f'{HEADER}@router.get("/x")\ndef view({parameters}):\n{lines}'
        return bool(scan({"main.py": source}))

    def test_folder_comparison(self):
        check = (
            "path = BASE / name\nif path.resolve().parent {} BASE:\n    return\npath.read_text()"
        )
        self.assertFalse(self.reported(check.format("!=")))
        self.assertTrue(self.reported(check.format("==")))

    def test_folder_comparison_with_untrusted_folder(self):
        body = (
            "path = Path(name)\nif path.parent != Path(name).parent:\n    return\npath.read_text()"
        )
        self.assertTrue(self.reported(body))

    def test_file_name_without_folders(self):
        self.assertFalse(self.reported("(BASE / Path(name).name).read_text()"))
        self.assertTrue(self.reported("(BASE / Path(name).parent).read_text()"))

    def test_any_allowed_folder(self):
        check = (
            "path = Path(name).resolve()\n"
            "if {} any(path.is_relative_to(item) for item in [BASE]):\n    return\n"
            "path.read_text()"
        )
        self.assertFalse(self.reported(check.format("not")))
        self.assertTrue(self.reported(check.format("")))

    def test_slug_and_imported_allowlist(self):
        check = "if name {} ALLOWED:\n    return\nopen(name)"
        self.assertFalse(self.reported("open(slugify(name))"))
        self.assertFalse(self.reported(check.format("not in")))
        self.assertTrue(self.reported(check.format("in")))
        self.assertTrue(self.reported(check.format("not in").replace("ALLOWED", "base")))

    def test_uuid_parameter(self):
        self.assertFalse(self.reported("open(name)", "name: UUID4"))

    def test_handler_receiver_is_not_request_data(self):
        source = HEADER + (
            "class Files:\n"
            '    @router.get("/x")\n'
            "    def view(self, name: str):\n"
            "        open({})\n"
        )
        self.assertEqual(scan({"main.py": source.format("self.folder")}), [])
        self.assertEqual(scan({"main.py": source.format("name")}), [("main.py", 11)])


if __name__ == "__main__":
    unittest.main()
