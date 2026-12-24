"""Check architectural import boundaries for the taint-analysis core."""

import ast
import importlib.util
import sys
from pathlib import Path

FORBIDDEN_IMPORTS = (
    "rich",
    "canop.cli",
    "canop.scanner",
    "canop.ui",
    "canop.taint.cli",
    "canop.taint.ui",
)
TAINT_PACKAGE = "canop.taint"


def is_forbidden_import(module: str) -> bool:
    return any(
        module == forbidden or module.startswith(f"{forbidden}.")
        for forbidden in FORBIDDEN_IMPORTS
    )


def find_import_violations(taint_root: Path) -> list[tuple[Path, int, str]]:
    violations = []
    for source_path in sorted(taint_root.rglob("*.py")):
        tree = ast.parse(source_path.read_text(encoding="utf-8"), filename=str(source_path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported_modules = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom):
                module = node.module or ""
                if node.level:
                    module = importlib.util.resolve_name("." * node.level + module, TAINT_PACKAGE)
                imported_modules = [module]
                if not is_forbidden_import(module):
                    imported_modules.extend(
                        f"{module}.{alias.name}" if module else alias.name for alias in node.names
                    )
            else:
                continue

            for imported_module in imported_modules:
                if is_forbidden_import(imported_module):
                    violations.append(
                        (source_path.relative_to(taint_root), node.lineno, imported_module)
                    )
    return violations


def main() -> int:
    repo_root = Path(__file__).resolve().parents[1]
    taint_root = repo_root / "canop" / "taint"
    if not taint_root.is_dir():
        print(f"Boundary check could not find {taint_root}", file=sys.stderr)
        return 2

    violations = find_import_violations(taint_root)
    if violations:
        for source_path, line_number, imported_module in violations:
            print(
                f"{taint_root / source_path}:{line_number}: "
                f"forbidden import '{imported_module}' in taint core"
            )
        return 1

    print("Taint import boundaries passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
