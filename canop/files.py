"""Find the Python files to scan. Every engine and the file count use this list."""

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import AbstractSet, Dict, Iterable, Iterator, List, Optional, Tuple

from .ignore import IgnoreRules

# Installed packages, caches, and build output. Virtual environments with other
# names are recognized by their ``pyvenv.cfg`` file.
SKIPPED_FOLDERS = frozenset(
    {
        ".eggs",
        ".git",
        ".mypy_cache",
        ".nox",
        ".pytest_cache",
        ".ruff_cache",
        ".tox",
        ".venv",
        "__pycache__",
        "build",
        "dist",
        "node_modules",
        "site-packages",
        "venv",
    }
)
MAX_FILE_SIZE = 1_048_576  # 1 MB; larger files are almost always generated.


@dataclass
class FileList:
    root: Path
    paths: List[str] = field(default_factory=list)  # Relative to root, separated by "/".
    ignored: int = 0
    skipped: Dict[str, str] = field(default_factory=dict)  # Reasons by path.


def scan_root(target: Path) -> Tuple[Path, Optional[str]]:
    """Return the project folder, and the path in it if ``target`` is a single file.

    A file below the current folder belongs to the project there, so that it gives the
    same results and uses the same settings as scanning the whole project.
    """
    target = Path(target).resolve()
    if not target.is_file():
        return target, None
    current = Path.cwd().resolve()
    root = current if target.is_relative_to(current) else target.parent
    return root, target.relative_to(root).as_posix()


def find_files(
    root: Path,
    only: Optional[AbstractSet[str]] = None,
    ignore: Iterable[str] = (),
    file: Optional[str] = None,
) -> FileList:
    """List a project's Python files, a part of them in ``only``, or just ``file``.

    ``ignore`` adds patterns to the project's ``.canopignore`` file.
    """
    root = Path(root).resolve()
    rules = IgnoreRules([*_canopignore_lines(root), *ignore])
    result = FileList(root)
    for path in _walk(root) if file is None else [file]:
        if not path.lower().endswith(".py") or (only is not None and path not in only):
            continue
        if rules.matches(path):
            result.ignored += 1
            continue
        try:
            too_large = (root / path).stat().st_size > MAX_FILE_SIZE
        except OSError as exc:
            result.skipped[path] = exc.strerror or "cannot be read"
            continue
        if too_large:
            result.skipped[path] = "larger than 1 MB"
        else:
            result.paths.append(path)
    result.paths.sort()
    return result


def _walk(root: Path) -> Iterator[str]:
    for folder, names, files in os.walk(root):
        names[:] = [
            name
            for name in names
            if name not in SKIPPED_FOLDERS
            and not os.path.isfile(os.path.join(folder, name, "pyvenv.cfg"))
        ]
        prefix = Path(folder).relative_to(root)
        for name in files:
            yield (prefix / name).as_posix()


def _canopignore_lines(root: Path) -> List[str]:
    try:
        text = (root / ".canopignore").read_text(encoding="utf-8-sig", errors="replace")
    except FileNotFoundError:
        return []
    return text.splitlines()
