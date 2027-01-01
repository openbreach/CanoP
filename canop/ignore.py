"""Shared helpers for reading and matching .canopignore patterns and ignore comments."""

import re
from fnmatch import fnmatch
from pathlib import Path, PurePosixPath

_IGNORE_COMMENT = re.compile(r"#\s*canop:\s*ignore(?:\[(?P<rules>[^\]]*)\])?", re.IGNORECASE)
_TEST_FOLDERS = {"test", "testing", "tests"}


def _load_ignore_patterns(scan_root: Path) -> list:
    """Load glob patterns from .canopignore (same syntax as .gitignore)."""
    ignore_file = scan_root / ".canopignore"
    patterns = []
    if ignore_file.exists():
        try:
            for raw_line in ignore_file.read_text(encoding="utf-8", errors="ignore").splitlines():
                line = raw_line.strip()
                if not line or line.startswith("#"):
                    continue
                patterns.append(line)
        except OSError:
            pass
    return patterns


def _is_ignored(rel_path: str, patterns: list) -> bool:
    """Check if a relative path matches any .canopignore pattern."""
    rel_posix = rel_path.replace("\\", "/")
    for pattern in patterns:
        if fnmatch(rel_posix, pattern) or fnmatch(rel_posix, f"**/{pattern}"):
            return True
        if pattern.endswith("/") and any(
            fnmatch(part, pattern.rstrip("/")) for part in rel_posix.split("/")
        ):
            return True
    return False


def _has_ignore_comment(line: str, rule_id: str) -> bool:
    """Match ``# canop: ignore`` and ``# canop: ignore[rule-id, other-id] reason``."""
    match = _IGNORE_COMMENT.search(line)
    if match is None:
        return False
    rules = match.group("rules")
    return rules is None or rule_id in {item.strip() for item in rules.split(",")}


def _is_test_file(rel_path: str) -> bool:
    path = PurePosixPath(rel_path.replace("\\", "/"))
    return (
        not _TEST_FOLDERS.isdisjoint(path.parts[:-1])
        or path.name.startswith("test_")
        or path.stem.endswith("_test")
        or path.name == "conftest.py"
    )
