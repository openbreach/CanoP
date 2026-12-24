"""Shared helpers for reading and matching .canopignore patterns."""

from fnmatch import fnmatch
from pathlib import Path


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
