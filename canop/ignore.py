"""Ignore patterns for files, ignore comments for findings, and test file names."""

import re
from pathlib import PurePosixPath
from typing import Dict, Iterable, List, NamedTuple, Optional

_IGNORE_COMMENT = re.compile(r"#\s*canop:\s*ignore(?:\[(?P<rules>[^\]]*)\])?", re.IGNORECASE)
_TEST_FOLDERS = {"test", "testing", "tests"}


class _Pattern(NamedTuple):
    regex: "re.Pattern[str]"
    ignores: bool  # False for patterns that start with "!".
    folders_only: bool


class IgnoreRules:
    """Match paths against patterns written in ``.gitignore`` syntax."""

    def __init__(self, lines: Iterable[str]) -> None:
        self._patterns = [pattern for pattern in map(_parse, lines) if pattern is not None]
        self._folders: Dict[str, bool] = {"": False}

    def matches(self, path: str) -> bool:
        """Return whether a file, relative to the project with ``/`` separators, is ignored."""
        return self._folder_ignored(path.rpartition("/")[0]) or self._ignored(path, False)

    def _folder_ignored(self, folder: str) -> bool:
        # Like in Git, a file cannot be included again if its folder is ignored.
        if folder not in self._folders:
            parent = folder.rpartition("/")[0]
            self._folders[folder] = self._folder_ignored(parent) or self._ignored(folder, True)
        return self._folders[folder]

    def _ignored(self, path: str, is_folder: bool) -> bool:
        for pattern in reversed(self._patterns):
            if (is_folder or not pattern.folders_only) and pattern.regex.fullmatch(path):
                return pattern.ignores
        return False


def _parse(line: str) -> Optional[_Pattern]:
    text = re.sub(r"(?<!\\) +$", "", line.rstrip("\r\n"))
    if not text or text.startswith("#"):
        return None
    ignores = not text.startswith("!")
    text = text if ignores else text[1:]
    folders_only = text.endswith("/")
    text = text.rstrip("/") if folders_only else text
    if not text:
        return None
    # A pattern with a slash starts at the project folder. Others match at any depth.
    parts = text.removeprefix("/").split("/") if "/" in text else ["**", text]
    regex = ""
    for index, part in enumerate(parts):
        last = index == len(parts) - 1
        if part == "**":
            regex += ".+" if last else "(?:.+/)?"
        else:
            regex += _translate(part) + ("" if last else "/")
    return _Pattern(re.compile(regex, re.DOTALL), ignores, folders_only)


def _translate(part: str) -> str:
    """Convert one path component of a pattern to a regular expression."""
    result = ""
    index = 0
    while index < len(part):
        character = part[index]
        index += 1
        if character == "*":
            result += "[^/]*"
        elif character == "?":
            result += "[^/]"
        elif character == "[":
            # A "]" right after the opening bracket belongs to the set.
            start = index + (part[index : index + 1] in {"!", "^"})
            end = part.find("]", start + 1)
            if end < 0:
                result += re.escape(character)
                continue
            negated = "^" if start > index else ""
            members = re.sub(r"([\[&~|^])", r"\\\1", part[start:end])
            members = "\\" + members if members.startswith("]") else members
            result += f"(?!/)[{negated}{members}]"
            index = end + 1
        else:
            if character == "\\" and index < len(part):
                character = part[index]
                index += 1
            result += re.escape(character)
    return result


def drop_ignored(findings: List[dict], lines: List[str]) -> List[dict]:
    """Remove one file's findings that an ignore comment on their line accepts."""
    return [finding for finding in findings if not _is_accepted(finding, lines)]


def _is_accepted(finding: dict, lines: List[str]) -> bool:
    places = {finding["line"], (finding["sink"] or finding)["line"]}
    return any(
        _has_ignore_comment(lines[line - 1], finding["rule_id"])
        for line in places
        if 0 < line <= len(lines)
    )


def _has_ignore_comment(line: str, rule_id: str) -> bool:
    """Match ``# canop: ignore`` and ``# canop: ignore[rule-id, other-id] reason``."""
    match = _IGNORE_COMMENT.search(line)
    if match is None:
        return False
    rules = match.group("rules")
    return rules is None or rule_id in {item.strip() for item in rules.split(",")}


def is_test_file(rel_path: str) -> bool:
    path = PurePosixPath(rel_path)
    return (
        not _TEST_FOLDERS.isdisjoint(path.parts[:-1])
        or path.name.startswith("test_")
        or path.stem.endswith("_test")
        or path.name == "conftest.py"
    )
