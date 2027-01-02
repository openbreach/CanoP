"""Calls into other files of the scanned project.

This engine analyzes one file at a time, so such calls are opaque: untrusted data
passed to them is not followed any further. A ``SummaryProvider`` can describe the
functions being called, which lets the engine follow them like in-file helpers.
"""

import sys
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import TYPE_CHECKING, Dict, Optional, Protocol, Tuple

if TYPE_CHECKING:
    from .summaries import FuncSummary


@dataclass(frozen=True)
class CallSite:
    """A call to a function defined in another file of the project."""

    path: str  # File containing the call, relative to the scanned folder.
    line: int
    callee: str  # Absolute dotted name, such as ``app.db.run_query``.


class SummaryProvider(Protocol):
    """Describes functions in other files. Must be picklable for parallel scans."""

    def summary(self, site: CallSite) -> Optional["FuncSummary"]:
        """Return what the function does with its inputs, or None if unknown."""
        ...


class NoSummaries:
    """The default provider, which knows nothing about other files."""

    def summary(self, site: CallSite) -> Optional["FuncSummary"]:
        return None


class ProjectModules:
    """Tell the project's own modules from installed and standard ones."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self._found: Dict[Tuple[Path, str], bool] = {}
        # The scanned folder may itself be a package, or be inside one.
        self._package = ""
        folder = root
        while (folder / "__init__.py").is_file() and folder != folder.parent:
            self._package = folder.name
            folder = folder.parent

    def contains(self, name: str, folder: Path) -> bool:
        """Return whether code in ``folder`` gets a project module by importing ``name``."""
        key = (folder, name)
        if key not in self._found:
            self._found[key] = self._search(name, folder)
        return self._found[key]

    def _search(self, name: str, folder: Path) -> bool:
        if name in sys.stdlib_module_names:
            return False
        if name == self._package:
            return True
        # Modules inside a package are not importable by their last name alone.
        if not (folder / "__init__.py").is_file():
            for base in (folder / name, folder / "src" / name):
                if base.with_name(f"{name}.py").is_file():
                    return True
                if base.is_dir() and next(base.glob("*.py"), None) is not None:
                    return True
        return folder != self.root and self.contains(name, folder.parent)


class ProjectFile:
    """Resolves one file's calls into the rest of the project."""

    def __init__(self, path: str, modules: ProjectModules, provider: SummaryProvider) -> None:
        self.path = path
        self.modules = modules
        self.provider = provider
        self._folder = PurePosixPath(path).parent

    def callee(self, name: str) -> str:
        """Return the absolute name of a project function, or nothing for other names.

        ``name`` has its import resolved, with leading dots for relative imports.
        """
        relative = name.lstrip(".")
        level = len(name) - len(relative)
        if level:
            parts = self._folder.parts[: len(self._folder.parts) - level + 1]
            return ".".join((*parts, relative))
        found = self.modules.contains(name.partition(".")[0], self.modules.root / self._folder)
        return name if found else ""

    def summary(self, callee: str, line: int) -> Optional["FuncSummary"]:
        return self.provider.summary(CallSite(self.path, line, callee))
