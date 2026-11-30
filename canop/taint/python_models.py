"""Python-specific import resolution used by the language-neutral specs layer."""

import ast
from typing import Dict, Set


class ImportMap:
    def __init__(self, aliases: Dict[str, str], imports: Set[str]) -> None:
        self.aliases = dict(aliases)
        self.imports = set(imports)
        self.params: Set[str] = set()

    @classmethod
    def build(cls, module_ast: ast.Module) -> "ImportMap":
        aliases: Dict[str, str] = {}
        imports: Set[str] = set()
        for statement in module_ast.body:
            if isinstance(statement, ast.Import):
                for item in statement.names:
                    imports.add(item.name)
                    if item.asname:
                        aliases[item.asname] = item.name
                    else:
                        root = item.name.split(".", 1)[0]
                        aliases[root] = root
            elif isinstance(statement, ast.ImportFrom) and statement.level == 0:
                if not statement.module:
                    continue
                imports.add(statement.module)
                for item in statement.names:
                    if item.name == "*":
                        continue
                    aliases[item.asname or item.name] = (
                        f"{statement.module}.{item.name}"
                    )
        return cls(aliases, imports)

    def resolve(self, dotted: str) -> str:
        if not isinstance(dotted, str) or not dotted:
            raise ValueError("dotted name must be a non-empty string")
        root, separator, suffix = dotted.partition(".")
        if root in self.params or root not in self.aliases:
            return dotted
        canonical = self.aliases[root]
        return canonical + (separator + suffix if separator else "")
