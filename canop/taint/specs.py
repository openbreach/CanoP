"""Load and match data-driven taint specifications."""

import re
from dataclasses import dataclass
from functools import cached_property
from pathlib import Path
from typing import AbstractSet, Dict, FrozenSet, Iterator, List, Optional, Protocol, Tuple, Union


class SpecContext(Protocol):
    @property
    def imports(self) -> AbstractSet[str]: ...

    @property
    def params(self) -> AbstractSet[str]: ...

    def resolve(self, dotted: str) -> str: ...


class TaintSpecError(ValueError):
    """Raised when a taint specification file is invalid."""


@dataclass(frozen=True)
class SourceSpec:
    id: str
    kind: str
    name: str
    label: str
    confidence: str
    requires_param: Optional[str] = None
    requires_import: Tuple[str, ...] = ()
    modes: FrozenSet[str] = frozenset()


@dataclass(frozen=True)
class SinkSpec:
    id: str
    name: str
    arg: Union[int, str]
    kind: str
    severity: str
    cwe: str
    requires_import: Tuple[str, ...] = ()
    condition: Optional[str] = None
    confidence: str = "HIGH"
    keywords: Tuple[str, ...] = ()  # Names the argument can be passed by.


@dataclass(frozen=True)
class SanitizerSpec:
    id: str
    name: str
    neutralizes: Union[str, FrozenSet[str]]


_CLEAN_BUILTINS = frozenset(
    {"len", "bool", "isinstance", "issubclass", "type", "id", "callable", "hash", "open"}
)
_BUILTIN_NAMES = _CLEAN_BUILTINS | frozenset({"input", "eval", "exec", "compile"})
_CLEAN_METHODS = frozenset(
    {
        "startswith",
        "endswith",
        "isdigit",
        "isalpha",
        "isalnum",
        "isnumeric",
        "isspace",
        "isupper",
        "islower",
        "__contains__",
        "hexdigest",
    }
)
_SINK_KINDS = frozenset(
    {"code", "cmd", "sql", "path", "ssrf", "xss", "deser", "redirect"}
) | frozenset({"ldap", "template", "xpath"})
_SEVERITIES = frozenset({"CRITICAL", "HIGH", "MEDIUM", "LOW"})
_CONFIDENCES = frozenset({"HIGH", "MEDIUM", "LOW"})
_MODES = frozenset({"balanced", "deep"})
_WILDCARD = re.compile(r"^\*\.[A-Za-z_][A-Za-z0-9_]*$")


def _resolve(dotted: str, ctx: SpecContext) -> str:
    canonical = ctx.resolve(dotted)
    if not isinstance(canonical, str) or not canonical:
        raise TypeError("context.resolve() must return a non-empty dotted name")
    return canonical


def _has_required_import(ctx: SpecContext, requirements: Tuple[str, ...]) -> bool:
    if not requirements:
        return True
    imports = ctx.imports
    return any(
        imported == required or imported.startswith(required + ".")
        for required in requirements
        for imported in imports
    )


def _is_shadowed(dotted: str, ctx: SpecContext) -> bool:
    root = dotted.partition(".")[0]
    if root not in ctx.params:
        return False
    aliases = getattr(ctx, "aliases", {})
    return root in aliases or root in ctx.imports or root in _BUILTIN_NAMES


def _yaml_error(path: Path, error: Exception) -> TaintSpecError:
    mark = getattr(error, "problem_mark", None)
    if mark is None:
        return TaintSpecError(f"{path}: {error}")
    return TaintSpecError(f"{path}:{mark.line + 1}:{mark.column + 1}: {error}")


def _load_document(path: Path, section: str) -> list:
    try:
        import yaml
    except ImportError as exc:
        raise TaintSpecError("PyYAML is required to load taint specifications") from exc

    try:
        loader = getattr(yaml, "CSafeLoader", yaml.SafeLoader)
        document = yaml.load(path.read_text(encoding="utf-8"), Loader=loader)
    except yaml.YAMLError as exc:
        raise _yaml_error(path, exc) from exc
    except OSError as exc:
        raise TaintSpecError(f"{path}: unable to read specification: {exc}") from exc
    except UnicodeError as exc:
        raise TaintSpecError(f"{path}: specification is not valid UTF-8: {exc}") from exc

    if not isinstance(document, dict) or set(document) != {section}:
        raise TaintSpecError(f"{path}: expected a single top-level '{section}' list")
    entries = document[section]
    if not isinstance(entries, list):
        raise TaintSpecError(f"{path}: '{section}' must be a list")
    return entries


def _required_string(entry: dict, key: str, path: Path, index: int) -> str:
    value = entry.get(key)
    if not isinstance(value, str) or not value.strip():
        raise TaintSpecError(f"{path}: {key!r} must be a non-empty string in entry {index}")
    return value.strip()


def _reject_unknown_keys(entry: dict, allowed: FrozenSet[str], path: Path, index: int) -> None:
    unknown = sorted(str(key) for key in set(entry) - allowed)
    if unknown:
        raise TaintSpecError(f"{path}: unknown field(s) in entry {index}: {', '.join(unknown)}")


def _string_list(
    entry: dict, key: str, path: Path, index: int, *, required: bool = False
) -> Tuple[str, ...]:
    value = entry.get(key, [])
    if not isinstance(value, list) or any(
        not isinstance(item, str) or not item.strip() for item in value
    ):
        raise TaintSpecError(
            f"{path}: {key!r} must be a list of non-empty strings in entry {index}"
        )
    if required and not value:
        raise TaintSpecError(f"{path}: {key!r} cannot be empty in entry {index}")
    normalized = tuple(item.strip() for item in value)
    if len(set(normalized)) != len(normalized):
        raise TaintSpecError(f"{path}: {key!r} contains duplicates in entry {index}")
    return normalized


def _keywords(entry: dict, path: Path, index: int) -> Tuple[str, ...]:
    if isinstance(entry.get("keyword"), list):
        return _string_list(entry, "keyword", path, index, required=True)
    return (_required_string(entry, "keyword", path, index),) if "keyword" in entry else ()


def _validate_entries(entries: list, path: Path) -> Tuple[dict, ...]:
    result = []
    for index, entry in enumerate(entries, 1):
        if not isinstance(entry, dict):
            raise TaintSpecError(f"{path}: entry {index} must be a mapping")
        result.append(entry)
    return tuple(result)


@dataclass(frozen=True)
class TaintSpecs:
    sources: Tuple[SourceSpec, ...]
    sinks: Tuple[SinkSpec, ...]
    sanitizers: Tuple[SanitizerSpec, ...]

    @classmethod
    def load(cls, rules_dir: Union[str, Path], mode: str = "balanced") -> "TaintSpecs":
        if mode not in _MODES:
            raise ValueError(f"unsupported taint mode {mode!r}; expected balanced or deep")

        rules_path = Path(rules_dir)
        source_path = rules_path / "taint-sources.yml"
        sink_path = rules_path / "taint-sinks.yml"
        sanitizer_path = rules_path / "taint-sanitizers.yml"
        raw_sources = _validate_entries(_load_document(source_path, "sources"), source_path)
        raw_sinks = _validate_entries(_load_document(sink_path, "sinks"), sink_path)
        raw_sanitizers = _validate_entries(
            _load_document(sanitizer_path, "sanitizers"), sanitizer_path
        )

        source_specs = []
        for index, entry in enumerate(raw_sources, 1):
            _reject_unknown_keys(
                entry,
                frozenset(
                    {
                        "id",
                        "kind",
                        "name",
                        "label",
                        "confidence",
                        "requires_param",
                        "requires_import",
                        "modes",
                    }
                ),
                source_path,
                index,
            )
            rule_id = _required_string(entry, "id", source_path, index)
            kind = _required_string(entry, "kind", source_path, index)
            name = _required_string(entry, "name", source_path, index)
            label = _required_string(entry, "label", source_path, index)
            confidence = _required_string(entry, "confidence", source_path, index)
            if kind not in {"call", "attr"}:
                raise TaintSpecError(
                    f"{source_path}: unsupported source kind {kind!r} in entry {index}"
                )
            if confidence not in _CONFIDENCES:
                raise TaintSpecError(
                    f"{source_path}: invalid confidence {confidence!r} in entry {index}"
                )
            requires_import = _string_list(entry, "requires_import", source_path, index)
            if "*" in name and (
                kind != "call" or not _WILDCARD.fullmatch(name) or not requires_import
            ):
                raise TaintSpecError(
                    f"{source_path}: wildcard sources must be calls that use '*.name' and "
                    f"specify 'requires_import' in entry {index}"
                )
            raw_modes = _string_list(entry, "modes", source_path, index)
            if any(item not in _MODES for item in raw_modes):
                raise TaintSpecError(
                    f"{source_path}: invalid mode in entry {index}; expected balanced or deep"
                )
            requires_param = entry.get("requires_param")
            if requires_param is not None and (
                not isinstance(requires_param, str) or not requires_param.strip()
            ):
                raise TaintSpecError(
                    f"{source_path}: 'requires_param' must be a non-empty string in entry {index}"
                )
            if requires_param is not None:
                requires_param = requires_param.strip()
            source_specs.append(
                SourceSpec(
                    id=rule_id,
                    kind=kind,
                    name=name,
                    label=label,
                    confidence=confidence,
                    requires_param=requires_param,
                    requires_import=requires_import,
                    modes=frozenset(raw_modes),
                )
            )

        sinks = []
        for index, entry in enumerate(raw_sinks, 1):
            _reject_unknown_keys(
                entry,
                frozenset(
                    {
                        "id",
                        "engine",
                        "name",
                        "arg",
                        "kind",
                        "severity",
                        "cwe",
                        "requires_import",
                        "condition",
                        "confidence",
                        "keyword",
                    }
                ),
                sink_path,
                index,
            )
            rule_id = _required_string(entry, "id", sink_path, index)
            if _required_string(entry, "engine", sink_path, index) != "taint":
                raise TaintSpecError(f"{sink_path}: 'engine' must be taint in entry {index}")
            name = _required_string(entry, "name", sink_path, index)
            kind = _required_string(entry, "kind", sink_path, index)
            severity = _required_string(entry, "severity", sink_path, index)
            cwe = _required_string(entry, "cwe", sink_path, index)
            arg = entry.get("arg")
            if not (
                (isinstance(arg, int) and not isinstance(arg, bool) and arg >= 0)
                or arg in {"any", "receiver"}
            ):
                raise TaintSpecError(
                    f"{sink_path}: 'arg' must be a non-negative integer, 'any', or 'receiver' "
                    f"in entry {index}"
                )
            if kind not in _SINK_KINDS:
                raise TaintSpecError(
                    f"{sink_path}: unsupported sink kind {kind!r} in entry {index}"
                )
            if severity not in _SEVERITIES:
                raise TaintSpecError(f"{sink_path}: invalid severity {severity!r} in entry {index}")
            if not re.fullmatch(r"CWE-\d+", cwe):
                raise TaintSpecError(
                    f"{sink_path}: invalid CWE identifier {cwe!r} in entry {index}"
                )
            requires_import = _string_list(entry, "requires_import", sink_path, index)
            condition = entry.get("condition")
            if "*" in name and (
                not _WILDCARD.fullmatch(name) or not (requires_import or condition)
            ):
                raise TaintSpecError(
                    f"{sink_path}: wildcard sinks must use '*.name' and "
                    f"specify 'requires_import' or 'condition' in entry {index}"
                )
            if condition is not None and (not isinstance(condition, str) or not condition.strip()):
                raise TaintSpecError(
                    f"{sink_path}: 'condition' must be a non-empty string in entry {index}"
                )
            if condition is not None:
                condition = condition.strip()
            confidence = entry.get("confidence", "HIGH")
            if confidence not in _CONFIDENCES:
                raise TaintSpecError(
                    f"{sink_path}: invalid confidence {confidence!r} in entry {index}"
                )
            sinks.append(
                SinkSpec(
                    id=rule_id,
                    name=name,
                    arg=arg,
                    kind=kind,
                    severity=severity,
                    cwe=cwe,
                    requires_import=requires_import,
                    condition=condition,
                    confidence=confidence,
                    keywords=_keywords(entry, sink_path, index),
                )
            )

        sanitizers = []
        for index, entry in enumerate(raw_sanitizers, 1):
            _reject_unknown_keys(
                entry,
                frozenset({"id", "name", "neutralizes"}),
                sanitizer_path,
                index,
            )
            rule_id = _required_string(entry, "id", sanitizer_path, index)
            name = _required_string(entry, "name", sanitizer_path, index)
            neutralizes = entry.get("neutralizes")
            if neutralizes == "all":
                normalized: Union[str, FrozenSet[str]] = "all"
            elif (
                isinstance(neutralizes, list)
                and neutralizes
                and all(isinstance(item, str) and item.strip() for item in neutralizes)
            ):
                normalized_items = tuple(item.strip() for item in neutralizes)
                if len(set(normalized_items)) != len(normalized_items):
                    raise TaintSpecError(
                        f"{sanitizer_path}: duplicate neutralized kind in entry {index}"
                    )
                normalized = frozenset(normalized_items)
                if not normalized <= _SINK_KINDS:
                    raise TaintSpecError(
                        f"{sanitizer_path}: unknown neutralized sink kind in entry {index}"
                    )
            else:
                raise TaintSpecError(
                    f"{sanitizer_path}: 'neutralizes' must be 'all' or a non-empty "
                    f"list of kinds in entry {index}"
                )
            sanitizers.append(SanitizerSpec(id=rule_id, name=name, neutralizes=normalized))

        sources = [spec for spec in source_specs if not spec.modes or mode in spec.modes]
        ids = [
            _required_string(entry, "id", path, index)
            for entries, path in (
                (raw_sources, source_path),
                (raw_sinks, sink_path),
                (raw_sanitizers, sanitizer_path),
            )
            for index, entry in enumerate(entries, 1)
        ]
        if len(set(ids)) != len(ids):
            duplicates = sorted({rule_id for rule_id in ids if ids.count(rule_id) > 1})
            raise TaintSpecError("duplicate taint specification id(s): " + ", ".join(duplicates))
        return cls(tuple(sources), tuple(sinks), tuple(sanitizers))

    @cached_property
    def _sources_by_name(self) -> Dict[Tuple[str, str], List[SourceSpec]]:
        result: Dict[Tuple[str, str], List[SourceSpec]] = {}
        for spec in self.sources:
            result.setdefault((spec.name, spec.kind), []).append(spec)
        return result

    @cached_property
    def _sinks_by_method(self) -> Dict[str, List[SinkSpec]]:
        result: Dict[str, List[SinkSpec]] = {}
        for spec in self.sinks:
            result.setdefault(spec.name.rpartition(".")[2], []).append(spec)
        return result

    @cached_property
    def _sanitizers_by_name(self) -> Dict[str, SanitizerSpec]:
        return {spec.name: spec for spec in reversed(self.sanitizers)}

    def match_source(self, dotted: str, kind: str, ctx: SpecContext) -> Optional[SourceSpec]:
        canonical = _resolve(dotted, ctx)
        names = [canonical]
        if kind == "call" and "." in canonical:
            names.append("*." + canonical.rpartition(".")[2])
        for spec in (
            item for name in names for item in self._sources_by_name.get((name, kind), ())
        ):
            if _is_shadowed(dotted, ctx) and dotted.partition(".")[0] != spec.requires_param:
                continue
            if spec.requires_param and spec.requires_param not in ctx.params:
                continue
            if not _has_required_import(ctx, spec.requires_import):
                continue
            return spec
        return None

    def match_sinks(self, dotted: str, ctx: SpecContext) -> Iterator[SinkSpec]:
        """Yield the sinks a name may be. Their conditions have not been checked."""
        canonical = _resolve(dotted, ctx)
        if _is_shadowed(dotted, ctx):
            return
        for spec in self._sinks_by_method.get(canonical.rpartition(".")[2], ()):
            if "*" in spec.name:
                matches = canonical.endswith(spec.name[1:])
            else:
                matches = canonical == spec.name
            if matches and _has_required_import(ctx, spec.requires_import):
                yield spec

    def match_sanitizer(self, dotted: str) -> Optional[SanitizerSpec]:
        return self._sanitizers_by_name.get(dotted)

    def is_clean_call(self, dotted: str, method: Optional[str] = None) -> bool:
        return dotted in _CLEAN_BUILTINS or (method is not None and method in _CLEAN_METHODS)
