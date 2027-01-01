"""Language-independent taint values and environment operations."""

from dataclasses import dataclass, field
from typing import AbstractSet, Dict, FrozenSet, List, Tuple, Union


@dataclass(frozen=True)
class Origin:
    label: str
    kind: str
    line: int
    col: int


@dataclass(frozen=True)
class Hop:
    line: int
    var: str
    note: str
    col: int = 0


@dataclass(frozen=True)
class Item:
    label: str
    origin: Origin
    neutralized: FrozenSet[str]
    trace: Tuple[Hop, ...] = field(default=(), compare=False)
    unknown_guard: bool = False


Taint = FrozenSet[Item]
CLEAN: Taint = frozenset()
Env = Dict[str, Taint]


def join(a: Taint, b: Taint) -> Taint:
    return a | b


def neutralize(t: Taint, kinds: Union[AbstractSet[str], str]) -> Taint:
    if kinds == "all":
        normalized = frozenset({"*"})
    elif isinstance(kinds, str):
        normalized = frozenset({kinds})
    else:
        normalized = frozenset(kinds)
    if not t or not normalized:
        return t

    return frozenset(
        item
        if normalized <= item.neutralized
        else Item(
            item.label,
            item.origin,
            item.neutralized | normalized,
            item.trace,
            item.unknown_guard,
        )
        for item in t
    )


def is_hit(t: Taint, sink_kind: str) -> List[Item]:
    hits = [item for item in t if sink_kind not in item.neutralized and "*" not in item.neutralized]
    return sorted(
        hits,
        key=lambda item: (
            item.label,
            item.origin.label,
            item.origin.kind,
            item.origin.line,
            item.origin.col,
            tuple(sorted(item.neutralized)),
        ),
    )


def extend_trace(t: Taint, hop: Hop) -> Taint:
    extended = []
    for item in t:
        trace = item.trace + (hop,)
        if len(trace) > 16:
            trace = trace[:3] + trace[-12:]
        extended.append(
            Item(
                item.label,
                item.origin,
                item.neutralized,
                trace,
                item.unknown_guard or hop.note.startswith("checked by "),
            )
        )
    return frozenset(extended)


def join_env(a: Env, b: Env) -> Env:
    return {key: join(a.get(key, CLEAN), b.get(key, CLEAN)) for key in sorted(a.keys() | b.keys())}


def env_equal(a: Env, b: Env) -> bool:
    return all(a.get(key, CLEAN) == b.get(key, CLEAN) for key in a.keys() | b.keys())
