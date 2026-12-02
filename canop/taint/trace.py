"""Language-independent taint trace reconstruction."""

from dataclasses import dataclass
from typing import List, Mapping, Sequence

from .lattice import Hop, Item


@dataclass(frozen=True)
class TraceStep:
    kind: str
    line: int
    col: int
    var: str
    note: str


@dataclass
class TaintTrace:
    steps: List[TraceStep]
    neutralized_but_insufficient: List[str]
    missing: str


def _as_int(value: object) -> int:
    return value if isinstance(value, int) else 0


def _hop_step(hop: Hop, neutralized: List[str], sink_kind: str) -> TraceStep:
    if hop.note == "sanitizer":
        if neutralized:
            note = (
                f"escaped for {', '.join(neutralized)}, "
                f"but not for {sink_kind}"
            )
        else:
            note = "sanitizer"
        return TraceStep("sanitizer", hop.line, hop.col, hop.var, note)
    if hop.note.startswith("summary"):
        _, separator, detail = hop.note.partition(":")
        return TraceStep(
            "summary",
            hop.line,
            hop.col,
            hop.var,
            detail.strip() if separator else hop.note,
        )
    return TraceStep("propagation", hop.line, hop.col, hop.var, hop.note)


def _trace_hops(
    hops: Sequence[Hop],
    neutralized: List[str],
    sink_kind: str,
) -> List[TraceStep]:
    steps = [_hop_step(hop, neutralized, sink_kind) for hop in hops]
    if len(steps) <= 9:
        return steps

    omitted = steps[3:-6]
    sanitizer_steps = [
        step for step in omitted if step.kind == "sanitizer"
    ]
    marker_note = f"… {len(omitted)} more steps"
    if sanitizer_steps:
        details = "; ".join(
            f"{step.note} at line {step.line}" for step in sanitizer_steps
        )
        marker = TraceStep(
            "sanitizer",
            sanitizer_steps[0].line,
            sanitizer_steps[0].col,
            sanitizer_steps[0].var,
            f"{marker_note}; {details}",
        )
    else:
        first_omitted = omitted[0]
        marker = TraceStep(
            "propagation",
            first_omitted.line,
            first_omitted.col,
            "",
            marker_note,
        )
    return [*steps[:3], marker, *steps[-6:]]


def build_trace(
    item: Item,
    sink_call_info: Mapping[str, object],
    source_lines: Sequence[str],
) -> TaintTrace:
    """Reconstruct a bounded source-to-sink path without depending on an AST."""
    sink_kind = str(sink_call_info.get("kind", ""))
    sink_name = str(sink_call_info.get("name", ""))
    sink_line = _as_int(sink_call_info.get("line"))
    sink_col = _as_int(sink_call_info.get("col"))
    neutralized = sorted(
        kind
        for kind in item.neutralized
        if kind not in {"*", sink_kind}
    )

    source = TraceStep(
        "source",
        item.origin.line,
        item.origin.col + 1,
        item.label,
        f"Source: {item.label}",
    )
    hops = [hop for hop in item.trace if hop.note != "source"]
    steps = [
        source,
        *_trace_hops(hops, neutralized, sink_kind),
        TraceStep(
            "sink",
            sink_line,
            sink_col,
            sink_name,
            f"Sink: {sink_name}",
        ),
    ]
    missing_locations = []
    for name, line in (("source", source.line), ("sink", sink_line)):
        if line < 1 or line > len(source_lines):
            missing_locations.append(name)

    return TaintTrace(
        steps=steps,
        neutralized_but_insufficient=neutralized,
        missing=", ".join(missing_locations),
    )
