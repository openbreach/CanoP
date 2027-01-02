"""Show scan results in the terminal."""

import re
from collections import Counter
from itertools import groupby
from typing import Dict, List, NamedTuple, Sequence, Set, Tuple, Union

from rich.console import Console, Group, RenderableType
from rich.padding import Padding
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from canop.score import grade_meaning, score_after_fixes
from canop.taint.wording import BINDINGS

_MAX_WIDTH = 100
_MAX_ROWS = 7  # Steps of one flow. Longer flows keep their start, end, and checks.
_BAR_WIDTH = 30
_SEVERITY_STYLES = {
    "CRITICAL": "bold white on red",
    "HIGH": "bold red",
    "MEDIUM": "bold yellow",
    "LOW": "bold blue",
    "INFO": "dim",
}
_GRADE_STYLES = {"A+": "green", "A": "green", "B": "cyan", "C": "yellow", "D": "red", "F": "red"}
_LABEL_STYLES = {"INPUT": "bold yellow", "DANGER": "bold red", "HERE": "bold red"}
_UNICODE = {"gutter": "│", "note": "└", "next": "↓", "line": "─", "full": "█", "empty": "░"}
_ASCII = {"gutter": "|", "note": "^", "next": "v", "line": "-", "full": "#", "empty": "-"}
_IDENTIFIER = re.compile(r"[^\W\d]\w*(?:\.\w+)*")


class _Row(NamedTuple):
    """One line of code in a finding, with what happens there."""

    label: str
    line: int
    code: str
    note: str
    names: Tuple[str, ...] = ()  # Variables that hold the untrusted data from here on.
    is_check: bool = False


def number(items: Union[int, Sequence], noun: str) -> str:
    """Count things in words, as in ``1 fix`` and ``2 fixes``."""
    count = items if isinstance(items, int) else len(items)
    plural = "es" if noun.endswith("x") else "s"
    return f"{count:,} {noun}{'' if count == 1 else plural}"


def in_display_order(results: dict) -> List[dict]:
    """Sort findings like the score breakdown, so that each kind of problem is together."""
    kinds = [(item["severity"], item["title"]) for item in results["score_breakdown"]]
    return sorted(
        results["findings"],
        key=lambda item: (
            kinds.index((item["severity"], item["title"])),
            item["path"],
            item["line"],
        ),
    )


def most_important(findings: List[dict], limit: int) -> List[dict]:
    """Pick the findings to show, from a list in display order.

    The worst ones come first. If there is no room for all findings of a severity, its
    kinds of problems take turns, so that one frequent problem does not hide the others.
    """
    chosen: List[dict] = []
    for _, group in groupby(findings, key=lambda item: item["severity"]):
        same = list(group)
        seen: Dict[str, int] = Counter()
        turns = []
        for position, finding in enumerate(same):
            seen[finding["title"]] += 1
            turns.append((seen[finding["title"]], position))
        room = limit - len(chosen)
        chosen += [same[position] for position in sorted(item[1] for item in sorted(turns)[:room])]
    return chosen


def print_findings(console: Console, findings: List[dict], results: dict) -> None:
    """Explain each kind of problem once, followed by the places where it was found.

    ``findings`` are the ones to show, and ``results`` are needed to say how many more exist.
    """
    view = _View(console)
    index = 0
    for (severity, title), group in groupby(
        findings, key=lambda item: (item["severity"], item["title"])
    ):
        shown = list(group)
        total = next(
            item["findings"]
            for item in results["score_breakdown"]
            if (item["severity"], item["title"]) == (severity, title)
        )
        view.problem(shown[0], total)
        message = ""
        for finding in shown:
            index += 1
            rows = _rows(finding)
            if not finding["trace"] and finding["message"] == message:
                rows = [row._replace(note="") for row in rows]  # Just said about the last place.
            view.place(index, finding, _shorten(rows))
            message = finding["message"]
        if total > len(shown):
            view.print(
                Text(f"+ {number(total - len(shown), 'more place')} with this problem", "yellow"), 2
            )
            console.print()
    _print_rest(view, findings, results)


def _print_rest(view: "_View", shown: List[dict], results: dict) -> None:
    """Say how many findings are not in the list, where the list stops."""
    total = len(results["findings"])
    rest = total - len(shown)
    if not rest:
        return
    severities = Counter(finding["severity"] for finding in shown)
    missing = {name: count - severities[name] for name, count in results["severity_counts"].items()}
    text = Text.assemble(
        (f"{number(rest, 'more finding')} not shown", "bold yellow"),
        f" ({severity_counts(missing)}). Add ",
        ("--all", "cyan"),
        f" to see all {total:,}.",
    )
    view.print(text)
    view.console.print()


def print_summary(console: Console, results: dict) -> None:
    """Show the score, what lowers it, and what to fix first."""
    _View(console).summary(results)


class _View:
    def __init__(self, console: Console) -> None:
        self.console = console
        self.width = min(console.width, _MAX_WIDTH)
        # Older consoles and redirected output on Windows cannot show every character.
        self.symbols = _ASCII if console.options.ascii_only else _UNICODE

    def print(self, item: RenderableType, indent: int = 0) -> None:
        self.console.print(Padding(item, (0, 0, 0, indent), expand=False), width=self.width)

    def problem(self, finding: dict, count: int) -> None:
        title = Text()
        title.append(f" {finding['severity']} ", _SEVERITY_STYLES[finding["severity"]])
        title.append(f" {finding['title']} ", "bold")
        if count > 1:
            title.append(f"in {count:,} places ")
        cwe = f" {finding['cwe']}" if finding["cwe"] else ""
        rest = max(0, self.width - title.cell_len - len(cwe))
        title.append(self.symbols["line"] * rest + cwe, "dim")
        self.print(title)
        self.print(Text(finding["impact"]), 2)
        self.print(Text.assemble(("Fix: ", "bold green"), finding["fix_hint"]), 2)
        self.console.print()

    def place(self, index: int, finding: dict, rows: List[_Row]) -> None:
        heading = Text.assemble((f"#{index}  ", "bold"))
        heading.append(f"{_printable(finding['path'])}:{finding['line']}", "bold cyan")
        heading.append(f"   {finding['rule_id']}", "dim")
        if finding["confidence"] != "HIGH":
            heading.append(f"   {finding['confidence'].lower()} confidence", "dim")
        self.print(heading, 2)
        digits = max(3, *(len(str(row.line)) for row in rows))
        names: Set[str] = set()
        for row in rows:
            names.update(row.names)
            self.row(row, digits, names)
        self.console.print()

    def row(self, row: _Row, digits: int, names: Set[str]) -> None:
        label = self.symbols["next"] if row.label == "next" else row.label
        margin = Text(f"{label:^8}", _LABEL_STYLES.get(row.label, "dim"))
        space = self.width - 5 - 8 - digits - 3
        if row.code:
            code = Text(row.code)
            for name in names:
                # Skip other attributes with this name, and text such as args["name"].
                pattern = rf"""(?<![\w."']){re.escape(name)}(?![\w"'])"""
                code.highlight_regex(pattern, "bold yellow")
            self._cut(code, space)
            line = Text.assemble(margin, (f"{row.line:>{digits}} ", "dim"))
            self.print(line.append(f"{self.symbols['gutter']} ", "dim").append_text(code), 5)
            margin = Text(" " * 8)
        if row.note:
            # A grid keeps the following lines of a long note aligned.
            grid = Table.grid()
            grid.add_column(width=8 + digits + 3)
            grid.add_column(max_width=max(10, space))
            mark = margin.append(" " * (digits + 1)).append(f"{self.symbols['note']} ", "dim")
            grid.add_row(mark, Text(row.note, "yellow" if row.is_check else "dim italic"))
            self.print(grid, 5)

    def summary(self, results: dict) -> None:
        score, grade = results["security_score"], results["security_grade"]
        findings = results["findings"]
        if score is None:
            return
        style = _GRADE_STYLES[grade]
        filled = max(1, round(_BAR_WIDTH * score / 100))
        headline = Text.assemble(
            (f"{score} / 100", f"bold {style}"),
            "   ",
            (self.symbols["full"] * filled, style),
            (self.symbols["empty"] * (_BAR_WIDTH - filled), "dim"),
            "   ",
            (f"Grade {grade}", f"bold {style}"),
            f", {grade_meaning(grade)}",
        )
        parts: List[RenderableType] = [headline, ""]
        if findings:
            parts += [
                _breakdown(results["score_breakdown"]),
                "",
                Text(_advice(score_after_fixes(findings, results["lines_scanned"])), "bold"),
                "",
                Text(
                    "The score weighs how serious and how certain the problems are against the "
                    "amount of code. It is not the share of the code that is vulnerable.",
                    "dim",
                ),
            ]
        else:
            parts.append(
                Text(
                    "No problems were found by the enabled checks. "
                    "This does not prove that the code is secure.",
                    "dim",
                )
            )
        self.print(
            Panel(
                Group(*parts),
                title="[bold]Security score[/bold]",
                title_align="left",
                border_style=style,
                padding=(1, 2),
            )
        )
        self.console.print()

    @staticmethod
    def _cut(text: Text, width: int) -> None:
        """Shorten text to one line with an ending that every console can show."""
        if text.cell_len > width:
            text.truncate(max(1, width - 3))
            text.append("...", "dim")


def _breakdown(items: List[dict]) -> Table:
    table = Table.grid(padding=(0, 3, 0, 0))
    table.add_column(no_wrap=True)
    table.add_column()
    table.add_column(justify="right", no_wrap=True)
    table.add_column(justify="right", no_wrap=True)
    table.add_row(
        "", Text("What was found", "dim"), Text("Findings", "dim"), Text("Share of risk", "dim")
    )
    for item in items:
        table.add_row(
            Text(f" {item['severity']} ", _SEVERITY_STYLES[item["severity"]]),
            item["title"],
            f"{item['findings']:,}",
            f"{item['risk_share']}%" if item["risk_share"] else "<1%",
        )
    return table


def _advice(steps: List[Tuple[str, int, int]]) -> str:
    """Say what the score would be after fixing the most severe problems."""
    severity, count, score = steps[0]
    text = f"Fix the {_problems(severity, count)} to raise the score to {score}"
    if len(steps) > 1:
        severity, count, score = steps[1]
        amount = f"{count} " if count > 1 else ""
        text += f", then the {amount}{severity.lower()} {'ones' if count > 1 else 'one'}"
        text += f" to raise it to {score}"
    return text + "."


def _problems(severity: str, count: int) -> str:
    amount = f"{count} " if count > 1 else ""
    return f"{amount}{severity.lower()} problem{'s' if count > 1 else ''}"


def _printable(text: str) -> str:
    """Replace characters that could change how the terminal shows other text."""
    return "".join(
        character if character.isprintable() else " " if character == "\t" else "?"
        for character in text
    )


def _rows(finding: dict) -> List[_Row]:
    """Turn a trace into one row for each line of code that the data passes through."""
    trace = finding["trace"]
    if not trace:
        lines = finding["snippet"].split("\n")
        # The snippet starts one line above the finding, except on the first line.
        code = lines[min(len(lines) - 1, 0 if finding["line"] == 1 else 1)]
        code = _printable(code.strip())
        return [_Row("HERE", finding["line"], code, _printable(finding["message"]))]
    groups: List[List[dict]] = []
    for step in trace:
        together = groups and not _is_gap(step) and not _is_gap(groups[-1][-1])
        if together and groups[-1][-1]["line"] == step["line"]:
            groups[-1].append(step)
        else:
            groups.append([step])
    return [_row(steps) for steps in groups]


def _row(steps: List[dict]) -> _Row:
    kinds = {step["kind"] for step in steps}
    if _is_gap(steps[0]):
        is_check = "sanitizer" in kinds
        note = steps[0]["description"] if is_check else "Some steps are left out"
        return _Row("next", 0, "", _printable(note), (), is_check)
    # Parts of an expression are only worth a note if nothing else happens on the line.
    clear = [step for step in steps if step["note"] != "propagation"] or steps[-1:]
    notes = list(dict.fromkeys(step["description"] for step in clear))
    notes[1:] = [note[0].lower() + note[1:] for note in notes[1:]]
    return _Row(
        "DANGER" if "sink" in kinds else "INPUT" if "source" in kinds else "next",
        steps[0]["line"],
        _printable(steps[0].get("snippet", "")),
        _printable(", then ".join(notes)),
        tuple(
            step["variable"]
            for step in clear
            if (step["note"] in BINDINGS or step["note"].startswith("stored by "))
            and _IDENTIFIER.fullmatch(step["variable"])
        ),
        any(
            step["kind"] == "sanitizer" or step["note"].startswith("checked by ") for step in steps
        ),
    )


def _shorten(rows: List[_Row]) -> List[_Row]:
    """Leave out steps in the middle of a long flow, but never a check."""
    if len(rows) <= _MAX_ROWS:
        return rows
    edge = _MAX_ROWS // 2
    result: List[_Row] = []
    for index, row in enumerate(rows):
        if index < edge or index >= len(rows) - edge or row.is_check:
            result.append(row)
        elif result[-1].code or result[-1].is_check:
            result.append(_Row("next", 0, "", "Some steps are left out", row.names))
        else:
            result[-1] = result[-1]._replace(names=result[-1].names + row.names)
    return result


def _is_gap(step: dict) -> bool:
    return step["note"].startswith("…")


def severity_counts(counts: Dict[str, int]) -> str:
    """List the severities that occur, as in ``1 critical, 2 high``."""
    return ", ".join(f"{count} {name.lower()}" for name, count in counts.items() if count)
