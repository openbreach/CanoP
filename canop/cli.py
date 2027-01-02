import io
import json
import os
import sys
from pathlib import Path
from typing import List, Optional, Union

import click
from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, TextColumn
from rich.table import Table
from rich.text import Text

from canop import __version__
from canop.config import CONFIG_NAME, GRADES, Config, load_config
from canop.files import scan_root
from canop.scanner import SEVERITIES, export_sarif, run_scan

console = Console()

_EXIT_LIMIT_FAILED = 1
_EXIT_SCAN_FAILED = 2


@click.group(
    invoke_without_command=True,
    context_settings={"help_option_names": ["-h", "--help"]},
)
@click.version_option(version=__version__, prog_name="canop")
@click.pass_context
def cli(ctx):
    """CanoP: a local security scanner for AI-generated Python code

    It finds injection flaws, secrets, weak cryptography, and insecure settings.

    \b
    Quick start:
      canop scan .
      canop scan . --taint-mode deep
      canop scan . --json-out results.json

    \b
    Taint modes:
      fast      Only check for secrets, weak crypto, and insecure settings
      balanced  Run Python taint analysis (default)
      deep      Also report less certain problems (v2 engine only)

    \b
    Taint engines:
      v2        Use the current analyzer (default)
      legacy    Use the older, less accurate analyzer, which only finds
                code, command, and SQL injection
      both      Run both analyzers and prefer v2 traces for duplicates

    \b
    Exit codes:
      0  The scan finished and no limit failed
      1  A limit failed: --fail-on, --min-score, or one set in .canop.yml
      2  The scan could not run, or there was nothing to check the limits on
    """
    # Consoles and NUL on Windows may not support every character Rich prints.
    for stream in (sys.stdout, sys.stderr):
        if isinstance(stream, io.TextIOWrapper):
            stream.reconfigure(errors="replace")
    if ctx.invoked_subcommand is None:
        click.echo(ctx.get_help())


@cli.command()
@click.argument("path", type=click.Path(exists=True), default=".")
@click.option("--sarif", "sarif_file", default=None, help="Export results as SARIF to this file")
@click.option("--json-out", "json_file", default=None, help="Export results as JSON to this file")
@click.option(
    "--changed",
    is_flag=True,
    default=False,
    help="Only scan files changed in git (staged + unstaged + untracked)",
)
@click.option(
    "--fail-on",
    type=click.Choice(["CRITICAL", "HIGH", "MEDIUM", "LOW"], case_sensitive=False),
    default=None,
    help="Exit with code 1 if findings at this severity or above exist (for CI/CD)",
)
@click.option(
    "--min-score",
    type=click.IntRange(0, 100),
    default=None,
    help="Exit with code 1 if security score is below this threshold (for CI/CD)",
)
@click.option(
    "--prescriptions",
    "rx_file",
    default=None,
    help="Export AI fix prescriptions as JSON to this file",
)
@click.option(
    "--all",
    "show_all",
    is_flag=True,
    default=False,
    help="Show all findings in the terminal",
)
@click.option(
    "--limit",
    type=click.IntRange(min=1),
    default=50,
    show_default=True,
    help="Maximum number of findings to show in the terminal; reports contain all of them",
)
@click.option(
    "--taint-mode",
    type=click.Choice(["fast", "balanced", "deep"], case_sensitive=False),
    default="balanced",
    show_default=True,
    show_choices=True,
    metavar="MODE",
    help="Taint analysis mode: fast, balanced, or deep",
)
@click.option(
    "--taint-engine",
    type=click.Choice(["legacy", "v2", "both"], case_sensitive=False),
    default="v2",
    envvar="CANOP_TAINT_ENGINE",
    show_default=True,
    show_choices=True,
    metavar="ENGINE",
    help="Python taint engine: v2, legacy, or both",
)
@click.option(
    "--min-confidence",
    type=click.Choice(["low", "medium", "high"], case_sensitive=False),
    default=None,
    help="Hide findings below this confidence (default: medium, or low in deep mode)",
)
@click.option(
    "--verbose",
    is_flag=True,
    default=False,
    help="Show the engine, settings, and files that could not be analyzed",
)
def scan(
    path,
    sarif_file,
    json_file,
    changed,
    fail_on,
    min_score,
    rx_file,
    show_all,
    limit,
    taint_mode,
    taint_engine,
    min_confidence,
    verbose,
):
    """Scan a folder or Python file for security vulnerabilities.

    Limits and ignored files can also be set in .canop.yml. Options given here replace
    the matching limit: --fail-on replaces fail_on, and --min-score replaces min_grade.
    """

    min_confidence = min_confidence or ("low" if taint_mode == "deep" else "medium")
    try:
        config = load_config(scan_root(Path(path))[0])
        if changed:
            console.print(
                f"\n[bold cyan]> Scanning changed files in [white]{escape(os.path.abspath(path))}[/white]...[/bold cyan]\n"
            )
        else:
            console.print(
                f"\n[bold cyan]> Scanning [white]{escape(os.path.abspath(path))}[/white]...[/bold cyan]\n"
            )

        # Run with progress spinner
        with Progress(
            SpinnerColumn("dots", style="cyan"),
            TextColumn("[dim]{task.description}[/dim]"),
            transient=True,
            console=console,
        ) as progress:
            task = progress.add_task("Scanning files...", total=None)

            def on_file(rel_path):
                progress.update(task, description=f"Scanning {rel_path}")

            results = run_scan(
                path,
                changed_only=changed,
                on_file=on_file,
                taint_mode=taint_mode,
                taint_engine=taint_engine,
                parallel=True,
                min_confidence=min_confidence.upper(),
            )

        findings = results["findings"]
        sev = results["severity_counts"]
        grade = results["security_grade"]
        score = results["security_score"]
        shown = findings if show_all else findings[:limit]

        # ── Security Score banner ──────────────────────────────────
        grade_colors = {
            "A+": "bold green",
            "A": "green",
            "B": "cyan",
            "C": "yellow",
            "D": "red",
            "F": "bold red",
        }
        grade_color = grade_colors.get(grade, "white")

        score_text = Text()
        score_text.append("  SECURITY SCORE\n\n", style="bold white")
        if grade is None:
            score_text.append("  None, nothing was scanned\n", style="yellow")
        else:
            score_text.append(f"  {grade}", style=f"{grade_color}")
            score_text.append(f"  {score}/100\n", style="dim")

        grade_border = (
            "green"
            if grade in ("A+", "A")
            else "cyan"
            if grade == "B"
            else "yellow"
            if grade in ("C", None)
            else "red"
        )
        console.print(Panel(score_text, border_style=grade_border, width=30))

        # ── Summary panel ──────────────────────────────────────────
        summary_text = Text()
        summary_text.append(f"Files scanned : {results['files_scanned']}\n")
        summary_text.append(f"Lines scanned : {results['lines_scanned']:,}\n")
        summary_text.append(f"Duration      : {results['duration_ms']}ms\n")
        summary_text.append(f"Findings      : {len(findings)}\n")
        if results["hidden_findings"]:
            counts = ", ".join(
                f"{count} {severity}"
                for severity, count in results["hidden_severity_counts"].items()
                if count
            )
            summary_text.append(
                f"Hidden        : {results['hidden_findings']} below {min_confidence} "
                f"confidence: {counts} (--min-confidence low)\n"
            )
        if results["files_not_analyzed"]:
            hint = "" if verbose else " (--verbose lists them)"
            summary_text.append(
                f"Not analyzed  : {_number(results['files_not_analyzed'], 'file')}{hint}\n",
                style="yellow",
            )
        if results["files_skipped_ignore"]:
            summary_text.append(
                f"Ignored       : {_number(results['files_skipped_ignore'], 'file')} "
                f"(.canopignore or {CONFIG_NAME})\n"
            )
        if results.get("changed_only"):
            summary_text.append("Mode          : changed files only (git diff)\n")
        if verbose:
            summary_text.append(f"Engine        : {results['engine']}, {taint_mode} mode\n")
            if "v2" in results["engine"]:
                summary_text.append(
                    f"Framework handlers detected: {results['framework_handler_count']}\n"
                )
            used = f"from {CONFIG_NAME}" if config != Config() else f"default (no {CONFIG_NAME})"
            summary_text.append(f"Settings      : {used}\n")
        summary_text.append("\n")

        color_map = {
            "CRITICAL": "bold red",
            "HIGH": "red",
            "MEDIUM": "yellow",
            "LOW": "blue",
            "INFO": "dim",
        }
        for level in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
            count = sev.get(level, 0)
            if count:
                summary_text.append(f"  {level:<10} ", style=color_map[level])
                summary_text.append(f"{count}\n")

        console.print(
            Panel(
                summary_text, title=f"[bold]Scan {results['scan_id']}[/bold]", border_style="cyan"
            )
        )

        if verbose:
            for item in results["files_not_analyzed"]:
                console.print(
                    f"[yellow]Not analyzed: {escape(item['path'])} ({escape(item['reason'])})[/yellow]"
                )

        # ── Detailed findings table ────────────────────────────────
        # ── Category display names ────────────────────────────────
        _CATEGORY_LABELS = {
            "injection": "Injection",
            "sql-injection": "SQL Injection",
            "secrets": "Secret Leak",
            "crypto": "Weak Crypto",
            "deserialization": "Deserialization",
            "xss": "XSS",
            "path-traversal": "Path Traversal",
            "configuration": "Misconfiguration",
            "auth": "Auth Weakness",
            "ssrf": "SSRF",
            "open-redirect": "Open Redirect",
            "code-injection": "Code Injection",
            "command-injection": "Command Injection",
            "ldap-injection": "LDAP Injection",
            "template-injection": "Template Injection",
            "xpath-injection": "XPath Injection",
            "information-exposure": "Info Exposure",
            "dos": "DoS",
            "timing-attack": "Timing Attack",
            "miscellaneous": "Miscellaneous",
            "code-quality": "Code Quality",
        }

        if findings:
            table = Table(title="Findings", border_style="red", show_lines=True)
            table.add_column("#", style="dim", width=4)
            table.add_column("Severity", width=10)
            table.add_column("Attack", style="cyan", width=16)
            table.add_column("File", style="white", no_wrap=True, overflow="fold")
            table.add_column("Line", justify="right", width=5)
            table.add_column("Description", max_width=50)

            for i, f in enumerate(shown, 1):
                sev_style = color_map.get(f["severity"], "white")
                attack_label = _CATEGORY_LABELS.get(f.get("category", ""), f["rule_id"])
                table.add_row(
                    str(i),
                    f"[{sev_style}]{f['severity']}[/{sev_style}]",
                    f"{attack_label}\n[dim]{f['rule_id']}[/dim]",
                    escape(f["path"]),
                    str(f["line"]),
                    escape(f["message"]),
                )

            console.print(table)

            if len(findings) > len(shown):
                console.print(
                    f"[dim]  ... and {_number(len(findings) - len(shown), 'more finding')} (--all)[/dim]\n"
                )

            for index, finding in enumerate(shown, 1):
                for step_index, step in enumerate(finding["trace"]):
                    prefix = f"Trace #{index}: source -> sink | " if step_index == 0 else "  "
                    location = (
                        finding["path"]
                        + (f":{step['line']}" if step["line"] > 0 else "")
                        + (f":{step['col']}" if step.get("col") else "")
                    )
                    content = f"{prefix}{step['kind']} {step.get('variable', '')} at {location}"
                    if step.get("snippet"):
                        content += f" | {step['snippet']}"
                    if step["kind"] in {"sanitizer", "summary"}:
                        content += f" ({step['description']})"
                    if len(content) >= console.width:
                        content = content[: console.width - 4] + "..."
                    console.print(Text(content, no_wrap=True))

            # One hint for each rule in the table
            console.print("\n[bold yellow]Fix Recommendations:[/bold yellow]")
            shown_rules = set()
            for f in shown:
                if f["rule_id"] not in shown_rules and f.get("fix_hint"):
                    sev = f["severity"]
                    sev_color = color_map.get(sev, "white")
                    attack_label = _CATEGORY_LABELS.get(f.get("category", ""), f["rule_id"])
                    console.print(
                        f"  [{sev_color}]{sev}[/{sev_color}] [cyan]{attack_label}[/cyan] [dim]({f['rule_id']})[/dim]: {f['fix_hint']}"
                    )
                    shown_rules.add(f["rule_id"])
        elif results["files_scanned"] == 0:
            kind = "changed Python files" if changed else "Python files"
            console.print(f"[yellow][WARNING] No {kind} were scanned.[/yellow]")
        elif taint_mode == "fast":
            console.print(
                "[yellow][WARNING] No problems found, but taint analysis is off "
                "(--taint-mode fast), so injection flaws were not checked.[/yellow]"
            )
        else:
            console.print(
                "[bold green][SUCCESS] No vulnerabilities found by the enabled checks.[/bold green]"
            )

        # ── Export options ──────────────────────────────────────────
        if sarif_file:
            sarif = export_sarif(results)
            with open(sarif_file, "w", encoding="utf-8") as f:
                json.dump(sarif, f, indent=2)
            console.print(f"[green]SARIF report saved to {escape(sarif_file)}[/green]")

        if json_file:
            with open(json_file, "w", encoding="utf-8") as f:
                json.dump(results, f, indent=2, default=str)
            console.print(f"[green]JSON report saved to {escape(json_file)}[/green]")

        # ── Prescriptions export ───────────────────────────────────
        if rx_file and findings:
            prescriptions = _prescriptions(findings)
            rx_output = {
                "canop_version": __version__,
                "scan_id": results["scan_id"],
                "total_prescriptions": len(prescriptions),
                "instruction": "Each prescription below contains a 'prompt' field. Paste it directly into your AI coding assistant (Claude, Copilot, Cursor, ChatGPT) to generate the fix.",
                "prescriptions": prescriptions,
            }
            with open(rx_file, "w", encoding="utf-8") as f:
                json.dump(rx_output, f, indent=2)
            console.print(
                f"[green]Prescriptions saved to {escape(rx_file)} ({_number(prescriptions, 'fix')})[/green]"
            )
        elif rx_file and not findings:
            console.print("[dim]No findings — no prescriptions to export[/dim]")

        # ── Prescription teaser ─────────────────────────────────────
        if findings and not rx_file:
            unique_rules = len(set(f_item["rule_id"] for f_item in findings))
            console.print(
                f"\n[bold cyan]> {unique_rules} AI fix prescriptions available.[/bold cyan] Use [white]--prescriptions fixes.json[/white] to export them."
            )

        # ── CI/CD exit codes ───────────────────────────────────────
        fail_on_source = "--fail-on" if fail_on else f"fail_on in {CONFIG_NAME}"
        fail_on = fail_on.upper() if fail_on else config.fail_on
        min_grade = config.min_grade if min_score is None else None
        has_limits = bool(fail_on or min_grade or config.max_findings or min_score is not None)
        if has_limits and results["files_scanned"] == 0 and not changed:
            console.print(
                "\n[bold red][ERROR] No Python files were scanned, so no limit could be "
                "checked. Is the path right?[/bold red]"
            )
            raise SystemExit(_EXIT_SCAN_FAILED)
        failures = _failed_limits(
            results, fail_on, fail_on_source, min_score, min_grade, config.max_findings
        )
        for failure in failures:
            console.print(f"\n[bold red][ERROR] CI FAILED: {failure}[/bold red]")
        if fail_on and not failures:
            hidden = results["hidden_severity_counts"]
            uncounted = sum(hidden[name] for name in _at_least(fail_on))
            if uncounted:
                console.print(
                    f"\n[yellow][WARNING] {_number(uncounted, 'hidden finding')} at {fail_on} or above "
                    "not counted. Use --min-confidence low to include them.[/yellow]"
                )
        if failures:
            raise SystemExit(_EXIT_LIMIT_FAILED)

    except (OSError, ValueError, RuntimeError) as e:
        console.print(f"[bold red][ERROR] Scan failed: {escape(str(e))}[/bold red]")
        raise SystemExit(_EXIT_SCAN_FAILED) from e


def _number(items: Union[int, list], noun: str) -> str:
    count = items if isinstance(items, int) else len(items)
    plural = "es" if noun.endswith("x") else "s"
    return f"{count} {noun}{'' if count == 1 else plural}"


def _at_least(severity: str) -> tuple:
    return SEVERITIES[: SEVERITIES.index(severity) + 1]


def _failed_limits(
    results: dict,
    fail_on: Optional[str],
    fail_on_source: str,
    min_score: Optional[int],
    min_grade: Optional[str],
    max_findings: int,
) -> List[str]:
    """Describe every limit that a scan does not meet."""
    failures = []
    count = len(results["findings"])
    score, grade = results["security_score"], results["security_grade"]
    if fail_on:
        found = sum(results["severity_counts"][name] for name in _at_least(fail_on))
        if found:
            failures.append(f"{_number(found, 'finding')} at {fail_on} or above ({fail_on_source})")
    if score is not None and min_score is not None and score < min_score:
        failures.append(f"score {score} is below {min_score} (--min-score)")
    if grade is not None and min_grade and GRADES.index(grade) < GRADES.index(min_grade):
        failures.append(f"grade {grade} is below {min_grade} (min_grade in {CONFIG_NAME})")
    if max_findings and count > max_findings:
        failures.append(
            f"{_number(count, 'finding')}, but the limit is {max_findings} "
            f"(max_findings in {CONFIG_NAME})"
        )
    return failures


def _prescriptions(findings: List[dict]) -> List[dict]:
    """Build one AI-ready fix prompt for each rule."""
    by_rule: dict = {}
    for finding in findings:
        by_rule.setdefault(finding["rule_id"], []).append(finding)
    result = []
    for rule_id, found in by_rule.items():
        first = found[0]
        places = "\n".join(
            f"  - {item['path']}:{item['line']}"
            + (f"  |  {item['snippet'].strip()}" if item["snippet"].strip() else "")
            for item in found
        )
        prompt = (
            f"SECURITY FIX REQUIRED: {first['message']}\n"
            f"Severity: {first['severity']} | CWE: {first['cwe'] or 'N/A'}\n"
            f"Rule: {rule_id}\n\n"
            f"Affected locations:\n{places}\n\n"
        )
        if first["fix_hint"]:
            prompt += f"Recommended fix: {first['fix_hint']}\n\n"
        prompt += (
            "Instructions:\n"
            "1. Open each file listed above and navigate to the specified line\n"
            "2. Apply the recommended fix while preserving existing functionality\n"
            "3. Ensure no regressions are introduced\n"
            "4. Test that the vulnerability is resolved\n"
        )
        result.append(
            {
                "rule_id": rule_id,
                "severity": first["severity"],
                "category": first["category"],
                "cwe": first["cwe"],
                "locations": [
                    {"file": item["path"], "line": item["line"], "snippet": item["snippet"]}
                    for item in found
                ],
                "prompt": prompt,
            }
        )
    return result


_DEFAULT_CANOPIGNORE = """# Files and folders that CanoP should not scan, in .gitignore syntax.
# Virtual environments, caches, node_modules, build, and dist are always skipped.

# Third-party code
vendor/
third_party/

# Generated code
*_pb2.py
*_pb2_grpc.py

# Test data
fixtures/
testdata/
__snapshots__/
"""

_DEFAULT_CANOP_YML = """# CanoP project settings
# Docs: https://github.com/openbreach/CanoP#configuration
# "canop scan" exits with code 1 if one of these limits fails. Hidden findings do not count.

# Worst grade that passes (A+, A, B, C, D, F). --min-score replaces this.
min_grade: B

# Severities that fail, including everything more severe. --fail-on replaces this.
fail_on:
  - CRITICAL
  - HIGH

# Files and folders to skip in addition to .canopignore, in the same syntax
ignore:
  - "docs/**"

# Most findings that pass (0 = no limit)
max_findings: 0
"""


@cli.command()
@click.option("--force", is_flag=True, help="Overwrite existing config files")
def init(force):
    """Create .canop.yml and .canopignore in the current folder"""
    created = []
    skipped = []

    for name, content in [
        (".canopignore", _DEFAULT_CANOPIGNORE),
        (".canop.yml", _DEFAULT_CANOP_YML),
    ]:
        path = os.path.join(os.getcwd(), name)
        if os.path.exists(path) and not force:
            skipped.append(name)
        else:
            with open(path, "w", encoding="utf-8") as f:
                f.write(content)
            created.append(name)

    console.print()
    if created:
        for name in created:
            console.print(f"  [green][INFO][/green] Created [cyan]{name}[/cyan]")
    if skipped:
        for name in skipped:
            console.print(f"  [dim][SKIP] {name} already exists (use --force to overwrite)[/dim]")
    console.print()
    console.print(
        "[green][SUCCESS] CanoP initialized![/green] Run [cyan]canop scan .[/cyan] to get started."
    )


if __name__ == "__main__":
    cli()
