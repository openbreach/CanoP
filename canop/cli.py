import io
import json
import logging
import os
import sys
from pathlib import Path
from typing import List, Optional

import click
from rich.console import Console
from rich.markup import escape
from rich.progress import Progress, SpinnerColumn, TextColumn

from canop import __version__
from canop.config import CONFIG_NAME, GRADES, Config, load_config
from canop.files import scan_root
from canop.report import (
    in_display_order,
    most_important,
    number,
    print_findings,
    print_summary,
    severity_counts,
)
from canop.scanner import SEVERITIES, export_sarif, run_scan

console = Console(highlight=False)

_EXIT_LIMIT_FAILED = 1
_EXIT_SCAN_FAILED = 2
# The summary says what could not be analyzed, so the log messages about it are not printed.
_QUIET = logging.NullHandler()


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
      canop scan . --all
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
    Security score:
      100 means that nothing was found. Every problem lowers the score by how
      serious and how certain it is. Repeats of the same kind count less, and
      large projects are allowed a little more. The worst problem limits it:
      CRITICAL to 64, HIGH to 79, and MEDIUM to 89. It never reaches 0.
      A+ 100, A 90 to 99, B 80 to 89, C 65 to 79, D 50 to 64, F below 50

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
    help="Show every finding in the terminal",
)
@click.option(
    "--limit",
    type=click.IntRange(min=1),
    default=10,
    show_default=True,
    help="How many findings to show in the terminal, worst first; reports contain all of them",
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
    help="Show the engine, settings, and code that could not be analyzed",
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
    logging.getLogger("canop").addHandler(_QUIET)
    try:
        config = load_config(scan_root(Path(path))[0])
        what = "changed files in " if changed else ""
        console.print(
            f"\n[bold cyan]CanoP[/bold cyan] is scanning {what}{escape(os.path.abspath(path))}\n"
        )

        # Run with progress spinner
        with Progress(
            SpinnerColumn("dots", style="cyan"),
            TextColumn("[dim]{task.description}[/dim]"),
            transient=True,
            console=console,
            disable=not console.is_terminal,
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
        ordered = in_display_order(results)
        shown = ordered if show_all else most_important(ordered, limit)
        print_findings(console, shown, results)
        print_summary(console, results)
        _print_details(results, len(shown), config, taint_mode, verbose)
        if findings or sarif_file or json_file or rx_file:
            console.print()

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
                f"[green]Prescriptions saved to {escape(rx_file)} ({number(prescriptions, 'fix')})[/green]"
            )
        elif rx_file and not findings:
            console.print("[dim]Nothing was found, so there are no prescriptions to save[/dim]")

        if findings and not rx_file:
            console.print(
                "Next step     : Add [cyan]--prescriptions fixes.json[/cyan] to get fix prompts for "
                "an AI assistant."
            )

        # ── CI/CD exit codes ───────────────────────────────────────
        fail_on_source = "--fail-on" if fail_on else f"fail_on in {CONFIG_NAME}"
        fail_on = fail_on.upper() if fail_on else config.fail_on
        min_grade = config.min_grade if min_score is None else None
        has_limits = bool(fail_on or min_grade or config.max_findings or min_score is not None)
        if has_limits and results["files_scanned"] == 0 and not changed:
            console.print(
                "\n[bold red]Error:[/bold red] no Python files were scanned, so no limit could be "
                "checked. Is the path right?"
            )
            raise SystemExit(_EXIT_SCAN_FAILED)
        failures = _failed_limits(
            results, fail_on, fail_on_source, min_score, min_grade, config.max_findings
        )
        if failures:
            console.print()
        for failure in failures:
            console.print(f"[bold red]Limit failed:[/bold red] {failure}")
        if fail_on and not failures:
            hidden = results["hidden_severity_counts"]
            uncounted = sum(hidden[name] for name in _at_least(fail_on))
            if uncounted:
                console.print(
                    f"\n[yellow]Warning: {number(uncounted, 'less certain finding')} at "
                    f"{fail_on} or above not counted. Add --min-confidence low to include them.[/yellow]"
                )
        if failures:
            raise SystemExit(_EXIT_LIMIT_FAILED)

    except (OSError, ValueError, RuntimeError) as e:
        console.print(f"[bold red]Scan failed:[/bold red] {escape(str(e))}")
        raise SystemExit(_EXIT_SCAN_FAILED) from e
    finally:
        console.print()


def _print_details(
    results: dict, shown: int, config: Config, taint_mode: str, verbose: bool
) -> None:
    """Show what was scanned, and what the score does not cover."""
    files, lines = results["files_scanned"], results["lines_scanned"]
    if files == 0:
        kind = "changed Python files" if results["changed_only"] else "Python files"
        console.print(f"[yellow]No {kind} were scanned, so there is no score.[/yellow]")
    found = len(results["findings"])
    if found > shown:
        rest = "one" if found - shown == 1 else f"{found - shown:,}"
        console.print(
            f"Findings      : {found:,} in total, {shown:,} shown above. "
            f"Add [cyan]--all[/cyan] to see the other {rest}."
        )
    elif found:
        console.print(f"Findings      : {found:,} in total, all shown above")
    duration = results["duration_ms"]
    took = f"{duration} ms" if duration < 1000 else f"{duration / 1000:.1f} s"
    console.print(f"Scanned       : {number(files, 'file')}, {number(lines, 'line')}, in {took}")
    if files and taint_mode == "fast":
        console.print(
            "[yellow]Not checked   : injection flaws, because --taint-mode fast is used[/yellow]"
        )
    if results["hidden_findings"]:
        console.print(
            f"Left out      : {number(results['hidden_findings'], 'less certain finding')} "
            f"({severity_counts(results['hidden_severity_counts'])}). "
            "Add [cyan]--min-confidence low[/cyan] to include them."
        )
    if results["files_not_analyzed"]:
        hint = "" if verbose else ". Add [cyan]--verbose[/cyan] to see which."
        console.print(
            f"[yellow]Not analyzed  : {number(results['files_not_analyzed'], 'file')}{hint}[/yellow]"
        )
    if verbose:
        for item in results["files_not_analyzed"]:
            console.print(f"[yellow]  {escape(item['path'])}: {escape(item['reason'])}[/yellow]")
    partly = results["code_partly_analyzed"]
    if partly:
        hint = "" if verbose else ". Add [cyan]--verbose[/cyan] to see where."
        console.print(
            f"[yellow]Partly checked: {number(partly, 'place')} in the code{hint}[/yellow]"
        )
    if verbose:
        for item in partly:
            text = f"{item['path']}:{item['line']} {item['name']} ({item['reason']})"
            console.print(f"[yellow]  {escape(text)}[/yellow]")
    if results["files_skipped_ignore"]:
        console.print(
            f"Ignored       : {number(results['files_skipped_ignore'], 'file')} "
            f"(.canopignore or {CONFIG_NAME})"
        )
    if verbose:
        console.print(f"Engine        : {results['engine']}, {taint_mode} mode")
        if "v2" in results["engine"]:
            console.print(f"Web handlers  : {results['framework_handler_count']} recognized")
        used = f"from {CONFIG_NAME}" if config != Config() else f"default (no {CONFIG_NAME})"
        console.print(f"Settings      : {used}")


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
            failures.append(f"{number(found, 'finding')} at {fail_on} or above ({fail_on_source})")
    if score is not None and min_score is not None and score < min_score:
        failures.append(f"score {score} is below {min_score} (--min-score)")
    if grade is not None and min_grade and GRADES.index(grade) < GRADES.index(min_grade):
        failures.append(f"grade {grade} is below {min_grade} (min_grade in {CONFIG_NAME})")
    if max_findings and count > max_findings:
        failures.append(
            f"{number(count, 'finding')}, but the limit is {max_findings} "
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
            f"SECURITY FIX REQUIRED: {first['title']}. {first['impact']}\n"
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
            console.print(f"  [green]Created[/green] [cyan]{name}[/cyan]")
    if skipped:
        for name in skipped:
            console.print(
                f"  [dim]Skipped {name}: it already exists (use --force to overwrite)[/dim]"
            )
    console.print()
    console.print("[green]CanoP is set up.[/green] Run [cyan]canop scan .[/cyan] to get started.")


if __name__ == "__main__":
    cli()
