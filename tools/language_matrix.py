"""Keep the README language table in step with LANGUAGES.yml."""

import argparse
import sys
from pathlib import Path

import yaml

START = "<!-- languages:start -->"
END = "<!-- languages:end -->"


def render_table(languages: list[dict]) -> str:
    rows = [
        "| Language | Status | Analysis | Frameworks |",
        "| --- | --- | --- | --- |",
    ]
    for language in languages:
        frameworks = ", ".join(language["frameworks"]) or "None"
        rows.append(
            f"| {language['name']} | {language['status']} | {language['analysis']} | {frameworks} |"
        )
    return "\n".join(rows)


def replace_table(readme: str, table: str) -> str:
    if readme.count(START) != 1 or readme.count(END) != 1:
        raise ValueError(f"README must contain exactly one {START} and one {END}")
    before, rest = readme.split(START)
    if END not in rest:
        raise ValueError(f"{END} must come after {START}")
    after = rest.split(END)[1]
    return f"{before}{START}\n{table}\n{END}{after}"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="update README.md")
    args = parser.parse_args(argv)

    repo_root = Path(__file__).resolve().parents[1]
    readme_path = repo_root / "README.md"
    data = yaml.safe_load((repo_root / "LANGUAGES.yml").read_text(encoding="utf-8"))
    current = readme_path.read_text(encoding="utf-8")
    expected = replace_table(current, render_table(data["languages"]))

    if args.write:
        readme_path.write_text(expected, encoding="utf-8", newline="\n")
        return 0
    if current != expected:
        print(
            "README language table is out of date. Run: python tools/language_matrix.py --write",
            file=sys.stderr,
        )
        return 1
    print("README language table is up to date.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
