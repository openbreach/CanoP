# Python taint benchmark

Run the labeled corpus from the repository root:

```powershell
python benchmarks/python/run.py --check-v2
```

It measures three things and writes the results to [SMOKE_RESULTS.md](SMOKE_RESULTS.md):

- `legacy` and `v2`: each taint engine on its own.
- `cli`: `canop scan` with default options, including the other checks. This is what users see.

`--check-v2` fails if `v2` or `cli` misses an expected finding or reports anything else,
if there are fewer than 150 cases or 40% safe ones, or if `v2` needs more than 5 seconds
for a generated 10,000-line file. Each engine runs in a new process, so times include startup.

## Cases

The first two lines of a case say what to expect:

```python
# expect: CANOP-TAINT-SQL-INJECTION@5
# scope: intra
```

`expect` is `none` or `<rule_id>@<line>`. File names are not used. `scope` is how far the data travels:

- `intra`: inside one function, or in module-level code.
- `inter-function`: between functions or classes in one file.
- `inter-file`: between files. The case is a folder with `main.py` and other files that start with `# helper`.

Flows between files are not followed, so vulnerable `inter-file` cases are expected to be
missed. They are listed in the results but do not fail the check. Safe ones must stay silent.

## Rewritten cases

```powershell
python benchmarks/python/mutate.py --check
```

This rewrites each distinct `intra` case in ways that keep its meaning: renaming variables,
importing under other names, adding variables, and moving the code into a Flask view. Results
must not change, except for the cases in `KNOWN_FAILURES`.

## Limits

The corpus is small and hand-written, and some safe cases repeat each other; the results show
how many are distinct. Passing it does not show how well CanoP works on real applications. See
[REAL_PROJECTS.md](REAL_PROJECTS.md) for false positives on real projects.
