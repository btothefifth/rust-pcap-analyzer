# Contributing

Start with `docs/implementation/ARCHITECTURE_PLAN.md` for the current work and
`docs/ENGINEERING.md` for the implementation contract.

Use the Rust toolchain pinned in `rust-toolchain.toml` and Python 3.11 or later.
Keep changes focused, preserve source spans, and return typed errors for invalid
input. For a bug fix, add a regression that fails on the original code and
check that the nearest valid input still works.

## Local checks

All crates are members of one Cargo workspace. Two commands cover everything:

```sh
python3 scripts/check.py quick   # format, Clippy, debug tests, script tests, goldens
python3 scripts/check.py full    # adds release tests, feature profiles, ABI, mutation checks
```

Run `quick` while you work and `full` before a change lands. `full` is the
acceptance signal; hosted CI only repeats it. `python3 scripts/check.py research`
runs the research-tooling tests and catalog audit on their own; `full` includes
them. Each gate writes its log to `out/check/<commit>/`, which git ignores.
`python3 scripts/check.py --list` prints the gates, and any gate can be run by
name.

Two development-only Python packages are needed: the `ruff` formatter and
linter (the `python-lint` gate) and `jsonschema` (schema tests). Install them,
pinned, into the ignored `.local-tooling/` directory, which the gate looks in
first:

```sh
python3 -m venv .local-tooling/venv
.local-tooling/venv/bin/python -m pip install -r scripts/requirements-dev.txt
```

Format Python with `.local-tooling/venv/bin/ruff format .`.

`golden/` pins the output of every command-line tool over the checked-in
fixtures. If a change is meant to alter output, regenerate with
`python3 scripts/golden.py --update` and review the diff in the same commit.

## Fixtures and scope

Fixtures are synthetic. Derive expected results from the protocol contract or an
independent oracle. Review changes to `TRUTH.json` separately from parser output.

Keep real captures, credentials, generated output, and build directories out of
commits. Third-party material requires its own redistribution permission.

Optional fuzz workspaces and external comparators have separate dependencies.
See `fuzz/README.md`. Record platform, corpus, scale, and fuzz coverage with the
commands and source revision actually tested.
