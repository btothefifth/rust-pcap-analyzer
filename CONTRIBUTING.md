# Contributing

Start with `ARCHITECTURE.md` for the crates and the pipeline, `docs/STATUS.md`
for what is open, and `docs/adr/0001-evidence-policy.md` for the evidence policy
every change honours.

Use the Rust toolchain pinned in `rust-toolchain.toml` and Python 3.11 or later.
Keep changes focused, preserve source spans, and return typed errors for invalid
input. For a bug fix, add a regression that fails on the original code and
check that the nearest valid input still works.

## Local checks

All crates are members of one Cargo workspace. Two commands cover everything:

```sh
python3 scripts/check.py quick   # format, Clippy, debug tests, script tests, goldens, schemas, docs, workflows
python3 scripts/check.py full    # adds release tests, feature profiles, ABI, fuzz corpus replay, memory bounds, mutation checks
```

Run `quick` while you work and `full` before a change lands. `full` is the
acceptance signal; hosted CI repeats it only when its limited quota allows,
and a hosted run skipped for quota is ignored. `python3 scripts/check.py research`
runs the research-tooling tests and catalog audit on their own; `full` includes
them. Each gate writes its log to `out/check/<commit>/<gates>/`, which git ignores.
`python3 scripts/check.py --list` prints the gates, and any gate can be run by
name.

The Python tests run one module per processor at the same time, each in a process
of its own (`scripts/run_tests.py`). So a test must not depend on another module, on
a fixed name in a shared folder, or on how fast the computer is.

Two development-only Python packages are needed: `ruff` (the `python-lint`
gate), looked for in the ignored `.local-tooling/venv` first, then on `PATH`,
and PyYAML (the `workflows` gate), imported by the Python that runs the gate.
Schemas are validated by `tools/schemas.py`, which uses the standard library
only. The Rust tests need no Python.

```sh
python3 -m venv .local-tooling/venv
.local-tooling/venv/bin/python -m pip install -r scripts/requirements-dev.txt
```

Format Python with `.local-tooling/venv/bin/ruff format .`.

The `workflows` gate (`scripts/check_workflows.py`) parses each hosted workflow
file and checks that its jobs could start. A workflow that does not parse never
starts a job, so hosted CI fails on every push while the local gate passes.

The `docs` gate (`scripts/check_docs.py`) checks that Markdown links resolve and
that living documents name no date, pull request or commit; dated history goes
in `CHANGELOG.md`, `docs/adr/` or `docs/archive/`. The protocol table in
`docs/PROTOCOL_MATRIX.md` is generated from the protocol enums; after adding a
protocol, run `UPDATE_PROTOCOL_MATRIX=1 cargo test -p pcap-evidence-product --test it protocol_matrix`.

`golden/` pins the output of every command-line tool over the checked-in
fixtures. If a change is meant to alter output, regenerate with
`python3 scripts/golden.py --update` and review the diff in the same commit.

## Fixtures and scope

Fixtures are synthetic. Derive expected results from the protocol contract or an
independent oracle. Review changes to `TRUTH.json` separately from parser output.

Keep real captures, credentials, generated output, and build directories out of
commits. Third-party material requires its own redistribution permission.

The fuzz targets and their checked-in corpus are described in `fuzz/README.md`.
`python3 -m tools.compare_tshark` compares decodes of captures you supply with
tshark's, and `tools/research/bgp_compare.py` compares BGP evidence with mrtparse;
neither keeps the inputs. `python3 -m scripts.bench run` measures throughput and
peak memory. Record platform, corpus, scale, and fuzz coverage with the commands
and source revision actually tested.

## Storage and query adapters

Start with the [storage roles and qualification commands](docs/product/PORTABLE_STORAGE.md).
Use the [session adapter recipe](docs/search/SESSION_QUERIES.md#add-a-reader)
to add a reader and the [shared worker guide](docs/product/SHARED.md) for
publication and storage bindings. Keep service drivers optional. Check the
independent oracle, ordered continuations and evidence links through the
CLI and browser. Exercise refusal, interruption and rollback before proposing
a default change. Keep the offline gates independent of optional services.
