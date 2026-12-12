# Run a two-person offline investigation pilot

Use the synthetic kit first to check the tools, then repeat with an operator's
approved workload. Preparation creates a private directory and an indexed
snapshot. It leaves replay and case export to the investigator. The directory
must be new. Keep the workspace where it was created.

## Prepare the trial

Follow [native setup](DEPLOYMENT.md#prepare-a-machine). Run these commands
from the checkout in Bash. Include external project storage in EXTERNAL_BYTES.

```bash
bin="${CARGO_TARGET_DIR:-target}/debug"
pilot=$(mktemp -d)/trial
python3 -B -m scripts.prepare_pilot "$pilot" --bin "$bin" --external-bytes "$EXTERNAL_BYTES"
python3 -B -m tools.desktop.server --capture-root "$pilot/captures" \
  --workspace "$pilot/workspace" --engine "$bin/pcap-product" --disk-budget 1073741824
```

Open the printed address locally. Give the investigator the task below,
the captures, the map and the identifiers in `pilot.json`. Keep the fixture
oracles and scoring instructions with the evaluator. The four inputs share
one snapshot. Do not infer that independent examples describe the same
incident. The `partial` capture is a separate coverage control.

## Investigator task

Find the first requested holding-register 100 setpoint in the process
capture. Show its units and raw bytes, the earlier value, any acknowledgement
and the next eligible readback. Identify any limit on the conclusion. Explain
how a combined read/write differs from an echo. Inspect the pressure series
across the missing data and reconcile the partial capture's packet count.
In both rotated inputs, find a field whose bytes span the two files.
Save a [timeline case](PROCESS_TIMELINE.md#reproduce-a-setpoint-change) for
the process input and send a separate [case](../cases/PACKAGES.md) for the
rotated selections. Pass the expected manifest digests independently.

When using the CLI, stop the server first. Use the snapshot and
`inputs.process` from `pilot.json` as the `snapshot` and `selector.input`
arguments to `timeline` and `timeline-case`. Use `inputs.partial` as the
`input` to [quality](QUALITY.md#read-one-input-offline).

## Independent verification and scoring

Have another person import each package into a fresh workspace without the
sender's catalog. Check the expected manifests, record verification and
reproduction for every finding. Record unavailable producers separately.
Use [the rotated examples](ROTATED_SESSION.md) and the
[automated rehearsal](../../tools/tests/test_pilot.py) as the scoring key.
The first write requests 2,500 raw units, or 25 psi, after a 20 psi report.
Its FC6 echo and later FC3 readback are distinct. Neither proves a physical
effect. Check that the gap remains visible and the open fragment has one
unassigned packet. A member transition alone is not a gap.

Use the same task and time window for a second run with the established
workflow. Counterbalance the run order across participants. Record tool
builds, source and map digests, query scope and clock precision. Follow the
[saved Arkime](ARKIME.md) and [saved Zeek](ZEEK.md) comparison contracts.
Preserve missing exports and unexplained differences as open findings.

For each run record completion, elapsed seconds, tool switches, unsupported
claims, resolved links over attempted links, reported coverage gaps over known
gaps, and the independent verification result. Record assistance, keyboard
and accessibility failures. Agree on time and cost thresholds before the
trial. Stop acceptance on a mismatched packet, an unexplained difference,
a missed gap or a claim about physical effect. A synthetic replay alone
cannot establish an operator speed advantage.
