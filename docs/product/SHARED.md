# Shared investigation worker

This is an **experimental, separately installed worker** for small sealed
investigations. Keep [offline operation](DEPLOYMENT.md) as the default.
Use the worker to evaluate collaboration across a trusted application
boundary. Keep the desktop HTTP listener on loopback.

```mermaid
flowchart LR
    host[Authenticated host] --> worker[Shared worker]
    worker --> db[PostgreSQL 16 state and session rows]
    worker --> store[Versioned S3 or immutable files]
    worker --> scratch[Private verified restore]
    scratch --> native[Native replay and evidence]
    scratch --> history[DuckDB over Parquet]
    native --> package[Offline case]
```

The host maps an authenticated principal to a workspace and actor, each
a 64-character lowercase hex digest. Operators supply these bindings.
Never select them from a cursor, request body or saved case. The host
owns database and bucket access. A client with direct database, filesystem
or bucket access can bypass the application checks.

## Install and rehearse locally

Follow [the service prerequisites](SERVICES.md) on a trusted single-user
Linux x86-64 host. Measure total project storage including images, wheels,
scratch and external build trees under the [disk ceiling](../../AGENTS.md).
Allow 4 GiB of headroom for the bounded integration trial. Use a fresh
private scratch directory. The optional [wheel lock](../../scripts/requirements-shared.txt)
targets CPython 3.14 on Linux x86-64. Preseed these wheels in a wheelhouse
and the `postgres` and `storage` images from the
[bundle](../../tools/desktop/shared/bundle.toml) before going offline.

```bash
set -euo pipefail
: "${WHEELHOUSE:?}" "${EXTERNAL_BYTES:?}"
mkdir -p out
run="$(mktemp -d "$PWD/out/shared.XXXXXXXX")"
export TMPDIR="$run"
python3 -B -m pip install --no-cache-dir --no-index --find-links "$WHEELHOUSE" \
  --require-hashes --no-compile --only-binary=:all: --target "$run/packages" \
  -r scripts/requirements-shared.txt
export PYTHONPATH="$run/packages"
timeout 340 python3 -B -m scripts.qualify_shared --restart \
  --bin "${CARGO_TARGET_DIR:-target}/release" --external-bytes "$EXTERNAL_BYTES" \
  > "$run/shared.json" 2> "$run/shared.log"
cat "$run/shared.json"
```

Require a zero exit, `step=complete`, both `replacement` and `restore` in
`checked`, and zero lag. Without `--restart`, PostgreSQL uses 384 MiB of
tmpfs and SeaweedFS uses 250 MiB. Restart uses private volumes, which
are planning allowances without filesystem quotas. The launcher checks image digests, uses
`--pull=never`, allocates random loopback ports, waits for SQL and S3,
and removes only its own containers and volumes on normal exit or an
exception. A killed launcher may leave resources. Compare inventories
and confirm ownership before cleanup. Loopback uses PostgreSQL trust
authentication and unsigned fixture requests. Never expose those ports.

The [runner](../../scripts/qualify_shared.py) imports the rotated demo
with a gap and repair. It builds PostgreSQL and DuckDB session views,
compares ordered pages to the SQLite control, reopens selected evidence
through candidate links and checks the graph. It swaps filesystem for
SeaweedFS with PostgreSQL held constant. A sealed Parquet version is
downloaded, verified and opened locally by DuckDB. The worker compares
a reproduced case ZIP byte for byte. It races two annotation writers,
retries an operation after losing its result, restarts an abandoned build
and checks membership removal. After adding a capture it rejects an older
source before and after rollback to the previous provider.
The trial fills four reader slots, checks that a fifth reader gets
`workspace_busy` and admits another after the connections close.

With `--restart`, the runner takes a PostgreSQL custom-format dump in
memory with a 16 MiB output limit. It stops the original services and
replaces both from their private volumes. It then stops that pair, opens
the same SeaweedFS volume and restores the dump in one transaction to
an empty PostgreSQL cluster on tmpfs. The runner checks that PostgreSQL's
system identifier survives replacement and changes on restore. Each
recovery checks publication state, owner and editor access, reader
revocation, annotation history, the latest session pages and a previous
S3 publication. Selected evidence must still verify and the exported
case must match the original ZIP byte for byte.

The storage server may announce its bucket before serving data. Readiness
checks a pinned object and retries only HTTP 500 or 503, at most 15 times.
The local S3 socket timeout is 30 seconds. An integrity failure stops the run.
The `backup`, `replacement` and `restore` receipt sections record elapsed
seconds. Recovery timing includes container startup and verification.
Both exercises depend on the original object versions and filesystem
copies. The dump excludes PostgreSQL roles and grants. Managed replication,
automatic failover, object recovery and point-in-time recovery need
separate trials.

## Price a trial offline

Use a completed receipt and an operator's dated
[rate card](../../scripts/example_rates.json). The example card is synthetic.
Set `AS_OF` to the pricing date in ISO format.

```bash
python3 -B -m scripts.price_shared "$run/shared.json" "${RATE_CARD:?}" \
  --as-of "${AS_OF:?}" > "$run/price.json"
```

The [calculator](../../scripts/price_shared.py) sums object adapter attempts
across the trial and both recoveries when present. Supply `request` rates
named `get`, `put`, `head` and `versioning`. Each rate's included allowance
applies once. The subtotal assumes that every attempt is billable, including
conditional write conflicts and readiness retries. Compare these counts with
provider billing records. Submitted bodies and verified read bytes exclude
headers, database traffic and container setup. They cannot establish billed
egress. Unpriced methods and unmeasured compute, database, backup, network,
retention and setup costs appear in `missing`. The full `total` stays null.

One split-field trial on PostgreSQL 16.15 and SeaweedFS finished in
68.0 seconds, including 17.9 seconds for replacement and 20.6 seconds
for fresh restore. The initial 128 files held 666,598 logical bytes.
The database dump took 106,925 bytes. Across all phases the adapter
counted 2,151 attempts, 1,723,448 submitted bytes and 9,836,476 verified
read bytes. The example card priced 1,712 GETs at 0.001712 TEST and
left the remaining 439 requests unpriced. This small fixture gives no
production capacity or tail latency estimate.

## Run an authorized worker

Use a private PostgreSQL 16 database with UTF-8, transaction and session
advisory locks, and a role allowed to run the
[migration](../../tools/desktop/shared/001.sql) and create the session
table and indexes. Use direct connections or session pooling. The worker
depends on [session lock lifetime](https://www.postgresql.org/docs/16/explicit-locking.html#ADVISORY-LOCKS).
PostgreSQL keys use explicit C collation and state connections use UTC.
The local image contains pgvector but needs no vector extension.

Use the same [profile](../../tools/desktop/shared/shared.toml) locally and
remotely. Supply `PCAP_POSTGRES_DSN` through a trusted service binding,
`PCAP_WORKSPACE` and `PCAP_ACTOR` through the host, and `PCAP_S3_BUCKET`
through the object binding. The SDK uses its standard deployment identity
and region. Set `PCAP_S3_ENDPOINT` only for a custom HTTPS service.
Alternatively, select [filesystem.toml](../../tools/desktop/shared/filesystem.toml)
and supply an existing private `PCAP_OBJECT_ROOT` outside the investigation.
Use a different root for each independent service. Preserve the original
bindings when opening old pins. A mismatched provider fails closed.

The bucket must have versioning enabled and support
[conditional writes](https://docs.aws.amazon.com/AmazonS3/latest/userguide/conditional-writes.html)
and [version-specific reads](https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetObject.html).
Keep current and previous versions for the lifetime of every dependency.
The worker uses a workspace-scoped content key and create-only writes.
After a precondition failure it obtains the existing version and verifies
all bytes before reuse. Reads check version, ETag, length and SHA-256.
It batches adjacent ranges by verifying one full object and slicing locally.
It never trusts an unversioned URL, prefix listing or ETag alone.

For the first publication, supply a quiescent initialized workspace with
a current snapshot. The example expects a fresh workspace identifier.
Initialize once. Read `status` for the current source cursor and publication
revision on later attempts. Supply measured external bytes, a bounded
scratch directory and the same native binaries that created the snapshot.

```bash
shared_worker() {
  timeout 340 python3 -B -m scripts.shared_workspace \
    --profile tools/desktop/shared/shared.toml --scratch "${TMPDIR:?}" \
    --bin "${CARGO_TARGET_DIR:-target}/release" --external-bytes "${EXTERNAL_BYTES:?}" "$@"
}
shared_worker initialize "Workspace owner"
shared_worker status
shared_worker stage "${SOURCE:?}" --cursor 0 --expected 0 --batch 64
```

Repeat the same stage command until `sealed` is true. Stopping between
batches pauses the job. The native workspace stays available to its local
owner between calls. A changed source needs a fresh stage. Use the returned
generation digest as `GENERATION`. The worker verifies both session views,
the inventory and the original records before activation.

```bash
shared_worker validate "${GENERATION:?}"
shared_worker read status --shadow "$GENERATION"
shared_worker activate "$GENERATION" --expected 0
shared_worker read status --revision 1
shared_worker read search-sessions "{\"snapshot\":\"${SNAPSHOT:?}\",\"limit\":10}" --revision 1
shared_worker retention
```

A trusted host can also use [State](../../tools/desktop/shared/state.py)
to add a reader or editor with `member(actor, role, display_name)`, revoke
with `member(actor, None)`, or write a case or annotation record with
`revise(kind, key, expected_revision, request_id, body)`. Record and
request keys are workspace-scoped digests. Revising from zero creates the
first immutable version. Repeat an identical request ID and body to
recover a lost acknowledgment. A different body or stale revision fails.
Application annotations and case metadata are separate from immutable
native snapshots. Changing a note does not edit evidence or a portable
case. Editors can export a ZIP with `read case-export "$REQUEST" --output
"$NEW_ZIP"`. The path must be unused. The shared scratch copy and its
local-only retention pin disappear with the worker.

## Recovery and limits

The worker serializes native publication through the local owner marker.
It registers the inventory and its digest under a source revision, then assigns a
deterministic build using the workspace, parent revision, cursor, inventory,
schema and provider. The inventory covers snapshots, executable hashes,
producer settings, chain history, case data, session views and original
bytes. Path-bound catalogs are rebuilt. Offline backups omit generated
session views and can recreate them with `publish-sessions`.

The database retains the latest committed inventory even before a build
starts. A replacement must preserve prior snapshot bindings, receipt and
source files, manifests, cases, retention records, maps and annotations.
An older native revision or a different manifest at the same native
revision fails. Keep the original native workspace intact between stages.

Version 2 inventories include the ordered digests of committed retention
records. Each new registration must extend the previous chain or keep it
unchanged. Release a pin by appending a release record. Restoring an older
head or switching to a fork fails even when all record files remain.
Published version 1 inventories are still readable. The first version 2
registration must contain the prior head identified by the version 1
pointer file digest. A provider rollback still requires the current source
cursor and cannot undo a retention change.

Each object checkpoint commits separately. No SQL transaction spans an
object request. Only an audited seal may enter the publication log.
Publication checks the parent and source cursor under the workspace lock,
appends the previous revision and advances the pointer in one transaction.
Readers pin one revision, including during rollback. An unavailable view
cannot select another engine or revision automatically.

* For an unchanged cursor, select the previous provider and run
  `shared_worker rollback "$PREVIOUS_GENERATION" --expected "$REVISION"`.
  This advances the publication revision while reusing the previous seal.
* After a new input, rollback to a stale generation fails. Register the
  latest retained native workspace with the previous provider. Resume,
  validate and activate the new complete generation with the current
  revision. Keep both old stores until their readers and case obligations end.
* `abandon "$BUILD"` retires an unpublished work item. Published builds
  cannot be abandoned. To retry the same inventory and provider, repeat
  `stage` with the current source cursor, the original parent revision and
  `--retry-of "$BUILD"`. Keep that option on every resumed batch. The new
  generation has a separate identity and starts with empty checkpoints.
  `retention` identifies reclaimable metadata only.
  No implementation deletes original evidence, shared objects or prior pins.
  Preserve original workspaces, database backups and version histories.

Limit each job to 256 snapshots, 4,096 entries, 16 MiB per object and 256 MiB of logical
inventory. At most four pending builds share a 256 MiB queue per workspace.
A reader reserves a private 640 MiB workspace and at most 256 operations
within a five-minute admission window. Four concurrent readers per
workspace use PostgreSQL advisory slots. Each holds one admission connection
and uses short additional connections. Budget separately for workers and
administrators. Cap connections and scratch at the host too. The adapter
allows 16,385 S3 requests per handle. Before copying, budget one versioning
check plus up to four operations per file for conditional creation, duplicate
lookup, version verification and final audit. Activation reserves three reads
per file for the two independent restores and a final audit.
An interruption can leave a native owner marker.
Verify the owner is gone before following the local recovery procedure.

## Disposable deployment qualification

Run only against a separately authorized disposable database and versioned
bucket with the same worker bundle and isolated service identities. The
command checks that the database and bucket bindings are present before
starting the SDK and checks bucket versioning before database migration.
It writes synthetic data and leaves database and S3 entries for inspection.
The local filesystem publications are temporary. No resources are provisioned.
Retire the entire disposable environment under its owner's retention policy.
Keep service bindings and logs private.

```bash
timeout 340 python3 -B -m scripts.qualify_shared --disposable-deployment \
  --bin "${CARGO_TARGET_DIR:-target}/release" --external-bytes "${EXTERNAL_BYTES:?}" \
  > "$run/deployment.json" 2> "$run/deployment.log"
```

This remote check is unrun. It cannot exercise provider replacement.
Check managed database privileges, pool behavior, collation, replication,
failover and restore separately. For S3 verify access isolation, retention,
version read permissions and lifecycle behavior. Measure network latency,
regional placement, transfer, idle compute, request costs and recovery on
representative workloads. A local SeaweedFS result cannot qualify AWS S3.

The current worker copies complete sealed workspaces. It has no continuously
running capture queue, identity provider, network API, per-member scheduler
or distributed cleanup protocol. Keep it experimental until those operational
requirements and measured costs are established.
